package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestHealthURLs(t *testing.T) {
	for _, tc := range []struct {
		listen, issuer string
		want           []string
	}{
		// A wildcard listener may be IPv4, IPv6 or both: try both loopbacks.
		{":8080", "http://localhost:8080", []string{"http://127.0.0.1:8080/healthz", "http://[::1]:8080/healthz"}},
		{"0.0.0.0:8080", "http://localhost:8080", []string{"http://127.0.0.1:8080/healthz", "http://[::1]:8080/healthz"}},
		{"[::]:8080", "http://localhost:8080", []string{"http://127.0.0.1:8080/healthz", "http://[::1]:8080/healthz"}},
		{"127.0.0.1:4398", "https://app.example/mock-oidc", []string{"http://127.0.0.1:4398/mock-oidc/healthz"}},
		{"localhost:9000", "http://idp/", []string{"http://localhost:9000/healthz"}},
		{"[::1]:9000", "http://idp", []string{"http://[::1]:9000/healthz"}},
		{"[fe80::1%eth0]:9000", "http://idp", []string{"http://[fe80::1%25eth0]:9000/healthz"}},
		{"127.0.0.1:http", "http://idp", []string{"http://127.0.0.1:80/healthz"}},
		{"127.0.0.1:4398", "https://app.example/tenant%23blue", []string{"http://127.0.0.1:4398/tenant%23blue/healthz"}},
	} {
		got, err := healthURLs(tc.listen, tc.issuer)
		if err != nil || strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("%s %s: got %q, %v; want %q", tc.listen, tc.issuer, got, err, tc.want)
		}
	}
	for _, listen := range []string{"8080", ":0", "127.0.0.1:0", ":no-such-service"} {
		if _, err := healthURLs(listen, "http://x"); err == nil {
			t.Errorf("listen %q accepted", listen)
		}
	}
	if _, err := healthURLs(":0", "http://x"); err == nil || !strings.Contains(err.Error(), "random port") {
		t.Errorf("port 0: %v", err)
	}
}

func TestHealthcheckIgnoresRedirects(t *testing.T) {
	var elsewhere bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere = true }))
	defer other.Close()
	ts := httptest.NewServer(http.RedirectHandler(other.URL+"/healthz", http.StatusFound))
	defer ts.Close()
	config := `
listen: "` + ts.Listener.Addr().String() + `"
clients: [{id: a, redirect_uris: ["*"]}]
users: [{id: u}]
`
	var out bytes.Buffer
	if code := cli([]string{"healthcheck"}, cliEnv(config), &out, &out); code != 1 || !strings.Contains(out.String(), "302") {
		t.Errorf("redirect: exit %d: %s", code, out.String())
	}
	if elsewhere {
		t.Error("healthcheck followed the redirect")
	}
}

func TestHealthcheckWildcardOnIPv6(t *testing.T) {
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	ts.Listener.Close()
	ts.Listener = l
	ts.Start()
	defer ts.Close()
	config := `
listen: ":` + strconv.Itoa(l.Addr().(*net.TCPAddr).Port) + `"
clients: [{id: a, redirect_uris: ["*"]}]
users: [{id: u}]
`
	var out bytes.Buffer
	if code := cli([]string{"healthcheck"}, cliEnv(config), &out, &out); code != 0 {
		t.Errorf("exit %d: %s", code, out.String())
	}
}

func TestHelpAndVersion(t *testing.T) {
	for _, args := range [][]string{{"-h"}, {"-help"}, {"healthcheck", "-h"}} {
		var out bytes.Buffer
		if code := cli(args, cliEnv(""), &out, &out); code != 0 || !strings.Contains(out.String(), "Usage") {
			t.Errorf("%v: exit %d: %s", args, code, out.String())
		}
	}
	for _, args := range [][]string{{"-version"}, {"healthcheck", "-version"}} {
		var out bytes.Buffer
		// No config: anything but printing the version would fail.
		if code := cli(args, cliEnv(""), &out, &out); code != 0 || !strings.HasPrefix(out.String(), "idefix dev") {
			t.Errorf("%v: exit %d: %s", args, code, out.String())
		}
	}
}

// cliEnv is an environment with the config in IDEFIX_CONFIG_YAML.
func cliEnv(config string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		if k == "IDEFIX_CONFIG_YAML" {
			return config, true
		}
		return "", false
	}
}

func TestHealthcheckCommand(t *testing.T) {
	var hits []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.Path)
		if r.URL.Path != "/oidc/healthz" {
			http.NotFound(w, r)
		}
	}))
	config := `
issuer: https://idp.example/oidc
listen: "` + ts.Listener.Addr().String() + `"
clients: [{id: a, redirect_uris: ["*"]}]
users: [{id: u}]
`
	var out bytes.Buffer
	if code := cli([]string{"healthcheck"}, cliEnv(config), &out, &out); code != 0 {
		t.Fatalf("healthy server: exit %d: %s", code, out.String())
	}
	if len(hits) != 1 {
		t.Errorf("hits %v", hits)
	}

	// A 404 (e.g. the wrong issuer path) is unhealthy.
	bad := strings.Replace(config, "/oidc", "/other", 1)
	out.Reset()
	if code := cli([]string{"healthcheck"}, cliEnv(bad), &out, &out); code != 1 {
		t.Errorf("404: exit %d: %s", code, out.String())
	}

	ts.Close()
	out.Reset()
	if code := cli([]string{"healthcheck"}, cliEnv(config), &out, &out); code != 1 {
		t.Errorf("server down: exit %d", code)
	}
	if !strings.Contains(out.String(), "unhealthy") {
		t.Errorf("output %q", out.String())
	}
}

func TestHealthcheckBadConfig(t *testing.T) {
	var out bytes.Buffer
	if code := cli([]string{"healthcheck"}, cliEnv("issuer: ${NOPE}"), &out, &out); code != 1 {
		t.Errorf("exit %d", code)
	}
	if !strings.Contains(out.String(), "NOPE") {
		t.Errorf("output %q", out.String())
	}
}

func TestHealthcheckFlagAfterCommand(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer ts.Close()
	path := filepath.Join(t.TempDir(), "c.yaml")
	err := os.WriteFile(path, []byte(`
listen: "`+ts.Listener.Addr().String()+`"
clients: [{id: a, redirect_uris: ["*"]}]
users: [{id: u}]
`), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := cli([]string{"healthcheck", "-config", path}, cliEnv(""), &out, &out); code != 0 {
		t.Errorf("exit %d: %s", code, out.String())
	}
	if code := cli([]string{"-config", path, "healthcheck"}, cliEnv(""), &out, &out); code != 0 {
		t.Errorf("exit %d: %s", code, out.String())
	}
}

func TestUnknownCommand(t *testing.T) {
	var out bytes.Buffer
	if code := cli([]string{"bogus"}, cliEnv(""), &out, &out); code != 2 {
		t.Errorf("exit %d", code)
	}
}

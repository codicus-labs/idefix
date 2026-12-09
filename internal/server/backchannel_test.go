package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/codicus-labs/idefix/internal/config"
	"github.com/codicus-labs/idefix/internal/jwt"
)

// serverWith runs a provider whose testConfig has another issuer and
// backchannel_url. The returned server is not started yet, so the config
// can name its address.
func serverWith(t *testing.T, issuer, backchannel string) (*Server, *jwt.Signer, *httptest.Server) {
	t.Helper()
	ts := httptest.NewUnstartedServer(nil)
	t.Cleanup(ts.Close)
	extra := "issuer: " + issuer
	if backchannel != "" {
		extra += "\nbackchannel_url: " + strings.ReplaceAll(backchannel, "{{ADDR}}", ts.Listener.Addr().String())
	}
	cfg, err := config.Parse([]byte(strings.Replace(testConfig, "issuer: http://idp.test/oidc", extra, 1)))
	if err != nil {
		t.Fatal(err)
	}
	sg, err := jwt.New("")
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg, sg)
	ts.Config.Handler = s.Handler()
	return s, sg, ts
}

func discover(t *testing.T, client *http.Client, discoveryURL string) map[string]string {
	t.Helper()
	res, err := client.Get(discoveryURL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d", discoveryURL, res.StatusCode)
	}
	var doc map[string]any
	if err := json.NewDecoder(res.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	urls := map[string]string{}
	for k, v := range doc {
		if s, ok := v.(string); ok {
			urls[k] = s
		}
	}
	return urls
}

// wantEndpoints checks the URLs in a discovery document: the issuer and the
// browser endpoints at issuer, the server endpoints at back.
func wantEndpoints(t *testing.T, doc map[string]string, issuer, back string) {
	t.Helper()
	for k, v := range map[string]string{
		"issuer":                 issuer,
		"authorization_endpoint": issuer + "/authorize",
		"end_session_endpoint":   issuer + "/logout",
		"token_endpoint":         back + "/token",
		"userinfo_endpoint":      back + "/userinfo",
		"jwks_uri":               back + "/keys",
		"introspection_endpoint": back + "/introspect",
		"revocation_endpoint":    back + "/revoke",
	} {
		if doc[k] != v {
			t.Errorf("%s = %q, want %q", k, doc[k], v)
		}
	}
}

// useServerEndpoints calls every server endpoint at the URL discovery gave,
// as a confidential client does, and checks the tokens still name issuer.
func useServerEndpoints(t *testing.T, client *http.Client, sg *jwt.Signer, doc map[string]string, issuer string) {
	t.Helper()
	post := func(endpoint string, form url.Values) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest("POST", endpoint, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("app", "s3cret")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var body map[string]any
		json.NewDecoder(res.Body).Decode(&body)
		return res.StatusCode, body
	}
	code, tok := post(doc["token_endpoint"], url.Values{"grant_type": {"password"},
		"username": {"alice"}, "password": {"wonderland"}, "scope": {"openid"}})
	access, _ := tok["access_token"].(string)
	if code != http.StatusOK || access == "" {
		t.Fatalf("token: %d %v", code, tok)
	}
	for _, kind := range []string{"access_token", "id_token"} {
		raw, _ := tok[kind].(string)
		claims, err := sg.VerifySignature(raw)
		if err != nil || claims["iss"] != issuer {
			t.Errorf("%s iss %v, err %v", kind, claims["iss"], err)
		}
	}

	req, _ := http.NewRequest("GET", doc["userinfo_endpoint"], nil)
	req.Header.Set("Authorization", "Bearer "+access)
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	json.NewDecoder(res.Body).Decode(&info)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || info["sub"] != "alice" {
		t.Errorf("userinfo: %d %v", res.StatusCode, info)
	}

	res, err = client.Get(doc["jwks_uri"])
	if err != nil {
		t.Fatal(err)
	}
	var jwks struct{ Keys []any }
	json.NewDecoder(res.Body).Decode(&jwks)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || len(jwks.Keys) == 0 {
		t.Errorf("jwks: %d %v", res.StatusCode, jwks)
	}

	code, intro := post(doc["introspection_endpoint"], url.Values{"token": {access}})
	if code != http.StatusOK || intro["active"] != true || intro["iss"] != issuer {
		t.Errorf("introspect: %d %v", code, intro)
	}
	if code, _ := post(doc["revocation_endpoint"], url.Values{"token": {access}}); code != http.StatusOK {
		t.Errorf("revoke: %d", code)
	}
}

func TestBackchannelURL(t *testing.T) {
	// As in a pod: the browser reaches idefix through the app at
	// https://app.test/mock-oidc, the app server directly at ts.URL.
	const public = "https://app.test/mock-oidc"
	_, sg, ts := serverWith(t, public, "http://{{ADDR}}")
	ts.Start()
	doc := discover(t, ts.Client(), ts.URL+"/mock-oidc/.well-known/openid-configuration")
	wantEndpoints(t, doc, public, ts.URL+"/mock-oidc")
	useServerEndpoints(t, ts.Client(), sg, doc, public)
}

func TestDiscoveryWithoutBackchannelURL(t *testing.T) {
	_, ts := newTestServer(t)
	doc := discover(t, ts.Client(), ts.URL+"/oidc/.well-known/openid-configuration")
	wantEndpoints(t, doc, "http://idp.test/oidc", "http://idp.test/oidc")
}

func TestIssuerPathKeepsEscaping(t *testing.T) {
	// %23 is #, %3F is ?: decoded, they would end the path.
	for _, path := range []string{"/tenant%23blue", "/a%3Fb", "/a%2Fb", "/a%2520b"} {
		t.Run(path, func(t *testing.T) {
			public := "https://app.test" + path
			_, sg, ts := serverWith(t, public, "http://{{ADDR}}")
			ts.Start()
			doc := discover(t, ts.Client(), ts.URL+path+"/.well-known/openid-configuration")
			wantEndpoints(t, doc, public, ts.URL+path)
			useServerEndpoints(t, ts.Client(), sg, doc, public)
		})
	}
	// Without a backchannel the routes are below the escaped path too.
	_, sg, ts := serverWith(t, "http://idp.test/tenant%23blue", "")
	ts.Start()
	doc := discover(t, ts.Client(), ts.URL+"/tenant%23blue/.well-known/openid-configuration")
	for _, k := range []string{"token_endpoint", "userinfo_endpoint", "jwks_uri", "introspection_endpoint", "revocation_endpoint"} {
		doc[k] = strings.Replace(doc[k], "http://idp.test", ts.URL, 1)
	}
	useServerEndpoints(t, ts.Client(), sg, doc, "http://idp.test/tenant%23blue")
}

func TestDynamicBackchannelDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name, issuer, host string
		tls                bool
		back               string // empty: the issuer
	}{
		{"issuer host", "http://localhost:8080/mock-oidc", "localhost:8080", false, ""},
		{"issuer host in other case", "http://localhost:8080/mock-oidc", "LocalHost:8080", false, ""},
		{"loopback", "http://localhost:8080/mock-oidc", "127.0.0.1:4398", false, "http://127.0.0.1:4398/mock-oidc"},
		{"compose service", "http://localhost:8080/mock-oidc", "idefix:8080", false, "http://idefix:8080/mock-oidc"},
		{"ipv6", "http://localhost:8080/mock-oidc", "[::1]:8080", false, "http://[::1]:8080/mock-oidc"},
		{"ipv6 without port", "http://localhost:8080/mock-oidc", "[::1]", false, "http://[::1]/mock-oidc"},
		{"other port", "http://localhost:8080/mock-oidc", "localhost:9090", false, "http://localhost:9090/mock-oidc"},
		{"default port", "http://localhost:8080/mock-oidc", "localhost", false, "http://localhost/mock-oidc"},
		{"tls", "http://localhost:8080/mock-oidc", "idefix:8443", true, "https://idefix:8443/mock-oidc"},
		{"no path", "http://localhost:8080", "idefix:8080", false, "http://idefix:8080"},
		{"escaped path", "http://localhost:8080/t%23x", "idefix:8080", false, "http://idefix:8080/t%23x"},
		// A proxy that ends TLS and passes the host on reaches idefix over
		// plain HTTP: the issuer's host still means the issuer.
		{"behind tls proxy", "https://app.test/mock-oidc", "app.test", false, ""},
		{"behind tls proxy, explicit port", "https://app.test/mock-oidc", "app.test:443", false, ""},
		{"https issuer, other host", "https://app.test/mock-oidc", "127.0.0.1:4398", false, "http://127.0.0.1:4398/mock-oidc"},
		{"behind tls proxy, other port", "https://app.test:8443/x", "app.test:8443", false, ""},
		{"behind tls proxy, zero-padded port", "https://app.test/x", "app.test:0443", false, ""},
		{"tls to https issuer", "https://app.test/x", "APP.test", true, ""},
		{"plain on port 80 of an https issuer", "https://app.test/x", "app.test:80", false, "http://app.test:80/x"},
		{"plain without port, https issuer on 8443", "https://app.test:8443/x", "app.test", false, "http://app.test/x"},
		// Only plain requests for an HTTPS issuer count as proxied.
		{"tls to http issuer", "http://app.test:8080/x", "app.test:8080", true, "https://app.test:8080/x"},
		{"plain without port, http issuer on 443", "http://app.test:443/x", "app.test", false, "http://app.test/x"},
		{"plain on 443, http issuer on 443", "http://app.test:443/x", "app.test:443", false, ""},
		{"zero-padded port", "http://localhost:8080/x", "localhost:08080", false, ""},
		{"ipv6 spelling", "http://[::1]:8080/x", "[0:0::1]:8080", false, ""},
		{"ipv6 case", "http://[2001:db8::a]:8080/x", "[2001:DB8::A]:8080", false, ""},
		{"ipv6 other address", "http://[::1]:8080/x", "[::2]:8080", false, "http://[::2]:8080/x"},
		// An IPv4-mapped IPv6 address is not the IPv4 address it maps.
		{"ipv4-mapped ipv6", "http://[::ffff:127.0.0.1]:8080/x", "[::ffff:7f00:1]:8080", false, ""},
		{"ipv4-mapped ipv6 for an ipv4 issuer", "http://127.0.0.1:8080/x", "[::ffff:127.0.0.1]:8080", false, "http://[::ffff:127.0.0.1]:8080/x"},
		{"ipv4 for an ipv4-mapped ipv6 issuer", "http://[::ffff:127.0.0.1]:8080/x", "127.0.0.1:8080", false, "http://127.0.0.1:8080/x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := serverWith(t, tc.issuer, "dynamic")
			path := s.prefix + "/.well-known/openid-configuration"
			for _, target := range []string{path, "/.well-known/oauth-authorization-server" + s.prefix} {
				if s.prefix == "" && strings.HasPrefix(target, "/.well-known/oauth") {
					continue
				}
				req := httptest.NewRequest("GET", target, nil)
				req.Host = tc.host
				if tc.tls {
					req.TLS = &tls.ConnectionState{}
				}
				rec := httptest.NewRecorder()
				s.Handler().ServeHTTP(rec, req)
				var raw map[string]any
				json.Unmarshal(rec.Body.Bytes(), &raw)
				doc := map[string]string{}
				for k, v := range raw {
					doc[k], _ = v.(string)
				}
				back := tc.back
				if back == "" {
					back = tc.issuer
				}
				wantEndpoints(t, doc, tc.issuer, back)
			}
		})
	}
}

// A shared cache must not hand one host's discovery to another, so dynamic
// discovery is not stored; other discovery stays cacheable.
func TestDiscoveryCaching(t *testing.T) {
	for _, tc := range []struct {
		backchannel, want string
	}{
		{"dynamic", "no-store"},
		{"http://idefix:8080", ""},
		{"", ""},
	} {
		s, _, _ := serverWith(t, "http://localhost:8080/mock-oidc", tc.backchannel)
		for _, target := range []string{
			"/mock-oidc/.well-known/openid-configuration",
			"/mock-oidc/.well-known/oauth-authorization-server",
			"/.well-known/oauth-authorization-server/mock-oidc",
		} {
			for _, host := range []string{"localhost:8080", "idefix:8080"} {
				req := httptest.NewRequest("GET", target, nil)
				req.Host = host
				rec := httptest.NewRecorder()
				s.Handler().ServeHTTP(rec, req)
				if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != tc.want {
					t.Errorf("backchannel %q, %s via %s: %d, Cache-Control %q, want %q",
						tc.backchannel, target, host, rec.Code, rec.Header().Get("Cache-Control"), tc.want)
				}
			}
		}
	}
}

// Every issuer the config accepts must give routes that register without
// a panic and serve discovery.
func TestIssuerPathsRegister(t *testing.T) {
	const wk = "/.well-known/oauth-authorization-server"
	parse := func(issuer string) (*config.Config, error) {
		return config.Parse([]byte(strings.Replace(testConfig, "issuer: http://idp.test/oidc", "issuer: '"+issuer+"'", 1)))
	}
	// Rejected by the config; listed so a change there shows up here.
	for _, issuer := range []string{
		"http://idp.test/a//b",
		"http://idp.test/a/./b",
		"http://idp.test/a/../b",
		"http://idp.test/%2e%2e",
	} {
		if _, err := parse(issuer); err == nil || !strings.Contains(err.Error(), "clean path") {
			t.Errorf("%s: want a clean path error, got %v", issuer, err)
		}
	}
	for _, issuer := range []string{
		"http://idp.test",
		"http://idp.test/",
		"http://idp.test/a/b/",
		"http://idp.test/a.b/..c/...",
		"http://idp.test/a%2Fb",
		"http://idp.test/a%2F..%2Fb",
		"http://idp.test/%7Bx%7D",
		"http://idp.test/a$b/c=d;e,f@g:h",
		"http://idp.test/logout",
		"http://idp.test/.well-known",
		"http://idp.test" + wk,
		"http://idp.test" + wk + wk,
		"http://idp.test" + wk + "/x",
		"http://idp.test/.well-known/openid-configuration",
		// Routes match each unescaped segment, so this is the well-known
		// part too.
		"http://idp.test/.well-known/oauth-authorization-serve%72",
		"http://idp.test/%2Ewell-known/oauth-authorization-server" + wk,
	} {
		cfg, err := parse(issuer)
		if err != nil {
			t.Errorf("%s: %v", issuer, err)
			continue
		}
		sg, err := jwt.New("")
		if err != nil {
			t.Fatal(err)
		}
		var h http.Handler
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("%s: routes panic: %v", issuer, p)
				}
			}()
			h = New(cfg, sg).Handler()
		}()
		if h == nil {
			continue
		}
		u, _ := url.Parse(cfg.Issuer)
		p := u.EscapedPath()
		targets := []string{p + "/.well-known/openid-configuration", p + wk}
		if p != "" {
			targets = append(targets, wk+p)
		}
		for _, target := range targets {
			req := httptest.NewRequest("GET", target, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			var doc map[string]any
			json.Unmarshal(rec.Body.Bytes(), &doc)
			if rec.Code != http.StatusOK || doc["issuer"] != cfg.Issuer {
				t.Errorf("%s: GET %s: %d, issuer %v", issuer, target, rec.Code, doc["issuer"])
			}
		}
	}
}

func TestSameRoute(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"/a/b", "/a/b", true},
		{"/a/b", "/%61/b", true},
		{"/a/%2e", "/a/.", true},
		{"/a%2Fb", "/a/b", false},
		{"/a%2Fb", "/a%2fb", true},
		{"/a/b", "/a/b/", false},
		{"/a", "/b", false},
	} {
		if got := sameRoute(tc.a, tc.b); got != tc.want {
			t.Errorf("sameRoute(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestDynamicBackchannelRejectsBadHosts(t *testing.T) {
	const issuer = "http://localhost:8080/mock-oidc"
	s, _, _ := serverWith(t, issuer, "dynamic")
	for _, host := range []string{
		"", "user@idefix:8080", "user:pw@idefix", "ide fix", "idefix/evil", "idefix?x", "idefix#x",
		"idefix:", "idefix:port", "idefix:99999", "idefix:0", "idefix:+80", "idefix:8080:1", "[::1", "[::1]x",
		"[zz::1]:80", "[127.0.0.1]:80", "[fe80::1%25eth0]:80", `idefix\x`, "ide%41fix", "idefix\n", "\"idefix\"",
		"evil.test/#", "a..b/../c",
	} {
		req := httptest.NewRequest("GET", "/mock-oidc/.well-known/openid-configuration", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var doc map[string]any
		json.Unmarshal(rec.Body.Bytes(), &doc)
		for _, k := range []string{"token_endpoint", "userinfo_endpoint", "jwks_uri", "introspection_endpoint", "revocation_endpoint"} {
			if v, _ := doc[k].(string); !strings.HasPrefix(v, issuer+"/") {
				t.Errorf("host %q: %s = %q, want the issuer's", host, k, v)
			}
		}
	}
}

func TestDynamicBackchannelEndpointsWork(t *testing.T) {
	const public = "http://app.test/mock-oidc"

	t.Run("loopback", func(t *testing.T) {
		_, sg, ts := serverWith(t, public, "dynamic")
		ts.Start()
		doc := discover(t, ts.Client(), ts.URL+"/mock-oidc/.well-known/openid-configuration")
		wantEndpoints(t, doc, public, ts.URL+"/mock-oidc")
		useServerEndpoints(t, ts.Client(), sg, doc, public)
	})

	t.Run("ipv6", func(t *testing.T) {
		l, err := net.Listen("tcp", "[::1]:0")
		if err != nil {
			t.Skip("no IPv6 loopback:", err)
		}
		_, sg, ts := serverWith(t, public, "dynamic")
		ts.Listener.Close()
		ts.Listener = l
		ts.Start()
		if !strings.HasPrefix(ts.URL, "http://[::1]:") {
			t.Fatalf("server at %s", ts.URL)
		}
		doc := discover(t, ts.Client(), ts.URL+"/mock-oidc/.well-known/openid-configuration")
		wantEndpoints(t, doc, public, ts.URL+"/mock-oidc")
		useServerEndpoints(t, ts.Client(), sg, doc, public)
	})

	t.Run("compose service name", func(t *testing.T) {
		_, sg, ts := serverWith(t, public, "dynamic")
		ts.Start()
		// As in a Compose network: the name idefix leads to the server.
		addr := ts.Listener.Addr().String()
		client := &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, target string) (net.Conn, error) {
				if target != "idefix:8080" {
					t.Errorf("dialed %s, want idefix:8080", target)
				}
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		}}
		doc := discover(t, client, "http://idefix:8080/mock-oidc/.well-known/openid-configuration")
		wantEndpoints(t, doc, public, "http://idefix:8080/mock-oidc")
		useServerEndpoints(t, client, sg, doc, public)
	})
}

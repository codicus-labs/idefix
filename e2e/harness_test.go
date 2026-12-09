// Package e2e tests idefix from the outside, as client apps use it: through
// go-oidc and x/oauth2, against a running binary or container image.
//
// By default the tests build ../cmd/idefix and run the binary. With
// IDEFIX_E2E_IMAGE set they run that container image instead, which is how
// CI tests the release snapshot.
package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/html"
)

// binary is the idefix binary TestMain built; empty in image mode.
var binary string

func TestMain(m *testing.M) {
	if os.Getenv("IDEFIX_E2E_IMAGE") == "" {
		dir, err := os.MkdirTemp("", "idefix-e2e")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		binary = filepath.Join(dir, "idefix")
		build := exec.Command("go", "build", "-o", binary, "./cmd/idefix")
		build.Dir = ".."
		build.Stdout, build.Stderr = os.Stdout, os.Stderr
		if err := build.Run(); err != nil {
			fmt.Fprintln(os.Stderr, "build idefix:", err)
			os.Exit(1)
		}
		code := m.Run()
		os.RemoveAll(dir)
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// instance is a running idefix.
type instance struct {
	// URL is the issuer, where the instance listens.
	URL string

	t       *testing.T
	port    int
	config  string
	dataDir string // binary mode: holds the signing key
	volume  string // image mode: Docker volume mounted at /data
	name    string // image mode: container name
	cmd     *exec.Cmd
	logs    *syncBuffer
}

// start runs idefix with a config. The config may use {{ISSUER}}, {{LISTEN}}
// and {{DATA}}, a directory that survives restart.
func start(t *testing.T, config string) *instance {
	t.Helper()
	in := &instance{t: t, port: freePort(t), logs: &syncBuffer{}}
	in.URL = fmt.Sprintf("http://127.0.0.1:%d", in.port)
	listen, data := fmt.Sprintf("127.0.0.1:%d", in.port), ""
	if binary != "" {
		in.dataDir = t.TempDir()
		data = in.dataDir
	} else {
		in.name = "idefix-e2e-" + randomHex()
		in.volume = in.name
		listen, data = ":8080", "/data"
	}
	config = strings.NewReplacer("{{ISSUER}}", in.URL, "{{LISTEN}}", listen, "{{DATA}}", data).Replace(config)
	in.config = filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(in.config, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("idefix logs:\n%s", in.logs.String())
		}
		in.stop()
		if in.volume != "" {
			exec.Command("docker", "volume", "rm", "-f", in.volume).Run()
		}
	})
	in.run()
	return in
}

func (in *instance) run() {
	in.t.Helper()
	if binary != "" {
		in.cmd = exec.Command(binary, "-config", in.config)
	} else {
		in.cmd = exec.Command("docker", "run", "--rm", "--name", in.name,
			"-p", fmt.Sprintf("127.0.0.1:%d:8080", in.port),
			"-v", in.config+":/etc/idefix/config.yaml:ro",
			"-v", in.volume+":/data",
			os.Getenv("IDEFIX_E2E_IMAGE"))
	}
	in.cmd.Stdout, in.cmd.Stderr = in.logs, in.logs
	if err := in.cmd.Start(); err != nil {
		in.t.Fatal(err)
	}
	// A short timeout per try: some sandboxes drop connections to a port
	// nobody listens on yet instead of refusing them.
	probe := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		res, err := probe.Get(in.URL + "/healthz")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	in.t.Fatalf("idefix did not become ready:\n%s", in.logs.String())
}

func (in *instance) stop() {
	if in.cmd == nil || in.cmd.Process == nil {
		return
	}
	if in.name != "" {
		exec.Command("docker", "stop", "--time", "5", in.name).Run()
	} else {
		in.cmd.Process.Signal(os.Interrupt)
	}
	done := make(chan struct{})
	go func() { in.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		in.cmd.Process.Kill()
		<-done
	}
	in.cmd = nil
}

// restart stops idefix and starts it again with the same config and data.
func (in *instance) restart() {
	in.t.Helper()
	in.stop()
	in.run()
}

// runOnce runs idefix with a config that should make it exit, and returns
// its exit code and output.
func runOnce(t *testing.T, config string) (int, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	var cmd *exec.Cmd
	if binary != "" {
		cmd = exec.Command(binary, "-config", path)
	} else {
		cmd = exec.Command("docker", "run", "--rm", "-v", path+":/etc/idefix/config.yaml:ro", os.Getenv("IDEFIX_E2E_IMAGE"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd = exec.CommandContext(ctx, cmd.Args[0], cmd.Args[1:]...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("idefix did not exit:\n%s", out)
	}
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, string(out)
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func randomHex() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// browser is an HTTP client that, like a browser here, does not follow
// redirects on its own, so tests can look at each one. It keeps no cookies.
var browser = newBrowser(nil)

// newBrowser returns such a client; with a cookie jar it keeps idefix's
// session like a real browser.
func newBrowser(jar http.CookieJar) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Jar:     jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// authResponse is what the provider sent back to the client's redirect URI.
type authResponse struct {
	// Target is where the browser was sent: the redirect URI without query.
	Target string
	Params url.Values
	// FormPost is true when it came as response_mode=form_post.
	FormPost bool
}

// login opens authURL like a browser, picks user on the login page and
// returns the authorization response. If the provider answers without the
// login page (login_hint, errors), that answer is returned.
func login(t *testing.T, authURL, user string) authResponse {
	t.Helper()
	return loginWith(t, browser, authURL, user)
}

// loginWith is login with a browser of the test's own.
func loginWith(t *testing.T, browser *http.Client, authURL, user string) authResponse {
	t.Helper()
	res, err := browser.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, res)
	if res.StatusCode == http.StatusFound {
		return redirectResponse(t, res)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("authorize: status %d: %s", res.StatusCode, body)
	}
	page := parseForm(t, body)
	if !page.hasButton("user", user) {
		t.Fatalf("login page offers no button for user %q:\n%s", user, body)
	}
	page.fields.Set("user", user)
	action := resolve(t, authURL, page.action)
	res, err = browser.PostForm(action, page.fields)
	if err != nil {
		t.Fatal(err)
	}
	return authResponseFrom(t, res)
}

// authResponseFrom reads an authorization response: a redirect, or a
// form_post page.
func authResponseFrom(t *testing.T, res *http.Response) authResponse {
	t.Helper()
	body := readBody(t, res)
	switch res.StatusCode {
	case http.StatusFound:
		return redirectResponse(t, res)
	case http.StatusOK:
		page := parseForm(t, body)
		return authResponse{Target: page.action, Params: page.fields, FormPost: true}
	}
	t.Fatalf("unexpected authorization response %d: %s", res.StatusCode, body)
	return authResponse{}
}

func redirectResponse(t *testing.T, res *http.Response) authResponse {
	t.Helper()
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	params := loc.Query()
	loc.RawQuery = ""
	return authResponse{Target: loc.String(), Params: params}
}

func readBody(t *testing.T, res *http.Response) string {
	t.Helper()
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func resolve(t *testing.T, base, ref string) string {
	t.Helper()
	b, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	r, err := url.Parse(ref)
	if err != nil {
		t.Fatal(err)
	}
	return b.ResolveReference(r).String()
}

// form is the first HTML form of a page.
type form struct {
	action  string
	fields  url.Values
	buttons [][2]string // name, value
}

func (f form) hasButton(name, value string) bool {
	for _, b := range f.buttons {
		if b[0] == name && b[1] == value {
			return true
		}
	}
	return false
}

func parseForm(t *testing.T, page string) form {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(page))
	if err != nil {
		t.Fatal(err)
	}
	var f *form
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch {
			case n.Data == "form" && f == nil:
				f = &form{action: attr(n, "action"), fields: url.Values{}}
			case n.Data == "input" && f != nil && attr(n, "type") == "hidden":
				f.fields.Set(attr(n, "name"), attr(n, "value"))
			case n.Data == "button" && f != nil:
				f.buttons = append(f.buttons, [2]string{attr(n, "name"), attr(n, "value")})
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	if f == nil {
		t.Fatalf("page has no form:\n%s", page)
	}
	return *f
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

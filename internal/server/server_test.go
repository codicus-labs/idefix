package server

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/codicus-labs/idefix/internal/config"
	"github.com/codicus-labs/idefix/internal/jwt"
)

const testConfig = `
issuer: http://idp.test/oidc
clients:
  - id: app
    secret: s3cret
    redirect_uris: [http://app.test/cb]
    post_logout_redirect_uris: [http://app.test/]
  - id: spa
    redirect_uris: ["*"]
    require_pkce: true
    audience: [api://orders, api://billing]
  - id: cli
    redirect_uris: ["*"]
users:
  - id: alice
    password: wonderland
    claims:
      name: Alice
      email: alice@example.com
      groups: [admins]
`

func newTestServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	cfg, err := config.Parse([]byte(testConfig))
	if err != nil {
		t.Fatal(err)
	}
	sg, err := jwt.New("")
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg, sg)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}}

// login picks a user on the login page and returns the redirect target.
func login(t *testing.T, ts *httptest.Server, params url.Values) *url.URL {
	t.Helper()
	params.Set("user", "alice")
	res, err := noRedirect.PostForm(ts.URL+"/oidc/authorize", params)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("authorize: status %d", res.StatusCode)
	}
	loc, _ := url.Parse(res.Header.Get("Location"))
	return loc
}

func postToken(t *testing.T, ts *httptest.Server, form url.Values, user, pass string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", ts.URL+"/oidc/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var body map[string]any
	json.NewDecoder(res.Body).Decode(&body)
	return res.StatusCode, body
}

func TestCodeFlowWithPKCE(t *testing.T) {
	s, ts := newTestServer(t)
	verifier := "a-long-enough-verifier-for-this-test-0123456789"
	sum := sha256.Sum256([]byte(verifier))

	loc := login(t, ts, url.Values{
		"client_id":             {"app"},
		"redirect_uri":          {"http://app.test/cb"},
		"response_type":         {"code"},
		"scope":                 {"openid email"},
		"state":                 {"xyz"},
		"nonce":                 {"n-1"},
		"code_challenge":        {b64.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	})
	if loc.Host != "app.test" || loc.Query().Get("state") != "xyz" {
		t.Fatalf("unexpected redirect %s", loc)
	}
	code := loc.Query().Get("code")

	form := url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {"http://app.test/cb"}, "code_verifier": {"wrong"}}
	if status, body := postToken(t, ts, form, "app", "s3cret"); status != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %v", status, body)
	}

	// The failed attempt consumed the code, so start over.
	loc = login(t, ts, url.Values{
		"client_id": {"app"}, "response_type": {"code"}, "scope": {"openid"}, "nonce": {"n-2"},
		"code_challenge": {b64.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	})
	form.Set("code", loc.Query().Get("code"))
	form.Set("code_verifier", verifier)
	status, body := postToken(t, ts, form, "app", "s3cret")
	if status != 200 {
		t.Fatalf("token: %d %v", status, body)
	}

	id, err := s.signer.Verify(body["id_token"].(string), s.now())
	if err != nil {
		t.Fatal(err)
	}
	if id["sub"] != "alice" || id["aud"] != "app" || id["nonce"] != "n-2" ||
		id["email"] != "alice@example.com" || id["iss"] != "http://idp.test/oidc" {
		t.Fatalf("id_token claims: %v", id)
	}

	req, _ := http.NewRequest("GET", ts.URL+"/oidc/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+body["access_token"].(string))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	json.NewDecoder(res.Body).Decode(&info)
	res.Body.Close()
	if res.StatusCode != 200 || info["sub"] != "alice" || info["name"] != "Alice" {
		t.Fatalf("userinfo: %d %v", res.StatusCode, info)
	}

	status, refreshed := postToken(t, ts, url.Values{"grant_type": {"refresh_token"},
		"refresh_token": {body["refresh_token"].(string)}}, "app", "s3cret")
	if status != 200 || refreshed["id_token"] == nil {
		t.Fatalf("refresh: %d %v", status, refreshed)
	}

	// Using the code again fails and revokes what its first use got.
	if status, _ := postToken(t, ts, form, "app", "s3cret"); status != 400 {
		t.Fatalf("code reuse: status %d", status)
	}
	req, _ = http.NewRequest("GET", ts.URL+"/oidc/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+body["access_token"].(string))
	if res, err = http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Errorf("access token after code reuse: %d", res.StatusCode)
	}
}

func TestPublicClientWithLoginHint(t *testing.T) {
	_, ts := newTestServer(t)
	q := url.Values{"client_id": {"cli"}, "redirect_uri": {"http://anywhere.test/cb"},
		"response_type": {"code"}, "scope": {"openid"}, "login_hint": {"alice"}}
	res, err := noRedirect.Get(ts.URL + "/oidc/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	loc, _ := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusFound || loc.Query().Get("code") == "" {
		t.Fatalf("login_hint should skip the picker: %d %s", res.StatusCode, loc)
	}
	status, body := postToken(t, ts, url.Values{"grant_type": {"authorization_code"},
		"code": {loc.Query().Get("code")}, "client_id": {"cli"}}, "", "")
	if status != 200 {
		t.Fatalf("token: %d %v", status, body)
	}
}

func TestLoginPageListsUsers(t *testing.T) {
	_, ts := newTestServer(t)
	q := url.Values{"client_id": {"app"}, "response_type": {"code"}, "scope": {"openid"}, "state": {`"><script>`}}
	res, err := http.Get(ts.URL + "/oidc/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	page := string(raw)
	if !strings.Contains(page, "Alice") || !strings.Contains(page, `value="alice"`) {
		t.Fatalf("login page misses user:\n%s", page)
	}
	if strings.Contains(page, `"><script>`) {
		t.Fatal("state is not escaped")
	}
}

func TestRejects(t *testing.T) {
	_, ts := newTestServer(t)

	q := url.Values{"client_id": {"app"}, "redirect_uri": {"http://evil.test/cb"},
		"response_type": {"code"}, "scope": {"openid"}}
	res, _ := noRedirect.Get(ts.URL + "/oidc/authorize?" + q.Encode())
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Errorf("unregistered redirect_uri: status %d", res.StatusCode)
	}

	if status, body := postToken(t, ts, url.Values{"grant_type": {"client_credentials"}}, "app", "nope"); status != 401 {
		t.Errorf("wrong secret: %d %v", status, body)
	}

	if status, body := postToken(t, ts, url.Values{"grant_type": {"client_credentials"}}, "app", "s3cret"); status != 200 || body["access_token"] == nil {
		t.Errorf("client_credentials: %d %v", status, body)
	}

	res, _ = noRedirect.Get(ts.URL + "/oidc/logout?post_logout_redirect_uri=" + url.QueryEscape("http://evil.test/"))
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Errorf("unregistered logout target: status %d", res.StatusCode)
	}
}

func TestAuthorizeResponseCarriesIssuer(t *testing.T) {
	_, ts := newTestServer(t)
	loc := login(t, ts, url.Values{"client_id": {"app"}, "response_type": {"code"}, "scope": {"openid"}})
	if loc.Query().Get("iss") != "http://idp.test/oidc" {
		t.Fatalf("missing RFC 9207 iss: %s", loc)
	}
}

func TestRequirePKCE(t *testing.T) {
	_, ts := newTestServer(t)
	loc := login(t, ts, url.Values{"client_id": {"spa"}, "redirect_uri": {"http://spa.test/cb"},
		"response_type": {"code"}, "scope": {"openid"}})
	if loc.Query().Get("error") != "invalid_request" {
		t.Fatalf("want invalid_request without PKCE, got %s", loc)
	}
}

func TestAudience(t *testing.T) {
	s, ts := newTestServer(t)
	aud := func(body map[string]any) any {
		t.Helper()
		claims, err := s.signer.Verify(body["access_token"].(string), s.now())
		if err != nil {
			t.Fatal(err)
		}
		return claims["aud"]
	}

	_, body := postToken(t, ts, url.Values{"grant_type": {"client_credentials"}}, "app", "s3cret")
	if got := aud(body); got != "app" {
		t.Errorf("default aud: %v", got)
	}
	_, body = postToken(t, ts, url.Values{"grant_type": {"client_credentials"}, "audience": {"api://anything"}}, "app", "s3cret")
	if got := aud(body); got != "api://anything" {
		t.Errorf("free aud: %v", got)
	}

	verifier := "another-long-enough-verifier-for-this-test-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	pkce := url.Values{"client_id": {"spa"}, "redirect_uri": {"http://spa.test/cb"}, "response_type": {"code"},
		"scope": {"openid"}, "code_challenge": {b64.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	loc := login(t, ts, pkce)
	status, body := postToken(t, ts, url.Values{"grant_type": {"authorization_code"}, "client_id": {"spa"},
		"code": {loc.Query().Get("code")}, "code_verifier": {verifier}}, "", "")
	if status != 200 {
		t.Fatalf("token: %d %v", status, body)
	}
	if got, ok := aud(body).([]any); !ok || len(got) != 2 {
		t.Errorf("configured aud: %v", aud(body))
	}
	status, body = postToken(t, ts, url.Values{"grant_type": {"refresh_token"}, "client_id": {"spa"},
		"refresh_token": {body["refresh_token"].(string)}, "resource": {"api://billing"}}, "", "")
	if status != 200 || aud(body) != "api://billing" {
		t.Errorf("narrowed aud: %d %v", status, body)
	}

	pkce.Set("resource", "api://unknown")
	loc = login(t, ts, pkce)
	if loc.Query().Get("error") != "invalid_target" {
		t.Errorf("want invalid_target, got %s", loc)
	}
}

func TestPasswordGrant(t *testing.T) {
	s, ts := newTestServer(t)
	form := url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"nope"}, "scope": {"openid"}}
	if status, _ := postToken(t, ts, form, "app", "s3cret"); status != 400 {
		t.Errorf("wrong password: status %d", status)
	}
	form.Set("password", "wonderland")
	status, body := postToken(t, ts, form, "app", "s3cret")
	if status != 200 || body["id_token"] == nil {
		t.Fatalf("password grant: %d %v", status, body)
	}
	claims, _ := s.signer.Verify(body["access_token"].(string), s.now())
	if claims["sub"] != "alice" || claims["groups"] == nil {
		t.Errorf("access token claims: %v", claims)
	}

	form.Set("scope", "api")
	if _, body := postToken(t, ts, form, "app", "s3cret"); body["id_token"] != nil {
		t.Error("id_token without openid scope")
	}
}

func TestCORS(t *testing.T) {
	_, ts := newTestServer(t)
	req, _ := http.NewRequest("OPTIONS", ts.URL+"/oidc/token", nil)
	req.Header.Set("Origin", "http://spa.test")
	req.Header.Set("Access-Control-Request-Method", "POST")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 204 || res.Header.Get("Access-Control-Allow-Origin") != "*" ||
		!strings.Contains(res.Header.Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Fatalf("preflight: %d %v", res.StatusCode, res.Header)
	}
	res, _ = http.Get(ts.URL + "/oidc/keys")
	res.Body.Close()
	if res.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Error("keys lack CORS header")
	}
}

func TestDiscoveryPaths(t *testing.T) {
	_, ts := newTestServer(t)
	for _, path := range []string{
		"/oidc/.well-known/openid-configuration",
		"/oidc/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/oidc",
	} {
		res, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		json.NewDecoder(res.Body).Decode(&doc)
		res.Body.Close()
		if res.StatusCode != 200 || doc["issuer"] != "http://idp.test/oidc" {
			t.Errorf("%s: %d %v", path, res.StatusCode, doc["issuer"])
		}
	}
}

func introspect(t *testing.T, ts *httptest.Server, token string) map[string]any {
	t.Helper()
	req, _ := http.NewRequest("POST", ts.URL+"/oidc/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("app", "s3cret")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var body map[string]any
	json.NewDecoder(res.Body).Decode(&body)
	return body
}

func revoke(t *testing.T, ts *httptest.Server, token string) int {
	t.Helper()
	req, _ := http.NewRequest("POST", ts.URL+"/oidc/revoke", strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("app", "s3cret")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func TestIntrospectAndRevoke(t *testing.T) {
	_, ts := newTestServer(t)
	_, tok := postToken(t, ts, url.Values{"grant_type": {"password"}, "username": {"alice"},
		"password": {"wonderland"}, "scope": {"openid"}}, "app", "s3cret")
	access, refresh := tok["access_token"].(string), tok["refresh_token"].(string)

	if got := introspect(t, ts, access); got["active"] != true || got["sub"] != "alice" || got["token_type"] != "Bearer" {
		t.Errorf("access token: %v", got)
	}
	if got := introspect(t, ts, refresh); got["active"] != true || got["token_type"] != "refresh_token" {
		t.Errorf("refresh token: %v", got)
	}
	if got := introspect(t, ts, tok["id_token"].(string)); got["active"] != false {
		t.Errorf("id token must not count as access token: %v", got)
	}

	if status := revoke(t, ts, access); status != 200 {
		t.Fatalf("revoke: %d", status)
	}
	if got := introspect(t, ts, access); got["active"] != false {
		t.Errorf("revoked access token: %v", got)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/oidc/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	res, _ := http.DefaultClient.Do(req)
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Errorf("userinfo with revoked token: %d", res.StatusCode)
	}

	revoke(t, ts, refresh)
	if status, _ := postToken(t, ts, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}, "app", "s3cret"); status != 400 {
		t.Errorf("revoked refresh token still works: %d", status)
	}
	if status := revoke(t, ts, "garbage"); status != 200 {
		t.Errorf("unknown token: %d", status)
	}
}

func TestFormPost(t *testing.T) {
	_, ts := newTestServer(t)
	res, err := noRedirect.PostForm(ts.URL+"/oidc/authorize", url.Values{"client_id": {"app"},
		"response_type": {"code"}, "scope": {"openid"}, "state": {"st"}, "response_mode": {"form_post"}, "user": {"alice"}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	page := string(raw)
	if res.StatusCode != 200 || !strings.Contains(page, `action="http://app.test/cb"`) ||
		!strings.Contains(page, `name="code"`) || !strings.Contains(page, `name="state" value="st"`) {
		t.Fatalf("form_post page: %d\n%s", res.StatusCode, page)
	}
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src 'sha256-") {
		t.Error("form_post page lacks script hash CSP")
	}
}

func TestClaimsByScope(t *testing.T) {
	cfg, err := config.Parse([]byte(testConfig + `
scope_claims:
  groups: [groups]
`))
	if err != nil {
		t.Fatal(err)
	}
	sg, _ := jwt.New("")
	s := New(cfg, sg)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	claimsFor := func(scope string) map[string]any {
		t.Helper()
		_, tok := postToken(t, ts, url.Values{"grant_type": {"password"}, "username": {"alice"},
			"password": {"wonderland"}, "scope": {scope}}, "app", "s3cret")
		claims, err := s.signer.Verify(tok["id_token"].(string), s.now())
		if err != nil {
			t.Fatal(err)
		}
		return claims
	}
	if c := claimsFor("openid"); c["email"] != nil || c["name"] != nil || c["groups"] != nil {
		t.Errorf("openid alone released claims: %v", c)
	}
	if c := claimsFor("openid email groups"); c["email"] == nil || c["groups"] == nil || c["name"] != nil {
		t.Errorf("openid email groups: %v", c)
	}
}

// A key inside a claim object is its text, even if it looks like a number
// or a bool: 0x2a and 42 stay apart, and true can be serialized.
func TestClaimKeysKeepTheirText(t *testing.T) {
	for _, tc := range []struct {
		labels string
		want   any
	}{
		{"{0x2a: first, 42: second}", map[string]any{"0x2a": "first", "42": "second"}},
		{"{true: region}", map[string]any{"true": "region"}},
		{"[{nested: {1.0: one, ~x: two}}]", []any{map[string]any{"nested": map[string]any{"1.0": "one", "~x": "two"}}}},
	} {
		t.Run(tc.labels, func(t *testing.T) {
			cfg, err := config.Parse([]byte(`
issuer: http://idp.test/oidc
clients: [{id: app, secret: s3cret, redirect_uris: ["*"]}]
users: [{id: alice, password: wonderland, claims: {labels: ` + tc.labels + `}}]
`))
			if err != nil {
				t.Fatal(err)
			}
			sg, _ := jwt.New("")
			s := New(cfg, sg)
			ts := httptest.NewServer(s.Handler())
			defer ts.Close()

			status, tok := postToken(t, ts, url.Values{"grant_type": {"password"}, "username": {"alice"},
				"password": {"wonderland"}, "scope": {"openid"}}, "app", "s3cret")
			if status != 200 {
				t.Fatalf("token: status %d %v", status, tok)
			}
			idToken, err := s.signer.Verify(tok["id_token"].(string), s.now())
			if err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequest("GET", ts.URL+"/oidc/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+tok["access_token"].(string))
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			var userinfo map[string]any
			if err := json.NewDecoder(res.Body).Decode(&userinfo); err != nil {
				t.Fatal(err)
			}
			for how, claims := range map[string]map[string]any{"id token": idToken, "userinfo": userinfo} {
				if !reflect.DeepEqual(claims["labels"], tc.want) {
					t.Errorf("%s: labels %#v, want %#v", how, claims["labels"], tc.want)
				}
			}
		})
	}
}

// The login page re-posts the authorization parameters; repeated ones such
// as resource must not double up.
func TestLoginPagePostsParametersOnce(t *testing.T) {
	s, ts := newTestServer(t)
	q := url.Values{"client_id": {"app"}, "response_type": {"code"}, "scope": {"openid"}, "resource": {"api://x"}}
	res, err := http.Get(ts.URL + "/oidc/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(raw), `action="/oidc/authorize"`) {
		t.Fatalf("form must post to the path without query:\n%s", raw)
	}
	// What a browser sends: the page's hidden fields to the form's action.
	q.Set("user", "alice")
	loc := login(t, ts, q)
	_, tok := postToken(t, ts, url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}}, "app", "s3cret")
	claims, err := s.signer.Verify(tok["access_token"].(string), s.now())
	if err != nil {
		t.Fatal(err)
	}
	if claims["aud"] != "api://x" {
		t.Errorf("aud = %v", claims["aud"])
	}
	if got := requestedAudience(url.Values{"resource": {"a", "a"}, "audience": {"a b"}}); len(got) != 2 {
		t.Errorf("requestedAudience = %v", got)
	}
}

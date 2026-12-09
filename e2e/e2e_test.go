package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

// redirectURI is never served: the tests read the redirect instead.
const redirectURI = "http://127.0.0.1:9/callback"

const standardConfig = `
issuer: "{{ISSUER}}"
listen: "{{LISTEN}}"
clients:
  - id: web
    secret: web-secret
    redirect_uris: [` + redirectURI + `]
    post_logout_redirect_uris: [http://127.0.0.1:9/]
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
      name: Alice Admin
      email: alice@example.com
      email_verified: true
      groups: [admins, developers]
  - id: bob
    claims:
      name: Bob Builder
      email: bob@example.com
`

// client bundles what an app has: the discovered provider and its OAuth config.
type client struct {
	provider *oidc.Provider
	oauth    *oauth2.Config
}

func newClient(t *testing.T, in *instance, id, secret string, scopes ...string) client {
	t.Helper()
	p, err := oidc.NewProvider(context.Background(), in.URL)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	return client{provider: p, oauth: &oauth2.Config{
		ClientID:     id,
		ClientSecret: secret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  redirectURI,
		Scopes:       scopes,
	}}
}

func (c client) verifyID(t *testing.T, tok *oauth2.Token) *oidc.IDToken {
	t.Helper()
	raw, ok := tok.Extra("id_token").(string)
	if !ok {
		t.Fatal("token response has no id_token")
	}
	id, err := c.provider.Verifier(&oidc.Config{ClientID: c.oauth.ClientID}).Verify(context.Background(), raw)
	if err != nil {
		t.Fatalf("id_token: %v", err)
	}
	return id
}

// accessClaims verifies an access token against the provider's keys, as an
// API would, and returns its claims.
func (c client) accessClaims(t *testing.T, access string) map[string]any {
	t.Helper()
	ks := oidc.NewRemoteKeySet(context.Background(), c.jwksURI(t))
	v := oidc.NewVerifier(issuerOf(t, c.provider), ks, &oidc.Config{SkipClientIDCheck: true})
	tok, err := v.Verify(context.Background(), access)
	if err != nil {
		t.Fatalf("access token: %v", err)
	}
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func (c client) jwksURI(t *testing.T) string {
	t.Helper()
	var meta struct {
		JWKS string `json:"jwks_uri"`
	}
	if err := c.provider.Claims(&meta); err != nil {
		t.Fatal(err)
	}
	return meta.JWKS
}

func (c client) metadata(t *testing.T) map[string]any {
	t.Helper()
	var meta map[string]any
	if err := c.provider.Claims(&meta); err != nil {
		t.Fatal(err)
	}
	return meta
}

func issuerOf(t *testing.T, p *oidc.Provider) string {
	t.Helper()
	var meta struct {
		Issuer string `json:"issuer"`
	}
	if err := p.Claims(&meta); err != nil {
		t.Fatal(err)
	}
	return meta.Issuer
}

func claimsOf(t *testing.T, id *oidc.IDToken) map[string]any {
	t.Helper()
	var claims map[string]any
	if err := id.Claims(&claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// postForm sends a form to an endpoint with Basic client authentication.
func postForm(t *testing.T, endpoint, user, pass string, form url.Values) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", endpoint, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, res)
	var out map[string]any
	json.Unmarshal([]byte(body), &out)
	return res.StatusCode, out
}

func retrieveError(t *testing.T, err error) *oauth2.RetrieveError {
	t.Helper()
	var re *oauth2.RetrieveError
	if !errors.As(err, &re) {
		t.Fatalf("want an OAuth error response, got %v", err)
	}
	return re
}

func TestDiscovery(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	meta := c.metadata(t)
	for _, key := range []string{"authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri",
		"end_session_endpoint", "introspection_endpoint", "revocation_endpoint"} {
		if s, _ := meta[key].(string); !strings.HasPrefix(s, in.URL+"/") {
			t.Errorf("%s = %v", key, meta[key])
		}
	}
	if meta["authorization_response_iss_parameter_supported"] != true {
		t.Error("RFC 9207 support not advertised")
	}

	res, err := http.Get(in.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	var rfc8414 map[string]any
	json.Unmarshal([]byte(readBody(t, res)), &rfc8414)
	if rfc8414["issuer"] != in.URL || rfc8414["token_endpoint"] != meta["token_endpoint"] {
		t.Errorf("RFC 8414 metadata differs: %v", rfc8414)
	}

	ks := oidc.NewRemoteKeySet(context.Background(), c.jwksURI(t))
	if _, err := ks.VerifySignature(context.Background(), "a.b.c"); err == nil {
		t.Error("garbage token verified")
	}
}

func TestCodeFlowConfidentialClient(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	for _, style := range []oauth2.AuthStyle{oauth2.AuthStyleInHeader, oauth2.AuthStyleInParams} {
		c := newClient(t, in, "web", "web-secret")
		c.oauth.Endpoint.AuthStyle = style
		verifier := oauth2.GenerateVerifier()
		resp := login(t, c.oauth.AuthCodeURL("st-1", oidc.Nonce("n-1"), oauth2.S256ChallengeOption(verifier)), "alice")

		if resp.Target != redirectURI || resp.Params.Get("state") != "st-1" || resp.Params.Get("iss") != in.URL {
			t.Fatalf("authorization response: %+v", resp)
		}
		tok, err := c.oauth.Exchange(context.Background(), resp.Params.Get("code"), oauth2.VerifierOption(verifier))
		if err != nil {
			t.Fatalf("exchange (auth style %d): %v", style, err)
		}
		id := c.verifyID(t, tok)
		claims := claimsOf(t, id)
		if id.Subject != "alice" || id.Nonce != "n-1" || claims["email"] != "alice@example.com" ||
			claims["name"] != "Alice Admin" || claims["azp"] != "web" {
			t.Errorf("id_token claims: %v", claims)
		}

		info, err := c.provider.UserInfo(context.Background(), oauth2.StaticTokenSource(tok))
		if err != nil {
			t.Fatalf("userinfo: %v", err)
		}
		if info.Subject != "alice" || info.Email != "alice@example.com" || !info.EmailVerified {
			t.Errorf("userinfo: %+v", info)
		}

		access := c.accessClaims(t, tok.AccessToken)
		if access["aud"] != "web" || access["client_id"] != "web" || access["sub"] != "alice" {
			t.Errorf("access token claims: %v", access)
		}

		if _, err := c.oauth.Exchange(context.Background(), resp.Params.Get("code"), oauth2.VerifierOption(verifier)); err == nil {
			t.Error("a code worked twice")
		}
	}
}

func TestCodeFlowPKCEAndAudience(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "spa", "")

	resp := login(t, c.oauth.AuthCodeURL("st"), "bob")
	if resp.Params.Get("error") != "invalid_request" || resp.Params.Get("iss") != in.URL {
		t.Fatalf("require_pkce without PKCE: %+v", resp)
	}
	resp = login(t, c.oauth.AuthCodeURL("st", oauth2.S256ChallengeOption("too-short-but-valid-verifier")), "bob")
	if _, err := c.oauth.Exchange(context.Background(), resp.Params.Get("code"), oauth2.VerifierOption("wrong-verifier")); err == nil {
		t.Error("wrong code_verifier accepted")
	} else if re := retrieveError(t, err); re.ErrorCode != "invalid_grant" {
		t.Errorf("wrong code_verifier: %v", re)
	}

	verifier := oauth2.GenerateVerifier()
	resp = login(t, c.oauth.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier)), "bob")
	tok, err := c.oauth.Exchange(context.Background(), resp.Params.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatal(err)
	}
	aud, _ := c.accessClaims(t, tok.AccessToken)["aud"].([]any)
	if len(aud) != 2 {
		t.Errorf("configured audience: %v", aud)
	}

	resp = login(t, c.oauth.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("resource", "api://billing")), "bob")
	tok, err = c.oauth.Exchange(context.Background(), resp.Params.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.accessClaims(t, tok.AccessToken)["aud"]; got != "api://billing" {
		t.Errorf("narrowed audience: %v", got)
	}

	resp = login(t, c.oauth.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("resource", "api://elsewhere")), "bob")
	if resp.Params.Get("error") != "invalid_target" {
		t.Errorf("unknown audience: %+v", resp)
	}
}

func TestLoginHintAndPromptNone(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "cli", "")

	res, err := browser.Get(c.oauth.AuthCodeURL("st", oauth2.SetAuthURLParam("login_hint", "bob")))
	if err != nil {
		t.Fatal(err)
	}
	resp := authResponseFrom(t, res)
	tok, err := c.oauth.Exchange(context.Background(), resp.Params.Get("code"))
	if err != nil {
		t.Fatalf("login_hint: %+v %v", resp, err)
	}
	if id := c.verifyID(t, tok); id.Subject != "bob" {
		t.Errorf("login_hint picked %q", id.Subject)
	}

	res, err = browser.Get(c.oauth.AuthCodeURL("st", oauth2.SetAuthURLParam("prompt", "none")))
	if err != nil {
		t.Fatal(err)
	}
	if resp := authResponseFrom(t, res); resp.Params.Get("error") != "login_required" || resp.Params.Get("state") != "st" {
		t.Errorf("prompt=none: %+v", resp)
	}
}

func TestFormPost(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	resp := login(t, c.oauth.AuthCodeURL("st", oauth2.SetAuthURLParam("response_mode", "form_post")), "alice")
	if !resp.FormPost || resp.Target != redirectURI || resp.Params.Get("state") != "st" || resp.Params.Get("iss") != in.URL {
		t.Fatalf("form_post response: %+v", resp)
	}
	if _, err := c.oauth.Exchange(context.Background(), resp.Params.Get("code")); err != nil {
		t.Fatalf("exchange: %v", err)
	}
}

func TestRefresh(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	resp := login(t, c.oauth.AuthCodeURL("st", oidc.Nonce("n")), "alice")
	tok, err := c.oauth.Exchange(context.Background(), resp.Params.Get("code"))
	if err != nil {
		t.Fatal(err)
	}
	if tok.RefreshToken == "" {
		t.Fatal("no refresh_token")
	}
	tok.Expiry = time.Now().Add(-time.Minute)
	fresh, err := c.oauth.TokenSource(context.Background(), tok).Token()
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if fresh.AccessToken == tok.AccessToken {
		t.Error("refresh returned the old access token")
	}
	if id := c.verifyID(t, fresh); id.Subject != "alice" || id.Nonce != "" {
		t.Errorf("refreshed id_token: sub %q nonce %q", id.Subject, id.Nonce)
	}
}

func TestPasswordGrant(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")

	_, err := c.oauth.PasswordCredentialsToken(context.Background(), "alice", "nope")
	if re := retrieveError(t, err); re.ErrorCode != "invalid_grant" {
		t.Errorf("wrong password: %v", re)
	}
	tok, err := c.oauth.PasswordCredentialsToken(context.Background(), "alice", "wonderland")
	if err != nil {
		t.Fatal(err)
	}
	if id := c.verifyID(t, tok); id.Subject != "alice" {
		t.Errorf("sub %q", id.Subject)
	}
	// bob has no password, so any works.
	if _, err := c.oauth.PasswordCredentialsToken(context.Background(), "bob", "anything"); err != nil {
		t.Errorf("user without password: %v", err)
	}
}

func TestClientCredentials(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	cc := clientcredentials.Config{ClientID: "web", ClientSecret: "web-secret", TokenURL: c.oauth.Endpoint.TokenURL,
		EndpointParams: url.Values{"audience": {"api://orders"}}}
	tok, err := cc.Token(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	claims := c.accessClaims(t, tok.AccessToken)
	if claims["sub"] != "web" || claims["aud"] != "api://orders" {
		t.Errorf("claims: %v", claims)
	}
	if _, err := c.provider.UserInfo(context.Background(), oauth2.StaticTokenSource(tok)); err == nil {
		t.Error("userinfo answered for a client token")
	}

	cc.ClientSecret = "wrong"
	if _, err := cc.Token(context.Background()); err == nil {
		t.Error("wrong secret accepted")
	} else if re := retrieveError(t, err); re.ErrorCode != "invalid_client" {
		t.Errorf("wrong secret: %v", re)
	}
	public := clientcredentials.Config{ClientID: "cli", TokenURL: c.oauth.Endpoint.TokenURL, AuthStyle: oauth2.AuthStyleInParams}
	if _, err := public.Token(context.Background()); err == nil {
		t.Error("public client got a client_credentials token")
	}
}

func TestIntrospectionAndRevocation(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	meta := c.metadata(t)
	introspect, revoke := meta["introspection_endpoint"].(string), meta["revocation_endpoint"].(string)

	tok, err := c.oauth.PasswordCredentialsToken(context.Background(), "alice", "wonderland")
	if err != nil {
		t.Fatal(err)
	}
	if _, body := postForm(t, introspect, "web", "web-secret", url.Values{"token": {tok.AccessToken}}); body["active"] != true || body["sub"] != "alice" {
		t.Errorf("introspect access token: %v", body)
	}
	if _, body := postForm(t, introspect, "web", "web-secret", url.Values{"token": {tok.RefreshToken}}); body["active"] != true || body["token_type"] != "refresh_token" {
		t.Errorf("introspect refresh token: %v", body)
	}
	if status, _ := postForm(t, introspect, "cli", "", url.Values{"token": {tok.AccessToken}}); status != http.StatusUnauthorized {
		t.Errorf("public client may introspect: %d", status)
	}

	if status, _ := postForm(t, revoke, "web", "web-secret", url.Values{"token": {tok.AccessToken}}); status != http.StatusOK {
		t.Fatalf("revoke: %d", status)
	}
	if _, body := postForm(t, introspect, "web", "web-secret", url.Values{"token": {tok.AccessToken}}); body["active"] != false {
		t.Errorf("revoked access token still active: %v", body)
	}
	if _, err := c.provider.UserInfo(context.Background(), oauth2.StaticTokenSource(tok)); err == nil {
		t.Error("userinfo accepted a revoked token")
	}

	postForm(t, revoke, "web", "web-secret", url.Values{"token": {tok.RefreshToken}})
	tok.Expiry = time.Now().Add(-time.Minute)
	if _, err := c.oauth.TokenSource(context.Background(), tok).Token(); err == nil {
		t.Error("revoked refresh token still works")
	}
}

func TestLogout(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	end := c.metadata(t)["end_session_endpoint"].(string)

	res, err := browser.Get(end + "?" + url.Values{"post_logout_redirect_uri": {"http://127.0.0.1:9/"}, "state": {"bye"}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	readBody(t, res)
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "http://127.0.0.1:9/?state=bye" {
		t.Errorf("logout redirect: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	res, err = browser.Get(end + "?" + url.Values{"post_logout_redirect_uri": {"http://evil.example/"}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("unregistered logout target: %d", res.StatusCode)
	}
}

func TestAuthorizeRejectsUnregisteredRedirect(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	c.oauth.RedirectURL = "http://evil.example/callback"
	res, err := browser.Get(c.oauth.AuthCodeURL("st"))
	if err != nil {
		t.Fatal(err)
	}
	readBody(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("unregistered redirect_uri: status %d, Location %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestCORS(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	for _, path := range []string{"/token", "/userinfo", "/keys", "/.well-known/openid-configuration", "/revoke"} {
		req, _ := http.NewRequest("OPTIONS", in.URL+path, nil)
		req.Header.Set("Origin", "http://spa.example")
		req.Header.Set("Access-Control-Request-Method", "POST")
		req.Header.Set("Access-Control-Request-Headers", "authorization, content-type")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		readBody(t, res)
		allowed := strings.ToLower(res.Header.Get("Access-Control-Allow-Headers"))
		if res.StatusCode != http.StatusNoContent || res.Header.Get("Access-Control-Allow-Origin") != "*" ||
			!strings.Contains(allowed, "authorization") {
			t.Errorf("%s preflight: %d %v", path, res.StatusCode, res.Header)
		}
	}
}

func TestClaimsByScope(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig+`
claims_by_scope: true
scope_claims:
  groups: [groups]
`)
	for _, c := range []struct {
		scopes      []string
		want, unset []string
	}{
		{[]string{"openid"}, nil, []string{"name", "email", "groups"}},
		{[]string{"openid", "email"}, []string{"email", "email_verified"}, []string{"name", "groups"}},
		{[]string{"openid", "profile", "groups"}, []string{"name", "groups"}, []string{"email"}},
	} {
		cl := newClient(t, in, "web", "web-secret", c.scopes...)
		tok, err := cl.oauth.PasswordCredentialsToken(context.Background(), "alice", "wonderland")
		if err != nil {
			t.Fatal(err)
		}
		id := claimsOf(t, cl.verifyID(t, tok))
		var info map[string]any
		ui, err := cl.provider.UserInfo(context.Background(), oauth2.StaticTokenSource(tok))
		if err != nil {
			t.Fatal(err)
		}
		ui.Claims(&info)
		for name, claims := range map[string]map[string]any{"id_token": id, "userinfo": info} {
			for _, k := range c.want {
				if _, ok := claims[k]; !ok {
					t.Errorf("scopes %v: %s lacks %s", c.scopes, name, k)
				}
			}
			for _, k := range c.unset {
				if _, ok := claims[k]; ok {
					t.Errorf("scopes %v: %s has %s", c.scopes, name, k)
				}
			}
		}
	}
	meta := newClient(t, in, "web", "web-secret").metadata(t)
	scopes, _ := meta["scopes_supported"].([]any)
	if !slices.Contains(scopes, any("groups")) || !slices.Contains(scopes, any("phone")) {
		t.Errorf("scopes_supported: %v", scopes)
	}
}

func TestSigningKeySurvivesRestart(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig+`
signing_key_file: "{{DATA}}/key.pem"
`)
	c := newClient(t, in, "web", "web-secret")
	tok, err := c.oauth.PasswordCredentialsToken(context.Background(), "alice", "wonderland")
	if err != nil {
		t.Fatal(err)
	}
	in.restart()

	// A fresh discovery, as an app that restarts too would do.
	c = newClient(t, in, "web", "web-secret")
	c.verifyID(t, tok)
	if _, err := c.provider.UserInfo(context.Background(), oauth2.StaticTokenSource(tok)); err != nil {
		t.Errorf("access token after restart: %v", err)
	}
}

func TestInvalidConfigFailsStart(t *testing.T) {
	t.Parallel()
	code, out := runOnce(t, `
issuer: http://127.0.0.1:1
clients: [{id: web, redirect_uris: ["*"]}]
users: [{id: alice, claims: {sub: someone-else}}]
`)
	if code == 0 || !strings.Contains(out, `claim \"sub\" is set by the server`) && !strings.Contains(out, `claim "sub" is set by the server`) {
		t.Errorf("exit %d, output:\n%s", code, out)
	}
}

func TestAuthorizationRequestByPOST(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	params := url.Values{"client_id": {"web"}, "redirect_uri": {redirectURI}, "response_type": {"code"},
		"scope": {"openid"}, "state": {"st-post"}}

	// OIDC Core 3.1.2.1: the authorization endpoint takes POST as well as GET.
	res, err := browser.PostForm(c.oauth.Endpoint.AuthURL, params)
	if err != nil {
		t.Fatal(err)
	}
	page := parseForm(t, readBody(t, res))
	if res.StatusCode != http.StatusOK || !page.hasButton("user", "alice") {
		t.Fatalf("POST authorization request: status %d, form %+v", res.StatusCode, page)
	}

	params.Set("login_hint", "bob")
	res, err = browser.PostForm(c.oauth.Endpoint.AuthURL, params)
	if err != nil {
		t.Fatal(err)
	}
	resp := authResponseFrom(t, res)
	tok, err := c.oauth.Exchange(context.Background(), resp.Params.Get("code"))
	if err != nil {
		t.Fatalf("POST with login_hint: %+v %v", resp, err)
	}
	if id := c.verifyID(t, tok); id.Subject != "bob" {
		t.Errorf("sub %q", id.Subject)
	}
}

func TestRequestObjectsRejected(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	meta := c.metadata(t)
	if meta["request_parameter_supported"] != false || meta["request_uri_parameter_supported"] != false {
		t.Errorf("discovery: request_parameter_supported %v, request_uri_parameter_supported %v",
			meta["request_parameter_supported"], meta["request_uri_parameter_supported"])
	}
	for param, want := range map[string]string{"request": "request_not_supported", "request_uri": "request_uri_not_supported"} {
		res, err := browser.Get(c.oauth.AuthCodeURL("st", oauth2.SetAuthURLParam(param, "eyJhbGciOiJub25lIn0.e30.")))
		if err != nil {
			t.Fatal(err)
		}
		if resp := authResponseFrom(t, res); resp.Params.Get("error") != want || resp.Params.Get("state") != "st" {
			t.Errorf("%s: %+v", param, resp)
		}
	}
}

func TestPromptNoneUsesSession(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	jar, _ := cookiejar.New(nil)
	b := newBrowser(jar)
	silent := func(extra ...oauth2.AuthCodeOption) authResponse {
		t.Helper()
		res, err := b.Get(c.oauth.AuthCodeURL("st", append(extra, oauth2.SetAuthURLParam("prompt", "none"))...))
		if err != nil {
			t.Fatal(err)
		}
		return authResponseFrom(t, res)
	}

	if resp := silent(); resp.Params.Get("error") != "login_required" {
		t.Fatalf("prompt=none before any login: %+v", resp)
	}
	first := loginWith(t, b, c.oauth.AuthCodeURL("st"), "bob")
	tok, err := c.oauth.Exchange(context.Background(), first.Params.Get("code"))
	if err != nil {
		t.Fatal(err)
	}
	authTime := claimsOf(t, c.verifyID(t, tok))["auth_time"]

	resp := silent()
	tok, err = c.oauth.Exchange(context.Background(), resp.Params.Get("code"))
	if err != nil {
		t.Fatalf("prompt=none after login: %+v %v", resp, err)
	}
	id := c.verifyID(t, tok)
	if got := claimsOf(t, id)["auth_time"]; id.Subject != "bob" || got != authTime {
		t.Errorf("silent login: sub %q auth_time %v, want bob %v", id.Subject, got, authTime)
	}

	// Without prompt=none the picker still shows, as without a session.
	res, err := b.Get(c.oauth.AuthCodeURL("st"))
	if err != nil {
		t.Fatal(err)
	}
	if page := parseForm(t, readBody(t, res)); !page.hasButton("user", "alice") {
		t.Error("login page did not show with a session")
	}

	time.Sleep(1100 * time.Millisecond)
	if resp := silent(oauth2.SetAuthURLParam("max_age", "1")); resp.Params.Get("error") != "login_required" {
		t.Errorf("prompt=none past max_age: %+v", resp)
	}

	end := c.metadata(t)["end_session_endpoint"].(string)
	res, err = b.Get(end)
	if err != nil {
		t.Fatal(err)
	}
	readBody(t, res)
	if resp := silent(); resp.Params.Get("error") != "login_required" {
		t.Errorf("prompt=none after logout: %+v", resp)
	}
}

func TestIDTokenHint(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	tok, err := c.oauth.PasswordCredentialsToken(context.Background(), "alice", "wonderland")
	if err != nil {
		t.Fatal(err)
	}
	hint := tok.Extra("id_token").(string)

	// No session in this browser: the hint alone names the user.
	res, err := browser.Get(c.oauth.AuthCodeURL("st", oauth2.SetAuthURLParam("prompt", "none"),
		oauth2.SetAuthURLParam("id_token_hint", hint)))
	if err != nil {
		t.Fatal(err)
	}
	resp := authResponseFrom(t, res)
	tok, err = c.oauth.Exchange(context.Background(), resp.Params.Get("code"))
	if err != nil {
		t.Fatalf("prompt=none with id_token_hint: %+v %v", resp, err)
	}
	if id := c.verifyID(t, tok); id.Subject != "alice" {
		t.Errorf("sub %q", id.Subject)
	}

	res, err = browser.Get(c.oauth.AuthCodeURL("st", oauth2.SetAuthURLParam("prompt", "none"),
		oauth2.SetAuthURLParam("id_token_hint", hint[:len(hint)-4]+"AAAA")))
	if err != nil {
		t.Fatal(err)
	}
	if resp := authResponseFrom(t, res); resp.Params.Get("error") != "login_required" {
		t.Errorf("forged id_token_hint: %+v", resp)
	}
}

func TestCodeReuseRevokesTokens(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	resp := login(t, c.oauth.AuthCodeURL("st"), "alice")
	tok, err := c.oauth.Exchange(context.Background(), resp.Params.Get("code"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.oauth.Exchange(context.Background(), resp.Params.Get("code")); err == nil {
		t.Fatal("a code worked twice")
	}
	if _, err := c.provider.UserInfo(context.Background(), oauth2.StaticTokenSource(tok)); err == nil {
		t.Error("access token from a reused code still works")
	}
	tok.Expiry = time.Now().Add(-time.Minute)
	if _, err := c.oauth.TokenSource(context.Background(), tok).Token(); err == nil {
		t.Error("refresh token from a reused code still works")
	}
}

func TestUserinfoTokenInBody(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	tok, err := c.oauth.PasswordCredentialsToken(context.Background(), "alice", "wonderland")
	if err != nil {
		t.Fatal(err)
	}
	status, body := postForm(t, c.metadata(t)["userinfo_endpoint"].(string), "", "", url.Values{"access_token": {tok.AccessToken}})
	if status != http.StatusOK || body["sub"] != "alice" {
		t.Errorf("userinfo with token in body: %d %v", status, body)
	}
}

func TestAcrValuesEchoed(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	c := newClient(t, in, "web", "web-secret")
	resp := login(t, c.oauth.AuthCodeURL("st", oauth2.SetAuthURLParam("acr_values", "urn:example:loa:2 urn:example:loa:1")), "alice")
	tok, err := c.oauth.Exchange(context.Background(), resp.Params.Get("code"))
	if err != nil {
		t.Fatal(err)
	}
	if acr := claimsOf(t, c.verifyID(t, tok))["acr"]; acr != "urn:example:loa:2" {
		t.Errorf("acr = %v", acr)
	}
}

func TestDefaultScopesSupported(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	scopes, _ := newClient(t, in, "web", "web-secret").metadata(t)["scopes_supported"].([]any)
	for _, want := range []string{"openid", "offline_access", "profile", "email", "address", "phone", "groups"} {
		if !slices.Contains(scopes, any(want)) {
			t.Errorf("scopes_supported %v lacks %s", scopes, want)
		}
	}
}

func TestConfigFromEnvironment(t *testing.T) {
	t.Parallel()
	// No file: the config is in IDEFIX_CONFIG_YAML, with variables in it,
	// and the issuer and listen address come from their own variables.
	in := startWith(t, `
issuer: http://overridden.invalid
listen: ":1"
clients:
  - id: web
    secret: ${E2E_WEB_SECRET}
    redirect_uris: ["${E2E_REDIRECT:-`+redirectURI+`}"]
users:
  - id: alice
    password: pa$$word
`, options{
		configInEnv: true,
		env:         []string{"E2E_WEB_SECRET=from-env", "IDEFIX_ISSUER={{ISSUER}}", "IDEFIX_LISTEN={{LISTEN}}"},
	})
	c := newClient(t, in, "web", "from-env")
	if iss := issuerOf(t, c.provider); iss != in.URL {
		t.Errorf("issuer %q, want %q", iss, in.URL)
	}
	tok, err := c.oauth.PasswordCredentialsToken(context.Background(), "alice", "pa$word")
	if err != nil {
		t.Fatal(err)
	}
	c.verifyID(t, tok)
}

func TestMissingVariableFailsStart(t *testing.T) {
	t.Parallel()
	code, out := runOnce(t, `
issuer: ${E2E_SURELY_UNSET_VARIABLE}
clients: [{id: web, redirect_uris: ["*"]}]
users: [{id: alice}]
`)
	if code == 0 || !strings.Contains(out, "environment variable E2E_SURELY_UNSET_VARIABLE is not set") {
		t.Errorf("exit %d, output:\n%s", code, out)
	}
}

func TestYAMLLookingSecrets(t *testing.T) {
	t.Parallel()
	// Each value is the secret of client cN and the password of user uN.
	// Pasted into YAML they would turn into null, a bool, a list, a
	// comment or more lines; substituted they must stay these strings.
	values := []string{"null", "~", "true", `"quoted"`, "it's", "a: b", "- x", "#hash", "two\nlines",
		"line\n- injected: true", "${E2E_NOT_EXPANDED}", "a$$b"}
	var clients, users strings.Builder
	var env []string
	for i, v := range values {
		fmt.Fprintf(&clients, "  - id: c%d\n    secret: ${E2E_V%d}\n    redirect_uris: [%s]\n", i, i, redirectURI)
		fmt.Fprintf(&users, "  - id: u%d\n    password: \"${E2E_V%d}\"\n", i, i)
		env = append(env, fmt.Sprintf("E2E_V%d=%s", i, v))
	}
	in := startWith(t, `
# A comment may mention ${E2E_UNSET_IN_COMMENT}.
issuer: "{{ISSUER}}"
listen: "{{LISTEN}}"
clients:
`+clients.String()+`users:
`+users.String(), options{env: env})

	for i, v := range values {
		c, u := fmt.Sprintf("c%d", i), fmt.Sprintf("u%d", i)
		for _, basic := range []bool{false, true} {
			if code := passwordGrant(t, in, c, v, u, v, basic); code != http.StatusOK {
				t.Errorf("%q (basic %v): status %d", v, basic, code)
			}
		}
		// The client is not public and the password is checked.
		if code := passwordGrant(t, in, c, "", u, v, false); code != http.StatusUnauthorized {
			t.Errorf("%q: no secret: status %d", v, code)
		}
		if code := passwordGrant(t, in, c, v, u, "", false); code != http.StatusBadRequest {
			t.Errorf("%q: no password: status %d", v, code)
		}
	}
}

// passwordGrant logs user in by the password grant as client, with the
// secret in the form or by Basic auth, and returns the status.
func passwordGrant(t *testing.T, in *instance, client, secret, user, password string, basic bool) int {
	t.Helper()
	form := url.Values{"grant_type": {"password"}, "username": {user}, "password": {password}, "scope": {"openid"}}
	if !basic {
		form.Set("client_id", client)
		form.Set("client_secret", secret)
	}
	req, _ := http.NewRequest("POST", in.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		req.SetBasicAuth(client, secret)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// Anchors, aliases, merge keys and tagged keys stop the start, so a value
// can never set an option other than the one it is written under.
func TestRejectsAnchorsAliasesMerges(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, config, want string }{
		{"alias of a bool anchor as secret", `
claims_by_scope: &flag ${E2E_FLAG}
clients: [{id: app, secret: *flag, redirect_uris: ["*"]}]
users: [{id: alice}]
`, "line 2: anchors (&) and aliases (*) are not supported"},
		{"inline merge", `
clients:
  - <<: {secret: "${E2E_FLAG}", redirect_uris: ["*"]}
    id: app
users: [{id: alice}]
`, "line 3: merge keys (<<) are not supported"},
		{"list merge", `
clients:
  - <<: [{secret: x}, {redirect_uris: ["*"]}]
    id: app
users: [{id: alice}]
`, "line 3: merge keys (<<) are not supported"},
		{"binary key", `
clients:
  - id: app
    redirect_uris: ["*"]
    !!binary YXVkaWVuY2U=: api://orders
users: [{id: alice}]
`, "line 5: a key must be a plain string, without a tag"},
		// The second document would be ignored, anchor and all.
		{"second document", `
clients: [{id: app, redirect_uris: ["*"]}]
users: [{id: alice}]
---
clients: [&app {id: other, redirect_uris: ["*"]}]
`, "line 4: a config must be a single YAML document"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, out := runOnce(t, "listen: 127.0.0.1:1\n"+strings.TrimPrefix(tc.config, "\n"), "E2E_FLAG=null")
			if code == 0 || !strings.Contains(out, tc.want) {
				t.Errorf("exit %d, want an error containing %q, output:\n%s", code, tc.want, out)
			}
		})
	}
}

func TestHealthcheck(t *testing.T) {
	t.Parallel()
	in := start(t, standardConfig)
	if code, out := in.healthcheck(); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if binary == "" {
		in.dockerHealth()
		return
	}
	in.stop()
	if code, out := in.healthcheck(); code != 1 || !strings.Contains(out, "unhealthy") {
		t.Errorf("stopped: exit %d: %s", code, out)
	}
}

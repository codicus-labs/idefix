// Command example is a minimal web app that signs users in through an OIDC
// provider such as idefix, using the common go-oidc and x/oauth2 libraries.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type app struct {
	issuer, clientID, clientSecret, appURL string
	secure                                 bool

	mu       sync.Mutex
	provider *oidc.Provider
	sessions map[string]session
}

type session struct {
	IDToken  string
	Claims   map[string]any
	UserInfo map[string]any
}

func main() {
	a := &app{
		issuer:       env("OIDC_ISSUER", "http://localhost:8080"),
		clientID:     env("OIDC_CLIENT_ID", "my-app"),
		clientSecret: env("OIDC_CLIENT_SECRET", "my-app-secret"),
		appURL:       strings.TrimSuffix(env("APP_URL", "http://localhost:3000"), "/"),
		sessions:     map[string]session{},
	}
	a.secure = strings.HasPrefix(a.appURL, "https://")
	listen := env("LISTEN", ":3000")

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.home)
	mux.HandleFunc("GET /login", a.login)
	mux.HandleFunc("GET /callback", a.callback)
	mux.HandleFunc("POST /logout", a.logout)

	slog.Info("example app listening", "addr", listen, "url", a.appURL, "issuer", a.issuer)
	if err := http.ListenAndServe(listen, mux); err != nil {
		slog.Error("example app failed", "err", err)
		os.Exit(1)
	}
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// oidcProvider discovers the provider on first use, so the app may start
// before the provider does.
func (a *app) oidcProvider(ctx context.Context) (*oidc.Provider, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.provider == nil {
		p, err := oidc.NewProvider(ctx, a.issuer)
		if err != nil {
			return nil, err
		}
		a.provider = p
	}
	return a.provider, nil
}

func (a *app) oauthConfig(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     a.clientID,
		ClientSecret: a.clientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  a.appURL + "/callback",
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email", "groups"},
	}
}

func (a *app) home(w http.ResponseWriter, r *http.Request) {
	data := struct {
		Issuer   string
		Session  *session
		Claims   string
		UserInfo string
		Error    string
	}{Issuer: a.issuer, Error: r.URL.Query().Get("error")}
	if s, ok := a.currentSession(r); ok {
		data.Session = &s
		data.Claims = pretty(s.Claims)
		data.UserInfo = pretty(s.UserInfo)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := page.Execute(w, data); err != nil {
		slog.Error("render page", "err", err)
	}
}

// login starts the code flow with state, nonce and PKCE, keeping all three in
// short-lived cookies until the callback.
func (a *app) login(w http.ResponseWriter, r *http.Request) {
	p, err := a.oidcProvider(r.Context())
	if err != nil {
		a.fail(w, r, "provider discovery failed: "+err.Error())
		return
	}
	state, nonce, verifier := random(), random(), oauth2.GenerateVerifier()
	for name, value := range map[string]string{"state": state, "nonce": nonce, "verifier": verifier} {
		a.setCookie(w, "flow_"+name, value, 10*time.Minute)
	}
	target := a.oauthConfig(p).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, target, http.StatusFound)
}

func (a *app) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		a.fail(w, r, e+": "+q.Get("error_description"))
		return
	}
	state, _ := r.Cookie("flow_state")
	nonce, _ := r.Cookie("flow_nonce")
	verifier, _ := r.Cookie("flow_verifier")
	for _, name := range []string{"state", "nonce", "verifier"} {
		a.setCookie(w, "flow_"+name, "", -1)
	}
	if state == nil || nonce == nil || verifier == nil || q.Get("state") != state.Value {
		a.fail(w, r, "state mismatch: start the login again")
		return
	}

	ctx := r.Context()
	p, err := a.oidcProvider(ctx)
	if err != nil {
		a.fail(w, r, "provider discovery failed: "+err.Error())
		return
	}
	cfg := a.oauthConfig(p)
	tok, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(verifier.Value))
	if err != nil {
		a.fail(w, r, "code exchange failed: "+err.Error())
		return
	}
	rawID, ok := tok.Extra("id_token").(string)
	if !ok {
		a.fail(w, r, "token response has no id_token")
		return
	}
	idToken, err := p.Verifier(&oidc.Config{ClientID: a.clientID}).Verify(ctx, rawID)
	if err != nil {
		a.fail(w, r, "id_token verification failed: "+err.Error())
		return
	}
	if idToken.Nonce != nonce.Value {
		a.fail(w, r, "nonce mismatch")
		return
	}

	s := session{IDToken: rawID}
	if err := idToken.Claims(&s.Claims); err != nil {
		a.fail(w, r, "reading claims failed: "+err.Error())
		return
	}
	info, err := p.UserInfo(ctx, cfg.TokenSource(ctx, tok))
	if err != nil {
		a.fail(w, r, "userinfo failed: "+err.Error())
		return
	}
	if err := info.Claims(&s.UserInfo); err != nil {
		a.fail(w, r, "reading userinfo failed: "+err.Error())
		return
	}

	id := random()
	a.mu.Lock()
	a.sessions[id] = s
	a.mu.Unlock()
	a.setCookie(w, "session", id, 24*time.Hour)
	slog.Info("signed in", "sub", idToken.Subject)
	http.Redirect(w, r, "/", http.StatusFound)
}

// logout ends the local session, then the provider's via its
// end_session_endpoint, which sends the browser back here.
func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	s, ok := a.currentSession(r)
	if c, err := r.Cookie("session"); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	a.setCookie(w, "session", "", -1)

	target := "/"
	if p, err := a.oidcProvider(r.Context()); err == nil && ok {
		var meta struct {
			EndSession string `json:"end_session_endpoint"`
		}
		if p.Claims(&meta) == nil && meta.EndSession != "" {
			v := url.Values{"post_logout_redirect_uri": {a.appURL + "/"}, "id_token_hint": {s.IDToken}}
			target = meta.EndSession + "?" + v.Encode()
		}
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (a *app) currentSession(r *http.Request) (session, bool) {
	c, err := r.Cookie("session")
	if err != nil {
		return session{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	return s, ok
}

func (a *app) fail(w http.ResponseWriter, r *http.Request, msg string) {
	slog.Warn("login failed", "err", msg)
	http.Redirect(w, r, "/?error="+url.QueryEscape(msg), http.StatusFound)
}

func (a *app) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true,
		Secure: a.secure, SameSite: http.SameSiteLaxMode, MaxAge: int(maxAge.Seconds())}
	if maxAge < 0 {
		c.MaxAge = -1
	}
	w.Header().Add("Set-Cookie", c.String())
}

func random() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func pretty(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err.Error()
	}
	return string(b)
}

var page = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>idefix example app</title>
<style>
  :root { color-scheme: light dark; font: 16px/1.5 system-ui, sans-serif; }
  body { max-width: 44rem; margin: 3rem auto; padding: 0 1rem; }
  h1 { font-size: 1.4rem; margin-bottom: .25rem; }
  .muted { opacity: .7; margin-top: 0; }
  .error { padding: .75rem 1rem; border: 1px solid #dc2626; border-radius: .5rem; color: #dc2626; }
  pre { padding: 1rem; border-radius: .5rem; background: color-mix(in srgb, currentColor 7%, transparent); overflow-x: auto; }
  .btn { display: inline-block; padding: .6rem 1.1rem; border: 0; border-radius: .5rem; font: inherit; color: #fff; background: #2563eb; text-decoration: none; cursor: pointer; }
</style>
</head>
<body>
<h1>idefix example app</h1>
<p class="muted">Signs in through <code>{{.Issuer}}</code>.</p>
{{if .Error}}<p class="error">{{.Error}}</p>{{end}}
{{if .Session}}
  <p>Signed in as <strong>{{index .Session.Claims "name"}}</strong> ({{index .Session.Claims "sub"}}).</p>
  <form method="post" action="/logout"><button class="btn" type="submit">Sign out</button></form>
  <h2>ID token claims</h2>
  <pre>{{.Claims}}</pre>
  <h2>Userinfo</h2>
  <pre>{{.UserInfo}}</pre>
{{else}}
  <p><a class="btn" href="/login">Sign in</a></p>
{{end}}
</body>
</html>
`))

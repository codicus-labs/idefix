// Package server serves idefix's OpenID Connect endpoints and login page.
package server

import (
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"html"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codicus-labs/idefix/internal/config"
	"github.com/codicus-labs/idefix/internal/jwt"
)

// Server is a mock OpenID Connect provider for one config.
type Server struct {
	cfg     *config.Config
	signer  *jwt.Signer
	store   *store
	clients map[string]*config.Client
	users   map[string]*config.User
	claims  *claimFilter
	// prefix is the issuer's escaped path, so routes live below it.
	prefix string
	// backchannel is the base of the endpoints only servers call: the
	// backchannel URL plus prefix, or the issuer. If dynamic, it is the
	// origin of each discovery request plus prefix instead.
	backchannel string
	dynamic     bool
	// issuerOrigin is the issuer's, for dynamic mode.
	issuerOrigin origin
	now          func() time.Time
}

// origin is a normalized origin: a lower-case host name or a canonical IP
// address, and the effective port as a number. An IPv4-mapped IPv6
// address stays apart from the IPv4 address it maps.
type origin struct {
	scheme, host string
	port         int
}

// newOrigin makes an origin of an authority that passed SplitAuthority.
func newOrigin(scheme, host, port string) origin {
	o := origin{scheme: scheme, host: strings.ToLower(host), port: defaultPort[scheme]}
	if ip, err := netip.ParseAddr(host); err == nil {
		o.host = ip.String()
	}
	if port != "" {
		o.port, _ = strconv.Atoi(port)
	}
	return o
}

var defaultPort = map[string]int{"http": 80, "https": 443}

// New returns a provider for cfg that signs tokens with sg.
func New(cfg *config.Config, sg *jwt.Signer) *Server {
	s := &Server{
		cfg:     cfg,
		signer:  sg,
		store:   newStore(),
		clients: map[string]*config.Client{},
		users:   map[string]*config.User{},
		claims:  newClaimFilter(cfg),
		now:     time.Now,
	}
	for i := range cfg.Clients {
		s.clients[cfg.Clients[i].ID] = &cfg.Clients[i]
	}
	for i := range cfg.Users {
		s.users[cfg.Users[i].ID] = &cfg.Users[i]
	}
	u, _ := url.Parse(cfg.Issuer)
	s.prefix = strings.TrimSuffix(u.EscapedPath(), "/")
	host, port, _ := config.SplitAuthority(u.Host)
	s.issuerOrigin = newOrigin(u.Scheme, host, port)
	switch cfg.BackchannelURL {
	case "":
		s.backchannel = cfg.Issuer
	case config.Dynamic:
		s.backchannel, s.dynamic = cfg.Issuer, true
	default:
		s.backchannel = cfg.BackchannelURL + s.prefix
	}
	return s
}

// backchannelBase is the base of the endpoints only servers call, for the
// discovery request r. In dynamic mode a request through another origin
// than the issuer's gets that origin, so a server that fetched discovery
// at an internal address calls the other endpoints there too. Forwarded
// headers are ignored; a Host that does not make a valid origin falls back
// to the issuer.
func (s *Server) backchannelBase(r *http.Request) string {
	if !s.dynamic {
		return s.backchannel
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host, port, ok := config.SplitAuthority(r.Host)
	if !ok {
		return s.backchannel
	}
	if newOrigin(scheme, host, port) == s.issuerOrigin {
		return s.backchannel
	}
	// An assumption, not proof: idefix serves no TLS itself, so a plain
	// request for the authority of an HTTPS issuer is taken to come
	// through a proxy that ended TLS, and means the issuer. A direct plain
	// request for that authority looks the same and gets the issuer too.
	if scheme == "http" && s.issuerOrigin.scheme == "https" && newOrigin("https", host, port) == s.issuerOrigin {
		return s.backchannel
	}
	return scheme + "://" + r.Host + s.prefix
}

// Handler returns the provider's HTTP routes.
func (s *Server) Handler() http.Handler {
	p := s.prefix
	mux := http.NewServeMux()
	mux.HandleFunc(p+"/.well-known/openid-configuration", api(s.discovery, "GET"))
	// RFC 8414 metadata for plain OAuth clients. The RFC puts an issuer's
	// path after the well-known part; OIDC-style clients append it instead.
	// For an issuer path made only of that well-known part, both are the
	// same route.
	const wellKnown = "/.well-known/oauth-authorization-server"
	mux.HandleFunc(p+wellKnown, api(s.discovery, "GET"))
	if p != "" && !sameRoute(wellKnown+p, p+wellKnown) {
		mux.HandleFunc(wellKnown+p, api(s.discovery, "GET"))
	}
	mux.HandleFunc(p+"/keys", api(s.keys, "GET"))
	mux.HandleFunc(p+"/token", api(s.token, "POST"))
	mux.HandleFunc(p+"/userinfo", api(s.userinfo, "GET", "POST"))
	mux.HandleFunc(p+"/introspect", api(s.introspect, "POST"))
	mux.HandleFunc(p+"/revoke", api(s.revoke, "POST"))
	mux.HandleFunc(p+"/authorize", s.authorize)
	mux.HandleFunc("GET "+p+"/logout", s.logout)
	mux.HandleFunc("GET "+p+"/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok\n"))
	})
	return mux
}

// sameRoute reports whether two escaped paths are the same ServeMux
// pattern, which compares each segment unescaped. An escaped / stays data
// inside its segment.
func sameRoute(a, b string) bool {
	return slices.EqualFunc(strings.Split(a, "/"), strings.Split(b, "/"), func(x, y string) bool {
		ux, errX := url.PathUnescape(x)
		uy, errY := url.PathUnescape(y)
		return errX == nil && errY == nil && ux == uy
	})
}

// api wraps an endpoint that browsers call from scripts, as single-page apps
// do: it allows any origin, answers CORS preflights and limits the methods.
// No cookies are involved, so a wildcard origin is safe.
func api(h http.HandlerFunc, methods ...string) http.HandlerFunc {
	allow := strings.Join(append(methods, "OPTIONS"), ", ")
	return func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Access-Control-Allow-Origin", "*")
		if r.Method == http.MethodOptions {
			hd.Set("Access-Control-Allow-Methods", allow)
			hd.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, DPoP")
			hd.Set("Access-Control-Max-Age", "86400")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if !slices.Contains(methods, r.Method) {
			hd.Set("Allow", allow)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h(w, r)
	}
}

func (s *Server) discovery(w http.ResponseWriter, r *http.Request) {
	iss, back := s.cfg.Issuer, s.backchannelBase(r)
	claims := map[string]bool{"iss": true, "sub": true, "aud": true, "exp": true, "iat": true, "auth_time": true, "nonce": true}
	for _, u := range s.cfg.Users {
		for k := range u.Claims {
			claims[k] = true
		}
	}
	names := make([]string, 0, len(claims))
	for k := range claims {
		names = append(names, k)
	}
	sort.Strings(names)
	if s.dynamic {
		// The server endpoints depend on the Host header, so a shared cache
		// must not give one host's answer to another.
		w.Header().Set("Cache-Control", "no-store")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                        iss,
		"authorization_endpoint":                        iss + "/authorize",
		"token_endpoint":                                back + "/token",
		"userinfo_endpoint":                             back + "/userinfo",
		"jwks_uri":                                      back + "/keys",
		"end_session_endpoint":                          iss + "/logout",
		"introspection_endpoint":                        back + "/introspect",
		"revocation_endpoint":                           back + "/revoke",
		"response_types_supported":                      []string{"code"},
		"response_modes_supported":                      []string{"query", "form_post"},
		"grant_types_supported":                         []string{"authorization_code", "refresh_token", "client_credentials", "password"},
		"subject_types_supported":                       []string{"public"},
		"id_token_signing_alg_values_supported":         []string{"RS256"},
		"scopes_supported":                              s.supportedScopes(),
		"token_endpoint_auth_methods_supported":         []string{"client_secret_basic", "client_secret_post", "none"},
		"introspection_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"revocation_endpoint_auth_methods_supported":    []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":              []string{"S256", "plain"},
		"request_parameter_supported":                   false,
		"request_uri_parameter_supported":               false,
		"claims_parameter_supported":                    false,
		"claims_supported":                              names,
		// RFC 9207: authorization responses carry iss against mix-up attacks.
		"authorization_response_iss_parameter_supported": true,
	})
}

func (s *Server) keys(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.signer.JWKS())
}

// authorize shows the user picker on GET and issues a code once a user is
// chosen: by the picker's POST or by a login_hint naming a configured user.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		errorPage(w, http.StatusBadRequest, "Invalid request", err.Error())
		return
	}
	q := r.Form
	client, ok := s.clients[q.Get("client_id")]
	if !ok {
		errorPage(w, http.StatusBadRequest, "Unknown client", q.Get("client_id"))
		return
	}
	redirectURI := q.Get("redirect_uri")
	if redirectURI == "" && len(client.RedirectURIs) == 1 && client.RedirectURIs[0] != "*" {
		redirectURI = client.RedirectURIs[0]
	}
	if redirectURI == "" || !matchURI(client.RedirectURIs, redirectURI) {
		errorPage(w, http.StatusBadRequest, "Redirect URI not registered", redirectURI)
		return
	}
	state := q.Get("state")
	mode := q.Get("response_mode")
	respond := func(params url.Values) {
		params.Set("state", state)
		params.Set("iss", s.cfg.Issuer)
		if mode == "form_post" {
			formPost(w, redirectURI, params)
		} else {
			redirect(w, r, redirectURI, params)
		}
	}
	fail := func(code, desc string) {
		respond(url.Values{"error": {code}, "error_description": {desc}})
	}
	if mode != "" && mode != "query" && mode != "form_post" {
		mode = ""
		fail("invalid_request", "response_mode must be query or form_post")
		return
	}
	// OIDC Core 6: process request objects or reject them, never ignore them.
	if q.Has("request") {
		fail("request_not_supported", "request objects are not supported")
		return
	}
	if q.Has("request_uri") {
		fail("request_uri_not_supported", "request_uri is not supported")
		return
	}
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "only response_type=code is supported")
		return
	}
	scope := q.Get("scope")
	if !slices.Contains(strings.Fields(scope), "openid") {
		fail("invalid_scope", "scope must include openid")
		return
	}
	challenge, method := q.Get("code_challenge"), q.Get("code_challenge_method")
	if challenge != "" && method == "" {
		method = "plain"
	}
	if challenge != "" && method != "S256" && method != "plain" {
		fail("invalid_request", "unsupported code_challenge_method")
		return
	}
	if client.RequirePKCE && method != "S256" {
		fail("invalid_request", "this client requires PKCE with code_challenge_method=S256")
		return
	}
	audience, ok := audienceFor(client, requestedAudience(q))
	if !ok {
		fail("invalid_target", "the client may not request this audience")
		return
	}

	// Who signs in: the user picked on the login page (a POST with a user
	// field; any other POST is an authorization request), the login_hint, or
	// for prompt=none the session's user or id_token_hint's subject.
	// Otherwise the login page asks.
	now := s.now()
	var userID string
	authTime := now
	switch {
	case r.Method == http.MethodPost && r.PostForm.Has("user"):
		userID = r.PostForm.Get("user")
		if s.users[userID] == nil {
			fail("access_denied", "unknown user")
			return
		}
	case s.users[q.Get("login_hint")] != nil:
		userID = q.Get("login_hint")
	case slices.Contains(strings.Fields(q.Get("prompt")), "none"):
		var ok bool
		if userID, authTime, ok = s.silentUser(r, q, now); !ok {
			fail("login_required", "nobody is signed in: pick a user first, or pass login_hint or id_token_hint")
			return
		}
	default:
		s.renderLogin(w, r.URL.Path, client, q)
		return
	}
	if authTime.Equal(now) {
		s.setSession(w, userID, now)
	}
	var acr string
	if values := strings.Fields(q.Get("acr_values")); len(values) > 0 {
		acr = values[0]
	}

	code := s.store.putCode(grant{
		clientID:            client.ID,
		userID:              userID,
		scope:               scope,
		audience:            audience,
		acr:                 acr,
		nonce:               q.Get("nonce"),
		redirectURI:         redirectURI,
		codeChallenge:       challenge,
		codeChallengeMethod: method,
		authTime:            authTime,
	}, now)
	slog.Info("login", "client", client.ID, "user", userID)
	respond(url.Values{"code": {code}})
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}
	client := s.authenticateClient(r)
	if client == nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="idefix"`)
		tokenError(w, http.StatusUnauthorized, "invalid_client", "unknown client or wrong secret")
		return
	}
	f := r.PostForm
	now := s.now()
	switch f.Get("grant_type") {
	case "authorization_code":
		code := f.Get("code")
		g, ok := s.store.takeCode(code, now)
		if !ok {
			// A code used twice may have been stolen: revoke what the first
			// use got (RFC 6749 4.1.2).
			if red, used := s.store.takeRedemption(code); used {
				s.store.revoke(red.jti, red.expires, now)
				s.store.deleteRefresh(red.refresh)
				slog.Warn("code reused: revoked its tokens", "client", client.ID)
			}
		}
		if !ok || g.clientID != client.ID {
			tokenError(w, http.StatusBadRequest, "invalid_grant", "code is invalid, expired or already used")
			return
		}
		if uri := f.Get("redirect_uri"); uri != "" && uri != g.redirectURI {
			tokenError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri does not match the authorization request")
			return
		}
		if !verifyPKCE(g, f.Get("code_verifier")) {
			tokenError(w, http.StatusBadRequest, "invalid_grant", "code_verifier does not match code_challenge")
			return
		}
		if !narrowAudience(&g, requestedAudience(f)) {
			tokenError(w, http.StatusBadRequest, "invalid_target", "audience was not granted in the authorization request")
			return
		}
		if red, ok := s.issueTokens(w, client, g, ""); ok {
			s.store.markRedeemed(code, red, now)
		}
	case "refresh_token":
		tok := f.Get("refresh_token")
		g, ok := s.store.getRefresh(tok)
		if !ok || g.clientID != client.ID {
			tokenError(w, http.StatusBadRequest, "invalid_grant", "unknown refresh_token")
			return
		}
		g.nonce = ""
		if !narrowAudience(&g, requestedAudience(f)) {
			tokenError(w, http.StatusBadRequest, "invalid_target", "audience was not granted to this refresh_token")
			return
		}
		s.issueTokens(w, client, g, tok)
	case "password":
		// Resource owner password credentials (RFC 6749 4.3): deprecated for
		// real providers, but the simplest way for tests to get a user token.
		user := s.users[f.Get("username")]
		if user == nil || (user.Password != "" &&
			subtle.ConstantTimeCompare([]byte(user.Password), []byte(f.Get("password"))) != 1) {
			tokenError(w, http.StatusBadRequest, "invalid_grant", "wrong username or password")
			return
		}
		audience, ok := audienceFor(client, requestedAudience(f))
		if !ok {
			tokenError(w, http.StatusBadRequest, "invalid_target", "the client may not request this audience")
			return
		}
		slog.Info("password grant", "client", client.ID, "user", user.ID)
		s.issueTokens(w, client, grant{
			clientID: client.ID,
			userID:   user.ID,
			scope:    f.Get("scope"),
			audience: audience,
			authTime: now,
		}, "")
	case "client_credentials":
		if client.Secret == "" {
			tokenError(w, http.StatusBadRequest, "unauthorized_client", "public clients cannot use client_credentials")
			return
		}
		audience, ok := audienceFor(client, requestedAudience(f))
		if !ok {
			tokenError(w, http.StatusBadRequest, "invalid_target", "the client may not request this audience")
			return
		}
		access, err := s.signer.Sign(map[string]any{
			"iss":       s.cfg.Issuer,
			"sub":       client.ID,
			"aud":       audClaim(audience),
			"client_id": client.ID,
			"scope":     f.Get("scope"),
			"iat":       now.Unix(),
			"exp":       now.Add(s.cfg.TokenTTL).Unix(),
			"jti":       randomToken(),
		})
		if err != nil {
			tokenError(w, http.StatusInternalServerError, "server_error", "could not sign token")
			return
		}
		writeToken(w, map[string]any{
			"access_token": access,
			"token_type":   "Bearer",
			"expires_in":   int(s.cfg.TokenTTL.Seconds()),
		})
	default:
		tokenError(w, http.StatusBadRequest, "unsupported_grant_type",
			"grant_type must be authorization_code, refresh_token, password or client_credentials")
	}
}

// issueTokens answers a token request for a user grant and returns what it
// issued. The ID token comes only with the openid scope. An existing refresh
// token is kept, not rotated.
func (s *Server) issueTokens(w http.ResponseWriter, client *config.Client, g grant, refresh string) (redemption, bool) {
	user := s.users[g.userID]
	now := s.now()
	exp := now.Add(s.cfg.TokenTTL)
	jti := randomToken()

	accessToken, err := s.signer.Sign(merge(s.claims.userClaims(user, g.scope), map[string]any{
		"iss":       s.cfg.Issuer,
		"sub":       user.ID,
		"aud":       audClaim(g.audience),
		"client_id": client.ID,
		"scope":     g.scope,
		"iat":       now.Unix(),
		"exp":       exp.Unix(),
		"jti":       jti,
	}))
	if err != nil {
		tokenError(w, http.StatusInternalServerError, "server_error", "could not sign token")
		return redemption{}, false
	}
	if refresh == "" {
		refresh = s.store.putRefresh(g)
	}
	resp := map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    int(s.cfg.TokenTTL.Seconds()),
		"refresh_token": refresh,
		"scope":         g.scope,
	}
	if slices.Contains(strings.Fields(g.scope), "openid") {
		id := merge(s.claims.userClaims(user, g.scope), map[string]any{
			"iss":       s.cfg.Issuer,
			"sub":       user.ID,
			"aud":       client.ID,
			"azp":       client.ID,
			"iat":       now.Unix(),
			"exp":       exp.Unix(),
			"auth_time": g.authTime.Unix(),
		})
		if g.nonce != "" {
			id["nonce"] = g.nonce
		}
		// The requested acr is echoed: a mock has no authentication levels.
		if g.acr != "" {
			id["acr"] = g.acr
		}
		if resp["id_token"], err = s.signer.Sign(id); err != nil {
			tokenError(w, http.StatusInternalServerError, "server_error", "could not sign token")
			return redemption{}, false
		}
	}
	writeToken(w, resp)
	return redemption{jti: jti, refresh: refresh, expires: exp}, true
}

// requestedAudience reads RFC 8707 resource parameters and the audience
// parameter many providers accept instead.
func requestedAudience(form url.Values) []string {
	var out []string
	add := func(a string) {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	for _, r := range form["resource"] {
		add(r)
	}
	for _, a := range form["audience"] {
		for _, f := range strings.Fields(a) {
			add(f)
		}
	}
	return out
}

// audienceFor picks an access token's audience for a new grant.
func audienceFor(c *config.Client, requested []string) ([]string, bool) {
	if len(requested) == 0 {
		if len(c.Audience) > 0 {
			return c.Audience, true
		}
		return []string{c.ID}, true
	}
	for _, a := range requested {
		if len(c.Audience) > 0 && !slices.Contains(c.Audience, a) {
			return nil, false
		}
	}
	return requested, true
}

// narrowAudience limits a grant's audience to the requested values, which it
// must already include.
func narrowAudience(g *grant, requested []string) bool {
	if len(requested) == 0 {
		return true
	}
	for _, a := range requested {
		if !slices.Contains(g.audience, a) {
			return false
		}
	}
	g.audience = requested
	return true
}

// audClaim writes a single audience as a string, as most tokens do.
func audClaim(aud []string) any {
	if len(aud) == 1 {
		return aud[0]
	}
	return aud
}

func (s *Server) authenticateClient(r *http.Request) *config.Client {
	id, secret, basic := r.BasicAuth()
	if basic {
		// RFC 6749 2.3.1: Basic credentials are form-encoded first.
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	c, ok := s.clients[id]
	if !ok {
		return nil
	}
	if c.Secret != "" && subtle.ConstantTimeCompare([]byte(c.Secret), []byte(secret)) != 1 {
		return nil
	}
	return c
}

func (s *Server) userinfo(w http.ResponseWriter, r *http.Request) {
	deny := func() {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "invalid token", http.StatusUnauthorized)
	}
	// RFC 6750: in the Authorization header, or as access_token in a form
	// body.
	var token string
	if auth := r.Header.Get("Authorization"); len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		token = auth[7:]
	} else if r.Method == http.MethodPost && r.ParseForm() == nil {
		token = r.PostForm.Get("access_token")
	}
	if token == "" {
		deny()
		return
	}
	claims, ok := s.accessClaims(token)
	if !ok {
		deny()
		return
	}
	sub, _ := claims["sub"].(string)
	scope, _ := claims["scope"].(string)
	user := s.users[sub]
	// A client_credentials token has the client as sub, not a user.
	if user == nil || claims["client_id"] == sub {
		deny()
		return
	}
	writeJSON(w, http.StatusOK, merge(s.claims.userClaims(user, scope), map[string]any{"sub": user.ID}))
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.clearSession(w)
	q := r.URL.Query()
	target := q.Get("post_logout_redirect_uri")
	if target == "" {
		writePage(w, http.StatusOK, "Signed out", "<h1>Signed out</h1>")
		return
	}
	for _, c := range s.cfg.Clients {
		if matchURI(c.PostLogoutRedirectURIs, target) {
			v := url.Values{}
			if st := q.Get("state"); st != "" {
				v.Set("state", st)
			}
			redirect(w, r, target, v)
			return
		}
	}
	errorPage(w, http.StatusBadRequest, "Logout redirect URI not registered", target)
}

func verifyPKCE(g grant, verifier string) bool {
	switch g.codeChallengeMethod {
	case "":
		return true
	case "plain":
		return subtle.ConstantTimeCompare([]byte(verifier), []byte(g.codeChallenge)) == 1
	case "S256":
		sum := sha256.Sum256([]byte(verifier))
		return subtle.ConstantTimeCompare([]byte(b64.EncodeToString(sum[:])), []byte(g.codeChallenge)) == 1
	}
	return false
}

func matchURI(allowed []string, uri string) bool {
	return slices.Contains(allowed, "*") || slices.Contains(allowed, uri)
}

// redirect sends the browser to target with params added to its query.
// Empty values are left out.
func redirect(w http.ResponseWriter, r *http.Request, target string, params url.Values) {
	u, err := url.Parse(target)
	if err != nil {
		errorPage(w, http.StatusBadRequest, "Invalid redirect URI", target)
		return
	}
	q := u.Query()
	for k, vs := range params {
		if len(vs) > 0 && vs[0] != "" {
			q.Set(k, vs[0])
		}
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// formPostScript submits the form_post page; the CSP allows it by its hash.
const formPostScript = "document.forms[0].submit()"

var formPostCSP = func() string {
	sum := sha256.Sum256([]byte(formPostScript))
	return "default-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}()

// formPost answers with response_mode=form_post (OAuth 2.0 Form Post
// Response Mode): a page that posts params to target at once.
func formPost(w http.ResponseWriter, target string, params url.Values) {
	esc := html.EscapeString
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Submitting…</title></head><body>` +
		`<form method="post" action="` + esc(target) + `">`)
	for k, vs := range params {
		if len(vs) > 0 && vs[0] != "" {
			b.WriteString(`<input type="hidden" name="` + esc(k) + `" value="` + esc(vs[0]) + `">`)
		}
	}
	b.WriteString(`<noscript><button type="submit">Continue</button></noscript></form>` +
		`<script>` + formPostScript + `</script></body></html>`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", formPostCSP)
	w.Write([]byte(b.String()))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeToken(w http.ResponseWriter, v any) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, v)
}

func tokenError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

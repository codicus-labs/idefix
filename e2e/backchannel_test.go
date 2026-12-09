package e2e

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// As on a staging pod: browsers reach idefix through the app at public,
// which does not resolve here; the app's server reaches it at in.URL.
const public = "http://app.invalid/mock-oidc"

const backchannelConfig = `
issuer: ` + public + `
listen: "{{LISTEN}}"
clients:
  - id: web
    secret: web-secret
    redirect_uris: [` + redirectURI + `]
users:
  - id: alice
    password: wonderland
`

// routed returns a context whose HTTP client sends every request to the
// instance, whatever the host, as DNS or a proxy routes the public host
// to idefix in a real setup. The Host header stays the URL's.
func routed(in *instance) context.Context {
	addr := strings.TrimPrefix(in.URL, "http://")
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}
	return oidc.ClientContext(context.Background(), client)
}

// wantMetadata checks the issuer and browser endpoints are at issuer and
// the server endpoints at back.
func wantMetadata(t *testing.T, p *oidc.Provider, issuer, back string) {
	t.Helper()
	var meta map[string]any
	if err := p.Claims(&meta); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"issuer":                 issuer,
		"authorization_endpoint": issuer + "/authorize",
		"end_session_endpoint":   issuer + "/logout",
		"token_endpoint":         back + "/token",
		"userinfo_endpoint":      back + "/userinfo",
		"jwks_uri":               back + "/keys",
		"introspection_endpoint": back + "/introspect",
		"revocation_endpoint":    back + "/revoke",
	} {
		if meta[key] != want {
			t.Errorf("%s = %v, want %s", key, meta[key], want)
		}
	}
}

// signIn gets tokens by the password grant at the discovered endpoints and
// checks the ID token and userinfo, as an app server does.
func signIn(t *testing.T, ctx context.Context, p *oidc.Provider) {
	t.Helper()
	oc := oauth2.Config{ClientID: "web", ClientSecret: "web-secret", Endpoint: p.Endpoint(), Scopes: []string{oidc.ScopeOpenID}}
	tok, err := oc.PasswordCredentialsToken(ctx, "alice", "wonderland")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := tok.Extra("id_token").(string)
	id, err := p.Verifier(&oidc.Config{ClientID: "web"}).Verify(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	if id.Issuer != public || id.Subject != "alice" {
		t.Errorf("iss %q sub %q", id.Issuer, id.Subject)
	}
	if _, err := p.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err != nil {
		t.Errorf("userinfo: %v", err)
	}
}

func TestBackchannelURL(t *testing.T) {
	t.Parallel()
	in := startWith(t, backchannelConfig+`backchannel_url: "{{ISSUER}}"`, options{path: "/mock-oidc"})
	internal := in.URL + "/mock-oidc"

	t.Run("strict client discovers the public issuer", func(t *testing.T) {
		// An ordinary go-oidc client: discovery at the issuer, reached
		// through the route, then the server endpoints at the backchannel.
		ctx := routed(in)
		p, err := oidc.NewProvider(ctx, public)
		if err != nil {
			t.Fatal(err)
		}
		wantMetadata(t, p, public, internal)
		signIn(t, context.Background(), p)
	})

	t.Run("strict client rejects internal discovery", func(t *testing.T) {
		// OIDC Discovery 4.3: the issuer must equal the discovery URL.
		_, err := oidc.NewProvider(context.Background(), internal)
		if err == nil || !strings.Contains(err.Error(), "issuer") {
			t.Errorf("want an issuer mismatch, got %v", err)
		}
	})

	t.Run("lenient client discovers internally", func(t *testing.T) {
		ctx := oidc.InsecureIssuerURLContext(context.Background(), public)
		p, err := oidc.NewProvider(ctx, internal)
		if err != nil {
			t.Fatal(err)
		}
		wantMetadata(t, p, public, internal)
		signIn(t, ctx, p)
	})

	if code, out := in.healthcheck(); code != 0 {
		t.Errorf("healthcheck below the issuer's path: exit %d: %s", code, out)
	}
}

func TestDynamicBackchannel(t *testing.T) {
	t.Parallel()
	in := startWith(t, backchannelConfig, options{path: "/mock-oidc", env: []string{"IDEFIX_BACKCHANNEL_URL=dynamic"}})
	internal := in.URL + "/mock-oidc"

	t.Run("through the issuer's origin", func(t *testing.T) {
		ctx := routed(in)
		p, err := oidc.NewProvider(ctx, public)
		if err != nil {
			t.Fatal(err)
		}
		wantMetadata(t, p, public, public)
		signIn(t, ctx, p)
	})

	t.Run("through an internal address", func(t *testing.T) {
		ctx := oidc.InsecureIssuerURLContext(context.Background(), public)
		p, err := oidc.NewProvider(ctx, internal)
		if err != nil {
			t.Fatal(err)
		}
		wantMetadata(t, p, public, internal)
		signIn(t, ctx, p)
	})
}

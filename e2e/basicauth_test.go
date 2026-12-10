package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

const (
	// strictID and strictSecret need form-encoding in a Basic header: the
	// colon in the id cannot be sent otherwise, and '%' and '+' would be
	// misread.
	strictID     = "strict:client ü+%&"
	strictSecret = "s:e c+r%e&t/ü"
	// rawSecret is not valid form-encoding, so a raw curl -u sends it.
	rawSecret = "100%+raw"
)

const basicAuthConfig = `
issuer: "{{ISSUER}}"
listen: "{{LISTEN}}"
clients:
  - id: "` + strictID + `"
    secret: "` + strictSecret + `"
    redirect_uris: [` + redirectURI + `]
  - id: curl-app
    secret: "` + rawSecret + `"
    redirect_uris: [` + redirectURI + `]
users:
  - id: alice
    claims:
      email: alice@example.com
`

// A client that speaks only client_secret_basic, form-encoding the id and
// secret as RFC 6749 2.3.1 asks. x/oauth2 does that with AuthStyleInHeader,
// and never falls back to the form body.
func TestStrictBasicClient(t *testing.T) {
	t.Parallel()
	in := start(t, basicAuthConfig)
	c := newClient(t, in, strictID, strictSecret)
	c.oauth.Endpoint.AuthStyle = oauth2.AuthStyleInHeader

	verifier := oauth2.GenerateVerifier()
	resp := login(t, c.oauth.AuthCodeURL("st", oidc.Nonce("n"), oauth2.S256ChallengeOption(verifier)), "alice")
	tok, err := c.oauth.Exchange(context.Background(), resp.Params.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if id := c.verifyID(t, tok); id.Subject != "alice" || claimsOf(t, id)["azp"] != strictID {
		t.Errorf("id_token: %v", claimsOf(t, id))
	}
	if _, err := c.oauth.TokenSource(context.Background(), &oauth2.Token{RefreshToken: tok.RefreshToken}).Token(); err != nil {
		t.Errorf("refresh: %v", err)
	}

	cc := clientcredentials.Config{ClientID: strictID, ClientSecret: strictSecret,
		TokenURL: c.oauth.Endpoint.TokenURL, AuthStyle: oauth2.AuthStyleInHeader}
	ctok, err := cc.Token(context.Background())
	if err != nil {
		t.Fatalf("client_credentials: %v", err)
	}
	if sub := c.accessClaims(t, ctok.AccessToken)["sub"]; sub != strictID {
		t.Errorf("client_credentials sub = %v", sub)
	}

	meta := c.metadata(t)
	introspect, revoke := meta["introspection_endpoint"].(string), meta["revocation_endpoint"].(string)
	user, pass := url.QueryEscape(strictID), url.QueryEscape(strictSecret)
	if _, body := postForm(t, introspect, user, pass, url.Values{"token": {ctok.AccessToken}}); body["active"] != true {
		t.Errorf("introspect: %v", body)
	}
	if code, _ := postForm(t, revoke, user, pass, url.Values{"token": {ctok.AccessToken}}); code != http.StatusOK {
		t.Errorf("revoke: status %d", code)
	}

	cc.ClientSecret = "wrong"
	if _, err := cc.Token(context.Background()); err == nil {
		t.Error("wrong secret accepted")
	} else if re := retrieveError(t, err); re.ErrorCode != "invalid_client" || re.Response.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong secret: %d %v", re.Response.StatusCode, re)
	}
}

// curl -u sends the id and secret as they are. idefix takes them so when
// they are not the form-encoding of another client's.
func TestCurlBasicRaw(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	in := start(t, basicAuthConfig)
	curl := func(secret string) (map[string]any, string) {
		t.Helper()
		out, err := exec.Command("curl", "-sS", "-u", "curl-app:"+secret, "-d", "grant_type=client_credentials",
			"-w", "\n%{http_code}", in.URL+"/token").Output()
		if err != nil {
			t.Fatalf("curl: %v", err)
		}
		// -w appends the status on a line of its own.
		i := strings.LastIndexByte(string(out), '\n')
		body, status := string(out[:max(i, 0)]), string(out[i+1:])
		var m map[string]any
		json.Unmarshal([]byte(body), &m)
		return m, status
	}
	if body, status := curl(rawSecret); status != "200" || body["access_token"] == nil {
		t.Errorf("raw secret: %s %v", status, body)
	}
	if body, status := curl(url.QueryEscape(rawSecret)); status != "200" || body["access_token"] == nil {
		t.Errorf("encoded secret: %s %v", status, body)
	}
	if body, status := curl("100%zz"); status != "401" || body["error"] != "invalid_client" {
		t.Errorf("wrong secret with invalid escape: %s %v", status, body)
	}
}

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/codicus-labs/idefix/internal/config"
	"github.com/codicus-labs/idefix/internal/jwt"
)

func TestBasicForms(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{"plain", []string{"plain"}},
		{"", []string{""}},
		{"a+b", []string{"a b", "a+b"}},
		{"a%20b", []string{"a b", "a%20b"}},
		{"id%3Acolon", []string{"id:colon", "id%3Acolon"}},
		{"p%3Aa%25s%2Bs+w%26%C3%B6", []string{"p:a%s+s w&ö", "p%3Aa%25s%2Bs+w%26%C3%B6"}},
		{"grüße", []string{"grüße"}},
		{"gr%C3%BC%C3%9Fe", []string{"grüße", "gr%C3%BC%C3%9Fe"}},
		{"a:b", []string{"a:b"}},
		{"100%", []string{"100%"}},
		{"%zz", []string{"%zz"}},
		{"%4", []string{"%4"}},
		{"p:a%s+s w&ö", []string{"p:a%s+s w&ö"}},
	} {
		if got := basicForms(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("basicForms(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

const basicAuthConfig = `
issuer: http://idp.test/oidc
clients:
  - id: app
    secret: s3cret
    redirect_uris: ["*"]
  - id: special
    secret: "p:a%s+s w&ö"
    redirect_uris: ["*"]
  - id: sum
    secret: "1+1=2"
    redirect_uris: ["*"]
  - id: words
    secret: "two words"
    redirect_uris: ["*"]
  - id: "id:colon"
    secret: colon-id
    redirect_uris: ["*"]
  - id: "müller"
    secret: "grüße"
    redirect_uris: ["*"]
  - id: "a b"
    secret: space-id
    redirect_uris: ["*"]
  - id: "a+b"
    secret: plus-id
    redirect_uris: ["*"]
  - id: "100%"
    secret: percent-id
    redirect_uris: ["*"]
  - id: "x+y"
    secret: plus-only
    redirect_uris: ["*"]
  - id: pub
    redirect_uris: ["*"]
users:
  - id: alice
`

func newBasicAuthServer(t *testing.T) *httptest.Server {
	t.Helper()
	cfg, err := config.Parse([]byte(basicAuthConfig))
	if err != nil {
		t.Fatal(err)
	}
	sg, err := jwt.New("")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(New(cfg, sg).Handler())
	t.Cleanup(ts.Close)
	return ts
}

// postBasic posts form to path with the user and password put into the
// Basic header as they are, as curl -u does.
func postBasic(t *testing.T, ts *httptest.Server, path, user, pass string, form url.Values) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", ts.URL+"/oidc"+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(user, pass)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// wantInvalidClient checks for RFC 6749 5.2's answer to failed client
// authentication by the Authorization header.
func wantInvalidClient(t *testing.T, name string, res *http.Response) {
	t.Helper()
	defer res.Body.Close()
	var body map[string]any
	json.NewDecoder(res.Body).Decode(&body)
	if res.StatusCode != http.StatusUnauthorized || body["error"] != "invalid_client" ||
		res.Header.Get("WWW-Authenticate") == "" {
		t.Errorf("%s: want 401 invalid_client with WWW-Authenticate, got %d %v %q",
			name, res.StatusCode, body, res.Header.Get("WWW-Authenticate"))
	}
}

func TestBasicClientAuthentication(t *testing.T) {
	ts := newBasicAuthServer(t)
	enc := url.QueryEscape
	for _, tc := range []struct {
		name, user, pass string
		// want is the client authenticated, empty for none.
		want string
	}{
		{"plain", "app", "s3cret", "app"},
		{"wrong secret", "app", "wrong", ""},
		{"encoded special secret", "special", enc("p:a%s+s w&ö"), "special"},
		{"raw special secret", "special", "p:a%s+s w&ö", "special"},
		{"encoded plus secret", "sum", enc("1+1=2"), "sum"},
		{"raw plus secret", "sum", "1+1=2", "sum"},
		{"plus is a space", "words", "two+words", "words"},
		{"percent space", "words", "two%20words", "words"},
		{"raw space", "words", "two words", "words"},
		{"encoded colon in id", enc("id:colon"), "colon-id", "id:colon"},
		{"encoded umlauts", enc("müller"), enc("grüße"), "müller"},
		{"raw umlauts", "müller", "grüße", "müller"},
		{"encoded plus in id", enc("a+b"), "plus-id", "a+b"},
		{"encoded space in id", enc("a b"), "space-id", "a b"},
		{"plus in id means space", "a+b", "space-id", "a b"},
		// The decoded id names a client, so the raw one is not tried:
		// one header never stands for two clients.
		{"raw plus in id is not a+b", "a+b", "plus-id", ""},
		// No client is called "x y", so the raw id is tried.
		{"raw plus in id, no space client", "x+y", "plus-only", "x+y"},
		{"raw percent id", "100%", "percent-id", "100%"},
		{"encoded percent id", enc("100%"), "percent-id", "100%"},
		{"invalid escape in secret", "app", "%zz", ""},
		{"invalid escape in id", "%zz", "s3cret", ""},
		{"truncated escape", "app", "s3cret%4", ""},
		{"empty id and secret", "", "", ""},
		{"empty secret", "app", "", ""},
		{"empty id", "", "s3cret", ""},
	} {
		res := postBasic(t, ts, "/token", tc.user, tc.pass, url.Values{"grant_type": {"client_credentials"}})
		if tc.want == "" {
			wantInvalidClient(t, tc.name, res)
			continue
		}
		var body map[string]any
		json.NewDecoder(res.Body).Decode(&body)
		res.Body.Close()
		access, _ := body["access_token"].(string)
		if res.StatusCode != http.StatusOK || subjectOf(t, access) != tc.want {
			t.Errorf("%s: want client %q, got %d %v", tc.name, tc.want, res.StatusCode, body)
		}
	}
}

// Introspection and revocation authenticate clients as the token endpoint
// does.
func TestBasicClientAuthenticationOtherEndpoints(t *testing.T) {
	ts := newBasicAuthServer(t)
	for _, path := range []string{"/introspect", "/revoke"} {
		for _, pass := range []string{url.QueryEscape("p:a%s+s w&ö"), "p:a%s+s w&ö"} {
			res := postBasic(t, ts, path, "special", pass, url.Values{"token": {"unknown"}})
			res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Errorf("%s with %q: status %d", path, pass, res.StatusCode)
			}
		}
		wantInvalidClient(t, path+" invalid escape", postBasic(t, ts, path, "special", "%zz", url.Values{"token": {"unknown"}}))
		wantInvalidClient(t, path+" invalid escape in id", postBasic(t, ts, path, "%zz", "x", url.Values{"token": {"unknown"}}))
	}
	// A public client sends no secret to check, but its id must be valid.
	res := postBasic(t, ts, "/revoke", "pub", "", url.Values{"token": {"unknown"}})
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("public client: status %d", res.StatusCode)
	}
	wantInvalidClient(t, "public client, invalid id", postBasic(t, ts, "/revoke", "pub%zz", "", url.Values{"token": {"unknown"}}))
}

// subjectOf returns the sub claim of a JWT without checking it.
func subjectOf(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct{ Sub string }
	json.Unmarshal(payload, &claims)
	return claims.Sub
}

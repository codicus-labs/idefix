package server

import (
	"crypto/subtle"
	"net/http"
	"net/url"

	"github.com/codicus-labs/idefix/internal/config"
)

// authenticateClient returns the client that the request authenticates as,
// by the Authorization header (client_secret_basic) or else by client_id and
// client_secret in the form body; nil if it authenticates as none.
//
// RFC 6749 2.3.1 form-encodes the id and secret before they go into the
// Basic header. idefix decodes them, and also takes them as sent, for a
// raw curl -u. The id picks the client: its decoded form if a client has
// that id, else its form as sent, so one header never stands for two
// clients. The secret then matches in either form.
func (s *Server) authenticateClient(r *http.Request) *config.Client {
	id, secret, basic := r.BasicAuth()
	if !basic {
		c := s.clients[r.PostForm.Get("client_id")]
		if c == nil || !secretMatches(c, r.PostForm.Get("client_secret")) {
			return nil
		}
		return c
	}
	var c *config.Client
	for _, form := range basicForms(id) {
		if c = s.clients[form]; c != nil {
			break
		}
	}
	if c == nil {
		return nil
	}
	for _, form := range basicForms(secret) {
		if secretMatches(c, form) {
			return c
		}
	}
	return nil
}

// basicForms returns what a Basic header's id or secret may stand for, in
// the order to try: its form-decoded value, then the value as sent, if that
// differs. A value whose percent-encoding is invalid stands only for itself.
func basicForms(s string) []string {
	decoded, err := url.QueryUnescape(s)
	if err != nil || decoded == s {
		return []string{s}
	}
	return []string{decoded, s}
}

// secretMatches reports whether secret is c's; a public client has none to
// check.
func secretMatches(c *config.Client, secret string) bool {
	return c.Secret == "" || subtle.ConstantTimeCompare([]byte(c.Secret), []byte(secret)) == 1
}

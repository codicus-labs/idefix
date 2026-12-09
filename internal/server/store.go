package server

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

const codeTTL = 5 * time.Minute

// grant is what a user consented to: the state behind a code or refresh token.
type grant struct {
	clientID            string
	userID              string
	scope               string
	audience            []string
	acr                 string
	nonce               string
	redirectURI         string
	codeChallenge       string
	codeChallengeMethod string
	authTime            time.Time
	expires             time.Time
}

// store keeps codes, refresh tokens and revoked access tokens in memory; a
// restart drops them.
type store struct {
	mu      sync.Mutex
	codes   map[string]grant
	refresh map[string]grant
	// revoked maps the jti of a revoked access token to its expiry.
	revoked map[string]time.Time
	// redeemed remembers the tokens a code was exchanged for, so that a
	// second use of the code can revoke them (RFC 6749 4.1.2).
	redeemed map[string]redemption
}

// redemption is what a code was exchanged for.
type redemption struct {
	jti     string
	refresh string
	expires time.Time
}

func newStore() *store {
	return &store{
		codes:    map[string]grant{},
		refresh:  map[string]grant{},
		revoked:  map[string]time.Time{},
		redeemed: map[string]redemption{},
	}
}

func (s *store) putCode(g grant, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, old := range s.codes {
		if now.After(old.expires) {
			delete(s.codes, c)
		}
	}
	code := randomToken()
	g.expires = now.Add(codeTTL)
	s.codes[code] = g
	return code
}

// takeCode redeems a code: it works once.
func (s *store) takeCode(code string, now time.Time) (grant, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.codes[code]
	delete(s.codes, code)
	if !ok || now.After(g.expires) {
		return grant{}, false
	}
	return g, true
}

// markRedeemed records the tokens a code was exchanged for, until the
// access token expires.
func (s *store) markRedeemed(code string, r redemption, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, old := range s.redeemed {
		if now.After(old.expires) {
			delete(s.redeemed, c)
		}
	}
	s.redeemed[code] = r
}

// takeRedemption returns and forgets what a code was exchanged for, if it
// was.
func (s *store) takeRedemption(code string) (redemption, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.redeemed[code]
	delete(s.redeemed, code)
	return r, ok
}

func (s *store) putRefresh(g grant) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok := randomToken()
	s.refresh[tok] = g
	return tok
}

func (s *store) getRefresh(tok string) (grant, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.refresh[tok]
	return g, ok
}

func (s *store) deleteRefresh(tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.refresh, tok)
}

// revoke remembers an access token's jti until the token expires anyway.
func (s *store) revoke(jti string, expires, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for j, exp := range s.revoked {
		if now.After(exp) {
			delete(s.revoked, j)
		}
	}
	s.revoked[jti] = expires
}

func (s *store) isRevoked(jti string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.revoked[jti]
	return ok
}

var b64 = base64.RawURLEncoding

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b64.EncodeToString(b)
}

package server

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const sessionCookie = "idefix_session"

// The session cookie remembers who signed in last in a browser, and when.
// Only prompt=none uses it: every other login shows the user picker again.
// It is unsigned on purpose: anyone may sign in as anyone here anyway.
func (s *Server) setSession(w http.ResponseWriter, userID string, authTime time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    url.QueryEscape(userID) + "." + strconv.FormatInt(authTime.Unix(), 10),
		Path:     s.cookiePath(),
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.cfg.Issuer, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: s.cookiePath(), MaxAge: -1, HttpOnly: true})
}

func (s *Server) cookiePath() string {
	if s.prefix == "" {
		return "/"
	}
	return s.prefix + "/"
}

// sessionUser returns the user the cookie names, if that user still exists.
func (s *Server) sessionUser(r *http.Request) (string, time.Time, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return "", time.Time{}, false
	}
	i := strings.LastIndexByte(c.Value, '.')
	if i < 0 {
		return "", time.Time{}, false
	}
	userID, err := url.QueryUnescape(c.Value[:i])
	if err != nil || s.users[userID] == nil {
		return "", time.Time{}, false
	}
	sec, err := strconv.ParseInt(c.Value[i+1:], 10, 64)
	if err != nil {
		return "", time.Time{}, false
	}
	return userID, time.Unix(sec, 0), true
}

// silentUser picks the user for prompt=none: the subject of an id_token_hint
// idefix signed (expired or not), else the session's user. It fails when
// neither is there, or when the login is older than max_age.
func (s *Server) silentUser(r *http.Request, q url.Values, now time.Time) (string, time.Time, bool) {
	userID, authTime, ok := s.sessionUser(r)
	if hint := q.Get("id_token_hint"); hint != "" {
		claims, err := s.signer.VerifySignature(hint)
		if err != nil || claims["iss"] != s.cfg.Issuer {
			return "", time.Time{}, false
		}
		sub, _ := claims["sub"].(string)
		if s.users[sub] == nil {
			return "", time.Time{}, false
		}
		if !ok || userID != sub {
			// No session for this user: trust the hint, as a mock may.
			userID, authTime = sub, now
			if at, isNum := claims["auth_time"].(float64); isNum {
				authTime = time.Unix(int64(at), 0)
			}
		}
		ok = true
	}
	if !ok {
		return "", time.Time{}, false
	}
	if maxAge, err := strconv.Atoi(q.Get("max_age")); err == nil && now.Sub(authTime) > time.Duration(maxAge)*time.Second {
		return "", time.Time{}, false
	}
	return userID, authTime, true
}

package server

import (
	"net/http"
	"time"
)

// accessClaims returns the claims of a valid access token: signed by idefix,
// for this issuer, unexpired and not revoked.
func (s *Server) accessClaims(token string) (map[string]any, bool) {
	claims, err := s.signer.Verify(token, s.now())
	if err != nil || claims["iss"] != s.cfg.Issuer {
		return nil, false
	}
	// An ID token is signed by the same key but is no access token.
	if _, ok := claims["client_id"]; !ok {
		return nil, false
	}
	jti, _ := claims["jti"].(string)
	if s.store.isRevoked(jti) {
		return nil, false
	}
	return claims, true
}

func unixTime(sec float64) time.Time {
	return time.Unix(int64(sec), 0)
}

// introspect answers RFC 7662 token introspection, for access and refresh
// tokens. Any confidential client may ask, as resource servers do.
func (s *Server) introspect(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}
	client := s.authenticateClient(r)
	if client == nil || client.Secret == "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="idefix"`)
		tokenError(w, http.StatusUnauthorized, "invalid_client", "introspection needs a confidential client")
		return
	}
	token := r.PostForm.Get("token")
	w.Header().Set("Cache-Control", "no-store")

	if claims, ok := s.accessClaims(token); ok {
		claims["active"] = true
		claims["token_type"] = "Bearer"
		if u, ok := claims["preferred_username"]; ok {
			claims["username"] = u
		}
		writeJSON(w, http.StatusOK, claims)
		return
	}
	if g, ok := s.store.getRefresh(token); ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"active":     true,
			"token_type": "refresh_token",
			"iss":        s.cfg.Issuer,
			"sub":        g.userID,
			"client_id":  g.clientID,
			"scope":      g.scope,
			"aud":        audClaim(g.audience),
			"iat":        g.authTime.Unix(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"active": false})
}

// revoke implements RFC 7009. A client may revoke only its own tokens; any
// other or unknown token still gets 200, as the RFC asks.
func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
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
	token := r.PostForm.Get("token")
	if g, ok := s.store.getRefresh(token); ok {
		if g.clientID == client.ID {
			s.store.deleteRefresh(token)
		}
	} else if claims, ok := s.accessClaims(token); ok && claims["client_id"] == client.ID {
		jti, _ := claims["jti"].(string)
		exp, _ := claims["exp"].(float64)
		s.store.revoke(jti, unixTime(exp), s.now())
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

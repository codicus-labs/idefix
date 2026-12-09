package server

import (
	"slices"
	"sort"
	"strings"

	"github.com/codicus-labs/idefix/internal/config"
)

// claimFilter decides which user claims a set of scopes releases.
type claimFilter struct {
	// scopesOf maps a claim to the scopes that release it. A claim missing
	// here belongs to no scope and is always released.
	scopesOf map[string][]string
	scopes   []string
}

// newClaimFilter returns nil when the config does not filter by scope.
func newClaimFilter(cfg *config.Config) *claimFilter {
	if !cfg.ClaimsByScope && len(cfg.ScopeClaims) == 0 {
		return nil
	}
	byScope := map[string][]string{}
	for scope, claims := range config.StandardScopeClaims {
		byScope[scope] = claims
	}
	for scope, claims := range cfg.ScopeClaims {
		byScope[scope] = claims
	}
	f := &claimFilter{scopesOf: map[string][]string{}}
	for scope, claims := range byScope {
		f.scopes = append(f.scopes, scope)
		for _, c := range claims {
			f.scopesOf[c] = append(f.scopesOf[c], scope)
		}
	}
	sort.Strings(f.scopes)
	return f
}

// userClaims returns the user's claims that the space-separated scope
// releases; a nil filter releases all of them.
func (f *claimFilter) userClaims(u *config.User, scope string) map[string]any {
	granted := strings.Fields(scope)
	out := make(map[string]any, len(u.Claims))
	for k, v := range u.Claims {
		if f != nil {
			if scopes, ok := f.scopesOf[k]; ok && !slices.ContainsFunc(scopes, func(s string) bool {
				return slices.Contains(granted, s)
			}) {
				continue
			}
		}
		out[k] = v
	}
	return out
}

// supportedScopes lists the scopes discovery advertises: the standard ones
// and those scope_claims adds. Without a scope filter, groups joins them when
// a user has that claim.
func (s *Server) supportedScopes() []string {
	scopes := []string{"openid", "offline_access"}
	if s.claims != nil {
		return append(scopes, s.claims.scopes...)
	}
	for scope := range config.StandardScopeClaims {
		scopes = append(scopes, scope)
	}
	for _, u := range s.cfg.Users {
		if _, ok := u.Claims["groups"]; ok {
			scopes = append(scopes, "groups")
			break
		}
	}
	sort.Strings(scopes[2:])
	return scopes
}

// merge returns claims with base laid over them, so base wins on conflicts.
func merge(claims, base map[string]any) map[string]any {
	for k, v := range base {
		claims[k] = v
	}
	return claims
}

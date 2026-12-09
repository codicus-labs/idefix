package main

import (
	"slices"
	"sort"
	"strings"
)

// standardScopeClaims are the scopes OIDC Core 5.4 defines and their claims.
var standardScopeClaims = map[string][]string{
	"profile": {"name", "family_name", "given_name", "middle_name", "nickname",
		"preferred_username", "profile", "picture", "website", "gender",
		"birthdate", "zoneinfo", "locale", "updated_at"},
	"email":   {"email", "email_verified"},
	"address": {"address"},
	"phone":   {"phone_number", "phone_number_verified"},
}

// claimFilter decides which user claims a set of scopes releases.
type claimFilter struct {
	// scopesOf maps a claim to the scopes that release it. A claim missing
	// here belongs to no scope and is always released.
	scopesOf map[string][]string
	scopes   []string
}

// newClaimFilter returns nil when the config does not filter by scope.
func newClaimFilter(cfg *Config) *claimFilter {
	if !cfg.ClaimsByScope && len(cfg.ScopeClaims) == 0 {
		return nil
	}
	byScope := map[string][]string{}
	for scope, claims := range standardScopeClaims {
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
func (f *claimFilter) userClaims(u *User, scope string) map[string]any {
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

// supportedScopes lists the scopes discovery advertises.
func (f *claimFilter) supportedScopes() []string {
	if f == nil {
		return []string{"openid", "profile", "email", "groups", "offline_access"}
	}
	return append([]string{"openid", "offline_access"}, f.scopes...)
}

// merge returns claims with base laid over them, so base wins on conflicts.
func merge(claims, base map[string]any) map[string]any {
	for k, v := range base {
		claims[k] = v
	}
	return claims
}

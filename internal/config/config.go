// Package config reads and checks idefix's YAML config file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

//go:generate go run ./schemagen -o ../../schema/idefix.schema.json

// Config is the whole config file of idefix, a mock OpenID Connect provider.
type Config struct {
	// Public base URL of the provider. A path is allowed (http://host/oidc);
	// all endpoints are then served below it.
	Issuer string `yaml:"issuer" jsonschema:"format=uri,pattern=^https?://[^?#]+$,default=http://localhost:8080"`
	// Address the HTTP server listens on.
	Listen string `yaml:"listen" jsonschema:"default=:8080,example=:8080,example=127.0.0.1:8080"`
	// PEM file with an RSA private key (PKCS#1 or PKCS#8). If it does not
	// exist, idefix generates a key and saves it there. Without this option
	// every start generates a new key, which invalidates earlier tokens.
	SigningKeyFile string `yaml:"signing_key_file" jsonschema:"example=/data/key.pem"`
	// Lifetime of access and ID tokens, as a Go duration such as 15m or 1h.
	TokenTTL time.Duration `yaml:"token_ttl" jsonschema:"default=1h,example=15m,example=1h"`
	// Release a user's claims only for the scopes that cover them, as the
	// OIDC standard scopes profile, email, address and phone do. Claims no
	// scope covers are always released.
	ClaimsByScope bool `yaml:"claims_by_scope" jsonschema:"default=false"`
	// Scopes and the claims they release. Adds scopes or replaces standard
	// ones; setting this also turns claims_by_scope on.
	ScopeClaims map[string][]string `yaml:"scope_claims"`
	// The OAuth clients that may use the provider.
	Clients []Client `yaml:"clients" jsonschema:"required,minItems=1"`
	// The users offered on the login page.
	Users []User `yaml:"users" jsonschema:"required,minItems=1"`
}

// Client is an OAuth client that may use the provider.
type Client struct {
	// The client_id.
	ID string `yaml:"id" jsonschema:"required,minLength=1"`
	// The client_secret. Without it the client is public (SPA, CLI) and
	// authenticates with its client_id alone.
	Secret string `yaml:"secret"`
	// Allowed redirect_uri values. "*" allows any URI.
	RedirectURIs []string `yaml:"redirect_uris" jsonschema:"required,minItems=1"`
	// Allowed post_logout_redirect_uri values for /logout. "*" allows any URI.
	PostLogoutRedirectURIs []string `yaml:"post_logout_redirect_uris"`
	// The access token's aud, a string or a list. Requests may narrow it
	// with resource (RFC 8707) or audience. Without it aud is the client ID
	// and requests may ask for any audience.
	Audience stringList `yaml:"audience"`
	// Reject authorization requests without PKCE (S256), as OAuth 2.1 asks
	// of public clients.
	RequirePKCE bool `yaml:"require_pkce" jsonschema:"default=false"`
}

// User is a user offered on the login page.
type User struct {
	// The user's ID. It becomes the sub claim and is the login_hint and
	// password grant username that selects the user.
	ID string `yaml:"id" jsonschema:"required,minLength=1"`
	// Checked by the password grant. Without it any password is accepted.
	Password string `yaml:"password"`
	// Claims for the ID token, access token and userinfo. Any value is
	// allowed; claims the server sets itself are not.
	Claims map[string]any `yaml:"claims"`
}

// stringList reads a YAML string or a list of strings.
type stringList []string

func (l *stringList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = stringList{n.Value}
		return nil
	}
	var list []string
	if err := n.Decode(&list); err != nil {
		return err
	}
	*l = list
	return nil
}

// ReservedClaims are set by the server, so a user may not set them.
var ReservedClaims = []string{
	"iss", "sub", "aud", "exp", "iat", "nbf", "jti",
	"auth_time", "nonce", "azp", "scope", "client_id",
}

// StandardScopeClaims are the scopes OIDC Core 5.4 defines and the claims
// they release when claims_by_scope is on.
var StandardScopeClaims = map[string][]string{
	"profile": {"name", "family_name", "given_name", "middle_name", "nickname",
		"preferred_username", "profile", "picture", "website", "gender",
		"birthdate", "zoneinfo", "locale", "updated_at"},
	"email":   {"email", "email_verified"},
	"address": {"address"},
	"phone":   {"phone_number", "phone_number_verified"},
}

// Load reads and checks the config file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse reads a config from YAML, fills in defaults and checks it.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Listen == "" {
		cfg.Listen = ":8080"
	}
	if cfg.Issuer == "" {
		cfg.Issuer = "http://localhost:8080"
	}
	cfg.Issuer = strings.TrimSuffix(cfg.Issuer, "/")
	if cfg.TokenTTL == 0 {
		cfg.TokenTTL = time.Hour
	}
	return &cfg, cfg.validate()
}

func (c *Config) validate() error {
	u, err := url.Parse(c.Issuer)
	if err != nil || u.Scheme == "" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("issuer %q must be an absolute URL without query or fragment", c.Issuer)
	}
	if len(c.Clients) == 0 {
		return errors.New("config needs at least one client")
	}
	if len(c.Users) == 0 {
		return errors.New("config needs at least one user")
	}
	clients := map[string]bool{}
	for i, cl := range c.Clients {
		if cl.ID == "" {
			return fmt.Errorf("clients[%d]: id is required", i)
		}
		if clients[cl.ID] {
			return fmt.Errorf("clients[%d]: duplicate id %q", i, cl.ID)
		}
		clients[cl.ID] = true
		if len(cl.RedirectURIs) == 0 {
			return fmt.Errorf("client %q: redirect_uris is required", cl.ID)
		}
	}
	users := map[string]bool{}
	for i, u := range c.Users {
		if u.ID == "" {
			return fmt.Errorf("users[%d]: id is required", i)
		}
		if users[u.ID] {
			return fmt.Errorf("users[%d]: duplicate id %q", i, u.ID)
		}
		users[u.ID] = true
		for _, r := range ReservedClaims {
			if _, ok := u.Claims[r]; ok {
				return fmt.Errorf("user %q: claim %q is set by the server", u.ID, r)
			}
		}
	}
	return nil
}

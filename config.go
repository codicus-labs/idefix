package main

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

type Config struct {
	Issuer         string        `yaml:"issuer"`
	Listen         string        `yaml:"listen"`
	SigningKeyFile string        `yaml:"signing_key_file"`
	TokenTTL       time.Duration `yaml:"token_ttl"`
	// ClaimsByScope releases a user's claims only for the scopes they belong
	// to, as in the OIDC standard scopes. ScopeClaims adds scopes or replaces
	// standard ones and also turns the filter on.
	ClaimsByScope bool                `yaml:"claims_by_scope"`
	ScopeClaims   map[string][]string `yaml:"scope_claims"`
	Clients       []Client            `yaml:"clients"`
	Users         []User              `yaml:"users"`
}

type Client struct {
	ID     string `yaml:"id"`
	Secret string `yaml:"secret"`
	// "*" allows any URI.
	RedirectURIs           []string `yaml:"redirect_uris"`
	PostLogoutRedirectURIs []string `yaml:"post_logout_redirect_uris"`
	// Audience is the access token's default aud, and the only values a
	// request may ask for. Empty: aud is the client ID and any is allowed.
	Audience    stringList `yaml:"audience"`
	RequirePKCE bool       `yaml:"require_pkce"`
}

type User struct {
	ID string `yaml:"id"`
	// Password is checked by the password grant; empty accepts any.
	Password string         `yaml:"password"`
	Claims   map[string]any `yaml:"claims"`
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

// The server sets these itself, so a user may not override them.
var reservedClaims = []string{
	"iss", "sub", "aud", "exp", "iat", "nbf", "jti",
	"auth_time", "nonce", "azp", "scope", "client_id",
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseConfig(data)
}

func parseConfig(data []byte) (*Config, error) {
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
		for _, r := range reservedClaims {
			if _, ok := u.Claims[r]; ok {
				return fmt.Errorf("user %q: claim %q is set by the server", u.ID, r)
			}
		}
	}
	return nil
}

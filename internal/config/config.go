// Package config reads and checks idefix's YAML config file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"reflect"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

//go:generate go run ./schemagen -o ../../schema/idefix.schema.json

// Config is the whole config file of idefix, a mock OpenID Connect provider.
type Config struct {
	// Public base URL of the provider. A path is allowed (http://host/oidc),
	// without empty, . or .. segments; all endpoints are then served below
	// it.
	Issuer string `yaml:"issuer" jsonschema:"format=uri,pattern=^https?://[^?#]+$,default=http://localhost:8080"`
	// Address the HTTP server listens on.
	Listen string `yaml:"listen" jsonschema:"default=:8080,example=:8080,example=127.0.0.1:8080"`
	// Base URL under which servers reach the provider, if not the issuer's:
	// scheme://host[:port], without a path, or "dynamic" for the origin
	// each discovery request came in through. Discovery then lists the
	// endpoints only servers call (token, userinfo, jwks_uri, introspection,
	// revocation) at this base plus the issuer's path; the browser endpoints
	// and the issuer stay. Suits confidential server clients only, not SPAs.
	BackchannelURL string `yaml:"backchannel_url" jsonschema:"pattern=^(https?://[^/?#@]+/?|dynamic)$,example=http://127.0.0.1:4398,example=http://idefix:8080,example=dynamic"`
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

// Load reads the config the idefix command runs with and checks it.
//
// The first of these is the config: the file at path (the -config flag)
// if path is not empty, the content of IDEFIX_CONFIG_YAML, the file named
// by IDEFIX_CONFIG, the file idefix.yaml. ${NAME} and ${NAME:-default} in
// it are replaced by environment variables before it is parsed. Then
// IDEFIX_ISSUER, IDEFIX_LISTEN and IDEFIX_BACKCHANNEL_URL override the
// options of the same name. Empty variables count as not set.
func Load(path string, env Env) (*Config, error) {
	data, source, err := read(path, env)
	if err != nil {
		return nil, err
	}
	cfg, err := decode(data, env)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	for _, o := range []struct {
		name  string
		field *string
		check func(string) (string, error)
	}{
		{EnvIssuer, &cfg.Issuer, checkIssuer},
		{EnvListen, &cfg.Listen, nil},
		{EnvBackchannelURL, &cfg.BackchannelURL, checkBackchannelURL},
	} {
		v, _ := env(o.name)
		if v == "" {
			continue
		}
		if o.check != nil {
			if _, err := o.check(v); err != nil {
				return nil, fmt.Errorf("%s: %w", o.name, err)
			}
		}
		*o.field = v
	}
	if err := cfg.finish(); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return cfg, nil
}

// read returns the config's text and a description of where it came from.
func read(path string, env Env) ([]byte, string, error) {
	if path == "" {
		if v, _ := env(EnvConfigYAML); v != "" {
			return []byte(v), EnvConfigYAML, nil
		}
		path, _ = env(EnvConfig)
	}
	if path == "" {
		path = "idefix.yaml"
	}
	data, err := os.ReadFile(path)
	return data, path, err
}

// Parse reads a config from YAML, fills in defaults and checks it. Unlike
// Load it does not look at the environment.
func Parse(data []byte) (*Config, error) {
	cfg, err := decode(data, nil)
	if err != nil {
		return nil, err
	}
	return cfg, cfg.finish()
}

// decode reads a config and, if env is not nil, expands variables in its
// values. The config is one YAML document: a second one would be ignored
// unchecked, so it is an error.
func decode(data []byte, env Env) (*Config, error) {
	var cfg Config
	var doc, next yaml.Node
	d := yaml.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	switch err := d.Decode(&next); {
	case errors.Is(err, io.EOF):
	case err != nil:
		return nil, fmt.Errorf("parse config: %w", err)
	default:
		return nil, fmt.Errorf("parse config: line %d: a config must be a single YAML document; remove the --- and what follows, or move it into the first document", next.Line)
	}
	if err := prepare(&doc, reflect.TypeFor[Config](), "", env); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := doc.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return &cfg, nil
}

// finish fills in defaults and checks the config.
func (c *Config) finish() error {
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if c.Issuer == "" {
		c.Issuer = "http://localhost:8080"
	}
	if c.TokenTTL == 0 {
		c.TokenTTL = time.Hour
	}
	return c.validate()
}

// Dynamic is the backchannel_url that takes the origin from each discovery
// request.
const Dynamic = "dynamic"

// The errors of the URL checks never show the value: a URL pasted by
// mistake may carry a password or a token.

// checkIssuer checks an issuer and returns it without a trailing slash.
func checkIssuer(issuer string) (string, error) {
	u, err := checkHTTPURL(issuer)
	switch {
	case err != nil:
	case u.String() != issuer:
		err = errors.New("must be written with special characters in its path percent-encoded")
	case !cleanPath(u.EscapedPath()):
		err = errors.New("must have a clean path, without empty, . or .. segments")
	}
	if err != nil {
		return "", fmt.Errorf("issuer %w", err)
	}
	return strings.TrimSuffix(issuer, "/"), nil
}

// cleanPath reports whether an escaped path, without its trailing slash,
// has no empty, . or .. segments, which routing would clean away. An
// escaped / stays inside its segment.
func cleanPath(p string) bool {
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		return true
	}
	for _, seg := range strings.Split(p, "/")[1:] {
		dec, err := url.PathUnescape(seg)
		if seg == "" || err != nil || dec == "." || dec == ".." {
			return false
		}
	}
	return true
}

// checkBackchannelURL checks a backchannel_url and returns it without a
// trailing slash.
func checkBackchannelURL(base string) (string, error) {
	if base == Dynamic {
		return base, nil
	}
	u, err := checkHTTPURL(base)
	if err == nil && u.EscapedPath() != "" && u.EscapedPath() != "/" {
		err = errors.New("must not have a path; the endpoints below it keep the issuer's path")
	}
	if err != nil {
		return "", fmt.Errorf("backchannel_url %w; use scheme://host[:port] or %q", err, Dynamic)
	}
	return strings.TrimSuffix(base, "/"), nil
}

// checkHTTPURL parses an absolute http or https URL whose authority passes
// SplitAuthority, without credentials, query or fragment.
func checkHTTPURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return nil, errors.New("is no URL")
	case u.User != nil:
		return nil, errors.New("must not contain credentials")
	case u.Scheme != "http" && u.Scheme != "https" || u.Opaque != "":
		return nil, errors.New("must start with http:// or https://")
	case strings.ContainsAny(s, "?#"):
		return nil, errors.New("must not have a query or fragment")
	}
	if _, _, ok := SplitAuthority(u.Host); !ok {
		return nil, errors.New("must have a host name or a bracketed IPv6 address, then at most a port from 1 to 65535")
	}
	return u, nil
}

func (c *Config) validate() error {
	var err error
	if c.Issuer, err = checkIssuer(c.Issuer); err != nil {
		return err
	}
	if c.BackchannelURL != "" {
		if c.BackchannelURL, err = checkBackchannelURL(c.BackchannelURL); err != nil {
			return err
		}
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

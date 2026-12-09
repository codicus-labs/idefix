package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// env returns an Env backed by a map.
func env(vars map[string]string) Env {
	return func(key string) (string, bool) {
		v, ok := vars[key]
		return v, ok
	}
}

func TestExpand(t *testing.T) {
	vars := env(map[string]string{"HOST": "idp.test", "EMPTY": "", "PORT": "9000", "DOLLARS": "a$$b${HOST}"})
	for _, tc := range []struct{ in, want string }{
		{"http://${HOST}", "http://idp.test"},
		{":${PORT:-8080}", ":9000"},
		{":${MISSING:-8080}", ":8080"},
		{"${EMPTY:-fallback}", "fallback"},
		{"[${EMPTY}]", "[]"},
		{"${MISSING:-}", ""},
		{"${MISSING:-a b:c/d}", "a b:c/d"},
		{"pa$$word", "pa$word"},
		{"$${HOST}", "${HOST}"},
		{"$HOST $ 5$", "$HOST $ 5$"},
		{"${HOST}${PORT}", "idp.test9000"},
		// A default follows the same $$ rule as the rest of the value.
		{"${MISSING:-pa$$word}", "pa$word"},
		// A variable's value is used as it is, never expanded again.
		{"${DOLLARS}", "a$$b${HOST}"},
	} {
		got, err := expand(tc.in, vars)
		if err != nil {
			t.Errorf("%q: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestExpandErrors(t *testing.T) {
	vars := env(map[string]string{})
	for _, tc := range []struct{ in, want string }{
		{"${NOPE}", "environment variable NOPE is not set"},
		{"${UNCLOSED", "unterminated ${"},
		{"${1BAD}", `invalid variable reference "${1BAD}"`},
		{"${A:?msg}", `invalid variable reference "${A:?msg}"`},
		{"${}", `invalid variable reference "${}"`},
	} {
		_, err := expand(tc.in, vars)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: want error containing %q, got %v", tc.in, tc.want, err)
		}
	}
}

const minimal = `
clients: [{id: a, redirect_uris: ["*"]}]
users: [{id: u}]
`

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadSourcePrecedence(t *testing.T) {
	flagFile := writeFile(t, "issuer: http://flag.test\n"+minimal)
	envFile := writeFile(t, "issuer: http://envfile.test\n"+minimal)
	yamlVar := "issuer: http://envyaml.test\n" + minimal
	for _, tc := range []struct {
		name, flag string
		vars       map[string]string
		want       string
	}{
		{"flag beats all", flagFile, map[string]string{"IDEFIX_CONFIG_YAML": yamlVar, "IDEFIX_CONFIG": envFile}, "http://flag.test"},
		{"yaml beats path", "", map[string]string{"IDEFIX_CONFIG_YAML": yamlVar, "IDEFIX_CONFIG": envFile}, "http://envyaml.test"},
		{"path", "", map[string]string{"IDEFIX_CONFIG": envFile}, "http://envfile.test"},
		{"empty yaml is unset", "", map[string]string{"IDEFIX_CONFIG_YAML": "", "IDEFIX_CONFIG": envFile}, "http://envfile.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(tc.flag, env(tc.vars))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Issuer != tc.want {
				t.Errorf("issuer %q, want %q", cfg.Issuer, tc.want)
			}
		})
	}
}

func TestLoadDefaultPath(t *testing.T) {
	t.Chdir(t.TempDir())
	if _, err := Load("", env(nil)); err == nil || !strings.Contains(err.Error(), "idefix.yaml") {
		t.Fatalf("want error naming idefix.yaml, got %v", err)
	}
	os.WriteFile("idefix.yaml", []byte(minimal), 0o644)
	if _, err := Load("", env(nil)); err != nil {
		t.Fatal(err)
	}
}

func TestLoadExpandsVariables(t *testing.T) {
	path := writeFile(t, "issuer: ${PUBLIC:-http://localhost:8080}/oidc\ntoken_ttl: ${TTL:-1h}\n"+minimal)
	cfg, err := Load(path, env(map[string]string{"PUBLIC": "https://idp.example", "TTL": "5m"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Issuer != "https://idp.example/oidc" || cfg.TokenTTL.String() != "5m0s" {
		t.Errorf("issuer %q ttl %v", cfg.Issuer, cfg.TokenTTL)
	}

	_, err = Load(path, env(map[string]string{"IDEFIX_CONFIG_YAML": "issuer: ${NOPE}\n" + minimal}))
	if err != nil {
		t.Errorf("flag path must win over IDEFIX_CONFIG_YAML: %v", err)
	}
	_, err = Load("", env(map[string]string{"IDEFIX_CONFIG_YAML": "listen: :1\nissuer: ${NOPE}\n" + minimal}))
	for _, want := range []string{"IDEFIX_CONFIG_YAML", "line 2", "NOPE"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want error containing %q, got %v", want, err)
		}
	}
}

// Values that are YAML syntax, or would change the document if pasted into
// its text, must arrive as exactly these strings.
var trickyValues = []string{
	"null", "~", "true", "false", "yes", "0", "1e3", "",
	`"quoted"`, `it's`, `back\slash`, "a: b", "- item", "[x]", "{x: y}",
	"#hash", "&anchor", "*alias", "!tag", "| block", " lead", "trail ",
	"two\nlines", "line\n- injected: true", "tab\there", "${NOT_AGAIN}", "a$$b",
}

func TestLoadSubstitutesOnlyValues(t *testing.T) {
	for _, v := range trickyValues {
		for _, quote := range []string{"", `"`, `'`} {
			config := `
# A comment may mention ${UNSET_IN_A_COMMENT} freely.
clients:
  - id: app
    secret: ` + quote + `${SECRET}` + quote + `
    redirect_uris: ["*"]
users:
  - id: alice
    password: ` + quote + `${PASSWORD:-unused}` + quote + `
`
			cfg, err := Load(writeFile(t, config), env(map[string]string{"SECRET": v, "PASSWORD": v}))
			if v == "" {
				// An empty password falls back to the default; an empty
				// secret stays empty.
				if err != nil || cfg.Clients[0].Secret != "" || cfg.Users[0].Password != "unused" {
					t.Errorf("empty value, quote %q: %+v %v", quote, cfg, err)
				}
				continue
			}
			if err != nil {
				t.Errorf("%q, quote %q: %v", v, quote, err)
				continue
			}
			if got := cfg.Clients[0].Secret; got != v {
				t.Errorf("secret %q, quote %q: got %q", v, quote, got)
			}
			if got := cfg.Users[0].Password; got != v {
				t.Errorf("password %q, quote %q: got %q", v, quote, got)
			}
		}
	}
}

func TestLoadSubstitutesTypedFields(t *testing.T) {
	config := `
token_ttl: ${TTL}
claims_by_scope: ${BY_SCOPE}
clients:
  - id: app
    redirect_uris: ["${REDIRECT}"]
    audience: ${AUDIENCE}
    require_pkce: ${PKCE:-false}
users:
  - id: alice
    claims:
      email_verified: ${VERIFIED}
      name: ${NAME}
`
	cfg, err := Load(writeFile(t, config), env(map[string]string{
		"TTL": "90s", "BY_SCOPE": "true", "REDIRECT": "http://app.test/cb", "AUDIENCE": "api://x",
		"PKCE": "true", "VERIFIED": "true", "NAME": "null",
	}))
	if err != nil {
		t.Fatal(err)
	}
	cl, u := cfg.Clients[0], cfg.Users[0]
	if cfg.TokenTTL != 90*time.Second || !cfg.ClaimsByScope || !cl.RequirePKCE ||
		cl.RedirectURIs[0] != "http://app.test/cb" || len(cl.Audience) != 1 || cl.Audience[0] != "api://x" {
		t.Errorf("typed fields: %+v", cfg)
	}
	// A claim can hold any type, so a substituted claim is a string.
	if u.Claims["email_verified"] != "true" || u.Claims["name"] != "null" {
		t.Errorf("claims %#v", u.Claims)
	}

	// An explicitly empty string stays legal.
	cfg, err = Load(writeFile(t, "clients: [{id: a, secret: '${S}', redirect_uris: ['*']}]\nusers: [{id: u}]\n"),
		env(map[string]string{"S": ""}))
	if err != nil || cfg.Clients[0].Secret != "" {
		t.Errorf("empty secret: %+v %v", cfg, err)
	}
}

func TestLoadRejectsInvalidTypedValues(t *testing.T) {
	const sentinel = "sekrit-value"
	for _, tc := range []struct{ option, config string }{
		{"token_ttl", "token_ttl: ${V}\n" + minimal},
		{"claims_by_scope", "claims_by_scope: ${V}\n" + minimal},
		{"require_pkce", "clients: [{id: a, redirect_uris: ['*'],\n  require_pkce: \"${V}\"}]\nusers: [{id: u}]\n"},
	} {
		for _, v := range []string{"", "null", "~", "Null", sentinel} {
			_, err := Load(writeFile(t, tc.config), env(map[string]string{"V": v}))
			line := "line 1"
			if tc.option == "require_pkce" {
				line = "line 2"
			}
			if err == nil || !strings.Contains(err.Error(), tc.option) || !strings.Contains(err.Error(), line) {
				t.Errorf("%s = %q: want an error naming %s and %s, got %v", tc.option, v, tc.option, line, err)
			} else if strings.Contains(err.Error(), sentinel) {
				t.Errorf("%s: error shows the value: %v", tc.option, err)
			}
		}
	}
}

// Anchors, aliases, merge keys and keys that are not plain strings let a
// value or key mean something other than what it looks like where it is
// used, so every config source rejects them.
func TestRejectsAnchorsAliasesMerges(t *testing.T) {
	const (
		anchors = "anchors (&) and aliases (*) are not supported"
		merges  = "merge keys (<<) are not supported"
		keys    = "a key must be a plain string, without a tag"
	)
	for _, tc := range []struct{ name, config, want string }{
		// A bool option's value aliased as a credential could turn a
		// confidential client public.
		{"alias of a bool anchor as secret", `
claims_by_scope: &v ${V}
clients: [{id: app, secret: *v, redirect_uris: ["*"]}]
users: [{id: u, password: *v}]
`, "line 2: " + anchors},
		{"anchor without variables", `
clients:
  - id: app
    secret: &s fixed
    redirect_uris: ["*"]
users: [{id: u}]
`, "line 4: " + anchors},
		{"anchor on a mapping", `
clients:
  - &app {id: app, redirect_uris: ["*"]}
users: [{id: u}]
`, "line 3: " + anchors},
		{"anchor on a key", `
clients: [{id: app, redirect_uris: ["*"]}]
users: [{id: u, claims: {&k nick: x}}]
`, "line 3: " + anchors},
		{"inline merge", `
clients:
  - <<: {secret: "${V}", redirect_uris: ["*"]}
    id: a
users: [{id: u}]
`, "line 3: " + merges},
		{"list merge", `
clients:
  - <<: [{secret: x}, {redirect_uris: ["*"]}]
    id: a
users: [{id: u}]
`, "line 3: " + merges},
		{"tagged merge key", `
clients: [{!!merge <<: {redirect_uris: ["*"]}, id: a}]
users: [{id: u}]
`, "line 2: " + merges},
		{"merge in claims", `
clients: [{id: a, redirect_uris: ["*"]}]
users: [{id: u, claims: {<<: {nick: x}}}]
`, "line 3: " + merges},
		// The key decodes to "audience" only after base64, so a name check
		// on its text would miss it and the audience would be dropped.
		{"binary key", `
clients:
  - id: a
    redirect_uris: ["*"]
    !!binary YXVkaWVuY2U=: api://x
users: [{id: u}]
`, "line 5: " + keys},
		{"tagged string key", `
clients: [{id: a, redirect_uris: ["*"], !!str require_pkce: true}]
users: [{id: u}]
`, "line 2: " + keys},
		{"tagged claim name", `
clients: [{id: a, redirect_uris: ["*"]}]
users: [{id: u, claims: {!!str nick: x}}]
`, "line 3: " + keys},
		{"null key", `
clients: [{id: a, redirect_uris: ["*"]}]
users: [{id: u, claims: {~: x}}]
`, "line 3: " + keys},
		{"list as key", `
clients: [{id: a, redirect_uris: ["*"]}]
users: [{id: u, claims: {? [a] : x}}]
`, "line 3: " + keys},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vars := map[string]string{"V": "true"}
			_, fileErr := Load(writeFile(t, tc.config), env(vars))
			vars[EnvConfigYAML] = tc.config
			_, envErr := Load("", env(vars))
			_, parseErr := Parse([]byte(tc.config))
			for how, err := range map[string]error{"file": fileErr, EnvConfigYAML: envErr, "Parse": parseErr} {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s: want an error containing %q, got %v", how, tc.want, err)
				}
			}
		})
	}
}

// A quoted "<<" is a string, never a merge, so it is an ordinary key.
// loadAllWays loads config from a file, from IDEFIX_CONFIG_YAML and with
// Parse, and returns the three errors by loader.
func loadAllWays(t *testing.T, config string) map[string]error {
	t.Helper()
	_, fileErr := Load(writeFile(t, config), env(nil))
	_, envErr := Load("", env(map[string]string{EnvConfigYAML: config}))
	_, parseErr := Parse([]byte(config))
	return map[string]error{"file": fileErr, EnvConfigYAML: envErr, "Parse": parseErr}
}

func TestSingleDocument(t *testing.T) {
	const (
		valid  = "clients: [{id: app, redirect_uris: [\"*\"]}]\nusers: [{id: u}]\n"
		second = "line 3: a config must be a single YAML document; remove the --- and what follows, or move it into the first document"
	)
	for _, tc := range []struct{ name, config, want string }{
		{"leading separator", "---\n" + valid, ""},
		{"document end marker", valid + "...\n", ""},
		{"second document", valid + "---\nlisten: \":9000\"\n", second},
		{"anchor in second document", valid + "---\nclients: [&a {id: x}]\n", second},
		{"merge in second document", valid + "---\nusers: [{<<: {id: x}}]\n", second},
		{"empty second document", valid + "---\n", second},
		{"broken second document", valid + "---\nusers: [\n", "parse config: yaml: line 4:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for how, err := range loadAllWays(t, tc.config) {
				switch {
				case tc.want == "" && err != nil:
					t.Errorf("%s: %v", how, err)
				case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
					t.Errorf("%s: want an error containing %q, got %v", how, tc.want, err)
				}
			}
		})
	}
}

// As keys are strings, 42 and "42" are the same key and must not silently
// replace each other.
func TestKeysOfTheSameTextAreDuplicates(t *testing.T) {
	config := `
clients: [{id: a, redirect_uris: ["*"]}]
users: [{id: u, claims: {labels: {42: a, "42": b}}}]
`
	for how, err := range loadAllWays(t, config) {
		if err == nil || !strings.Contains(err.Error(), `mapping key "42" already defined at line 3`) {
			t.Errorf("%s: want a duplicate key error, got %v", how, err)
		}
	}
}

func TestQuotedMergeKeyIsAString(t *testing.T) {
	cfg, err := Parse([]byte(`
clients: [{id: a, redirect_uris: ["*"]}]
users: [{id: u, claims: {"<<": x, '<<x': y}}]
scope_claims: {42: [a]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c := cfg.Users[0].Claims; c["<<"] != "x" || c["<<x"] != "y" || len(cfg.ScopeClaims["42"]) != 1 {
		t.Errorf("claims %#v, scope_claims %#v", c, cfg.ScopeClaims)
	}
	if _, err := Parse([]byte("clients: [{id: a, redirect_uris: ['*'], '<<': {}}]\nusers: [{id: u}]\n")); err == nil ||
		!strings.Contains(err.Error(), "field << not found") {
		t.Errorf("quoted << as an option: want an unknown field error, got %v", err)
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	for _, config := range []string{
		"nope: 1\n" + minimal,
		"clients: [{id: a, redirect_uris: [x], nope: 1}]\nusers: [{id: u}]\n",
		"clients: [{id: a, redirect_uris: [x]}]\nusers: [{id: u, nope: 1}]\n",
	} {
		_, err := Load(writeFile(t, config), env(nil))
		if err == nil || !strings.Contains(err.Error(), "field nope not found") {
			t.Errorf("%q: want unknown field error, got %v", config, err)
		}
		if _, err := Parse([]byte(config)); err == nil {
			t.Errorf("Parse %q: want unknown field error", config)
		}
	}
}

func TestLoadOverrides(t *testing.T) {
	path := writeFile(t, "issuer: http://file.test/oidc\nlisten: :8080\nbackchannel_url: http://file-internal:8080\n"+minimal)
	cfg, err := Load(path, env(map[string]string{
		"IDEFIX_ISSUER":          "https://tunnel.example/",
		"IDEFIX_LISTEN":          "127.0.0.1:4398",
		"IDEFIX_BACKCHANNEL_URL": "http://127.0.0.1:4398",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Issuer != "https://tunnel.example" || cfg.Listen != "127.0.0.1:4398" || cfg.BackchannelURL != "http://127.0.0.1:4398" {
		t.Errorf("overrides not applied: %+v", cfg)
	}

	cfg, err = Load(path, env(map[string]string{"IDEFIX_ISSUER": "", "IDEFIX_LISTEN": ""}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Issuer != "http://file.test/oidc" || cfg.Listen != ":8080" {
		t.Errorf("empty variables must not override: %+v", cfg)
	}

	cfg, err = Load(path, env(map[string]string{"IDEFIX_BACKCHANNEL_URL": "dynamic"}))
	if err != nil || cfg.BackchannelURL != Dynamic {
		t.Errorf("dynamic: %+v %v", cfg, err)
	}
}

func TestURLOptions(t *testing.T) {
	const secret = "hunter2"
	for _, tc := range []struct {
		option, value string
		ok            bool
		want          string // the value after loading, if ok
	}{
		{"issuer", "http://idp.test", true, "http://idp.test"},
		{"issuer", "https://idp.test/", true, "https://idp.test"},
		{"issuer", "http://idp.test:8080/a/b", true, "http://idp.test:8080/a/b"},
		{"issuer", "http://[::1]:8080/oidc", true, "http://[::1]:8080/oidc"},
		{"issuer", "http://idp.test/tenant%23blue", true, "http://idp.test/tenant%23blue"},
		{"issuer", "not a url", false, ""},
		{"issuer", "ftp://idp.test", false, ""},
		{"issuer", "http://user:" + secret + "@idp.test", false, ""},
		{"issuer", "http://idp.test?", false, ""},
		{"issuer", "http://idp.test#", false, ""},
		{"issuer", "http://idp.test/a?x=1", false, ""},
		{"issuer", "http://:8080", false, ""},
		{"issuer", "http://idp.test:", false, ""},
		{"issuer", "http://idp.test:99999", false, ""},
		{"issuer", "http://idp.test/a b", false, ""},
		{"issuer", "http://idp.test//", false, ""},
		{"issuer", "http:idp.test", false, ""},
		{"issuer", "http://idp.test/a.b/..c/.../d..", true, "http://idp.test/a.b/..c/.../d.."},
		{"issuer", "http://idp.test/a%2Fb/c", true, "http://idp.test/a%2Fb/c"},
		{"issuer", "http://idp.test:0443/x", true, "http://idp.test:0443/x"},
		{"issuer", "http://idp_1.test~x", true, "http://idp_1.test~x"},
		{"issuer", "http://idp.test/a//b", false, ""},
		{"issuer", "http://idp.test//a", false, ""},
		{"issuer", "http://idp.test/a/./b", false, ""},
		{"issuer", "http://idp.test/a/../b", false, ""},
		{"issuer", "http://idp.test/..", false, ""},
		{"issuer", "http://idp.test/./", false, ""},
		{"issuer", "http://idp.test/a/%2e/b", false, ""},
		{"issuer", "http://idp.test/a/.%2E", false, ""},
		{"issuer", "http://host]", false, ""},
		{"issuer", "http://ho]st:80", false, ""},
		{"issuer", "http://[::1", false, ""},
		{"issuer", "http://[127.0.0.1]", false, ""},
		{"issuer", "http://[::ffff:127.0.0.1]:8080/x", true, "http://[::ffff:127.0.0.1]:8080/x"},
		{"issuer", "http://[fe80::1%25eth0]:80", false, ""},
		{"issuer", "http://idp.test/?token=" + secret, false, ""},
		{"issuer", "http://idp.test/#" + secret, false, ""},
		{"issuer", "http://" + secret + ".test/a//b", false, ""},
		{"issuer", "http://" + secret + ".test:0", false, ""},
		{"backchannel_url", "http://127.0.0.1:4398", true, "http://127.0.0.1:4398"},
		{"backchannel_url", "http://idefix:8080/", true, "http://idefix:8080"},
		{"backchannel_url", "https://[::1]:4398", true, "https://[::1]:4398"},
		{"backchannel_url", "dynamic", true, "dynamic"},
		{"backchannel_url", "Dynamic", false, ""},
		{"backchannel_url", "/", false, ""},
		{"backchannel_url", "127.0.0.1:4398", false, ""},
		{"backchannel_url", "ftp://host", false, ""},
		{"backchannel_url", "http://host/mock-oidc", false, ""},
		{"backchannel_url", "http://host//", false, ""},
		{"backchannel_url", "http://host?", false, ""},
		{"backchannel_url", "http://host#", false, ""},
		{"backchannel_url", "http://host?x=1", false, ""},
		{"backchannel_url", "http://:8080", false, ""},
		{"backchannel_url", "http://host:port", false, ""},
		{"backchannel_url", "http://u:" + secret + "@host", false, ""},
		{"backchannel_url", "http://u:" + secret + "@host:bad", false, ""},
		{"backchannel_url", "http://host]", false, ""},
		{"backchannel_url", "http://[::1]x:80", false, ""},
		{"backchannel_url", "http://[127.0.0.1]:80", false, ""},
		{"backchannel_url", "http://host:+80", false, ""},
		{"backchannel_url", "http://host/?token=" + secret, false, ""},
		{"backchannel_url", "http://host#" + secret, false, ""},
		{"backchannel_url", "http://" + secret + "/path", false, ""},
	} {
		variable := map[string]string{"issuer": EnvIssuer, "backchannel_url": EnvBackchannelURL}[tc.option]
		for _, how := range []string{"file", "env"} {
			var cfg *Config
			var err error
			if how == "file" {
				cfg, err = Load(writeFile(t, tc.option+": '"+tc.value+"'\n"+minimal), env(nil))
			} else {
				cfg, err = Load(writeFile(t, minimal), env(map[string]string{variable: tc.value}))
			}
			if !tc.ok {
				if err == nil || !strings.Contains(err.Error(), tc.option) {
					t.Errorf("%s %s %q: want an error naming %s, got %v", how, tc.option, tc.value, tc.option, err)
				} else if strings.Contains(err.Error(), secret) {
					t.Errorf("%s %s %q: error shows the password: %v", how, tc.option, tc.value, err)
				} else if how == "env" && !strings.Contains(err.Error(), variable) {
					t.Errorf("%s %q: error does not name %s: %v", tc.option, tc.value, variable, err)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s %s %q: %v", how, tc.option, tc.value, err)
				continue
			}
			got := map[string]string{"issuer": cfg.Issuer, "backchannel_url": cfg.BackchannelURL}[tc.option]
			if got != tc.want {
				t.Errorf("%s %s %q: got %q, want %q", how, tc.option, tc.value, got, tc.want)
			}
		}
	}
}

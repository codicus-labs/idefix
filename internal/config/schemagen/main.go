// Command schemagen writes the JSON Schema of idefix's config file. It reads
// the config structs, their struct tags and doc comments, then adds what Go
// types cannot express. go generate runs it in the config package.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/invopop/jsonschema"

	"github.com/codicus-labs/idefix/internal/config"
)

const schemaID = "https://raw.githubusercontent.com/codicus-labs/idefix/main/schema/idefix.schema.json"

func main() {
	out := flag.String("o", "idefix.schema.json", "file to write")
	flag.Parse()
	data, err := generate()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		log.Fatal(err)
	}
}

// generate returns the schema. It must run in the config package's
// directory, where it reads the doc comments.
func generate() ([]byte, error) {
	r := &jsonschema.Reflector{
		FieldNameTag:               "yaml",
		RequiredFromJSONSchemaTags: true,
		ExpandedStruct:             true,
		Mapper:                     mapType,
	}
	if err := r.AddGoComments("github.com/codicus-labs/idefix/internal/config", "."); err != nil {
		return nil, err
	}
	s := r.Reflect(&config.Config{})
	s.ID = schemaID
	s.Title = "idefix config"
	s.Examples = []any{map[string]any{
		"issuer":  "http://localhost:8080",
		"clients": []any{map[string]any{"id": "my-app", "secret": "my-app-secret", "redirect_uris": []string{"http://localhost:3000/callback"}}},
		"users":   []any{map[string]any{"id": "alice", "claims": map[string]any{"name": "Alice", "email": "alice@example.com"}}},
	}}
	property(s, "scope_claims").Examples = []any{map[string]any{"groups": []string{"groups"}}}
	property(s.Definitions["Client"], "redirect_uris").Examples = []any{[]string{"http://localhost:3000/callback"}, []string{"*"}}
	property(s.Definitions["Client"], "audience").Examples = []any{"api://orders", []string{"api://orders", "api://billing"}}
	// Before the claims are described: a claim set from a variable is a
	// string, so a typed claim must not take a placeholder.
	allowPlaceholders(s)
	describeClaims(property(s.Definitions["User"], "claims"))
	s.Definitions["Placeholder"] = &jsonschema.Schema{
		Type:        "string",
		Pattern:     `\$\{[A-Za-z_][A-Za-z0-9_]*(:-[^}\n]*)?\}`,
		Description: "A string with ${NAME} or ${NAME:-default}, which idefix replaces with environment variables before it checks the value",
	}
	tidy(s)

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// mapType gives the schema of Go types whose YAML form differs from their
// Go form.
func mapType(t reflect.Type) *jsonschema.Schema {
	switch t {
	case reflect.TypeFor[time.Duration]():
		return &jsonschema.Schema{Type: "string", Pattern: `^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`}
	case reflect.TypeOf(config.Client{}.Audience):
		one := uint64(1)
		return &jsonschema.Schema{AnyOf: []*jsonschema.Schema{
			{Type: "string"},
			{Type: "array", Items: &jsonschema.Schema{Type: "string"}, MinItems: &one},
		}}
	}
	return nil
}

func property(s *jsonschema.Schema, name string) *jsonschema.Schema {
	p, ok := s.Properties.Get(name)
	if !ok {
		log.Fatalf("schema has no property %q", name)
	}
	return p
}

// claimDocs describes the standard claims, in the order they are offered.
var claimDocs = []struct{ name, typ, doc string }{
	{"name", "string", "Full name"},
	{"given_name", "string", "Given name"},
	{"family_name", "string", "Family name"},
	{"middle_name", "string", "Middle name"},
	{"nickname", "string", "Casual name"},
	{"preferred_username", "string", "Short name the user goes by"},
	{"profile", "string", "Profile page URL"},
	{"picture", "string", "Profile picture URL"},
	{"website", "string", "Web page or blog URL"},
	{"gender", "string", "Gender"},
	{"birthdate", "string", "Birthday, YYYY-MM-DD"},
	{"zoneinfo", "string", "Time zone, e.g. Europe/Berlin"},
	{"locale", "string", "Locale, e.g. de-DE"},
	{"updated_at", "integer", "Last profile update, seconds since the epoch"},
	{"email", "string", "Email address"},
	{"email_verified", "boolean", "Whether the email address is verified"},
	{"phone_number", "string", "Phone number"},
	{"phone_number_verified", "boolean", "Whether the phone number is verified"},
	{"address", "object", "Postal address"},
}

// describeClaims offers the standard claims for completion and forbids the
// ones the server sets itself.
func describeClaims(claims *jsonschema.Schema) {
	scopeOf := map[string]string{}
	for scope, names := range config.StandardScopeClaims {
		for _, n := range names {
			scopeOf[n] = scope
		}
	}
	claims.Properties = jsonschema.NewProperties()
	for _, c := range claimDocs {
		scope, ok := scopeOf[c.name]
		if !ok {
			log.Fatalf("claim %q is in no standard scope", c.name)
		}
		claims.Properties.Set(c.name, &jsonschema.Schema{Type: c.typ, Description: c.doc + " (scope " + scope + ")"})
	}
	claims.Properties.Set("groups", &jsonschema.Schema{
		Type: "array", Items: &jsonschema.Schema{Type: "string"},
		Description: "Group names; not a standard claim, but common",
	})
	reserved := make([]any, len(config.ReservedClaims))
	for i, c := range config.ReservedClaims {
		reserved[i] = c
	}
	claims.PropertyNames = &jsonschema.Schema{Not: &jsonschema.Schema{Enum: reserved}}
}

// allowPlaceholders lets every option with a type other than string, which
// idefix reads from an expanded value, or a string with a pattern or
// format, also be a string with a placeholder: the editor sees the config
// before idefix expands it.
func allowPlaceholders(s *jsonschema.Schema) {
	if s == nil {
		return
	}
	if s.Properties != nil {
		for _, p := range s.Properties.FromOldest() {
			allowPlaceholders(p)
		}
	}
	for _, d := range s.Definitions {
		allowPlaceholders(d)
	}
	allowPlaceholders(s.Items)
	switch {
	case s.Type == "boolean" || s.Type == "integer" || s.Type == "number":
	case s.Type == "string" && (s.Pattern != "" || s.Format != ""):
	default:
		return
	}
	literal := &jsonschema.Schema{Type: s.Type, Pattern: s.Pattern, Format: s.Format}
	s.Type, s.Pattern, s.Format = "", "", ""
	s.AnyOf = []*jsonschema.Schema{literal, {Ref: "#/$defs/Placeholder"}}
}

// tidy turns wrapped doc comments into one-line descriptions without a final
// period, as schema linters prefer.
func tidy(s *jsonschema.Schema) {
	if s == nil {
		return
	}
	if s.Description != "" {
		s.Description = strings.TrimSuffix(strings.Join(strings.Fields(s.Description), " "), ".")
	}
	if s.Properties != nil {
		for _, p := range s.Properties.FromOldest() {
			tidy(p)
		}
	}
	for _, d := range s.Definitions {
		tidy(d)
	}
	for _, a := range s.AnyOf {
		tidy(a)
	}
	tidy(s.Items)
}

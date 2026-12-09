package config

import (
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Env looks up an environment variable, like os.LookupEnv.
type Env func(key string) (string, bool)

// The environment variables idefix reads.
const (
	// EnvConfig is the path of the config file.
	EnvConfig = "IDEFIX_CONFIG"
	// EnvConfigYAML holds the whole config, instead of a file.
	EnvConfigYAML = "IDEFIX_CONFIG_YAML"
	// EnvIssuer, EnvListen and EnvBackchannelURL override the options of
	// the same name.
	EnvIssuer         = "IDEFIX_ISSUER"
	EnvListen         = "IDEFIX_LISTEN"
	EnvBackchannelURL = "IDEFIX_BACKCHANNEL_URL"
)

var varName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// expand replaces ${NAME} and ${NAME:-default} in one config value with
// environment variables. ${NAME} fails if NAME is not set; ${NAME:-default}
// uses default if NAME is unset or empty. $$ is a literal $, in a default
// too, and any other $ is left as it is. A variable's value is inserted as
// it is.
func expand(s string, env Env) (string, error) {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '$' || i+1 == len(s) || (s[i+1] != '$' && s[i+1] != '{') {
			out.WriteByte(c)
			continue
		}
		if s[i+1] == '$' {
			out.WriteByte('$')
			i++
			continue
		}
		end := strings.IndexAny(s[i+2:], "}\n")
		if end < 0 || s[i+2+end] != '}' {
			return "", fmt.Errorf("unterminated ${")
		}
		ref := s[i+2 : i+2+end]
		name, def, hasDef := strings.Cut(ref, ":-")
		if !varName.MatchString(name) {
			return "", fmt.Errorf("invalid variable reference %q; use ${NAME}, ${NAME:-default} or $$ for a literal $", "${"+ref+"}")
		}
		v, ok := env(name)
		switch {
		case hasDef && v == "":
			v = strings.ReplaceAll(def, "$$", "$")
		case !ok:
			return "", fmt.Errorf("environment variable %s is not set; use ${%s:-default} for a default or $$ for a literal $", name, name)
		}
		out.WriteString(v)
		i += 2 + end
	}
	return out.String(), nil
}

var anyType = reflect.TypeFor[any]()

// prepare walks a parsed config before it is decoded into t. So that every
// value and key means what it says where it is written, it rejects
// anchors, aliases, merge keys (<<) and keys that are not plain strings,
// and makes every other key a string of exactly its text. It rejects
// fields t does not have, as yaml's KnownFields does, and, if env is not
// nil, expands variables in scalar values. The text of keys and comments
// is left as it is. An expanded value replaces the node's value, so it
// can never become YAML syntax; it is a string unless the option is a
// bool, number or duration, which must then be read from it. name is the
// option n sets, for errors.
func prepare(n *yaml.Node, t reflect.Type, name string, env Env) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if err := checkAnchor(n); err != nil {
		return err
	}
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			if err := prepare(c, t, name, env); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		elem := anyType
		if t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
			elem = t.Elem()
		}
		for _, c := range n.Content {
			if err := prepare(c, elem, name, env); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if err := checkKey(k); err != nil {
				return err
			}
			// Else a key such as 42 or true would make a claim object a
			// map[any]any, which JSON cannot hold, and 0x2a would become 42.
			k.Tag = "!!str"
			vt := anyType
			switch t.Kind() {
			case reflect.Struct:
				f, ok := fieldByKey(t, k.Value)
				if !ok {
					return fmt.Errorf("line %d: field %s not found in type %s", k.Line, k.Value, t)
				}
				vt = f.Type
			case reflect.Map:
				vt = t.Elem()
			}
			if err := prepare(v, vt, k.Value, env); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		if env == nil || !strings.Contains(n.Value, "$") {
			return nil
		}
		v, err := expand(n.Value, env)
		if err != nil {
			return fmt.Errorf("line %d: %w", n.Line, err)
		}
		if v == n.Value {
			return nil
		}
		n.Value = v
		if t.Kind() == reflect.Slice {
			// A single value for a list, as audience allows.
			t = t.Elem()
		}
		switch t.Kind() {
		case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
			reflect.Float32, reflect.Float64:
			n.Tag, n.Style = "", 0
			// Null would silently leave the option at its zero value. The
			// value is not shown, as it came from the environment.
			if n.ShortTag() == "!!null" || n.Decode(reflect.New(t).Interface()) != nil {
				return fmt.Errorf("line %d: %s: its variable must give %s, not an empty, null or other value (not shown)", n.Line, name, typeName(t))
			}
		default:
			n.Tag = "!!str"
		}
	}
	return nil
}

func checkAnchor(n *yaml.Node) error {
	if n.Anchor != "" || n.Kind == yaml.AliasNode {
		return fmt.Errorf("line %d: anchors (&) and aliases (*) are not supported; write the value out", n.Line)
	}
	return nil
}

// checkKey makes sure a key decodes to its own text. A quoted "<<" is a
// string like any other; a plain one, even with the tag !, is a merge key.
// A null key would decode to the empty string, a tagged one such as
// !!binary to something else than its text.
func checkKey(k *yaml.Node) error {
	if err := checkAnchor(k); err != nil {
		return err
	}
	switch {
	case k.ShortTag() == "!!merge":
		return fmt.Errorf("line %d: merge keys (<<) are not supported; write the keys out", k.Line)
	case k.Kind != yaml.ScalarNode || k.Style&yaml.TaggedStyle != 0 || k.ShortTag() == "!!null":
		return fmt.Errorf("line %d: a key must be a plain string, without a tag", k.Line)
	}
	return nil
}

func typeName(t reflect.Type) string {
	switch {
	case t == reflect.TypeFor[time.Duration]():
		return "a duration such as 15m"
	case t.Kind() == reflect.Bool:
		return "true or false"
	}
	return "a " + t.String()
}

// fieldByKey finds the struct field yaml decodes key into.
func fieldByKey(t reflect.Type, key string) (reflect.StructField, bool) {
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		if f.IsExported() && name == key && name != "-" {
			return f, true
		}
	}
	return reflect.StructField{}, false
}

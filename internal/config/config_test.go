package config

import (
	"strings"
	"testing"
)

func TestConfigRejectsReservedClaim(t *testing.T) {
	_, err := Parse([]byte(`
clients: [{id: a, redirect_uris: ["*"]}]
users: [{id: u, claims: {sub: other}}]
`))
	if err == nil || !strings.Contains(err.Error(), "sub") {
		t.Fatalf("want reserved claim error, got %v", err)
	}
}

func TestExampleConfigParses(t *testing.T) {
	if _, err := Load("../../idefix.yaml", env(nil)); err != nil {
		t.Fatal(err)
	}
}

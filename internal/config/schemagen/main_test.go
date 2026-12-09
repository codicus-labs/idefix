package main

import (
	"bytes"
	"os"
	"testing"
)

// TestSchemaIsUpToDate fails when the config structs changed but the schema
// was not generated again.
func TestSchemaIsUpToDate(t *testing.T) {
	t.Chdir("..")
	got, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../../schema/idefix.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("schema/idefix.schema.json is stale: run go generate ./internal/config")
	}
}

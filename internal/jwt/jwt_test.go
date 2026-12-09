package jwt

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSigningKeyPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	first, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", info, err)
	}
	second, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if first.kid != second.kid {
		t.Fatal("restart changed the key")
	}
}

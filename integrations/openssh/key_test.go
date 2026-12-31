package openssh

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"os"
	"testing"

	"github.com/flotte-sh/cli/internal/config"
	"golang.org/x/crypto/ssh"
)

func TestLoadCLIPrivateKeyRejectsOtherKeyTypes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	path, err := config.GetActiveSSHPrivateKeyPath()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCLIPrivateKey(); err != nil {
		t.Fatalf("generated key was rejected: %v", err)
	}

	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]any{"P-256": p256Key, "Ed25519": ed25519Key} {
		t.Run(name, func(t *testing.T) {
			block, err := ssh.MarshalPrivateKey(key, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadCLIPrivateKey(); err == nil {
				t.Fatal("accepted a key that is not P-384")
			}
		})
	}
}

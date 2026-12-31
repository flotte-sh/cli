package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestEnsureSSHKeysCreatesP384KeyAndKeepsOldKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	keyDir := keyDirFromHome(home)
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldKeyFiles := map[string][]byte{"id_ed25519": []byte("old private key"), "id_ed25519.pub": []byte("old public key")}
	for name, content := range oldKeyFiles {
		if err := os.WriteFile(filepath.Join(keyDir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	publicKeyText, err := GetActiveSSHPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKeyText))
	if err != nil {
		t.Fatal(err)
	}
	if publicKey.Type() != ssh.KeyAlgoECDSA384 {
		t.Fatalf("key type = %q, want %q", publicKey.Type(), ssh.KeyAlgoECDSA384)
	}

	privateKeyPath, err := GetActiveSSHPrivateKeyPath()
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := os.ReadFile(privateKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), publicKey.Marshal()) {
		t.Fatal("private key does not belong to the public key")
	}

	for name, want := range oldKeyFiles {
		got, err := os.ReadFile(filepath.Join(keyDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s was changed", name)
		}
	}
}

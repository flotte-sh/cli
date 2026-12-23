package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

const keyProcessVariable = "FLOTTE_TEST_PRINT_ACTIVE_KEY"

func TestMain(m *testing.M) {
	if os.Getenv(keyProcessVariable) == "" {
		os.Exit(m.Run())
	}
	publicKey, err := readActiveKeyPair()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(publicKey)
}

func readActiveKeyPair() (string, error) {
	privateKeyPath, err := GetActiveSSHPrivateKeyPath()
	if err != nil {
		return "", err
	}
	privateKey, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return "", err
	}
	signer, err := ssh.ParsePrivateKey(privateKey)
	if err != nil {
		return "", err
	}
	publicKey, err := GetActiveSSHPublicKey()
	if err != nil {
		return "", err
	}
	if derived := string(ssh.MarshalAuthorizedKey(signer.PublicKey())); derived != publicKey {
		return "", fmt.Errorf("public key %q does not match private key %q", publicKey, derived)
	}
	return publicKey, nil
}

func assertParallelCallersShareKey(t *testing.T, rounds, callers int, readKeyPair func(home string) (string, error)) {
	t.Helper()
	for round := range rounds {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		publicKeys := make([]string, callers)
		errs := make([]error, callers)
		start := make(chan struct{})
		var running sync.WaitGroup
		for caller := range callers {
			running.Go(func() {
				<-start
				publicKeys[caller], errs[caller] = readKeyPair(home)
			})
		}
		close(start)
		running.Wait()
		final, err := readActiveKeyPair()
		if err != nil {
			t.Fatalf("round %d: final key pair: %v", round, err)
		}
		for caller := range callers {
			if errs[caller] != nil {
				t.Fatalf("round %d: caller %d: %v", round, caller, errs[caller])
			}
			if publicKeys[caller] != final {
				t.Fatalf("round %d: caller %d used key %q, final key is %q", round, caller, publicKeys[caller], final)
			}
		}
		assertOnlyKeyFiles(t, home)
	}
}

func assertOnlyKeyFiles(t *testing.T, home string) {
	t.Helper()
	entries, err := os.ReadDir(keyDirFromHome(home))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if got := strings.Join(names, " "); got != "id_ed25519 id_ed25519.pub" {
		t.Fatalf("key directory contains %q", got)
	}
}

func TestParallelGoroutinesShareFirstKey(t *testing.T) {
	assertParallelCallersShareKey(t, 5, 20, func(string) (string, error) { return readActiveKeyPair() })
}

func TestParallelProcessesShareFirstKey(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	assertParallelCallersShareKey(t, 5, 10, func(home string) (string, error) {
		process := exec.CommandContext(t.Context(), executable)
		process.Env = append(os.Environ(), keyProcessVariable+"=1", "HOME="+home, "USERPROFILE="+home)
		var stderr bytes.Buffer
		process.Stderr = &stderr
		output, err := process.Output()
		if err != nil {
			return "", fmt.Errorf("%w: %s", err, stderr.String())
		}
		return string(output), nil
	})
}

func TestEnsureSSHKeysRepairsInterruptedCreation(t *testing.T) {
	for _, test := range []struct {
		name            string
		publicKey       func(t *testing.T) []byte
		keepsPrivateKey bool
	}{
		{name: "private key without public key", keepsPrivateKey: true},
		{name: "public key of another private key", publicKey: newPublicKey, keepsPrivateKey: true},
		{name: "truncated public key", publicKey: func(*testing.T) []byte { return nil }, keepsPrivateKey: true},
		{name: "public key without private key", publicKey: newPublicKey},
	} {
		t.Run(test.name, func(t *testing.T) {
			privateKeyPath, publicKeyPath := prepareKeyDirectory(t)
			privateKey := newPrivateKey(t, "")
			if test.keepsPrivateKey {
				writeKeyFile(t, privateKeyPath, privateKey)
			}
			if test.publicKey != nil {
				writeKeyFile(t, publicKeyPath, test.publicKey(t))
			}
			if _, err := readActiveKeyPair(); err != nil {
				t.Fatal(err)
			}
			if got := readKeyFile(t, privateKeyPath); test.keepsPrivateKey && !bytes.Equal(got, privateKey) {
				t.Fatal("existing private key was replaced")
			}
		})
	}
}

func TestEnsureSSHKeysKeepsExistingPair(t *testing.T) {
	for _, passphrase := range []string{"", "secret"} {
		t.Run("passphrase "+passphrase, func(t *testing.T) {
			privateKeyPath, publicKeyPath := prepareKeyDirectory(t)
			if _, err := readActiveKeyPair(); err != nil {
				t.Fatal(err)
			}
			publicKey := append(bytes.TrimSpace(readKeyFile(t, publicKeyPath)), []byte(" alice@laptop\n")...)
			privateKey := readKeyFile(t, privateKeyPath)
			if passphrase != "" {
				privateKey, publicKey = newPrivateKey(t, passphrase), newPublicKey(t)
			}
			writeKeyFile(t, privateKeyPath, privateKey)
			writeKeyFile(t, publicKeyPath, publicKey)
			if err := EnsureSSHKeys(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(readKeyFile(t, privateKeyPath), privateKey) || !bytes.Equal(readKeyFile(t, publicKeyPath), publicKey) {
				t.Fatal("existing key pair changed")
			}
		})
	}
}

func TestEnsureSSHKeysNeverReplacesUnreadablePrivateKey(t *testing.T) {
	privateKeyPath, _ := prepareKeyDirectory(t)
	writeKeyFile(t, privateKeyPath, []byte("not a key"))
	if err := EnsureSSHKeys(); err == nil {
		t.Fatal("accepted a private key without a public key that cannot be parsed")
	}
	if got := readKeyFile(t, privateKeyPath); string(got) != "not a key" {
		t.Fatal("existing private key was replaced")
	}
}

func prepareKeyDirectory(t *testing.T) (privateKeyPath, publicKeyPath string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	directory := keyDirFromHome(home)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(directory, privateKeyFileName), filepath.Join(directory, publicKeyFileName)
}

func newPrivateKey(t *testing.T, passphrase string) []byte {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(privateKey, "")
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(privateKey, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

func newPublicKey(t *testing.T) []byte {
	t.Helper()
	signer, err := ssh.ParsePrivateKey(newPrivateKey(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(signer.PublicKey())
}

func writeKeyFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readKeyFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

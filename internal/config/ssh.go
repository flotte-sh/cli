package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

const (
	sshKeyDir          = "ssh"
	privateKeyFileName = "id_ed25519"
	publicKeyFileName  = "id_ed25519.pub"
)

// GetSSHKeyDir returns the directory where SSH keys are stored
func GetSSHKeyDir() (string, error) {
	storagePath, err := GetStoragePath()
	if err != nil {
		return "", err
	}
	// Get the .flotte directory from the storage path
	flotteDir := filepath.Dir(storagePath)
	return filepath.Join(flotteDir, sshKeyDir), nil
}

func WriteKnownHosts(host string, port string, hostkeys []string) error {
	keyDir, err := GetSSHKeyDir()
	if err != nil {
		return fmt.Errorf("failed to get ssh key dir: %w", err)
	}

	filePath := filepath.Join(keyDir, "known_hosts")

	hostkeysContent := ""
	for _, v := range hostkeys {
		khHost := host
		if port != "22" {
			khHost = "[" + host + "]:" + port
		}

		hostkeysContent += fmt.Sprintf("%s %s\n", khHost, v)
	}

	err = os.WriteFile(filePath, []byte(hostkeysContent), 0o600)
	if err != nil {
		return fmt.Errorf("error writing known_hosts file: %w", err)
	}

	return nil
}

// EnsureSSHKeys ensures SSH keys exist, generating them if needed
func EnsureSSHKeys() error {
	keyDir, err := GetSSHKeyDir()
	if err != nil {
		return fmt.Errorf("failed to get SSH key directory: %w", err)
	}

	// Create SSH key directory if it doesn't exist
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return fmt.Errorf("failed to create SSH key directory: %w", err)
	}

	privateKeyPath := filepath.Join(keyDir, privateKeyFileName)
	publicKeyPath := filepath.Join(keyDir, publicKeyFileName)

	privateKey, err := os.ReadFile(privateKeyPath) // #nosec G304 -- Path is the fixed CLI key location.
	if errors.Is(err, fs.ErrNotExist) {
		if err := createPrivateKey(privateKeyPath); err != nil {
			return err
		}
		privateKey, err = os.ReadFile(privateKeyPath) // #nosec G304 -- Path is the fixed CLI key location.
	}
	if err != nil {
		return fmt.Errorf("failed to read private key: %w", err)
	}

	return ensureMatchingPublicKey(publicKeyPath, privateKey)
}

func createPrivateKey(path string) error {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("failed to generate ed25519 key pair: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(privateKey, "")
	if err != nil {
		return fmt.Errorf("failed to marshal private key: %w", err)
	}
	if err := publishNewFile(path, pem.EncodeToMemory(block)); err != nil {
		return fmt.Errorf("failed to write private key: %w", err)
	}
	return nil
}

func ensureMatchingPublicKey(path string, privateKey []byte) error {
	existing, readErr := os.ReadFile(path) // #nosec G304 -- Path is the fixed CLI key location.
	if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
		return fmt.Errorf("failed to read public key: %w", readErr)
	}
	signer, err := ssh.ParsePrivateKey(privateKey)
	if err != nil {
		if readErr == nil {
			return nil
		}
		return fmt.Errorf("failed to derive public key from existing private key: %w", err)
	}

	publish := publishNewFile
	if readErr == nil {
		parsed, _, _, _, err := ssh.ParseAuthorizedKey(existing)
		if err == nil && bytes.Equal(parsed.Marshal(), signer.PublicKey().Marshal()) {
			return nil
		}
		publish = replaceFile
	}
	if err := publish(path, ssh.MarshalAuthorizedKey(signer.PublicKey())); err != nil {
		return fmt.Errorf("failed to write public key: %w", err)
	}
	return nil
}

// publishNewFile makes the complete content visible at path in one step. A file
// that already exists there, for example from a parallel process, is kept.
func publishNewFile(path string, content []byte) error {
	temporaryPath, err := writeTemporaryFile(path, content)
	if err != nil {
		return err
	}
	defer os.Remove(temporaryPath)
	if err := os.Link(temporaryPath, path); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}

func replaceFile(path string, content []byte) error {
	temporaryPath, err := writeTemporaryFile(path, content)
	if err != nil {
		return err
	}
	defer os.Remove(temporaryPath)
	return os.Rename(temporaryPath, path)
}

func writeTemporaryFile(path string, content []byte) (temporaryPath string, err error) {
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return "", err
	}
	_, writeErr := file.Write(content)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		_ = os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

// GetActiveSSHPrivateKeyPath returns the path to the private key
func GetActiveSSHPrivateKeyPath() (string, error) {
	if err := EnsureSSHKeys(); err != nil {
		return "", err
	}
	keyDir, err := GetSSHKeyDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(keyDir, privateKeyFileName), nil
}

// GetActiveSSHPubKeyPath returns the path to the public key
func GetActiveSSHPubKeyPath() (string, error) {
	if err := EnsureSSHKeys(); err != nil {
		return "", err
	}
	keyDir, err := GetSSHKeyDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(keyDir, publicKeyFileName), nil
}

func GetActiveSSHPublicKey() (string, error) {
	pubKeyPath, err := GetActiveSSHPubKeyPath()
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(pubKeyPath) //#nosec G304 -- reading user's SSH public key from known location
	if err != nil {
		return "", err
	}
	return string(data), nil
}

//go:build !windows

package sshagent

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const (
	socketPathLimit      = 104
	shortSocketDirectory = "/tmp"
)

func listen() (listener net.Listener, socket string, closeListener func(), err error) {
	directory, err := createSocketDirectory(os.TempDir())
	if err != nil {
		return nil, "", nil, fmt.Errorf("create private agent directory: %w", err)
	}
	socket = socketPath(directory)
	listener, err = net.Listen("unix", socket)
	if err != nil {
		_ = os.RemoveAll(directory)
		return nil, "", nil, fmt.Errorf("listen on agent socket: %w", err)
	}
	closeListener = func() {
		_ = listener.Close()
		_ = os.RemoveAll(directory)
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		closeListener()
		return nil, "", nil, fmt.Errorf("restrict agent socket permissions: %w", err)
	}
	return listener, socket, closeListener, nil
}

// createSocketDirectory falls back to /tmp because macOS and some CI systems use
// temporary directories that are too long for a Unix socket path.
func createSocketDirectory(parent string) (string, error) {
	directory, err := os.MkdirTemp(parent, "flotte-agent-")
	if err != nil || len(socketPath(directory)) < socketPathLimit {
		return directory, err
	}
	if err := os.Remove(directory); err != nil {
		return "", err
	}
	return os.MkdirTemp(shortSocketDirectory, "flotte-agent-")
}

func socketPath(directory string) string {
	return filepath.Join(directory, "agent.sock")
}

func exportLine(socket string) string {
	return "export " + socketVariable + "='" + strings.ReplaceAll(socket, "'", `'\''`) + "'"
}

func alternativeShellHint(string) string {
	return ""
}

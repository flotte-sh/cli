//go:build !windows

package openssh

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/flotte-sh/cli/internal/config"
	"golang.org/x/crypto/ssh/agent"
)

const (
	unixSocketPathLimit       = 104
	agentConnectionHashLength = 40
	shortSocketDirectory      = "/tmp"
	homeAgentDirectoryName    = "agent"
	sharedAgentDirectoryName  = "flotte-agent"
)

var currentUserID = os.Getuid

func agentEndpointPrefix() (string, error) {
	flotteDirectory := ""
	if storagePath, err := config.GetStoragePath(); err == nil {
		flotteDirectory = filepath.Dir(storagePath)
	}
	return agentEndpointPrefixFor(flotteDirectory, os.Getenv("XDG_RUNTIME_DIR"), os.TempDir(), currentUserID())
}

func agentEndpointPrefixFor(flotteDirectory, runtimeDirectory, tempDir string, userID int) (string, error) {
	if filepath.IsAbs(flotteDirectory) {
		if prefix := filepath.Join(flotteDirectory, homeAgentDirectoryName); unixAgentSocketPathFits(prefix) {
			return prefix, nil
		}
	}
	if filepath.IsAbs(runtimeDirectory) && checkPrivateDirectory(runtimeDirectory, userID) == nil {
		if prefix := filepath.Join(runtimeDirectory, sharedAgentDirectoryName); unixAgentSocketPathFits(prefix) {
			return prefix, nil
		}
	}
	directoryName := fmt.Sprintf("%s-%d", sharedAgentDirectoryName, userID)
	prefix := filepath.Join(tempDir, directoryName)
	if unixAgentSocketPathFits(prefix) {
		return prefix, nil
	}
	prefix = filepath.Join(shortSocketDirectory, directoryName)
	if !unixAgentSocketPathFits(prefix) {
		return "", fmt.Errorf("flotte agent directory path is too long for Unix sockets: %s", prefix)
	}
	return prefix, nil
}

func unixAgentSocketPathFits(prefix string) bool {
	return len(prefix)+1+agentConnectionHashLength < unixSocketPathLimit
}

func fileOwnedBy(info os.FileInfo, userID int) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(stat.Uid) == int64(userID)
}

func checkPrivateDirectory(directory string, userID int) error {
	info, err := os.Lstat(directory) // #nosec G703 -- Inspects, without following symlinks, a candidate directory that is only used if the current user owns it.
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", directory)
	}
	if !fileOwnedBy(info, userID) {
		return fmt.Errorf("%s is not owned by the current user", directory)
	}
	if info.Mode().Perm() != 0o700 {
		return fmt.Errorf("%s has mode %04o, want 0700", directory, info.Mode().Perm())
	}
	return nil
}

func checkAgentEndpoint(prefix, connectionHash string) error {
	userID := currentUserID()
	if err := checkPrivateDirectory(prefix, userID); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("refusing to use the Flotte agent directory: %w (Flotte only uses a directory it created for the current user with mode 0700; remove it and retry)", err)
	}
	socketPath := agentEndpointPath(prefix, connectionHash)
	info, err := os.Lstat(socketPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 || !fileOwnedBy(info, userID) {
		return fmt.Errorf("refusing to use the Flotte agent socket: %s is not a socket owned by the current user", socketPath)
	}
	return nil
}

func agentEndpointPath(prefix, connectionHash string) string {
	return filepath.Join(prefix, connectionHash)
}

func agentEndpointAvailable(prefix, connectionHash string) bool {
	if checkAgentEndpoint(prefix, connectionHash) != nil {
		return false
	}
	connection, err := net.DialTimeout("unix", agentEndpointPath(prefix, connectionHash), time.Second)
	if err != nil {
		return false
	}
	defer connection.Close()
	_, err = agent.NewClient(connection).List()
	return err == nil
}

func serveWindowsCertificateAgent(context.Context, io.Writer, string, string, Credential, agent.Agent, time.Duration) (bool, error) {
	return false, nil
}

func listenAgent(prefix, connectionHash string) (listener net.Listener, closeListener func(), err error) {
	if err := os.MkdirAll(prefix, 0o700); err != nil {
		return nil, nil, err
	}
	if err := checkAgentEndpoint(prefix, connectionHash); err != nil {
		return nil, nil, err
	}
	temporary, err := os.CreateTemp(prefix, "agent-")
	if err != nil {
		return nil, nil, err
	}
	temporaryPath := temporary.Name()
	_ = temporary.Close()
	defer os.Remove(temporaryPath)
	if err := os.Remove(temporaryPath); err != nil {
		return nil, nil, err
	}
	unixListener, err := net.ListenUnix("unix", &net.UnixAddr{Name: temporaryPath, Net: "unix"})
	if err != nil {
		return nil, nil, err
	}
	unixListener.SetUnlinkOnClose(false)
	listener = unixListener
	owned, err := os.Lstat(temporaryPath)
	if err != nil {
		_ = listener.Close()
		return nil, nil, err
	}
	path := agentEndpointPath(prefix, connectionHash)
	closeListener = func() {
		_ = listener.Close()
		current, statErr := os.Lstat(path)
		if statErr == nil && os.SameFile(owned, current) {
			_ = os.Remove(path)
		}
	}
	if err := os.Chmod(temporaryPath, 0o600); err != nil {
		closeListener()
		return nil, nil, err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		closeListener()
		return nil, nil, err
	}
	return listener, closeListener, nil
}

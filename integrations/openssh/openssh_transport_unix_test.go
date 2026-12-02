//go:build !windows

package openssh

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/agent"
)

func shortTestDirectory(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp(shortSocketDirectory, "fl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}

func privateTestDirectory(t *testing.T, mode os.FileMode) string {
	t.Helper()
	directory := filepath.Join(shortTestDirectory(t), "private")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, mode); err != nil {
		t.Fatal(err)
	}
	return directory
}

func serveTestAgent(t *testing.T, socketPath string) {
	t.Helper()
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				_ = agent.ServeAgent(agent.NewKeyring(), connection)
			}()
		}
	}()
}

func TestAgentEndpointPrefixSelection(t *testing.T) {
	userID := os.Getuid()
	flotteDirectory := filepath.Join(shortTestDirectory(t), ".flotte")
	longDirectory := filepath.Join(shortTestDirectory(t), strings.Repeat("x", unixSocketPathLimit))
	runtimeDirectory := privateTestDirectory(t, 0o700)
	sharedRuntimeDirectory := privateTestDirectory(t, 0o755)
	groupRuntimeDirectory := privateTestDirectory(t, 0o770)
	linkedRuntimeDirectory := filepath.Join(shortTestDirectory(t), "link")
	if err := os.Symlink(runtimeDirectory, linkedRuntimeDirectory); err != nil {
		t.Fatal(err)
	}
	tempDirectory := shortTestDirectory(t)
	homeAgent := filepath.Join(flotteDirectory, "agent")
	runtimeAgent := filepath.Join(runtimeDirectory, "flotte-agent")
	tempAgent := filepath.Join(tempDirectory, fmt.Sprintf("flotte-agent-%d", userID))
	fallbackAgent := filepath.Join(shortSocketDirectory, fmt.Sprintf("flotte-agent-%d", userID))

	for _, test := range []struct {
		name             string
		flotteDirectory  string
		runtimeDirectory string
		tempDirectory    string
		userID           int
		want             string
	}{
		{name: "home directory wins over runtime directory", flotteDirectory: flotteDirectory, runtimeDirectory: runtimeDirectory, tempDirectory: tempDirectory, userID: userID, want: homeAgent},
		{name: "home directory without runtime directory", flotteDirectory: flotteDirectory, tempDirectory: tempDirectory, userID: userID, want: homeAgent},
		{name: "long home uses runtime directory", flotteDirectory: longDirectory, runtimeDirectory: runtimeDirectory, tempDirectory: tempDirectory, userID: userID, want: runtimeAgent},
		{name: "unknown home uses runtime directory", runtimeDirectory: runtimeDirectory, tempDirectory: tempDirectory, userID: userID, want: runtimeAgent},
		{name: "relative home uses runtime directory", flotteDirectory: ".flotte", runtimeDirectory: runtimeDirectory, tempDirectory: tempDirectory, userID: userID, want: runtimeAgent},
		{name: "long home without runtime directory uses temporary directory", flotteDirectory: longDirectory, tempDirectory: tempDirectory, userID: userID, want: tempAgent},
		{name: "relative runtime directory is ignored", flotteDirectory: longDirectory, runtimeDirectory: "run", tempDirectory: tempDirectory, userID: userID, want: tempAgent},
		{name: "world-accessible runtime directory is ignored", flotteDirectory: longDirectory, runtimeDirectory: sharedRuntimeDirectory, tempDirectory: tempDirectory, userID: userID, want: tempAgent},
		{name: "group-accessible runtime directory is ignored", flotteDirectory: longDirectory, runtimeDirectory: groupRuntimeDirectory, tempDirectory: tempDirectory, userID: userID, want: tempAgent},
		{name: "symlinked runtime directory is ignored", flotteDirectory: longDirectory, runtimeDirectory: linkedRuntimeDirectory, tempDirectory: tempDirectory, userID: userID, want: tempAgent},
		{name: "missing runtime directory is ignored", flotteDirectory: longDirectory, runtimeDirectory: filepath.Join(runtimeDirectory, "missing"), tempDirectory: tempDirectory, userID: userID, want: tempAgent},
		{name: "runtime directory of another user is ignored", flotteDirectory: longDirectory, runtimeDirectory: runtimeDirectory, tempDirectory: tempDirectory, userID: userID + 1, want: filepath.Join(tempDirectory, fmt.Sprintf("flotte-agent-%d", userID+1))},
		{name: "long runtime directory is ignored", flotteDirectory: longDirectory, runtimeDirectory: longDirectory, tempDirectory: tempDirectory, userID: userID, want: tempAgent},
		{name: "long temporary directory uses short directory", flotteDirectory: longDirectory, tempDirectory: longDirectory, userID: userID, want: fallbackAgent},
	} {
		t.Run(test.name, func(t *testing.T) {
			prefix, err := agentEndpointPrefixFor(test.flotteDirectory, test.runtimeDirectory, test.tempDirectory, test.userID)
			if err != nil {
				t.Fatal(err)
			}
			if prefix != test.want {
				t.Fatalf("prefix = %q, want %q", prefix, test.want)
			}
			if !unixAgentSocketPathFits(prefix) {
				t.Fatalf("socket path does not fit: %q", agentEndpointPath(prefix, strings.Repeat("0", agentConnectionHashLength)))
			}
		})
	}
}

func TestAgentEndpointPrefixUsesFlotteHomeDirectory(t *testing.T) {
	home := shortTestDirectory(t)
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", privateTestDirectory(t, 0o700))
	prefix, err := agentEndpointPrefix()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".flotte", "agent"); prefix != want {
		t.Fatalf("prefix = %q, want %q", prefix, want)
	}
}

func TestUnixAgentSocketPathLengthBoundary(t *testing.T) {
	for _, test := range []struct {
		name         string
		prefixLength int
		want         bool
	}{
		{name: "maximum fitting prefix", prefixLength: unixSocketPathLimit - agentConnectionHashLength - 2, want: true},
		{name: "limit prefix", prefixLength: unixSocketPathLimit - agentConnectionHashLength - 1, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := unixAgentSocketPathFits(strings.Repeat("x", test.prefixLength)); got != test.want {
				t.Fatalf("fits = %v, want %v", got, test.want)
			}
		})
	}
}

func TestCheckPrivateDirectory(t *testing.T) {
	userID := os.Getuid()
	private := privateTestDirectory(t, 0o700)
	link := filepath.Join(shortTestDirectory(t), "link")
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(shortTestDirectory(t), "file")
	if err := os.WriteFile(file, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateDirectory(private, userID); err != nil {
		t.Fatalf("rejected a private directory of the current user: %v", err)
	}
	for _, test := range []struct {
		name      string
		directory string
		userID    int
		want      string
	}{
		{name: "world-accessible", directory: privateTestDirectory(t, 0o755), userID: userID, want: "mode 0755"},
		{name: "group-accessible", directory: privateTestDirectory(t, 0o770), userID: userID, want: "mode 0770"},
		{name: "world-writable", directory: privateTestDirectory(t, 0o777), userID: userID, want: "mode 0777"},
		{name: "other owner", directory: private, userID: userID + 1, want: "not owned by the current user"},
		{name: "symlink to a private directory", directory: link, userID: userID, want: "not a directory"},
		{name: "regular file", directory: file, userID: userID, want: "not a directory"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := checkPrivateDirectory(test.directory, test.userID)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
		})
	}
	if err := checkPrivateDirectory(filepath.Join(private, "missing"), userID); !os.IsNotExist(err) {
		t.Fatalf("error = %v, want not-exist", err)
	}
}

func TestCheckAgentEndpoint(t *testing.T) {
	connectionHash := strings.Repeat("a", agentConnectionHashLength)
	prefix := privateTestDirectory(t, 0o700)
	if err := checkAgentEndpoint(filepath.Join(prefix, "missing"), connectionHash); err != nil {
		t.Fatalf("rejected a directory that does not exist yet: %v", err)
	}
	if err := checkAgentEndpoint(prefix, connectionHash); err != nil {
		t.Fatalf("rejected a private directory without a socket: %v", err)
	}
	serveTestAgent(t, agentEndpointPath(prefix, connectionHash))
	if err := checkAgentEndpoint(prefix, connectionHash); err != nil {
		t.Fatalf("rejected the current user's socket: %v", err)
	}

	t.Run("regular file in place of the socket", func(t *testing.T) {
		otherHash := strings.Repeat("b", agentConnectionHashLength)
		if err := os.WriteFile(agentEndpointPath(prefix, otherHash), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkAgentEndpoint(prefix, otherHash); err == nil || !strings.Contains(err.Error(), "not a socket owned by the current user") {
			t.Fatalf("error = %v, want socket refusal", err)
		}
	})
	t.Run("symlink in place of the socket", func(t *testing.T) {
		otherHash := strings.Repeat("c", agentConnectionHashLength)
		if err := os.Symlink(agentEndpointPath(prefix, connectionHash), agentEndpointPath(prefix, otherHash)); err != nil {
			t.Fatal(err)
		}
		if err := checkAgentEndpoint(prefix, otherHash); err == nil || !strings.Contains(err.Error(), "not a socket owned by the current user") {
			t.Fatalf("error = %v, want socket refusal", err)
		}
	})
	t.Run("directory and socket of another user", func(t *testing.T) {
		actualUserID := currentUserID
		currentUserID = func() int { return os.Getuid() + 1 }
		t.Cleanup(func() { currentUserID = actualUserID })
		if err := checkAgentEndpoint(prefix, connectionHash); err == nil || !strings.Contains(err.Error(), "not owned by the current user") {
			t.Fatalf("error = %v, want ownership refusal", err)
		}
		if agentEndpointAvailable(prefix, connectionHash) {
			t.Fatal("dialed an agent in a directory of another user")
		}
	})
}

func untrustedAgentDirectories(t *testing.T) map[string]string {
	t.Helper()
	link := filepath.Join(shortTestDirectory(t), "link")
	if err := os.Symlink(privateTestDirectory(t, 0o700), link); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"world-accessible directory": privateTestDirectory(t, 0o755),
		"group-accessible directory": privateTestDirectory(t, 0o770),
		"symlink to a directory":     link,
	}
}

func TestAgentEndpointAvailableRefusesUntrustedDirectory(t *testing.T) {
	connectionHash := strings.Repeat("a", agentConnectionHashLength)
	trusted := privateTestDirectory(t, 0o700)
	serveTestAgent(t, agentEndpointPath(trusted, connectionHash))
	if !agentEndpointAvailable(trusted, connectionHash) {
		t.Fatal("did not reach an agent in a private directory")
	}
	for name, prefix := range untrustedAgentDirectories(t) {
		t.Run(name, func(t *testing.T) {
			serveTestAgent(t, agentEndpointPath(prefix, connectionHash))
			if agentEndpointAvailable(prefix, connectionHash) {
				t.Fatal("dialed an agent in a directory that is not private to the current user")
			}
		})
	}
}

func TestStartAgentRefusesUntrustedDirectory(t *testing.T) {
	connectionHash := strings.Repeat("a", agentConnectionHashLength)
	for name, directory := range untrustedAgentDirectories(t) {
		t.Run(name, func(t *testing.T) {
			home := shortTestDirectory(t)
			t.Setenv("HOME", home)
			if err := os.Mkdir(filepath.Join(home, ".flotte"), 0o700); err != nil {
				t.Fatal(err)
			}
			prefix := filepath.Join(home, ".flotte", "agent")
			if err := os.Symlink(directory, prefix); err != nil {
				t.Fatal(err)
			}
			if name != "symlink to a directory" {
				if err := os.Remove(prefix); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(directory, prefix); err != nil {
					t.Fatal(err)
				}
			}
			serveTestAgent(t, agentEndpointPath(prefix, connectionHash))
			started := filepath.Join(home, "started")
			executable := filepath.Join(home, "flotte")
			if err := os.WriteFile(executable, []byte("#!/bin/sh\ntouch "+started+"\necho ready\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			err := StartAgent(executable, connectionHash, Credential{})
			if err == nil || !strings.Contains(err.Error(), "refusing to use the Flotte agent directory") {
				t.Fatalf("StartAgent error = %v, want agent directory refusal", err)
			}
			if _, statErr := os.Stat(started); !os.IsNotExist(statErr) {
				t.Fatal("StartAgent launched an agent for an untrusted directory")
			}
		})
	}
}

func TestListenAgentRejectsUntrustedDirectory(t *testing.T) {
	for name, prefix := range untrustedAgentDirectories(t) {
		t.Run(name, func(t *testing.T) {
			before, err := os.Stat(prefix)
			if err != nil {
				t.Fatal(err)
			}
			_, closeListener, err := listenAgent(prefix, strings.Repeat("a", agentConnectionHashLength))
			if err == nil {
				closeListener()
				t.Fatal("listened in a directory that is not private to the current user")
			}
			if !strings.Contains(err.Error(), "refusing to use the Flotte agent directory") {
				t.Fatalf("listenAgent error = %v, want agent directory refusal", err)
			}
			after, err := os.Stat(prefix)
			if err != nil {
				t.Fatal(err)
			}
			if after.Mode() != before.Mode() {
				t.Fatalf("directory mode changed from %v to %v", before.Mode(), after.Mode())
			}
		})
	}
}

func TestRefreshInstalledIdentityAgentReplacesOldSocketPath(t *testing.T) {
	home := shortTestDirectory(t)
	t.Setenv("HOME", home)
	originalArgv, originalGOOS := argv, goos
	t.Cleanup(func() { argv, goos = originalArgv, originalGOOS })
	argv, goos = []string{"/tmp/other/flotte"}, "linux"
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(home, ".ssh", "config")
	block := "# BEGIN FLOTTE OPENSSH\nHost *\n\tKnownHostsCommand \"/usr/bin/flotte\" ssh-hostkeys %I %H %r %t %K %C\n\tIdentityAgent \"/tmp/flotte-agent-1000/%C\"\n# END FLOTTE OPENSSH\n\n"
	userConfig := "Host example\n\tIdentityAgent /tmp/flotte-agent-1000/mine\n"
	if err := os.WriteFile(configPath, []byte("Host first\n\tUser alice\n\n"+block+userConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	var diagnostics strings.Builder
	reportStaleIdentityAgent(&diagnostics)
	if !strings.Contains(diagnostics.String(), "updated ~/.ssh/config") {
		t.Fatalf("diagnostics = %q, want update notice", diagnostics.String())
	}
	content, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	wantBlock := strings.Replace(block, "/tmp/flotte-agent-1000/%C", filepath.Join(home, ".flotte", "agent", "%C"), 1)
	if want := "Host first\n\tUser alice\n\n" + wantBlock + userConfig; string(content) != want {
		t.Fatalf("config = %q, want %q", content, want)
	}
	diagnostics.Reset()
	reportStaleIdentityAgent(&diagnostics)
	if diagnostics.Len() != 0 {
		t.Fatalf("second run reported %q", diagnostics.String())
	}
}

func TestReportStaleIdentityAgentExplainsManualStep(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	home := shortTestDirectory(t)
	t.Setenv("HOME", home)
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(home, ".ssh", "config")
	block := "# BEGIN FLOTTE OPENSSH\nHost *\n\tIdentityAgent \"/tmp/flotte-agent-1000/%C\"\n# END FLOTTE OPENSSH\n\n"
	if err := os.WriteFile(configPath, []byte(block), 0o400); err != nil {
		t.Fatal(err)
	}
	var diagnostics strings.Builder
	reportStaleIdentityAgent(&diagnostics)
	if !strings.Contains(diagnostics.String(), "Run 'flotte ssh-config install'") {
		t.Fatalf("diagnostics = %q, want manual step", diagnostics.String())
	}
}

func TestListenAgentCreatesAndCleansSocket(t *testing.T) {
	prefix := filepath.Join(shortTestDirectory(t), ".flotte", "agent")
	connectionHash := strings.Repeat("a", agentConnectionHashLength)
	listener, closeListener, err := listenAgent(prefix, connectionHash)
	if err != nil {
		t.Fatal(err)
	}
	defer closeListener()

	socketPath := agentEndpointPath(prefix, connectionHash)
	info, err := os.Lstat(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %o, want 600", info.Mode().Perm())
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	closeListener()
	if _, err := os.Lstat(socketPath); !os.IsNotExist(err) {
		t.Fatalf("socket still exists after cleanup: %v", err)
	}
}

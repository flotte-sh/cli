//go:build !windows

package sshagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/flotte-sh/cli/internal/client"
	clierrors "github.com/flotte-sh/cli/internal/errors"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// startServer runs an SSH server that only accepts certificates of authority and
// answers every command with the name of the logged-in user.
func startServer(t *testing.T, hostKey ssh.Signer, authority ssh.PublicKey) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	checker := &ssh.CertChecker{IsUserAuthority: func(key ssh.PublicKey) bool { return bytes.Equal(key.Marshal(), authority.Marshal()) }}
	config := &ssh.ServerConfig{PublicKeyCallback: checker.Authenticate}
	config.AddHostKey(hostKey)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go serveConnection(connection, config)
		}
	}()
	return listener.Addr().String()
}

func serveConnection(connection net.Conn, config *ssh.ServerConfig) {
	defer connection.Close()
	server, channels, requests, err := ssh.NewServerConn(connection, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for incoming := range channels {
		channel, channelRequests, err := incoming.Accept()
		if err != nil {
			return
		}
		for request := range channelRequests {
			_ = request.Reply(request.Type == "exec", nil)
			if request.Type == "exec" {
				_, _ = io.WriteString(channel, "logged in as "+server.User()+"\n")
				_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				_ = channel.Close()
				break
			}
		}
	}
}

func newOptions(t *testing.T, command ...string) (options Options, output *bytes.Buffer) {
	t.Helper()
	hostKey, authority := newSigner(t), newSigner(t)
	hostKeyLine := string(ssh.MarshalAuthorizedKey(hostKey.PublicKey()))
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input client.SshCertRequest
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Error(err)
		}
		if input.ServerUser != "alice" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"access denied"}`)
			return
		}
		publicKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(input.PublicKeyString))
		if err != nil {
			t.Error(err)
			return
		}
		certificate := &ssh.Certificate{
			Key: publicKey, CertType: ssh.UserCert, ValidPrincipals: []string{"alice"},
			ValidAfter:  uint64(time.Now().Add(-time.Second).Unix()),
			ValidBefore: uint64(time.Now().Add(time.Minute).Unix()),
		}
		if err := certificate.SignCert(rand.Reader, authority); err != nil {
			t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(client.SshCertResponse{Certificate: string(ssh.MarshalAuthorizedKey(certificate)), Hostkeys: []string{hostKeyLine}})
	}))
	t.Cleanup(api.Close)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("SSH_AUTH_SOCK", "/previous/agent.sock")
	t.Setenv("SSH_AGENT_PID", "1")
	output = &bytes.Buffer{}
	return Options{
		ServerURL: api.URL, Token: "token", User: "alice", Address: startServer(t, hostKey, authority.PublicKey()),
		Command: command, Input: strings.NewReader(""), Output: output, Errors: io.Discard,
	}, output
}

func expectNoSocketLeft(t *testing.T) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(os.TempDir(), "flotte-agent-*"))
	if err != nil || len(left) != 0 {
		t.Errorf("agent files left behind: %v, %v", left, err)
	}
}

func TestCommandConnectsWithOpenSSHThroughTheAgent(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("OpenSSH unavailable")
	}
	options, output := newOptions(t)
	_, port, err := net.SplitHostPort(options.Address)
	if err != nil {
		t.Fatal(err)
	}
	options.Command = []string{
		"ssh", "-F", "none", "-p", port, "-o", "BatchMode=yes", "-o", "IdentityFile=none",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "alice@127.0.0.1", "whoami",
	}
	if err := Run(t.Context(), options); err != nil {
		t.Fatal(err)
	}
	if output.String() != "logged in as alice\n" {
		t.Errorf("output = %q", output)
	}
	expectNoSocketLeft(t)
}

func TestCommandGetsOnlyTheFlotteAgent(t *testing.T) {
	options, output := newOptions(t, "sh", "-c", `printf '%s|%s|%s' "$SSH_AUTH_SOCK" "${SSH_AGENT_PID-unset}" "$1"; ls -ld "$(dirname "$SSH_AUTH_SOCK")" >&2`, "sh", "an argument; $HOME")
	var listing bytes.Buffer
	options.Errors = &listing
	if err := Run(t.Context(), options); err != nil {
		t.Fatal(err)
	}
	fields := strings.Split(output.String(), "|")
	if len(fields) != 3 || !strings.Contains(fields[0], "flotte-agent-") || fields[1] != "unset" || fields[2] != "an argument; $HOME" {
		t.Errorf("output = %q", output)
	}
	if !strings.HasPrefix(listing.String(), "drwx------") {
		t.Errorf("agent directory is not private: %s", listing.String())
	}
}

func TestCommandExitCodeIsKept(t *testing.T) {
	for script, want := range map[string]int{"exit 7": 7, "kill -TERM $$": 128 + int(syscall.SIGTERM)} {
		options, _ := newOptions(t, "sh", "-c", script)
		if code, ok := clierrors.ExitCode(Run(t.Context(), options)); !ok || code != want {
			t.Errorf("%q: exit code = %d, %v, want %d", script, code, ok, want)
		}
		expectNoSocketLeft(t)
	}
}

func TestCommandSurvivesCtrlC(t *testing.T) {
	ctx, interrupt := context.WithCancel(t.Context())
	started := filepath.Join(t.TempDir(), "started")
	resume := filepath.Join(t.TempDir(), "resume")
	options, output := newOptions(t, "sh", "-c", `touch "$1"; while [ ! -e "$2" ]; do sleep 0.05; done; test -S "$SSH_AUTH_SOCK" && echo finished`, "sh", started, resume)
	done := make(chan error, 1)
	go func() { done <- Run(ctx, options) }()
	waitForFile(t, started)
	interrupt()
	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(resume, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || output.String() != "finished\n" {
		t.Fatalf("error = %v, output = %q", err, output)
	}
}

func TestTerminationIsPassedToTheCommand(t *testing.T) {
	started := filepath.Join(t.TempDir(), "started")
	options, _ := newOptions(t, "sh", "-c", `trap 'exit 9' TERM; touch "$1"; while :; do sleep 0.05; done`, "sh", started)
	done := make(chan error, 1)
	go func() { done <- Run(t.Context(), options) }()
	waitForFile(t, started)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code, ok := clierrors.ExitCode(<-done); !ok || code != 9 {
		t.Errorf("exit code = %d, %v, want 9", code, ok)
	}
	expectNoSocketLeft(t)
}

func TestAgentWithoutCommandRunsUntilStopped(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	options, _ := newOptions(t)
	reader, writer := io.Pipe()
	options.Output = writer
	var instructions bytes.Buffer
	options.Errors = &instructions
	done := make(chan error, 1)
	go func() { done <- Run(ctx, options) }()

	var socket string
	if _, err := fmt.Fscanf(reader, "export SSH_AUTH_SOCK=%s\n", &socket); err != nil {
		t.Fatal(err)
	}
	connection, err := net.Dial("unix", strings.Trim(socket, "'"))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	keys, err := agent.NewClient(connection).List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys = %v, error = %v", keys, err)
	}
	stop()
	if err := <-done; err != nil {
		t.Errorf("stopping the agent returned %v", err)
	}
	_, port, _ := net.SplitHostPort(options.Address)
	for _, expected := range []string{"Press Ctrl+C to stop it", "open another terminal and run:", "ssh -p " + port + " alice@127.0.0.1\n"} {
		if !strings.Contains(instructions.String(), expected) {
			t.Errorf("instructions miss %q:\n%s", expected, &instructions)
		}
	}
	expectNoSocketLeft(t)
}

func TestExampleCommandLeavesOutTheDefaultPort(t *testing.T) {
	for address, want := range map[string]string{
		"web.example.com:22":   "ssh alice@web.example.com",
		"web.example.com:2222": "ssh -p 2222 alice@web.example.com",
		"[2001:db8::1]:22":     "ssh alice@2001:db8::1",
	} {
		if got, err := exampleCommand(Options{User: "alice", Address: address}); err != nil || got != want {
			t.Errorf("%s: example = %q, %v, want %q", address, got, err, want)
		}
	}
}

func TestCommandDoesNotStartWithoutAccess(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	options, _ := newOptions(t, "touch", marker)
	options.User = "root"
	if err := Run(t.Context(), options); err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Errorf("error = %v", err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Error("the command ran without a certificate")
	}
	expectNoSocketLeft(t)
}

func TestSocketDirectoryStaysShortEnough(t *testing.T) {
	parent := filepath.Join(t.TempDir(), strings.Repeat("long", 25))
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	directory, err := createSocketDirectory(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(directory)
	if len(socketPath(directory)) >= socketPathLimit {
		t.Errorf("socket path is too long: %s", socketPath(directory))
	}
	if left, _ := os.ReadDir(parent); len(left) != 0 {
		t.Errorf("unused directory left behind: %v", left)
	}
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			return
		}
	}
	t.Fatalf("%s did not appear", path)
}

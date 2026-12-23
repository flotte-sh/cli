//go:build !windows

package certificates

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/flotte-sh/cli/internal/apikey"
	"github.com/flotte-sh/cli/internal/auth"
	"github.com/flotte-sh/cli/internal/client"
	"github.com/flotte-sh/cli/internal/config"
	clierrors "github.com/flotte-sh/cli/internal/errors"
	"github.com/spf13/cobra"
	"github.com/zalando/go-keyring"
	"golang.org/x/crypto/ssh"
)

const (
	testAPIKey       = "flotte_0123456789abcdef0123456789abcdef_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE"
	testAPIKeySecret = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE"
)

type apiKeyFixture struct {
	home      string
	recorded  string
	serverURL string
	hostKey   ssh.PublicKey
	sshHost   string
	requests  []string
	status    int
	body      string
}

// newAPIKeyFixture puts a fake ssh on PATH that records its arguments and
// environment, and saves a session that no command may touch.
func newAPIKeyFixture(t *testing.T) *apiKeyFixture {
	t.Helper()
	f := &apiKeyFixture{home: t.TempDir(), recorded: t.TempDir(), status: http.StatusOK}
	t.Setenv("HOME", f.home)
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv(apikey.EnvironmentVariable, "  "+testAPIKey+"\n")
	keyring.MockInit()

	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = -G ]; then printf '%s\\n' \"$FAKE_SSH_CONFIG\"; exit 0; fi\n" +
		"env > '" + f.recorded + "/env'\nprintf '%s\\n' \"$@\" > '" + f.recorded + "/args'\n" +
		"echo ready\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	f.startSSHHost(t)
	server := httptest.NewServer(http.HandlerFunc(f.serveFlotte))
	t.Cleanup(server.Close)
	f.serverURL = server.URL
	if err := (&config.ClientConfig{FlotteUrl: server.URL}).Save(); err != nil {
		t.Fatal(err)
	}
	if err := auth.SaveToken(server.URL, "stored-session"); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *apiKeyFixture) startSSHHost(t *testing.T) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	f.hostKey = signer.PublicKey()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	f.sshHost = listener.Addr().String()
	serverConfig := &ssh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			_, _, _, _ = ssh.NewServerConn(connection, serverConfig)
			_ = connection.Close()
		}
	}()
}

func (f *apiKeyFixture) serveFlotte(writer http.ResponseWriter, request *http.Request) {
	f.requests = append(f.requests, fmt.Sprintf("%s %s authorization=%q session=%q", request.Method, request.URL.Path, request.Header.Get("Authorization"), request.Header.Get("X-flotte-token")))
	writer.WriteHeader(f.status)
	if f.body != "" {
		_, _ = writer.Write([]byte(f.body))
		return
	}
	_ = json.NewEncoder(writer).Encode(client.SshCertResponse{Certificate: "issued-certificate", Hostkeys: []string{string(ssh.MarshalAuthorizedKey(f.hostKey))}})
}

func (f *apiKeyFixture) run(t *testing.T, command *cobra.Command, args ...string) (string, error) {
	t.Helper()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs(args)
	err := command.ExecuteContext(t.Context())
	return output.String(), err
}

func (f *apiKeyFixture) recording(t *testing.T, name string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(f.recorded, name))
	if err != nil {
		t.Fatalf("the child process did not run: %v", err)
	}
	return string(content)
}

func (f *apiKeyFixture) assertOnlyCertificateRequest(t *testing.T) {
	t.Helper()
	want := fmt.Sprintf("POST /ssh/cert authorization=%q session=%q", "Bearer "+testAPIKey, "")
	if len(f.requests) != 1 || f.requests[0] != want {
		t.Fatalf("requests = %q, want only %q", f.requests, want)
	}
}

func (f *apiKeyFixture) assertKeyAndSessionUntouched(t *testing.T, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if strings.Contains(text, testAPIKeySecret) {
			t.Errorf("the API key leaked into %q", text)
		}
	}
	err := filepath.WalkDir(f.home, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if bytes.Contains(content, []byte(testAPIKeySecret)) {
			t.Errorf("the API key was written to %s", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if token, err := auth.LoadToken(f.serverURL); err != nil || token != "stored-session" {
		t.Errorf("stored session = %q, %v", token, err)
	}
}

func (f *apiKeyFixture) hostkeysArguments(connectionHash string) []string {
	return []string{"HOSTNAME", "example.test", "alice", f.hostKey.Type(), base64.StdEncoding.EncodeToString(f.hostKey.Marshal()), connectionHash}
}

func TestAPIKeyLegacySSH(t *testing.T) {
	f := newAPIKeyFixture(t)
	host, port, _ := net.SplitHostPort(f.sshHost)
	output, err := f.run(t, NewSSHCmd(&Root{}), "--legacy", "-p", port, "alice@"+host, "whoami")
	if err != nil {
		t.Fatal(err)
	}
	f.assertOnlyCertificateRequest(t)
	f.assertKeyAndSessionUntouched(t, output, f.recording(t, "env"), f.recording(t, "args"))
}

func TestAPIKeyHostkeysHook(t *testing.T) {
	f := newAPIKeyFixture(t)
	t.Setenv("TMPDIR", t.TempDir())
	executable := os.Args[0]
	t.Cleanup(func() { os.Args[0] = executable })
	os.Args[0] = filepath.Join(strings.Split(os.Getenv("PATH"), string(os.PathListSeparator))[0], "ssh")

	output, err := f.run(t, NewSSHHostkeysCmd(&Root{}), f.hostkeysArguments(strings.Repeat("a", 40))...)
	if err != nil {
		t.Fatal(err)
	}
	if want := "example.test " + string(ssh.MarshalAuthorizedKey(f.hostKey)); output != want {
		t.Fatalf("output = %q, want %q", output, want)
	}
	f.assertOnlyCertificateRequest(t)
	if args := f.recording(t, "args"); !strings.HasPrefix(args, "ssh-agent-serve\n") {
		t.Fatalf("agent arguments = %q", args)
	}
	f.assertKeyAndSessionUntouched(t, output, f.recording(t, "env"), f.recording(t, "args"))
}

func TestAPIKeyNativeSSHPassesTheKeyToTheHookOnly(t *testing.T) {
	f := newAPIKeyFixture(t)
	t.Setenv("FAKE_SSH_CONFIG", "sendenv LANG\nsendenv LC_*")
	output, err := f.run(t, NewSSHCmd(&Root{}), "alice@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.recording(t, "env"), testAPIKey) {
		t.Fatal("KnownHostsCommand would not find the API key")
	}
	if len(f.requests) != 0 {
		t.Fatalf("requests before the hook runs: %q", f.requests)
	}
	f.assertKeyAndSessionUntouched(t, output, f.recording(t, "args"))
}

func TestAPIKeyNativeSSHRefusesMatchingSendEnv(t *testing.T) {
	for _, pattern := range []string{"*", "FLOTTE_*", "FLOTTE_API_KEY", "FLOTTE_API_KE?"} {
		t.Run(pattern, func(t *testing.T) {
			f := newAPIKeyFixture(t)
			t.Setenv("FAKE_SSH_CONFIG", "sendenv LANG\nsendenv "+pattern)
			_, err := f.run(t, NewSSHCmd(&Root{}), "alice@example.test")
			if err == nil || !strings.Contains(err.Error(), "SendEnv "+pattern) {
				t.Fatalf("error = %v", err)
			}
			if _, err := os.Stat(filepath.Join(f.recorded, "args")); err == nil {
				t.Fatal("ssh connected although it would send the key")
			}
		})
	}
}

func TestAPIKeyErrorsNeverFallBackToALogin(t *testing.T) {
	for _, test := range []struct {
		name         string
		key          string
		status       int
		body         string
		want         string
		wantRequests int
	}{
		{name: "rejected", key: testAPIKey, status: 401, body: `{"error":"unauthorized"}`, want: "API key is invalid or expired", wantRequests: 1},
		{name: "missing scope", key: testAPIKey, status: 403, body: `{"error":"the API key lacks the scope ssh"}`, want: "the API key lacks the scope ssh", wantRequests: 1},
		{name: "malformed", key: "flotte_cut-off-secret", want: "does not contain a valid API key"},
		{name: "empty secret", key: "", want: "set but empty"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newAPIKeyFixture(t)
			f.status, f.body = test.status, test.body
			host, port, _ := net.SplitHostPort(f.sshHost)
			for name, run := range map[string]func() (string, error){
				"cert get": func() (string, error) {
					return f.run(t, NewCertCmd(&Root{}), "get", "alice@"+f.sshHost, "ssh-ed25519 AAAA")
				},
				"legacy": func() (string, error) {
					return f.run(t, NewSSHCmd(&Root{}), "--legacy", "-p", port, "alice@"+host)
				},
				"hook": func() (string, error) {
					return f.run(t, NewSSHHostkeysCmd(&Root{}), f.hostkeysArguments(strings.Repeat("b", 40))...)
				},
			} {
				t.Setenv(apikey.EnvironmentVariable, test.key)
				f.requests = nil
				output, err := run()
				message := output + clierrors.GetUserMessage(err)
				if !strings.Contains(message, test.want) {
					t.Errorf("%s: message = %q, want %q", name, message, test.want)
				}
				if len(f.requests) != test.wantRequests {
					t.Errorf("%s: requests = %q", name, f.requests)
				}
				if test.key != "" && strings.Contains(message+fmt.Sprint(err), test.key) {
					t.Errorf("%s: the message prints the key: %q", name, message)
				}
				f.assertKeyAndSessionUntouched(t, message, fmt.Sprint(err))
			}
		})
	}
}

func TestAPIKeyNativeSSHRejectsMalformedKeyBeforeConnecting(t *testing.T) {
	f := newAPIKeyFixture(t)
	t.Setenv(apikey.EnvironmentVariable, "flotte_cut-off-secret")
	_, err := f.run(t, NewSSHCmd(&Root{}), "alice@example.test")
	if err == nil || !strings.Contains(err.Error(), "does not contain a valid API key") || strings.Contains(err.Error(), "cut-off") {
		t.Fatalf("error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.recorded, "args")); err == nil {
		t.Fatal("ssh ran with a malformed key")
	}
}

func TestAPIKeyWithoutConfiguredServer(t *testing.T) {
	f := newAPIKeyFixture(t)
	path, err := config.GetStoragePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	_, err = f.run(t, NewCertCmd(&Root{}), "get", "alice@"+f.sshHost, "ssh-ed25519 AAAA")
	if err == nil || !strings.Contains(err.Error(), "flotte config --flotte-url") {
		t.Fatalf("error = %v", err)
	}
}

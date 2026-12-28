//go:build linux

// Package e2e runs the built flotte binary with a real sshd and real SSH
// clients. Only the Flotte API is replaced.
package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flotte-sh/cli/internal/client"
	"golang.org/x/crypto/ssh"
)

const (
	sessionToken   = "e2e-session-token"
	commandTimeout = 40 * time.Second
	// requiredVariable turns missing programs into failures, so that CI cannot
	// silently skip these tests.
	requiredVariable = "FLOTTE_E2E_REQUIRED"
)

var binary string

func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	directory, err := os.MkdirTemp("", "flotte-e2e-binary-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(directory)
	binary = filepath.Join(directory, "flotte")
	if output, err := exec.Command("go", "build", "-o", binary, "../../cmd/flotte").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build flotte: %v\n%s", err, output)
		return 1
	}
	return m.Run()
}

func requireProgram(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil && name == "sshd" {
		path, err = exec.LookPath("/usr/sbin/sshd")
	}
	if err != nil {
		skipOrFail(t, name+" is not installed")
	}
	return path
}

func skipOrFail(t *testing.T, reason string) {
	t.Helper()
	if os.Getenv(requiredVariable) != "" {
		t.Fatal(reason)
	}
	t.Skip(reason)
}

func newSigner(t *testing.T) (ssh.Signer, ed25519.PrivateKey) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer, private
}

func authorizedKey(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// sshServer is a real sshd that accepts only certificates of its authority.
type sshServer struct {
	host      string
	port      string
	hostKey   ssh.PublicKey
	authority ssh.Signer
}

func (s *sshServer) address() string { return net.JoinHostPort(s.host, s.port) }

func startSSHServer(t *testing.T) *sshServer {
	t.Helper()
	return startSSHServerOn(t, "127.0.0.1")
}

func startSSHServerOn(t *testing.T, host string) *sshServer {
	t.Helper()
	program := requireProgram(t, "sshd")
	if os.Geteuid() == 0 {
		if _, err := os.Stat("/run/sshd"); err != nil {
			skipOrFail(t, "sshd as root needs /run/sshd; run the tests as a normal user")
		}
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", host, err)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())

	directory := t.TempDir()
	hostSigner, hostPrivate := newSigner(t)
	authority, _ := newSigner(t)
	block, err := ssh.MarshalPrivateKey(hostPrivate, "")
	if err != nil {
		t.Fatal(err)
	}
	hostKeyFile := writeFile(t, filepath.Join(directory, "host_key"), string(pem.EncodeToMemory(block)))
	authorityFile := writeFile(t, filepath.Join(directory, "ca.pub"), authorizedKey(authority.PublicKey())+"\n")
	config := strings.Join([]string{
		"HostKey " + hostKeyFile,
		"TrustedUserCAKeys " + authorityFile,
		"AuthorizedKeysFile none",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"PermitRootLogin yes",
		"UsePAM no",
		"StrictModes no",
		"PidFile none",
		"Subsystem sftp internal-sftp",
		"",
	}, "\n")
	configFile := writeFile(t, filepath.Join(directory, "sshd_config"), config)
	// Newer versions block an address after failed logins, which these tests cause on purpose.
	withoutPenalties := writeFile(t, filepath.Join(directory, "sshd_config_without_penalties"), config+"PerSourcePenalties no\n")
	if exec.Command(program, "-t", "-f", withoutPenalties).Run() == nil {
		configFile = withoutPenalties
	}

	serveSSH(t, listener, program, configFile)
	return &sshServer{host: host, port: port, hostKey: hostSigner.PublicKey(), authority: authority}
}

// serveSSH starts one sshd per connection. The test keeps the port open itself,
// because a port that is only looked up for sshd can be taken by another test.
func serveSSH(t *testing.T, listener net.Listener, program, configFile string) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	logs := &lockedBuffer{}
	var connections sync.WaitGroup
	connections.Go(func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			socket, err := connection.(*net.TCPConn).File()
			_ = connection.Close()
			if err != nil {
				continue
			}
			connections.Go(func() {
				defer socket.Close()
				process := exec.CommandContext(ctx, program, "-i", "-e", "-f", configFile)
				process.Stdin, process.Stdout, process.Stderr = socket, socket, logs
				process.WaitDelay = time.Second
				_ = process.Run()
			})
		}
	})
	t.Cleanup(func() {
		_ = listener.Close()
		stop()
		connections.Wait()
		if t.Failed() {
			t.Logf("sshd log:\n%s", logs)
		}
	})
}

// flotteAPI issues real certificates for one SSH server.
type flotteAPI struct {
	url          string
	server       atomic.Pointer[sshServer]
	issued       atomic.Int32
	denied       atomic.Bool
	lifetime     atomic.Int64
	approvedKeys atomic.Pointer[[]string]
}

func startAPI(t *testing.T, server *sshServer) *flotteAPI {
	t.Helper()
	api := &flotteAPI{}
	api.server.Store(server)
	api.lifetime.Store(int64(time.Minute))
	api.approvedKeys.Store(&[]string{authorizedKey(server.hostKey)})
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-flotte-token") != sessionToken {
			http.Error(w, `{"error":"authentication required"}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/auth/me":
			_ = json.NewEncoder(w).Encode(client.UserInfoResponse{Authenticated: true})
		case "/ssh/cert":
			api.issue(t, w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(listener.Close)
	api.url = listener.URL
	return api
}

func (api *flotteAPI) issue(t *testing.T, w http.ResponseWriter, r *http.Request) {
	var request client.SshCertRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}
	if api.denied.Load() || request.ServerUser == "forbidden" {
		http.Error(w, `{"error":"access denied"}`, http.StatusForbidden)
		return
	}
	if strings.TrimSpace(request.ServerHostkey) != authorizedKey(api.server.Load().hostKey) {
		http.Error(w, `{"error":"server not found"}`, http.StatusNotFound)
		return
	}
	publicKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(request.PublicKeyString))
	if err != nil {
		http.Error(w, `{"error":"invalid public key"}`, http.StatusBadRequest)
		return
	}
	certificate := &ssh.Certificate{
		Key: publicKey, CertType: ssh.UserCert, KeyId: "flotte-e2e", ValidPrincipals: []string{request.ServerUser},
		ValidAfter:  uint64(time.Now().Add(-time.Minute).Unix()),
		ValidBefore: uint64(time.Now().Add(time.Duration(api.lifetime.Load())).Unix()),
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": "", "permit-agent-forwarding": "", "permit-port-forwarding": ""}},
	}
	if err := certificate.SignCert(rand.Reader, api.server.Load().authority); err != nil {
		t.Errorf("sign certificate: %v", err)
		return
	}
	api.issued.Add(1)
	_ = json.NewEncoder(w).Encode(client.SshCertResponse{
		Certificate: string(ssh.MarshalAuthorizedKey(certificate)),
		Hostkeys:    *api.approvedKeys.Load(),
	})
}

// workstation is the computer of a signed-in user.
type workstation struct {
	t           *testing.T
	home        string
	temporary   string
	user        string
	environment []string
	server      *sshServer
	api         *flotteAPI
}

func newWorkstation(t *testing.T) *workstation {
	t.Helper()
	return newWorkstationFor(t, startSSHServer(t))
}

func newWorkstationFor(t *testing.T, server *sshServer) *workstation {
	t.Helper()
	requireProgram(t, "ssh")
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	// Unix socket paths are limited, and test names make t.TempDir too long.
	temporary, err := os.MkdirTemp("/tmp", "e2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(temporary) })

	w := &workstation{t: t, home: t.TempDir(), temporary: temporary, user: current.Username, server: server, api: startAPI(t, server)}
	w.signIn(w.api.url, sessionToken)
	w.environment = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + w.home,
		"TMPDIR=" + temporary,
		"TERM=dumb",
		"LC_ALL=C",
		"MARKER=kept",
		"SSH_AUTH_SOCK=/nonexistent/own-agent.sock",
		"SSH_AGENT_PID=1",
		// Keeps the CLI away from the keyring of the developer who runs the tests.
		"DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent",
	}
	return w
}

func (w *workstation) signIn(serverURL, token string) {
	w.t.Helper()
	for name, content := range map[string]map[string]string{
		"config.json": {"flotteUrl": serverURL},
		".token.json": {"token": token, "server": serverURL},
	} {
		data, err := json.Marshal(content)
		if err != nil {
			w.t.Fatal(err)
		}
		writeFile(w.t, filepath.Join(w.home, ".flotte", name), string(data))
	}
}

func (w *workstation) target() string { return w.user + "@" + w.server.address() }

func (w *workstation) sshOptions() []string {
	return []string{
		"-F", "none", "-o", "Port=" + w.server.port, "-o", "BatchMode=yes", "-o", "IdentityFile=none", "-o", "LogLevel=ERROR",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + w.knownHosts(), "-o", "GlobalKnownHostsFile=/dev/null",
	}
}

func (w *workstation) knownHosts() string {
	line := fmt.Sprintf("[%s]:%s %s\n", w.server.host, w.server.port, authorizedKey(w.server.hostKey))
	return writeFile(w.t, filepath.Join(w.home, "known_hosts"), line)
}

func (w *workstation) ssh(user string, command ...string) []string {
	arguments := append([]string{"ssh"}, w.sshOptions()...)
	return append(append(arguments, user+"@"+w.server.host), command...)
}

type result struct {
	stdout string
	stderr string
	code   int
}

func (w *workstation) command(program string, arguments ...string) *exec.Cmd {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	w.t.Cleanup(cancel)
	command := exec.CommandContext(ctx, program, arguments...)
	command.Env = w.environment
	command.Dir = w.home
	command.WaitDelay = 5 * time.Second
	return command
}

func (w *workstation) flotte(arguments ...string) *exec.Cmd {
	return w.command(binary, arguments...)
}

func run(t *testing.T, command *exec.Cmd) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err := command.Run()
	if command.ProcessState == nil {
		t.Fatalf("%v did not run: %v", command.Args, err)
	}
	return result{stdout: stdout.String(), stderr: stderr.String(), code: command.ProcessState.ExitCode()}
}

// agent runs command through "flotte agent" and expects it to succeed.
func (w *workstation) agent(command ...string) result {
	w.t.Helper()
	got := run(w.t, w.flotte(append([]string{"agent", w.target()}, command...)...))
	if got.code != 0 {
		w.t.Fatalf("flotte agent %q: exit code %d\nstdout: %s\nstderr: %s", command, got.code, got.stdout, got.stderr)
	}
	return got
}

func (w *workstation) expectNoAgentLeft() {
	w.t.Helper()
	left, err := filepath.Glob(filepath.Join(w.temporary, "flotte-agent-*"))
	if err != nil || len(left) != 0 {
		w.t.Errorf("agent files left behind: %v, %v", left, err)
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if done() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

type lockedBuffer struct {
	mutex  sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(data []byte) (int, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.buffer.Write(data)
}

func (b *lockedBuffer) String() string {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.buffer.String()
}

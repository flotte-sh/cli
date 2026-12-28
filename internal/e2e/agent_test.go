//go:build linux

package e2e

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestSSHLogsInThroughTheAgent(t *testing.T) {
	t.Parallel()
	w := newWorkstation(t)
	if got := w.agent(w.ssh(w.user, "id", "-un")...); got.stdout != w.user+"\n" || got.stderr != "" {
		t.Errorf("result = %+v", got)
	}
	w.expectNoAgentLeft()

	if got := run(t, w.command("ssh", w.ssh(w.user, "id")[1:]...)); got.code != 255 {
		t.Errorf("login without the agent: %+v, want it refused", got)
	}
}

func TestLoginOverIPv6(t *testing.T) {
	t.Parallel()
	w := newWorkstationFor(t, startSSHServerOn(t, "::1"))
	if got := w.agent(w.ssh(w.user, "echo", "ok")...); got.stdout != "ok\n" {
		t.Errorf("result = %+v", got)
	}
}

func TestExitCodes(t *testing.T) {
	t.Parallel()
	w := newWorkstation(t)
	for name, tc := range map[string]struct {
		command []string
		want    int
	}{
		"success":              {[]string{"true"}, 0},
		"failure":              {[]string{"false"}, 1},
		"own code":             {[]string{"sh", "-c", "exit 42"}, 42},
		"remote code":          {w.ssh(w.user, "exit 7"), 7},
		"killed by a signal":   {[]string{"sh", "-c", "kill -KILL $$"}, 128 + int(syscall.SIGKILL)},
		"refused by sshd":      {w.ssh("somebody-else", "id"), 255},
		"command not found":    {[]string{"flotte-no-such-command"}, 1},
		"command not runnable": {[]string{w.home}, 1},
	} {
		got := run(t, w.flotte(append([]string{"agent", w.target()}, tc.command...)...))
		if got.code != tc.want {
			t.Errorf("%s: %+v, want exit code %d", name, got, tc.want)
		}
		if name == "own code" && got.stderr != "" {
			t.Errorf("flotte commented on the exit code of the command: %q", got.stderr)
		}
		if name == "command not found" && !strings.Contains(got.stderr, "flotte-no-such-command") {
			t.Errorf("the error does not name the missing command: %q", got.stderr)
		}
	}
	w.expectNoAgentLeft()
}

func TestCopyFiles(t *testing.T) {
	t.Parallel()
	content := make([]byte, 3<<20)
	if _, err := rand.Read(content); err != nil {
		t.Fatal(err)
	}
	for name, commands := range map[string]func(w *workstation, local, remote, back string) [][]string{
		"scp": func(w *workstation, local, remote, back string) [][]string {
			scp := append([]string{"scp"}, w.sshOptions()...)
			host := w.user + "@" + w.server.host + ":"
			return [][]string{append(scp[:len(scp):len(scp)], local, host+remote), append(scp[:len(scp):len(scp)], host+remote, back)}
		},
		"sftp": func(w *workstation, local, remote, back string) [][]string {
			batch := writeFile(w.t, filepath.Join(w.home, "batch"), fmt.Sprintf("put %q %q\nget %q %q\n", local, remote, remote, back))
			return [][]string{append(append([]string{"sftp"}, w.sshOptions()...), "-b", batch, w.user+"@"+w.server.host)}
		},
		"rsync": func(w *workstation, local, remote, back string) [][]string {
			host := w.user + "@" + w.server.host + ":"
			shell := strings.Join(append([]string{"ssh"}, w.sshOptions()...), " ")
			return [][]string{{"rsync", "-a", "-e", shell, local, host + remote}, {"rsync", "-a", "-e", shell, host + remote, back}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			requireProgram(t, name)
			w := newWorkstation(t)
			remote := filepath.Join(t.TempDir(), "remote")
			local := writeFile(t, filepath.Join(w.home, "local"), string(content))
			back := filepath.Join(w.home, "back")
			for _, command := range commands(w, local, remote, back) {
				w.agent(command...)
			}
			for _, path := range []string{remote, back} {
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, content) {
					t.Errorf("%s: %d bytes, %v, want an identical copy", path, len(got), err)
				}
			}
		})
	}
}

func TestGitCloneAndPush(t *testing.T) {
	t.Parallel()
	requireProgram(t, "git")
	w := newWorkstation(t)
	w.environment = append(w.environment,
		"GIT_SSH_COMMAND="+strings.Join(append([]string{"ssh"}, w.sshOptions()...), " "), "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=e2e", "GIT_AUTHOR_EMAIL=e2e@example.com", "GIT_COMMITTER_NAME=e2e", "GIT_COMMITTER_EMAIL=e2e@example.com")
	repository := filepath.Join(t.TempDir(), "repository.git")
	if got := run(t, w.command("git", "init", "-q", "--bare", "-b", "main", repository)); got.code != 0 {
		t.Fatalf("init: %+v", got)
	}
	script := `set -e; git clone -q "$1" work; cd work; git checkout -q -b main; echo hello > file; git add file; git commit -q -m first; git push -q origin main`
	w.agent("sh", "-c", script, "sh", "ssh://"+w.target()+repository)
	if got := run(t, w.command("git", "--git-dir", repository, "log", "--format=%s", "main")); got.stdout != "first\n" {
		t.Errorf("pushed history = %+v", got)
	}
}

func TestDataPassesThroughUnchanged(t *testing.T) {
	t.Parallel()
	w := newWorkstation(t)
	data := make([]byte, 2<<20)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	command := w.flotte(append([]string{"agent", w.target()}, w.ssh(w.user, "cat; echo problem >&2")...)...)
	command.Stdin = bytes.NewReader(data)
	got := run(t, command)
	if got.code != 0 || got.stdout != string(data) || got.stderr != "problem\n" {
		t.Errorf("exit code %d, %d of %d bytes, stderr %q", got.code, len(got.stdout), len(data), got.stderr)
	}
}

func TestArgumentsReachTheCommandUnchanged(t *testing.T) {
	t.Parallel()
	w := newWorkstation(t)
	arguments := []string{"--help", "-v", "--", "two words", "", "$HOME `id` ; * \"'\\", "line\nbreak", "ü"}
	want := strings.Join(arguments, "|") + "|"
	for _, separator := range [][]string{nil, {"--"}} {
		command := append(append([]string{}, separator...), append([]string{"sh", "-c", `printf '%s|' "$@"`, "sh"}, arguments...)...)
		if got := w.agent(command...); got.stdout != want {
			t.Errorf("separator %q: arguments = %q, want %q", separator, got.stdout, want)
		}
	}
}

func TestEnvironmentOfTheCommand(t *testing.T) {
	t.Parallel()
	w := newWorkstation(t)
	got := w.agent("sh", "-c", `env; stat -c 'socket %a %U' "$SSH_AUTH_SOCK"; stat -c 'directory %a %U' "$(dirname "$SSH_AUTH_SOCK")"`)
	for _, expected := range []string{"MARKER=kept\n", "HOME=" + w.home + "\n", "SSH_AUTH_SOCK=" + w.temporary + "/flotte-agent-", "socket 600 " + w.user + "\n", "directory 700 " + w.user + "\n"} {
		if !strings.Contains(got.stdout, expected) {
			t.Errorf("missing %q in:\n%s", expected, got.stdout)
		}
	}
	for _, unexpected := range []string{"own-agent.sock", "SSH_AGENT_PID", sessionToken} {
		if strings.Contains(got.stdout, unexpected) {
			t.Errorf("the command got %q:\n%s", unexpected, got.stdout)
		}
	}
	if strings.Count(got.stdout, "SSH_AUTH_SOCK=") != 1 {
		t.Errorf("SSH_AUTH_SOCK is not set exactly once:\n%s", got.stdout)
	}
}

func TestAgentOffersOnlyTheCertificateAndIsReadOnly(t *testing.T) {
	t.Parallel()
	requireProgram(t, "ssh-add")
	requireProgram(t, "ssh-keygen")
	w := newWorkstation(t)

	listed := w.agent("ssh-add", "-L").stdout
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(listed))
	if err != nil || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("identities = %q, %v, want exactly one", listed, err)
	}
	certificate, ok := key.(*ssh.Certificate)
	if !ok || len(certificate.ValidPrincipals) != 1 || certificate.ValidPrincipals[0] != w.user {
		t.Errorf("identity = %q, want a certificate for %s", listed, w.user)
	}

	for name, script := range map[string]string{
		"add a key":       `ssh-keygen -q -t ed25519 -N "" -f key && ssh-add key`,
		"remove all keys": `ssh-add -D`,
	} {
		if got := run(t, w.flotte("agent", w.target(), "sh", "-c", script)); got.code == 0 {
			t.Errorf("%s was accepted: %+v", name, got)
		}
	}
}

func TestCertificateIsReusedAndRenewed(t *testing.T) {
	t.Parallel()
	w := newWorkstation(t)
	login := strings.Join(shellQuoted(w.ssh(w.user, "true")), " ")

	w.agent("sh", "-ec", strings.Repeat(login+"; ", 3))
	if issued := w.api.issued.Load(); issued != 1 {
		t.Errorf("three logins used %d certificates, want 1", issued)
	}

	w.api.issued.Store(0)
	w.api.lifetime.Store(int64(3 * time.Second))
	w.agent("sh", "-ec", login+"; sleep 5; "+login)
	if issued := w.api.issued.Load(); issued < 2 {
		t.Errorf("the login after the expiry used %d certificates, want a new one", issued)
	}
}

func TestAccessRemovedWhileTheCommandRuns(t *testing.T) {
	t.Parallel()
	w := newWorkstation(t)
	w.api.lifetime.Store(int64(3 * time.Second))
	login := strings.Join(shellQuoted(w.ssh(w.user, "echo logged in")), " ")
	resume := filepath.Join(w.home, "resume")

	command := w.flotte("agent", w.target(), "sh", "-c", login+`; while [ ! -e "$1" ]; do sleep 0.1; done; `+login+`; echo "second login: $?"`, "sh", resume)
	stdout := &lockedBuffer{}
	command.Stdout, command.Stderr = stdout, &lockedBuffer{}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first login", func() bool { return strings.Contains(stdout.String(), "logged in") })
	w.api.denied.Store(true)
	time.Sleep(4 * time.Second)
	writeFile(t, resume, "")
	if err := command.Wait(); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "logged in\nsecond login: 255\n" {
		t.Errorf("output = %q, want the second login refused", stdout)
	}
}

func TestParallelLoginsShareTheAgent(t *testing.T) {
	t.Parallel()
	w := newWorkstation(t)
	login := strings.Join(shellQuoted(w.ssh(w.user, "echo ok")), " ")
	got := w.agent("sh", "-c", strings.Repeat(login+" & ", 15)+"wait")
	if got.stdout != strings.Repeat("ok\n", 15) {
		t.Errorf("result = %+v, want 15 logins", got)
	}
	if issued := w.api.issued.Load(); issued != 1 {
		t.Errorf("used %d certificates, want 1", issued)
	}
}

func TestAgentsForTwoServersAreIndependent(t *testing.T) {
	t.Parallel()
	first, second := newWorkstation(t), newWorkstation(t)
	var both sync.WaitGroup
	for _, w := range []*workstation{first, second} {
		both.Go(func() {
			if got := run(t, w.flotte(append([]string{"agent", w.target()}, w.ssh(w.user, "sleep 1; echo ok")...)...)); got.stdout != "ok\n" {
				t.Errorf("result = %+v", got)
			}
		})
	}
	both.Wait()

	wrongServer := append([]string{"agent", first.target()}, second.ssh(second.user, "id")...)
	if got := run(t, first.flotte(wrongServer...)); got.code != 255 {
		t.Errorf("the certificate for one server opened another one: %+v", got)
	}
}

func TestAgentCanBeForwarded(t *testing.T) {
	t.Parallel()
	w := newWorkstation(t)
	inner := strings.Join(shellQuoted(w.ssh(w.user, "echo second hop")), " ")
	outer := w.ssh(w.user, inner)
	if got := w.agent(append([]string{"ssh", "-A"}, outer[1:]...)...); got.stdout != "second hop\n" {
		t.Errorf("result = %+v", got)
	}
}

func TestCommandDoesNotStartWithoutAccess(t *testing.T) {
	t.Parallel()
	server := startSSHServer(t)
	const closedAddress = "127.0.0.1:1"
	otherKey, _ := newSigner(t)

	for name, tc := range map[string]struct {
		target  func(w *workstation) string
		prepare func(w *workstation)
		stderr  string
	}{
		"access denied": {func(w *workstation) string { return "forbidden@" + server.address() }, nil, "access denied"},
		"server unknown to Flotte": {nil, func(w *workstation) {
			w.api.server.Store(&sshServer{hostKey: otherKey.PublicKey(), authority: otherKey})
		}, "server not found"},
		"unexpected host key":      {nil, func(w *workstation) { w.api.approvedKeys.Store(&[]string{authorizedKey(otherKey.PublicKey())}) }, "not approved"},
		"certificate already over": {nil, func(w *workstation) { w.api.lifetime.Store(int64(-time.Second)) }, "certificate"},
		"SSH server unreachable":   {func(w *workstation) string { return w.user + "@" + closedAddress }, nil, "host key"},
		"Flotte unreachable":       {nil, func(w *workstation) { w.signIn("http://"+closedAddress, sessionToken) }, ""},
		"Flotte not set up":        {nil, func(w *workstation) { _ = os.RemoveAll(filepath.Join(w.home, ".flotte")) }, "flotte setup"},
		"target without user":      {func(w *workstation) string { return server.address() }, nil, "user@server"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorkstationFor(t, server)
			if tc.prepare != nil {
				tc.prepare(w)
			}
			target := w.target()
			if tc.target != nil {
				target = tc.target(w)
			}
			marker := filepath.Join(w.home, "started")
			got := run(t, w.flotte("agent", target, "touch", marker))
			if got.code != 1 || got.stdout != "" || !strings.Contains(got.stderr, "Error:") || !strings.Contains(got.stderr, tc.stderr) {
				t.Errorf("result = %+v, want exit code 1 and an error with %q", got, tc.stderr)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Error("the command started")
			}
			w.expectNoAgentLeft()
		})
	}
}

func TestAgentWithoutCommand(t *testing.T) {
	for name, stop := range map[string]syscall.Signal{"Ctrl+C": syscall.SIGINT, "terminate": syscall.SIGTERM, "terminal closed": syscall.SIGHUP} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorkstation(t)
			command := w.flotte("agent", w.target())
			stderr := &lockedBuffer{}
			command.Stderr = stderr
			stdout, err := command.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(stdout)
			exportLine, err := reader.ReadString('\n')
			if err != nil || !strings.HasPrefix(exportLine, "export SSH_AUTH_SOCK=") {
				t.Fatalf("first line = %q, %v\n%s", exportLine, err, stderr)
			}

			otherTerminal := func() result {
				login := strings.Join(shellQuoted(w.ssh(w.user, "echo ok")), " ")
				return run(t, w.command("sh", "-c", exportLine+login))
			}
			if got := otherTerminal(); got.stdout != "ok\n" {
				t.Errorf("login from another terminal: %+v", got)
			}
			waitFor(t, "the instructions", func() bool { return strings.Contains(stderr.String(), "ssh -p "+w.server.port) })
			if !strings.Contains(stderr.String(), "Press Ctrl+C") {
				t.Errorf("instructions = %q", stderr)
			}

			if err := command.Process.Signal(stop); err != nil {
				t.Fatal(err)
			}
			rest, _ := io.ReadAll(reader)
			if err := command.Wait(); err != nil || len(rest) != 0 {
				t.Errorf("stopping: %v, more output %q", err, rest)
			}
			w.expectNoAgentLeft()
			if got := otherTerminal(); got.code != 255 {
				t.Errorf("login after the agent stopped: %+v, want it refused", got)
			}
		})
	}
}

func TestSignalsReachTheCommand(t *testing.T) {
	for _, signal := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(signal.String(), func(t *testing.T) {
			t.Parallel()
			w := newWorkstation(t)
			started := filepath.Join(w.home, "started")
			script := `trap 'exit 21' TERM; trap 'exit 22' HUP; touch "$1"; while :; do sleep 0.1; done`
			command := w.flotte("agent", w.target(), "sh", "-c", script, "sh", started)
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "the command to start", func() bool { _, err := os.Stat(started); return err == nil })
			if err := command.Process.Signal(signal); err != nil {
				t.Fatal(err)
			}
			_ = command.Wait()
			if want := map[syscall.Signal]int{syscall.SIGTERM: 21, syscall.SIGHUP: 22}[signal]; command.ProcessState.ExitCode() != want {
				t.Errorf("exit code = %d, want %d", command.ProcessState.ExitCode(), want)
			}
			w.expectNoAgentLeft()
		})
	}
}

func TestCtrlCStopsOnlyWhatRunsInTheTerminal(t *testing.T) {
	t.Parallel()
	w := newWorkstation(t)
	login := strings.Join(shellQuoted(w.ssh(w.user, "echo still logged in as")), " ")
	script := `trap 'echo interrupted; go=1' INT; echo ready; while [ -z "$go" ]; do sleep 0.1; done; ` + login + ` "$LOGNAME"; exit 5`
	command := w.flotte("agent", w.target(), "sh", "-c", script)
	terminal := startInTerminal(t, command)
	terminal.waitFor("ready")
	terminal.write("\x03")
	terminal.waitFor("interrupted")
	terminal.waitFor("still logged in as")
	_ = command.Wait()
	if command.ProcessState.ExitCode() != 5 {
		t.Errorf("exit code = %d, want 5\n%s", command.ProcessState.ExitCode(), terminal.output)
	}
	w.expectNoAgentLeft()
}

func TestInteractiveShell(t *testing.T) {
	t.Parallel()
	requireProgram(t, "bash")
	w := newWorkstation(t)
	w.environment = append(w.environment, "PS1=prompt> ")
	command := w.flotte("agent", w.target(), "bash", "--norc", "--noprofile", "-i")
	terminal := startInTerminal(t, command)
	terminal.waitFor("prompt> ")
	terminal.write("sleep 20\r")
	time.Sleep(300 * time.Millisecond)
	terminal.write("\x03")
	terminal.waitFor("prompt> ")
	terminal.write("ssh-add -l | grep -c CERT | sed s/^/certificates=/\r")
	terminal.waitFor("certificates=1")
	terminal.write(strings.Join(shellQuoted(w.ssh(w.user, "expr 40 + 2")), " ") + "\r")
	terminal.waitFor("\n42")
	terminal.waitFor("prompt> ")
	terminal.write("exit 6\r")
	_ = command.Wait()
	if command.ProcessState.ExitCode() != 6 {
		t.Errorf("exit code = %d, want 6\n%s", command.ProcessState.ExitCode(), terminal.output)
	}
	w.expectNoAgentLeft()
}

func shellQuoted(arguments []string) []string {
	quoted := make([]string, len(arguments))
	for i, argument := range arguments {
		quoted[i] = "'" + strings.ReplaceAll(argument, "'", `'\''`) + "'"
	}
	return quoted
}

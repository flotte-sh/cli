// Package sshagent offers Flotte certificates for one server to any program
// that supports SSH_AUTH_SOCK.
package sshagent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/flotte-sh/cli/integrations/internal/agentserver"
	"github.com/flotte-sh/cli/integrations/internal/certagent"
	"github.com/flotte-sh/cli/integrations/internal/target"
	clierrors "github.com/flotte-sh/cli/internal/errors"
	"github.com/flotte-sh/cli/internal/sshhelper"
)

const (
	socketVariable = "SSH_AUTH_SOCK"
	pidVariable    = "SSH_AGENT_PID"
	defaultSSHPort = 22
)

type Options struct {
	ServerURL string
	Token     string
	User      string
	Address   string
	// Command runs with the agent in its environment. Without a command, the
	// agent runs until ctx ends or the process is asked to stop.
	Command []string
	Input   io.Reader
	Output  io.Writer
	Errors  io.Writer
}

func Run(ctx context.Context, options Options) error {
	if _, _, err := target.Split(options.Address); err != nil {
		return err
	}
	hostKeyLine, err := sshhelper.QueryServerHostkey(options.Address)
	if err != nil {
		return fmt.Errorf("get server host key: %w", err)
	}
	_, sessionPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate agent session key: %w", err)
	}

	// Ctrl+C belongs to the command once it runs, so the agent must outlive ctx.
	agentCtx, stopAgent := context.WithCancel(context.WithoutCancel(ctx))
	defer stopAgent()
	detach := context.AfterFunc(ctx, stopAgent)

	certificateAgent := certagent.New(agentCtx, certagent.Config{
		ServerURL: options.ServerURL,
		Token:     options.Token,
		User:      options.User,
		Errors:    options.Errors,
	}, hostKeyLine, sessionPrivateKey)
	defer certificateAgent.Close()
	if _, err := certificateAgent.List(); err != nil {
		return fmt.Errorf("get a certificate for %s@%s: %w", options.User, options.Address, err)
	}

	listener, socket, closeListener, err := listen()
	if err != nil {
		return err
	}
	defer closeListener()
	agentDone := make(chan error, 1)
	go func() { agentDone <- agentserver.Serve(agentCtx, listener, certificateAgent) }()
	defer func() {
		stopAgent()
		<-agentDone
	}()

	if len(options.Command) == 0 {
		return serveUntilStopped(ctx, options, socket, agentDone)
	}
	if !detach() {
		return ctx.Err()
	}
	return runCommand(options, socket)
}

func serveUntilStopped(ctx context.Context, options Options, socket string, agentDone chan error) error {
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	example, err := exampleCommand(options)
	if err != nil {
		return err
	}
	// Only the line to copy goes to the output, so that scripts can read it.
	fmt.Fprintf(options.Errors, "The agent for %s@%s is running. Press Ctrl+C to stop it.\n\nTo use it, open another terminal and run:\n\n", options.User, options.Address)
	fmt.Fprintln(options.Output, exportLine(socket))
	fmt.Fprintf(options.Errors, "%s\nThen connect from that terminal, for example:\n\n%s\n\n", alternativeShellHint(socket), example)
	select {
	case <-ctx.Done():
		return nil
	case err := <-agentDone:
		agentDone <- nil
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
}

func exampleCommand(options Options) (string, error) {
	host, port, err := target.Split(options.Address)
	if err != nil {
		return "", err
	}
	if port == defaultSSHPort {
		return fmt.Sprintf("ssh %s@%s", options.User, host), nil
	}
	return fmt.Sprintf("ssh -p %d %s@%s", port, options.User, host), nil
}

func runCommand(options Options, socket string) error {
	process := exec.Command(options.Command[0], options.Command[1:]...) // #nosec G204 -- Runs the command the CLI user typed, without a shell.
	process.Stdin = options.Input
	process.Stdout = options.Output
	process.Stderr = options.Errors
	process.Env = commandEnvironment(os.Environ(), socket)

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)
	if err := process.Start(); err != nil {
		return fmt.Errorf("start %s: %w", options.Command[0], err)
	}
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		for {
			select {
			case received := <-signals:
				_ = process.Process.Signal(received)
			case <-finished:
				return
			}
		}
	}()

	err := process.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return &clierrors.ExitError{Code: exitCode(exit)}
	}
	return err
}

func exitCode(exit *exec.ExitError) int {
	if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return exit.ExitCode()
}

// commandEnvironment also drops SSH_AGENT_PID, which would point to another agent.
func commandEnvironment(environment []string, socket string) []string {
	result := make([]string, 0, len(environment)+1)
	for _, entry := range environment {
		name, _, _ := strings.Cut(entry, "=")
		if !strings.EqualFold(name, socketVariable) && !strings.EqualFold(name, pidVariable) {
			result = append(result, entry)
		}
	}
	return append(result, socketVariable+"="+socket)
}

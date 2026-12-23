//go:build !windows

package openssh

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "ssh-agent-serve" {
		if err := Serve(context.Background(), os.Stdin, os.Stdout, os.Args[2]); err != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

func TestStartAgentWithCertificateReplacesRunningAgent(t *testing.T) {
	executablePath, connectionHash := prepareAgentProcessTest(t)
	if err := StartAgent(executablePath, connectionHash, Credential{}); err != nil {
		t.Fatal(err)
	}
	openConnection := dialTestAgent(t, connectionHash)
	assertAgentKeyCount(t, openConnection, 0)

	for _, call := range []string{"hostname", "address"} {
		if err := StartAgent(executablePath, connectionHash, Credential{Certificate: newTestCertificate(t)}); err != nil {
			t.Fatalf("%s lookup: %v", call, err)
		}
		assertAgentKeyCount(t, dialTestAgent(t, connectionHash), 1)
	}
	assertAgentKeyCount(t, openConnection, 0)
}

func TestStartAgentWithoutCertificateKeepsRunningAgent(t *testing.T) {
	executablePath, connectionHash := prepareAgentProcessTest(t)
	if err := StartAgent(executablePath, connectionHash, Credential{Certificate: newTestCertificate(t)}); err != nil {
		t.Fatal(err)
	}
	if err := StartAgent(executablePath, connectionHash, Credential{}); err != nil {
		t.Fatal(err)
	}
	assertAgentKeyCount(t, dialTestAgent(t, connectionHash), 1)
}

func TestStartAgentReportsLostCertificateWhileAgentRuns(t *testing.T) {
	executablePath, connectionHash := prepareAgentProcessTest(t)
	if err := StartAgent(executablePath, connectionHash, Credential{}); err != nil {
		t.Fatal(err)
	}
	if err := StartAgent(executablePath, connectionHash, Credential{Certificate: "invalid"}); err == nil {
		t.Fatal("lost certificate was hidden by the running agent")
	}
}

func prepareAgentProcessTest(t *testing.T) (executablePath, connectionHash string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("SSH_AUTH_SOCK", "")
	executablePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var nonce [agentConnectionHashLength / 2]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	connectionHash = hex.EncodeToString(nonce[:])
	prefix, err := agentEndpointPrefix()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(agentEndpointPath(prefix, connectionHash)) })
	return executablePath, connectionHash
}

func newTestCertificate(t *testing.T) string {
	t.Helper()
	private, err := LoadCLIPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
	if err := certificate.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(certificate))
}

func dialTestAgent(t *testing.T, connectionHash string) agent.Agent {
	t.Helper()
	prefix, err := agentEndpointPrefix()
	if err != nil {
		t.Fatal(err)
	}
	connection, err := net.Dial("unix", agentEndpointPath(prefix, connectionHash))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return agent.NewClient(connection)
}

func assertAgentKeyCount(t *testing.T, client agent.Agent, want int) {
	t.Helper()
	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != want {
		t.Fatalf("agent lists %d keys, want %d", len(keys), want)
	}
}

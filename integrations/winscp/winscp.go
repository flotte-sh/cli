package winscp

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/flotte-sh/cli/integrations/internal/certagent"
	"github.com/flotte-sh/cli/integrations/internal/target"
	"golang.org/x/crypto/ssh"
)

type Options struct {
	Executable string
	ServerURL  string
	Token      string
	User       string
	Address    string
	Input      io.Reader
	Output     io.Writer
	Errors     io.Writer
}

func winSCPSessionURL(loginUser, address string) (string, error) {
	if loginUser == "" || strings.Contains(loginUser, ";") || strings.ContainsFunc(loginUser, unicode.IsControl) {
		return "", fmt.Errorf("invalid WinSCP username")
	}
	host, port, err := target.Split(address)
	if err != nil {
		return "", fmt.Errorf("invalid WinSCP target: %w", err)
	}
	session := url.URL{Scheme: "sftp", User: url.User(loginUser), Host: net.JoinHostPort(host, strconv.Itoa(port)), Path: "/"}
	return session.String(), nil
}

func approvedHostKeyFingerprints(presentedHostKey string, approvedHostKeys []ssh.PublicKey) (string, error) {
	approvedHostKeyLines := make([]string, 0, len(approvedHostKeys))
	for _, approvedHostKey := range approvedHostKeys {
		if approvedHostKey == nil {
			return "", fmt.Errorf("server returned an invalid host key")
		}
		approvedHostKeyLines = append(approvedHostKeyLines, string(ssh.MarshalAuthorizedKey(approvedHostKey)))
	}
	return certagent.WinSCPHostFingerprints(presentedHostKey, approvedHostKeyLines)
}

func launchArguments(sessionURL, presentedHostKey string, approvedHostKeys []ssh.PublicKey) ([]string, error) {
	fingerprints, err := approvedHostKeyFingerprints(presentedHostKey, approvedHostKeys)
	if err != nil {
		return nil, err
	}
	return []string{
		sessionURL,
		"/newinstance",
		"/ini=nul",
		"/hostkey=" + fingerprints,
		"/rawsettings", "TryAgent=on", "AgentFwd=off", "AuthGSSAPI=off", "AuthKI=off",
		"/rawconfig", `Interface\AuthAgent=0`,
	}, nil
}

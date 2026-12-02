package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
)

const AllowInsecureHTTPEnv = "FLOTTE_ALLOW_INSECURE_HTTP"

var ErrInsecureHTTP = errors.New("plain http:// is only accepted for this computer (localhost, 127.0.0.0/8, [::1]) because the session token and SSH certificates would cross the network unencrypted - use https://, or set " + AllowInsecureHTTPEnv + "=1 for an isolated lab or test setup")

var insecureHTTPWarning sync.Once

func isLoopbackHost(hostname string) bool {
	if address, err := netip.ParseAddr(hostname); err == nil {
		return address.Zone() == "" && !address.Is4In6() && address.IsLoopback()
	}
	name := strings.ToLower(hostname)
	return name == "localhost" || strings.HasSuffix(name, ".localhost")
}

func requireEncryptedTransport(server *url.URL) error {
	if server.Scheme != "http" || isLoopbackHost(server.Hostname()) {
		return nil
	}
	if os.Getenv(AllowInsecureHTTPEnv) != "1" {
		return fmt.Errorf("%s: %w", server.Host, ErrInsecureHTTP)
	}
	insecureHTTPWarning.Do(func() {
		fmt.Fprintf(os.Stderr, "! WARNING: %s=1 is set and %s is reached without encryption. Anyone on the network path can read or change the session token and SSH certificates.\n", AllowInsecureHTTPEnv, server.Host)
	})
	return nil
}

func NormalizeFlotteURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("server URL is required")
	}
	if scheme, rest, found := strings.Cut(trimmed, "://"); found && (strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")) {
		trimmed = strings.ToLower(scheme) + "://" + rest
	} else if found {
		return "", fmt.Errorf("unsupported scheme %q", scheme)
	} else {
		trimmed = "https://" + trimmed
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", err
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q", parsed.Scheme)
	}
	if parsed.Hostname() == "" {
		return "", fmt.Errorf("missing host")
	}
	if parsed.User != nil {
		return "", fmt.Errorf("user info is not allowed")
	}
	if parsed.RawQuery != "" {
		return "", fmt.Errorf("query is not allowed")
	}
	if parsed.Fragment != "" {
		return "", fmt.Errorf("fragment is not allowed")
	}
	if err := requireEncryptedTransport(parsed); err != nil {
		return "", err
	}

	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawPath = ""
	parsed.ForceQuery = false
	return parsed.String(), nil
}

func JoinEndpoint(baseURL string, endpointPath string) (string, error) {
	normalized, err := NormalizeFlotteURL(baseURL)
	if err != nil {
		return "", err
	}

	parsed, err := url.Parse(normalized)
	if err != nil {
		return "", err
	}

	parts := []string{parsed.Path}
	for _, part := range strings.Split(endpointPath, "/") {
		if part == "" {
			continue
		}
		parts = append(parts, part)
	}
	parsed.Path = path.Join(parts...)
	if !strings.HasPrefix(parsed.Path, "/") {
		parsed.Path = "/" + parsed.Path
	}
	parsed.RawPath = ""
	return parsed.String(), nil
}

func ReportedServerURL(enteredURL, reportedURL string) (string, error) {
	reported, err := NormalizeFlotteURL(reportedURL)
	if err != nil {
		return "", err
	}
	entered, err := NormalizeFlotteURL(enteredURL)
	if err != nil {
		return "", err
	}
	enteredParts, err := url.Parse(entered)
	if err != nil {
		return "", err
	}
	reportedParts, err := url.Parse(reported)
	if err != nil {
		return "", err
	}
	sameHost := strings.EqualFold(enteredParts.Host, reportedParts.Host)
	sameOrSaferScheme := reportedParts.Scheme == enteredParts.Scheme || reportedParts.Scheme == "https"
	if !sameHost || !sameOrSaferScheme {
		return "", &OtherServerError{Entered: entered, Reported: reported}
	}
	return reported, nil
}

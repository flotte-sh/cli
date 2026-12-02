package config

import (
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestNormalizeFlotteURL(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "adds https scheme", raw: "flotte.example.com", want: "https://flotte.example.com"},
		{name: "trims trailing slash", raw: "http://localhost:3001/", want: "http://localhost:3001"},
		{name: "keeps base path", raw: "https://example.com/flotte/", want: "https://example.com/flotte"},
		{name: "rejects query", raw: "https://example.com/flotte?x=1", wantErr: true},
		{name: "rejects fragment", raw: "https://example.com/flotte#x", wantErr: true},
		{name: "rejects userinfo", raw: "https://user@example.com", wantErr: true},
		{name: "rejects malformed scheme prefix", raw: "://bad", wantErr: true},
		{name: "rejects port without hostname", raw: "https://:443", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeFlotteURL(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("NormalizeFlotteURL(%q) expected error", tt.raw)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeFlotteURL(%q) unexpected error: %v", tt.raw, err)
			}
			if got != tt.want {
				t.Fatalf("NormalizeFlotteURL(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

func TestJoinEndpoint(t *testing.T) {
	tests := []struct {
		name     string
		baseURL  string
		endpoint string
		want     string
	}{
		{
			name:     "root deployment",
			baseURL:  "http://localhost:3001",
			endpoint: "/auth/me",
			want:     "http://localhost:3001/auth/me",
		},
		{
			name:     "base path deployment",
			baseURL:  "https://example.com/flotte/",
			endpoint: "/auth/cli/token",
			want:     "https://example.com/flotte/auth/cli/token",
		},
		{
			name:     "endpoint without leading slash",
			baseURL:  "https://example.com/flotte",
			endpoint: "ssh/cert",
			want:     "https://example.com/flotte/ssh/cert",
		},
		{
			name:     "path escaping",
			baseURL:  "https://example.com/flotte dev",
			endpoint: "/.well-known/cli-config",
			want:     "https://example.com/flotte%20dev/.well-known/cli-config",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := JoinEndpoint(tt.baseURL, tt.endpoint)
			if err != nil {
				t.Fatalf("JoinEndpoint(%q, %q) unexpected error: %v", tt.baseURL, tt.endpoint, err)
			}
			if got != tt.want {
				t.Fatalf("JoinEndpoint(%q, %q) = %q, want %q", tt.baseURL, tt.endpoint, got, tt.want)
			}
		})
	}
}

func TestNormalizeFlotteURLSchemeCase(t *testing.T) {
	got, err := NormalizeFlotteURL("HTTPS://flotte.example/base/")
	if err != nil || got != "https://flotte.example/base" {
		t.Fatalf("NormalizeFlotteURL = %q, %v", got, err)
	}
	for _, raw := range []string{"file:///etc/passwd", "ftp://flotte.example", "javascript://flotte.example"} {
		if got, err := NormalizeFlotteURL(raw); err == nil {
			t.Errorf("NormalizeFlotteURL(%q) = %q, want an error", raw, got)
		}
	}
}

func TestReportedServerURL(t *testing.T) {
	for _, test := range []struct {
		name     string
		entered  string
		reported string
		want     string
	}{
		{name: "same address", entered: "https://flotte.example.com", reported: "https://flotte.example.com/", want: "https://flotte.example.com"},
		{name: "base path on the same host", entered: "https://example.com/flotte/login", reported: "https://example.com/flotte", want: "https://example.com/flotte"},
		{name: "upgrade to https on the same host", entered: "http://localhost:3001", reported: "https://localhost:3001", want: "https://localhost:3001"},
		{name: "host in another case", entered: "https://Flotte.Example.com", reported: "https://flotte.example.com", want: "https://flotte.example.com"},
		{name: "another host", entered: "https://flotte.example.com", reported: "https://attacker.example"},
		{name: "host that only starts the same", entered: "https://flotte.example.com", reported: "https://flotte.example.com.attacker.example"},
		{name: "another port", entered: "https://flotte.example.com", reported: "https://flotte.example.com:8443"},
		{name: "downgrade to http", entered: "https://localhost:3001", reported: "http://localhost:3001"},
		{name: "host hidden in the scheme", entered: "http://localhost:3001", reported: "https://attacker.example/a://localhost:3001"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := ReportedServerURL(test.entered, test.reported)
			if test.want == "" {
				var otherServer *OtherServerError
				if !errors.As(err, &otherServer) || got != "" {
					t.Fatalf("ReportedServerURL(%q, %q) = %q, %v; want it refused as another server", test.entered, test.reported, got, err)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("ReportedServerURL(%q, %q) = %q, %v; want %q", test.entered, test.reported, got, err, test.want)
			}
		})
	}
	if _, err := ReportedServerURL("https://flotte.example.com", "ftp://flotte.example.com"); err == nil {
		t.Fatal("an address with an unsupported scheme was accepted")
	}
}

func captureStderr(t *testing.T, run func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stderr
	os.Stderr = writer
	defer func() { os.Stderr = original }()
	run()
	os.Stderr = original
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	captured, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return string(captured)
}

func TestPlainHTTPIsAcceptedOnlyForLoopbackHosts(t *testing.T) {
	t.Setenv(AllowInsecureHTTPEnv, "")
	for _, loopback := range []string{
		"http://localhost",
		"http://localhost:3000",
		"http://LOCALHOST:3000/base",
		"HTTP://localhost",
		"http://flotte.localhost:8080",
		"http://127.0.0.1",
		"http://127.0.0.1:3000",
		"http://127.255.255.254:1",
		"http://[::1]",
		"http://[::1]:3000",
		"http://[0:0:0:0:0:0:0:1]:3000",
	} {
		if _, err := NormalizeFlotteURL(loopback); err != nil {
			t.Errorf("NormalizeFlotteURL(%q) refused a loopback address: %v", loopback, err)
		}
	}
	for _, remote := range []string{
		"http://flotte.example.com",
		"HTTP://flotte.example.com",
		"http://backend:3000",
		"http://localhost.evil.com",
		"http://localhost.evil.com:3000",
		"http://127.0.0.1.evil.com",
		"http://evil.com/localhost",
		"http://evil.com/127.0.0.1",
		"http://evil.com:80",
		"http://notlocalhost",
		"http://localhostx",
		"http://localhost.",
		"http://127.1",
		"http://0x7f.0.0.1",
		"http://0177.0.0.1",
		"http://2130706433",
		"http://128.0.0.1",
		"http://126.255.255.255",
		"http://0.0.0.0",
		"http://10.0.0.1",
		"http://192.168.1.1:3000",
		"http://169.254.169.254",
		"http://8.8.8.8",
		"http://[::]",
		"http://[::2]",
		"http://[fe80::1]",
		"http://[2001:db8::1]:3000",
		"http://[::ffff:8.8.8.8]",
		"http://[::ffff:127.0.0.1]",
		"http://[::ffff:7f00:1]",
	} {
		got, err := NormalizeFlotteURL(remote)
		if !errors.Is(err, ErrInsecureHTTP) {
			t.Errorf("NormalizeFlotteURL(%q) = %q, %v; want it refused as plain http to another host", remote, got, err)
		}
		if endpoint, err := JoinEndpoint(remote, "/auth/me"); !errors.Is(err, ErrInsecureHTTP) {
			t.Errorf("JoinEndpoint(%q) = %q, %v; want it refused as plain http to another host", remote, endpoint, err)
		}
	}
	for _, malformed := range []string{
		"http://localhost@evil.com",
		"http://localhost:3000@evil.com",
		"http://127.0.0.1@evil.com",
		"http://user:password@localhost",
		"http://[::1%25eth0]",
		"http://localhost:evil.com",
		"http://localhost\\@evil.com",
		"http://evil.com#@localhost",
		"http://evil.com?@localhost",
		"http://localhost%2eevil.com",
		"http://localhost%00.evil.com",
		"http://[::1].evil.com",
	} {
		if got, err := NormalizeFlotteURL(malformed); err == nil {
			t.Errorf("NormalizeFlotteURL(%q) = %q, want an error", malformed, got)
		}
	}
	for _, encrypted := range []string{"https://flotte.example.com", "flotte.example.com", "https://10.0.0.1:8443", "https://[2001:db8::1]"} {
		if _, err := NormalizeFlotteURL(encrypted); err != nil {
			t.Errorf("NormalizeFlotteURL(%q) refused an https address: %v", encrypted, err)
		}
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for hostname, want := range map[string]bool{
		"localhost":             true,
		"LocalHost":             true,
		"a.b.localhost":         true,
		"127.0.0.1":             true,
		"127.1.2.3":             true,
		"::1":                   true,
		"":                      false,
		"localhost.evil.com":    false,
		"127.0.0.1.evil.com":    false,
		"evil-localhost":        false,
		"localhost.":            false,
		"::1%lo":                false,
		"::ffff:127.0.0.1":      false,
		"::ffff:8.8.8.8":        false,
		"0.0.0.0":               false,
		"::":                    false,
		"127.0.0.1:80":          false,
		"[::1]":                 false,
		"localhost:80":          false,
		"localhost evil.com":    false,
		"evil.com\x00localhost": false,
	} {
		if got := isLoopbackHost(hostname); got != want {
			t.Errorf("isLoopbackHost(%q) = %t, want %t", hostname, got, want)
		}
	}
}

func TestPlainHTTPOptInIsExplicitAndWarns(t *testing.T) {
	for _, value := range []string{"", "0", "true", "yes", "01", " 1"} {
		t.Setenv(AllowInsecureHTTPEnv, value)
		output := captureStderr(t, func() {
			if got, err := NormalizeFlotteURL("http://flotte.example.com"); !errors.Is(err, ErrInsecureHTTP) {
				t.Errorf("%s=%q: NormalizeFlotteURL = %q, %v; want it refused", AllowInsecureHTTPEnv, value, got, err)
			}
		})
		if output != "" {
			t.Errorf("%s=%q: unexpected warning %q", AllowInsecureHTTPEnv, value, output)
		}
	}
	if !strings.Contains(ErrInsecureHTTP.Error(), AllowInsecureHTTPEnv+"=1") || !strings.Contains(ErrInsecureHTTP.Error(), "https://") {
		t.Fatalf("the refusal does not name the way out: %v", ErrInsecureHTTP)
	}

	t.Setenv(AllowInsecureHTTPEnv, "1")
	insecureHTTPWarning = sync.Once{}
	output := captureStderr(t, func() {
		for range 3 {
			if got, err := JoinEndpoint("http://flotte.example.com:3000", "/auth/me"); err != nil || got != "http://flotte.example.com:3000/auth/me" {
				t.Errorf("JoinEndpoint = %q, %v", got, err)
			}
		}
		if _, err := NormalizeFlotteURL("http://user@flotte.example.com"); err == nil {
			t.Error("the opt-in accepted a URL with user info")
		}
	})
	if strings.Count(output, "WARNING") != 1 || !strings.Contains(output, AllowInsecureHTTPEnv) || !strings.Contains(output, "flotte.example.com:3000") {
		t.Fatalf("warning = %q, want exactly one naming the variable and the host", output)
	}

	insecureHTTPWarning = sync.Once{}
	output = captureStderr(t, func() {
		for _, quiet := range []string{"http://localhost:3000", "https://flotte.example.com"} {
			if _, err := NormalizeFlotteURL(quiet); err != nil {
				t.Errorf("NormalizeFlotteURL(%q): %v", quiet, err)
			}
		}
	})
	if output != "" {
		t.Fatalf("unexpected warning for an address that needs no opt-in: %q", output)
	}
}

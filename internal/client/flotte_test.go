package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flotte-sh/cli/internal/config"
)

func TestRequestCertificateCancellation(t *testing.T) {
	for _, flushResponse := range []bool{false, true} {
		name := "waiting-for-headers"
		if flushResponse {
			name = "reading-response-body"
		}
		t.Run(name, func(t *testing.T) {
			started := make(chan struct{})
			cancelled := make(chan struct{})
			release := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if _, err := io.Copy(io.Discard, request.Body); err != nil {
					t.Errorf("read certificate request: %v", err)
					return
				}
				if flushResponse {
					writer.Header().Set("Content-Type", "application/json")
					_, _ = writer.Write([]byte(`{"certificate":`))
					writer.(http.Flusher).Flush()
				}
				close(started)
				select {
				case <-request.Context().Done():
					close(cancelled)
				case <-release:
				}
			}))
			defer server.Close()
			defer close(release)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan error, 1)
			go func() {
				_, err := RequestCertificate(ctx, &config.ClientConfig{FlotteUrl: server.URL}, "token", "public-key", "host-key", "alice")
				result <- err
			}()
			timeout := time.NewTimer(5 * time.Second)
			defer timeout.Stop()
			select {
			case <-started:
			case <-timeout.C:
				t.Fatal("certificate request did not reach the server")
			}
			cancel()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("expected wrapped context cancellation, got %v", err)
				}
			case <-timeout.C:
				t.Fatal("cancellation did not interrupt the certificate response")
			}
			select {
			case <-cancelled:
			case <-timeout.C:
				t.Fatal("server request context was not cancelled")
			}
		})
	}
}

func TestSessionRequestsNeverFollowARedirect(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var elsewhere atomic.Int32
			other := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				elsewhere.Add(1)
				_, _ = writer.Write([]byte(`{"authenticated":true,"certificate":"forged"}`))
			}))
			defer other.Close()
			var received atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				received.Add(1)
				http.Redirect(writer, request, other.URL+request.URL.Path, status)
			}))
			defer server.Close()
			cfg := &config.ClientConfig{FlotteUrl: server.URL}

			if info, err := FetchUserInfo(t.Context(), cfg, "token"); err == nil {
				t.Fatalf("FetchUserInfo followed the redirect: %+v", info)
			} else if !strings.Contains(err.Error(), "redirected") {
				t.Fatalf("FetchUserInfo error = %v", err)
			}
			if certificate, err := RequestCertificate(t.Context(), cfg, "token", "public-key", "host-key", "alice"); err == nil {
				t.Fatalf("RequestCertificate followed the redirect: %+v", certificate)
			}
			if err := RevokeToken(cfg, "token"); err == nil {
				t.Fatal("RevokeToken reported success for a redirect")
			}
			if received.Load() != 3 || elsewhere.Load() != 0 {
				t.Fatalf("requests to the server = %d, requests sent elsewhere = %d", received.Load(), elsewhere.Load())
			}
		})
	}
}

func routeEveryHostTo(t *testing.T, server *httptest.Server) {
	t.Helper()
	original := http.DefaultTransport
	transport := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}}
	http.DefaultTransport = transport
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		http.DefaultTransport = original
	})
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

func TestStoredPlainHTTPServerIsRefusedBeforeAnyRequest(t *testing.T) {
	var received, withSession atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		received.Add(1)
		if request.Header.Get("X-flotte-token") != "" {
			withSession.Add(1)
		}
		_, _ = writer.Write([]byte(`{"authenticated":true,"certificate":"certificate"}`))
	}))
	defer server.Close()
	routeEveryHostTo(t, server)
	cfg := &config.ClientConfig{FlotteUrl: "http://flotte.example.com:3000"}

	t.Setenv(config.AllowInsecureHTTPEnv, "")
	warning := captureStderr(t, func() {
		if info, err := FetchUserInfo(t.Context(), cfg, "token"); !errors.Is(err, config.ErrInsecureHTTP) {
			t.Errorf("FetchUserInfo = %+v, %v; want it refused", info, err)
		}
		if certificate, err := RequestCertificate(t.Context(), cfg, "token", "public-key", "host-key", "alice"); !errors.Is(err, config.ErrInsecureHTTP) {
			t.Errorf("RequestCertificate = %+v, %v; want it refused", certificate, err)
		}
		if err := RevokeToken(cfg, "token"); !errors.Is(err, config.ErrInsecureHTTP) {
			t.Errorf("RevokeToken = %v; want it refused", err)
		}
	})
	if received.Load() != 0 || withSession.Load() != 0 {
		t.Fatalf("requests sent over plain http = %d, carrying the session = %d", received.Load(), withSession.Load())
	}
	if warning != "" {
		t.Fatalf("unexpected output on stderr: %q", warning)
	}

	t.Setenv(config.AllowInsecureHTTPEnv, "1")
	warning = captureStderr(t, func() {
		if info, err := FetchUserInfo(t.Context(), cfg, "token"); err != nil || !info.Authenticated {
			t.Errorf("FetchUserInfo with the opt-in = %+v, %v", info, err)
		}
		if _, err := RequestCertificate(t.Context(), cfg, "token", "public-key", "host-key", "alice"); err != nil {
			t.Errorf("RequestCertificate with the opt-in: %v", err)
		}
		if err := RevokeToken(cfg, "token"); err != nil {
			t.Errorf("RevokeToken with the opt-in: %v", err)
		}
	})
	if received.Load() != 3 || withSession.Load() != 3 {
		t.Fatalf("requests with the opt-in = %d, carrying the session = %d", received.Load(), withSession.Load())
	}
	if strings.Count(warning, "WARNING") != 1 || !strings.Contains(warning, config.AllowInsecureHTTPEnv) || !strings.Contains(warning, "flotte.example.com:3000") {
		t.Fatalf("warning = %q, want exactly one naming the variable and the host", warning)
	}
}

func TestSessionIsNotSentAfterARedirectFromHTTPSToHTTP(t *testing.T) {
	var plain, plainWithSession atomic.Int32
	insecure := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		plain.Add(1)
		if request.Header.Get("X-flotte-token") != "" {
			plainWithSession.Add(1)
		}
		_, _ = writer.Write([]byte(`{"authenticated":true,"certificate":"forged"}`))
	}))
	defer insecure.Close()
	var received atomic.Int32
	secure := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		received.Add(1)
		http.Redirect(writer, request, insecure.URL+request.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer secure.Close()
	original := http.DefaultTransport
	http.DefaultTransport = secure.Client().Transport
	defer func() { http.DefaultTransport = original }()
	cfg := &config.ClientConfig{FlotteUrl: secure.URL}

	if info, err := FetchUserInfo(t.Context(), cfg, "token"); err == nil {
		t.Fatalf("FetchUserInfo followed the redirect: %+v", info)
	}
	if certificate, err := RequestCertificate(t.Context(), cfg, "token", "public-key", "host-key", "alice"); err == nil {
		t.Fatalf("RequestCertificate followed the redirect: %+v", certificate)
	}
	if err := RevokeToken(cfg, "token"); err == nil {
		t.Fatal("RevokeToken reported success for a redirect")
	}
	if received.Load() != 3 || plain.Load() != 0 || plainWithSession.Load() != 0 {
		t.Fatalf("requests to the https server = %d, requests over plain http = %d, carrying the session = %d", received.Load(), plain.Load(), plainWithSession.Load())
	}
}

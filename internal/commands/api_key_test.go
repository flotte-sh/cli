package commands

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/flotte-sh/cli/internal/apikey"
	"github.com/flotte-sh/cli/internal/auth"
	"github.com/flotte-sh/cli/internal/config"
	"github.com/zalando/go-keyring"
)

func TestBrowserSessionCommandsRefuseAnAPIKey(t *testing.T) {
	for _, command := range []string{"login", "user", "setup"} {
		t.Run(command, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			t.Setenv(apikey.EnvironmentVariable, "any-value")
			keyring.MockInit()
			server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
				t.Errorf("unexpected request to %s", request.URL.Path)
			}))
			defer server.Close()
			if err := (&config.ClientConfig{FlotteUrl: server.URL}).Save(); err != nil {
				t.Fatal(err)
			}
			if err := auth.SaveToken(server.URL, "stored-session"); err != nil {
				t.Fatal(err)
			}
			root := NewRoot("test")
			root.SetArgs([]string{command})
			err := root.ExecuteContext(t.Context())
			if err == nil || !strings.Contains(err.Error(), "FLOTTE_API_KEY is set") || strings.Contains(err.Error(), "any-value") {
				t.Fatalf("error = %v", err)
			}
			if token, err := auth.LoadToken(server.URL); err != nil || token != "stored-session" {
				t.Fatalf("stored session = %q, %v", token, err)
			}
		})
	}
}

package apikey

import (
	"os"
	"strings"
	"testing"
)

const testKey = "flotte_0123456789abcdef0123456789abcdef_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE"

func TestTakeRemovesTheKeyFromTheEnvironment(t *testing.T) {
	for name, value := range map[string]string{
		"plain":                  testKey,
		"surrounding whitespace": " \t" + testKey + "\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(EnvironmentVariable, value)
			key, err := Take()
			if err != nil || key != testKey {
				t.Fatalf("Take() = %q, %v", key, err)
			}
			if IsSet() {
				t.Fatal("the key is still in the environment")
			}
		})
	}
}

func TestReadWithoutTheVariable(t *testing.T) {
	t.Setenv(EnvironmentVariable, "")
	_ = os.Unsetenv(EnvironmentVariable)
	if key, err := Read(); key != "" || err != nil {
		t.Fatalf("Read() = %q, %v", key, err)
	}
}

func TestReadRejectsMalformedValuesWithoutPrintingThem(t *testing.T) {
	for name, value := range map[string]string{
		"empty":             "",
		"whitespace only":   " \n",
		"other token":       "some-other-secret",
		"cut off":           testKey[:len(testKey)-1],
		"too long":          testKey + "A",
		"inner line break":  testKey[:45] + "\n" + testKey[46:],
		"header injection":  testKey + "\r\nX-flotte-token: stolen",
		"wrong key id":      strings.Replace(testKey, "0123456789abcdef", "0123456789abcdeg", 1),
		"scheme in the key": "Bearer " + testKey,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(EnvironmentVariable, value)
			key, err := Read()
			if err == nil || key != "" {
				t.Fatalf("Read() = %q, %v", key, err)
			}
			if trimmed := strings.TrimSpace(value); trimmed != "" && strings.Contains(err.Error(), trimmed) {
				t.Fatalf("the error prints the value: %v", err)
			}
		})
	}
}

func TestSessionTokenIsNotAnAPIKey(t *testing.T) {
	if Matches("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE") {
		t.Fatal("a session token was taken for an API key")
	}
}

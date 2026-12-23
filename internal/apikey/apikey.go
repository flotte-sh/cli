package apikey

import (
	"errors"
	"os"
	"regexp"
	"strings"
)

const EnvironmentVariable = "FLOTTE_API_KEY"

var (
	keyPattern = regexp.MustCompile(`^flotte_[0-9a-fA-F]{32}_[A-Za-z0-9_-]{43}$`)

	errEmpty     = errors.New("FLOTTE_API_KEY is set but empty - check that the secret is available here, or unset the variable to sign in with a browser")
	errMalformed = errors.New("FLOTTE_API_KEY does not contain a valid API key - expected the complete value that starts with 'flotte_'")
)

func IsSet() bool {
	_, set := os.LookupEnv(EnvironmentVariable)
	return set
}

// Matches tells an API key from a session token, which never has this format.
func Matches(token string) bool {
	return keyPattern.MatchString(token)
}

func Read() (string, error) {
	value, set := os.LookupEnv(EnvironmentVariable)
	if !set {
		return "", nil
	}
	key := strings.TrimSpace(value)
	if key == "" {
		return "", errEmpty
	}
	if !Matches(key) {
		return "", errMalformed
	}
	return key, nil
}

// Take removes the key from the environment so that child processes do not inherit it.
func Take() (string, error) {
	key, err := Read()
	if err != nil || key == "" {
		return "", err
	}
	if err := os.Unsetenv(EnvironmentVariable); err != nil {
		return "", err
	}
	return key, nil
}

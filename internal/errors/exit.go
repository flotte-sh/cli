package errors

import (
	"errors"
	"fmt"
)

// ExitError passes on the exit code of a command that Flotte ran for the user.
// The command has already reported its own error.
type ExitError struct {
	Code int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("command exited with status %d", e.Code)
}

func ExitCode(err error) (int, bool) {
	var exit *ExitError
	if errors.As(err, &exit) {
		return exit.Code, true
	}
	return 0, false
}

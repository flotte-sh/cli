//go:build linux

package e2e

import (
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type terminal struct {
	t       *testing.T
	control *os.File
	output  *lockedBuffer
	seen    int
}

// startInTerminal runs command as the leader of a new session on its own terminal.
func startInTerminal(t *testing.T, command *exec.Cmd) *terminal {
	t.Helper()
	control, device := openTerminal(t)
	command.Stdin, command.Stdout, command.Stderr = device, device, device
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	_ = device.Close()
	result := &terminal{t: t, control: control, output: &lockedBuffer{}}
	go func() { _, _ = io.Copy(result.output, control) }()
	return result
}

func (term *terminal) write(input string) {
	term.t.Helper()
	if _, err := term.control.WriteString(input); err != nil {
		term.t.Fatal(err)
	}
}

func (term *terminal) waitFor(text string) {
	term.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if index := strings.Index(term.output.String()[term.seen:], text); index >= 0 {
			term.seen += index + len(text)
			return
		}
	}
	term.t.Fatalf("terminal never showed %q:\n%s", text, term.output)
}

func openTerminal(t *testing.T) (control, device *os.File) {
	t.Helper()
	control, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		skipOrFail(t, "cannot open a terminal: "+err.Error())
	}
	t.Cleanup(func() { _ = control.Close() })
	if err := unix.IoctlSetPointerInt(int(control.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	number, err := unix.IoctlGetUint32(int(control.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	device, err = os.OpenFile("/dev/pts/"+strconv.FormatUint(uint64(number), 10), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return control, device
}

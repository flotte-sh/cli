package sshagent

import (
	"crypto/rand"
	"fmt"
	"net"

	"github.com/flotte-sh/cli/integrations/internal/pageant"
)

func listen() (listener net.Listener, socket string, closeListener func(), err error) {
	socket = `\\.\pipe\flotte-agent-` + rand.Text()
	listener, err = pageant.ListenPipe(socket)
	if err != nil {
		return nil, "", nil, fmt.Errorf("listen on agent pipe: %w", err)
	}
	return listener, socket, func() { _ = listener.Close() }, nil
}

func exportLine(socket string) string {
	return "$env:" + socketVariable + " = '" + socket + "'"
}

func alternativeShellHint(socket string) string {
	return "\nThis line is for PowerShell. In cmd.exe run:\n\nset " + socketVariable + "=" + socket + "\n"
}

package openssh

import (
	"fmt"
	"os"
	"strings"
)

func parseSSHCommand(args []string) (string, string, string, error) {
	host := ""
	port := ""
	user := ""

	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg == "--" {
			break
		}

		if !isSSHDestination(arg) {
			option, value, lastIndex := parseSSHOption(args, index)
			if option == 'l' && user == "" {
				user = value
			}
			if option == 'p' && port == "" {
				port = value
			}
			index = lastIndex
			continue
		}

		if host != "" {
			break // we already got the destination, arg is part of the command sent to the server
		}

		if arg == "" {
			continue
		}

		// parse connection string

		// port
		if strings.HasPrefix(arg, "ssh://") {
			arg = arg[6:] // remove prefix

			// extract port, this is only valid with ssh:// prefix
			idx := strings.LastIndex(arg, ":")

			p := ""
			if idx >= 0 {
				p = arg[idx+1:]
				arg = arg[:idx]
			}

			if port == "" {
				port = p
			}
		}

		// user
		idx := strings.LastIndex(arg, "@")

		u := ""
		if idx >= 0 {
			u = arg[:idx]
			arg = arg[idx+1:]
		}

		if user == "" {
			user = u
		}

		host = arg // only our host remains
	}

	if port == "" {
		port = "22"
	}

	if user == "" {
		user = os.Getenv("USER")
	}

	if user == "" {
		user = os.Getenv("USERNAME")
	}

	if user == "" {
		return "", "", "", fmt.Errorf("user not specified")
	}

	if host == "" {
		return "", "", "", fmt.Errorf("host not specified")
	}

	return user, host, port, nil
}

package certificates

import (
	"github.com/flotte-sh/cli/integrations/sshagent"
	"github.com/flotte-sh/cli/internal/auth"
	common "github.com/flotte-sh/cli/internal/commands/common"
	"github.com/spf13/cobra"
)

func NewAgentCmd(root *Root) *cobra.Command {
	command := &cobra.Command{
		Use:   "agent <user@host[:port]> [command...]",
		Short: "Run an SSH agent with Flotte certificates for one server",
		Long: `Run an SSH agent that offers short-lived Flotte certificates for one user on one server. The agent requests a new certificate whenever a program needs one.

With a command, the agent runs as long as the command. The command finds it through SSH_AUTH_SOCK, and its exit code is returned.

Without a command, the agent prints how to use it from another terminal and runs until you press Ctrl+C.

The agent replaces your own SSH agent for the command. Your program still checks the host key of the server itself.`,
		Example: `  flotte agent alice@server.example.com
  flotte agent alice@server.example.com rsync -a ./site/ alice@server.example.com:/srv/site/
  flotte agent alice@server.example.com:2222 bash`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			user, address, err := common.ParseSSHTarget(args[0])
			if err != nil {
				return err
			}
			ctx := auth.WithPresentation(command.Context(), command.ErrOrStderr(), true)
			token, err := common.RequireConfigAndAuth(root, ctx, "agent", true)
			if err != nil {
				return err
			}
			return sshagent.Run(ctx, sshagent.Options{
				ServerURL: root.Config.FlotteUrl,
				Token:     token,
				User:      user,
				Address:   address,
				Command:   agentCommand(args),
				Input:     command.InOrStdin(),
				Output:    command.OutOrStdout(),
				Errors:    command.ErrOrStderr(),
			})
		},
	}
	command.Flags().SetInterspersed(false)
	return command
}

func agentCommand(args []string) []string {
	command := args[1:]
	if len(command) > 0 && command[0] == "--" {
		return command[1:]
	}
	return command
}

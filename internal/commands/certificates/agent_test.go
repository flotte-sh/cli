package certificates

import (
	"slices"
	"testing"

	"github.com/spf13/cobra"
)

func TestAgentLeavesTheCommandArgumentsAlone(t *testing.T) {
	for _, tc := range []struct{ args, want []string }{
		{[]string{"alice@web"}, nil},
		{[]string{"alice@web", "ansible-playbook", "-i", "hosts", "--help"}, []string{"ansible-playbook", "-i", "hosts", "--help"}},
		{[]string{"alice@web", "--", "git", "log", "--", "file"}, []string{"git", "log", "--", "file"}},
	} {
		command := NewAgentCmd(&Root{})
		var got []string
		command.RunE = func(_ *cobra.Command, args []string) error {
			got = agentCommand(args)
			return nil
		}
		command.SetArgs(tc.args)
		if err := command.Execute(); err != nil {
			t.Fatalf("%q: %v", tc.args, err)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%q: command = %q, want %q", tc.args, got, tc.want)
		}
	}
}

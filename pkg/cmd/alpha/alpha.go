package alpha

import (
	"github.com/spf13/cobra"
)

var alphaCmd = &cobra.Command{
	Use:   "alpha",
	Short: "Alpha features that are still under development",
	// An unknown subcommand, such as a removed one, is an error and not the help.
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Help()
	},
}

// Cmd returns the alpha command.
func Cmd() *cobra.Command {
	return alphaCmd
}

func init() {
	alphaCmd.AddCommand(domainRecordResource.Build())
}

package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
	"github.com/stingrai-io/stingad/pkg/smb"
)

var smbExecCmd = &cobra.Command{
	Use:   "smb-exec",
	Short: "Execute an OS command on a host via the Service Control Manager (smbexec)",
	Long: `Run a command on a remote host over MS-SCMR (\svcctl, DCERPC over SMB 445).
Creates a transient service that runs cmd.exe /c <command>, captures the output,
then removes the service. Requires local admin on the target.`,
	Example: `  stingad -d corp.local -c 10.0.0.1 -u Administrator smb-exec --command whoami
  stingad ... smb-exec --target dc01.corp.local --command "ipconfig /all"`,
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		command, _ := cmd.Flags().GetString("command")

		ctx := auth.GetContext()
		if ctx == nil {
			output.PrintError("not connected to domain")
			os.Exit(1)
		}
		if target == "" {
			target = ctx.DomainController
		}
		if command == "" {
			output.PrintError("--command is required")
			os.Exit(1)
		}

		output.PrintHeader("SMB Command Execution (SCMR)")
		output.PrintInfo("Target:  %s", target)
		output.PrintInfo("Command: %s", command)

		out, err := smb.ExecViaSMB(target, ctx.Username, ctx.Password, ctx.Hash, ctx.Domain, command)
		if err != nil {
			output.PrintError("smb-exec failed: %v", err)
			os.Exit(1)
		}
		output.PrintSuccess("Command executed")
		output.PrintHeader("Output")
		fmt.Println(out)
	},
}

func init() {
	smbExecCmd.Flags().String("target", "", "Target host (default: the DC)")
	smbExecCmd.Flags().String("command", "", "OS command to run (required)")
	rootCmd.AddCommand(assignGroup(groupLateral, smbExecCmd)...)
}

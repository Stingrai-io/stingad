package main

import (
	"os"

	"github.com/spf13/cobra"
	"github.com/stingrai-io/stingad/internal/output"
	"github.com/stingrai-io/stingad/pkg/bloodhound"
)

var bloodhoundCmd = &cobra.Command{
	Use:   "bloodhound-collect",
	Short: "Collect AD data and emit a BloodHound CE ingest zip",
	Long: `Run LDAP queries against the target domain and emit timestamped
SharpHound v5 JSON files (users, computers, groups, domains) bundled as a
single zip that you can drop into the BloodHound CE UI directly.

NOTE: This is a v0.1 STUB. The schema is correct and node properties are
populated, but ACL collection, sessions, local admins, AllowedToAct,
SPN targets and SIDHistory are emitted as empty arrays — BloodHound will
show the nodes but most edges will be missing. Track v0.2 for full parity
with SharpHound.`,
	Example: `  # Default: write to current directory
  stingad -d corp.local -c 10.10.10.10 -u alice --password-stdin bloodhound-collect

  # Custom output directory
  stingad ... bloodhound-collect --outdir ./bh-data`,
	Run: func(cmd *cobra.Command, args []string) {
		outDir, _ := cmd.Flags().GetString("outdir")

		output.PrintHeader("BloodHound CE Collection")
		zipPath, err := bloodhound.Export(outDir)
		if err != nil {
			output.PrintError("BloodHound export failed: %v", err)
			os.Exit(1)
		}
		output.PrintSuccess("BloodHound ingest written: %s", zipPath)
		output.PrintInfo("Drop the zip into BloodHound CE → Upload Data.")
		output.PrintWarning("v0.1 stub: ACLs, sessions, local-admins not yet collected (see CHANGELOG).")
	},
}

func init() {
	bloodhoundCmd.Flags().String("outdir", ".", "Output directory for JSON + zip")
	rootCmd.AddCommand(assignGroup(groupExport, bloodhoundCmd)...)
}

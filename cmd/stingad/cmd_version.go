package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("StingAD %s\n", Version)
		fmt.Printf("  commit: %s\n", Commit)
		fmt.Printf("  built:  %s\n", Date)
		fmt.Println("  https://github.com/stingrai-io/stingad")
		fmt.Println("  Stingrai.io — for authorized security testing only.")
	},
}

func init() {
	versionCmd.GroupID = groupMisc
	rootCmd.AddCommand(versionCmd)
}

package main

import "github.com/spf13/cobra"

// Command-group IDs grouped by engagement phase. The order of group
// declarations also drives the order shown in `stingad --help`.
const (
	groupRecon   = "recon"
	groupCreds   = "creds"
	groupPrivesc = "privesc"
	groupLateral = "lateral"
	groupOps     = "ops"
	groupExport  = "export"
	groupMisc    = "misc"
)

// groups defines the human-facing titles for each group.
var groups = []*cobra.Group{
	{ID: groupRecon, Title: "Reconnaissance & Enumeration:"},
	{ID: groupCreds, Title: "Credential Operations:"},
	{ID: groupPrivesc, Title: "Privilege Escalation:"},
	{ID: groupLateral, Title: "Lateral Movement:"},
	{ID: groupOps, Title: "Domain Modification:"},
	{ID: groupExport, Title: "Export / Integration:"},
	{ID: groupMisc, Title: "Utility:"},
}

// assignGroup is a small helper that returns the same commands with their
// GroupID set — keeps each cmd_*.go file's init() readable.
func assignGroup(id string, cmds ...*cobra.Command) []*cobra.Command {
	for _, c := range cmds {
		c.GroupID = id
	}
	return cmds
}

func init() {
	for _, g := range groups {
		rootCmd.AddGroup(g)
	}
}

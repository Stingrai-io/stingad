package main

import (
	"os"

	"github.com/spf13/cobra"
	"github.com/stingrai-io/stingad/internal/output"
	"github.com/stingrai-io/stingad/pkg/ldap"
)

var addUserCmd = &cobra.Command{
	Use:   "add-user",
	Short: "Add a user account to the domain",
	Run: func(cmd *cobra.Command, args []string) {
		newUser, _ := cmd.Flags().GetString("username")
		newPass, _ := cmd.Flags().GetString("new-password")

		if newUser == "" || newPass == "" {
			output.PrintError("Username and password are required")
			output.PrintInfo("Usage: stingad add-user --username alice --new-password P@ssw0rd123")
			os.Exit(1)
		}

		if err := ldap.AddUser(newUser, newPass); err != nil {
			output.PrintError("Failed to add user: %v", err)
			os.Exit(1)
		}
	},
}

var deleteUserCmd = &cobra.Command{
	Use:   "delete-user",
	Short: "Delete a user account from the domain",
	Run: func(cmd *cobra.Command, args []string) {
		targetUser, _ := cmd.Flags().GetString("target")
		force, _ := cmd.Flags().GetBool("force")

		if targetUser == "" {
			output.PrintError("Target username is required")
			output.PrintInfo("Usage: stingad delete-user --target alice --force")
			os.Exit(1)
		}

		if err := ldap.DeleteUser(targetUser, force); err != nil {
			output.PrintError("Failed to delete user: %v", err)
			os.Exit(1)
		}
	},
}

var addMachineCmd = &cobra.Command{
	Use:   "add-machine",
	Short: "Add a machine account to the domain",
	Run: func(cmd *cobra.Command, args []string) {
		machineName, _ := cmd.Flags().GetString("name")
		machinePass, _ := cmd.Flags().GetString("machine-password")

		if machineName == "" {
			output.PrintError("Machine name is required")
			output.PrintInfo("Usage: stingad add-machine --name MYPC$ --machine-password P@ss123")
			os.Exit(1)
		}

		if err := ldap.AddMachine(machineName, machinePass); err != nil {
			output.PrintError("Failed to add machine: %v", err)
			os.Exit(1)
		}
	},
}

var addToGroupCmd = &cobra.Command{
	Use:   "add-to-group",
	Short: "Add a user to a domain group",
	Run: func(cmd *cobra.Command, args []string) {
		member, _ := cmd.Flags().GetString("member")
		group, _ := cmd.Flags().GetString("group")

		if member == "" || group == "" {
			output.PrintError("Member and group are required")
			output.PrintInfo("Usage: stingad add-to-group --member alice --group 'Domain Admins'")
			os.Exit(1)
		}

		if err := ldap.AddUserToGroup(member, group); err != nil {
			output.PrintError("Failed to add user to group: %v", err)
			os.Exit(1)
		}
	},
}

var changePasswordCmd = &cobra.Command{
	Use:   "change-password",
	Short: "Change a user's password",
	Run: func(cmd *cobra.Command, args []string) {
		targetUser, _ := cmd.Flags().GetString("target")
		newPass, _ := cmd.Flags().GetString("new-password")

		if targetUser == "" || newPass == "" {
			output.PrintError("Target user and new password are required")
			output.PrintInfo("Usage: stingad change-password --target alice --new-password NewP@ss456")
			os.Exit(1)
		}

		if err := ldap.ChangePassword(targetUser, newPass); err != nil {
			output.PrintError("Failed to change password: %v", err)
			os.Exit(1)
		}
	},
}

var setMachineAttrCmd = &cobra.Command{
	Use:   "set-machine-attr",
	Short: "Set a machine account attribute",
	Long: `Modify machine account attributes. Useful for customizing machine accounts
you've created or have write access to.`,
	Example: `  stingad set-machine-attr --target MYPC$ --attr description --value "Test machine"
  stingad set-machine-attr --target MYPC$ --attr servicePrincipalName --value "HTTP/mypc" --append`,
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		attr, _ := cmd.Flags().GetString("attr")
		value, _ := cmd.Flags().GetString("value")
		appendMode, _ := cmd.Flags().GetBool("append")

		if target == "" || attr == "" || value == "" {
			output.PrintError("Target, attribute, and value are required")
			os.Exit(1)
		}

		if err := ldap.SetMachineAttribute(target, attr, value, appendMode); err != nil {
			output.PrintError("Failed to set attribute: %v", err)
			os.Exit(1)
		}
	},
}

var disableMachineCmd = &cobra.Command{
	Use:     "disable-machine",
	Short:   "Disable a machine account",
	Example: `  stingad disable-machine --target MYPC$`,
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		if target == "" {
			output.PrintError("Target is required")
			os.Exit(1)
		}
		if err := ldap.DisableMachine(target); err != nil {
			output.PrintError("Failed to disable machine: %v", err)
			os.Exit(1)
		}
	},
}

var enableMachineCmd = &cobra.Command{
	Use:     "enable-machine",
	Short:   "Enable a machine account",
	Example: `  stingad enable-machine --target MYPC$`,
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		if target == "" {
			output.PrintError("Target is required")
			os.Exit(1)
		}
		if err := ldap.EnableMachine(target); err != nil {
			output.PrintError("Failed to enable machine: %v", err)
			os.Exit(1)
		}
	},
}

var takeoverComputerCmd = &cobra.Command{
	Use:   "takeover-computer",
	Short: "Reset computer password and take control",
	Long: `Reset a computer account password if you have GenericAll permission.
This breaks the computer's domain trust but allows you to use the account.`,
	Example: `  stingad takeover-computer --target DC01$
  stingad takeover-computer --target DC01$ --new-password MyP@ssw0rd`,
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		password, _ := cmd.Flags().GetString("new-password")
		if target == "" {
			output.PrintError("Target is required")
			os.Exit(1)
		}
		if err := ldap.TakeoverComputer(target, password); err != nil {
			output.PrintError("Failed to takeover computer: %v", err)
			os.Exit(1)
		}
	},
}

var addDNSCmd = &cobra.Command{
	Use:   "add-dns",
	Short: "Add a DNS record to ADIDNS",
	Long: `Add a DNS record to Active Directory-Integrated DNS via LDAP.
By default, authenticated users can add DNS records.`,
	Example: `  stingad add-dns --name attacker --ip 192.168.1.100
  stingad add-dns --name wpad --ip 192.168.1.100
  stingad add-dns --name test --ip 10.10.10.10 --ttl 300`,
	Run: func(cmd *cobra.Command, args []string) {
		name, _ := cmd.Flags().GetString("name")
		recordType, _ := cmd.Flags().GetString("type")
		data, _ := cmd.Flags().GetString("data")
		ip, _ := cmd.Flags().GetString("ip")
		ttl, _ := cmd.Flags().GetUint32("ttl")

		if name == "" {
			output.PrintError("Record name is required")
			os.Exit(1)
		}

		if ip != "" {
			data = ip
		}
		if data == "" {
			output.PrintError("Data or IP is required")
			os.Exit(1)
		}

		if err := ldap.AddDNSRecord(name, recordType, data, ttl); err != nil {
			output.PrintError("Failed to add DNS record: %v", err)
			os.Exit(1)
		}
	},
}

var removeDNSCmd = &cobra.Command{
	Use:     "remove-dns",
	Short:   "Remove a DNS record from ADIDNS",
	Example: `  stingad remove-dns --name attacker`,
	Run: func(cmd *cobra.Command, args []string) {
		name, _ := cmd.Flags().GetString("name")
		if name == "" {
			output.PrintError("Record name is required")
			os.Exit(1)
		}
		if err := ldap.RemoveDNSRecord(name); err != nil {
			output.PrintError("Failed to remove DNS record: %v", err)
			os.Exit(1)
		}
	},
}

var listDNSZonesCmd = &cobra.Command{
	Use:     "list-dns-zones",
	Short:   "List ADIDNS zones",
	Example: `  stingad list-dns-zones`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.ListDNSZones(); err != nil {
			output.PrintError("Failed to list DNS zones: %v", err)
			os.Exit(1)
		}
	},
}

var listDNSRecordsCmd = &cobra.Command{
	Use:     "list-dns-records",
	Short:   "List DNS records in a zone",
	Example: `  stingad list-dns-records --zone corp.local`,
	Run: func(cmd *cobra.Command, args []string) {
		zone, _ := cmd.Flags().GetString("zone")
		if err := ldap.ListDNSRecords(zone); err != nil {
			output.PrintError("Failed to list DNS records: %v", err)
			os.Exit(1)
		}
	},
}

func init() {
	addUserCmd.Flags().String("username", "", "Username for new account")
	addUserCmd.Flags().String("new-password", "", "Password for new account")

	deleteUserCmd.Flags().String("target", "", "Username to delete")
	deleteUserCmd.Flags().Bool("force", false, "Skip confirmation prompt")

	addMachineCmd.Flags().String("name", "", "Machine name (with or without $)")
	addMachineCmd.Flags().String("machine-password", "", "Machine password (random if empty)")

	addToGroupCmd.Flags().String("member", "", "Username to add")
	addToGroupCmd.Flags().String("group", "", "Group name")

	changePasswordCmd.Flags().String("target", "", "Target username")
	changePasswordCmd.Flags().String("new-password", "", "New password")

	setMachineAttrCmd.Flags().String("target", "", "Target machine account")
	setMachineAttrCmd.Flags().String("attr", "", "Attribute name")
	setMachineAttrCmd.Flags().String("value", "", "Attribute value")
	setMachineAttrCmd.Flags().Bool("append", false, "Append instead of replace")

	disableMachineCmd.Flags().String("target", "", "Target machine account")
	enableMachineCmd.Flags().String("target", "", "Target machine account")

	takeoverComputerCmd.Flags().String("target", "", "Target computer account")
	// Named --new-password (not --password) so it does not shadow the global
	// --password/-p auth flag, which would break -p for this command.
	takeoverComputerCmd.Flags().String("new-password", "", "New password (auto-generated if empty)")

	addDNSCmd.Flags().String("name", "", "DNS record name")
	addDNSCmd.Flags().String("type", "A", "Record type (A, AAAA, CNAME)")
	addDNSCmd.Flags().String("data", "", "Record data")
	addDNSCmd.Flags().String("ip", "", "IP address (alias for --data)")
	addDNSCmd.Flags().Uint32("ttl", 600, "TTL in seconds")

	removeDNSCmd.Flags().String("name", "", "DNS record name")
	listDNSRecordsCmd.Flags().String("zone", "", "DNS zone name (default: domain name)")

	rootCmd.AddCommand(assignGroup(groupOps,
		addUserCmd,
		deleteUserCmd,
		addMachineCmd,
		addToGroupCmd,
		changePasswordCmd,
		setMachineAttrCmd,
		disableMachineCmd,
		enableMachineCmd,
		addDNSCmd,
		removeDNSCmd,
	)...)
	// DNS listing is recon, not modification.
	rootCmd.AddCommand(assignGroup(groupRecon,
		listDNSZonesCmd,
		listDNSRecordsCmd,
	)...)
	// Resetting a computer password is a privesc step, not a routine op.
	rootCmd.AddCommand(assignGroup(groupPrivesc, takeoverComputerCmd)...)
}

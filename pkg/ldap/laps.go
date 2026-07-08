package ldap

import (
	"fmt"
	"time"

	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// ReadLAPS reads LAPS passwords from computers
func ReadLAPS(targetComputer string) error {
	output.PrintHeader("LAPS Password Reading")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("authentication context not initialized")
	}

	var filter string
	if targetComputer != "" {
		// Specific target
		targetSearch := targetComputer
		if !hasSuffix(targetSearch, "$") {
			targetSearch = targetSearch + "$"
		}
		filter = fmt.Sprintf("(&(objectCategory=computer)(samAccountName=%s))", targetSearch)
		output.PrintInfo("Target: %s", targetComputer)
	} else {
		// All computers with LAPS
		filter = "(objectCategory=computer)"
		output.PrintInfo("Searching for computers with LAPS passwords...")
	}

	attributes := []string{
		"samAccountName",
		"dNSHostName",
		"ms-Mcs-AdmPwd",               // LAPS password
		"ms-Mcs-AdmPwdExpirationTime", // LAPS expiration
	}

	result, err := ctx.Search(filter, attributes, "")
	if err != nil {
		return fmt.Errorf("failed to query LAPS: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No computers found")
		return nil
	}

	foundLAPS := 0

	for _, entry := range result.Entries {
		// AD returns sAMAccountName in schema case; a case-sensitive
		// "samAccountName" lookup is empty, so use EqualFold.
		samName := entry.GetEqualFoldAttributeValue("sAMAccountName")
		dnsName := entry.GetAttributeValue("dNSHostName")
		lapsPassword := entry.GetAttributeValue("ms-Mcs-AdmPwd")
		lapsExpiry := entry.GetAttributeValue("ms-Mcs-AdmPwdExpirationTime")

		if lapsPassword == "" {
			if targetComputer != "" {
				output.PrintWarning("No LAPS password found for %s", samName)
				output.PrintInfo("Computer may not have LAPS enabled, or you lack read permissions")
			}
			continue
		}

		foundLAPS++

		fmt.Println()
		output.PrintSuccess("Computer: %s", samName)
		if dnsName != "" {
			fmt.Printf("    DNS: %s\n", dnsName)
		}
		fmt.Printf("    LAPS Password: %s\n", lapsPassword)

		if lapsExpiry != "" {
			expiryTime := parseLAPSTime(lapsExpiry)
			fmt.Printf("    Expiry: %s\n", expiryTime)
		}
	}

	fmt.Println()

	if foundLAPS == 0 {
		output.PrintWarning("No LAPS passwords found")
		output.PrintInfo("Possible reasons:")
		output.PrintInfo("  - LAPS is not deployed")
		output.PrintInfo("  - You don't have read permissions on ms-Mcs-AdmPwd")
		output.PrintInfo("  - Target computers don't have LAPS configured")
	} else {
		output.PrintSuccess("Found LAPS passwords on %d computer(s)", foundLAPS)
	}

	return nil
}

// parseLAPSTime converts LAPS expiration time to readable format
func parseLAPSTime(lapsTime string) string {
	// LAPS time is stored as Windows FILETIME (100-nanosecond intervals since 1601-01-01)
	var fileTime int64
	fmt.Sscanf(lapsTime, "%d", &fileTime)

	if fileTime == 0 {
		return "Never"
	}

	// Convert FILETIME to Unix time
	// Windows epoch: 1601-01-01
	// Unix epoch: 1970-01-01
	// Difference: 116444736000000000 * 100ns
	const windowsToUnixEpoch = 116444736000000000

	unixNano := (fileTime - windowsToUnixEpoch) * 100
	t := time.Unix(0, unixNano)

	return t.Format("2006-01-02 15:04:05 MST")
}

func hasSuffix(s, suffix string) bool {
	return len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix
}

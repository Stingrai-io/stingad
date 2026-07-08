package output

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fatih/color"
	"github.com/stingrai-io/stingad/pkg/models"
)

var (
	verbose      bool
	outputFormat models.OutputFormat = models.OutputFormatText
	logFile      *os.File

	// Color functions
	Success = color.New(color.FgGreen, color.Bold).SprintFunc()
	Error   = color.New(color.FgRed, color.Bold).SprintFunc()
	Warning = color.New(color.FgYellow, color.Bold).SprintFunc()
	Info    = color.New(color.FgCyan, color.Bold).SprintFunc()
	Header  = color.New(color.FgMagenta, color.Bold).SprintFunc()
)

// SetVerbose enables or disables verbose output
func SetVerbose(v bool) {
	verbose = v
}

// SetOutputFormat sets the output format
func SetOutputFormat(format models.OutputFormat) {
	outputFormat = format
}

// EnableLogging enables logging to a file
func EnableLogging(path string) error {
	if path == "" {
		path = fmt.Sprintf("stingad_%s.log", time.Now().Format("20060102_150405"))
	}

	file, err := os.Create(path)
	if err != nil {
		return err
	}

	logFile = file
	PrintSuccess("Logging enabled: %s", path)
	return nil
}

// DisableLogging closes the log file
func DisableLogging() {
	if logFile != nil {
		logFile.Close()
		logFile = nil
	}
}

// Print prints a message
func Print(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Println(msg)

	if logFile != nil {
		logFile.WriteString(msg + "\n")
	}
}

// PrintSuccess prints a success message
func PrintSuccess(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Println(Success("[+] " + msg))

	if logFile != nil {
		logFile.WriteString("[+] " + msg + "\n")
	}
}

// PrintError prints an error message
func PrintError(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Println(Error("[!] " + msg))

	if logFile != nil {
		logFile.WriteString("[!] " + msg + "\n")
	}
}

// PrintWarning prints a warning message
func PrintWarning(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Println(Warning("[*] " + msg))

	if logFile != nil {
		logFile.WriteString("[*] " + msg + "\n")
	}
}

// PrintInfo prints an info message
func PrintInfo(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Println(Info("[*] " + msg))

	if logFile != nil {
		logFile.WriteString("[*] " + msg + "\n")
	}
}

// PrintVerbose prints a verbose message
func PrintVerbose(format string, args ...interface{}) {
	if !verbose {
		return
	}

	msg := fmt.Sprintf(format, args...)
	fmt.Println("    " + msg)

	if logFile != nil {
		logFile.WriteString("    " + msg + "\n")
	}
}

// IsVerboseMode returns whether verbose mode is enabled
func IsVerboseMode() bool {
	return verbose
}

// PrintHeader prints a header
func PrintHeader(text string) {
	fmt.Println(Header("\n" + text))
	fmt.Println(Header(strings.Repeat("=", len(text))))

	if logFile != nil {
		logFile.WriteString("\n" + text + "\n")
		logFile.WriteString(strings.Repeat("=", len(text)) + "\n")
	}
}

// PrintJSON prints data as JSON
func PrintJSON(data interface{}) error {
	jsonData, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}

	fmt.Println(string(jsonData))

	if logFile != nil {
		logFile.Write(jsonData)
		logFile.WriteString("\n")
	}

	return nil
}

// SaveToFile saves data to a file
func SaveToFile(filename string, data []string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	for _, line := range data {
		file.WriteString(line + "\n")
	}

	PrintSuccess("Saved to: %s", filename)
	return nil
}

// PrintBanner prints the StingAD banner
func PrintBanner() {
	banner := `
  ███████╗████████╗██╗███╗   ██╗ ██████╗  █████╗ ██████╗
  ██╔════╝╚══██╔══╝██║████╗  ██║██╔════╝ ██╔══██╗██╔══██╗
  ███████╗   ██║   ██║██╔██╗ ██║██║  ███╗███████║██║  ██║
  ╚════██║   ██║   ██║██║╚██╗██║██║   ██║██╔══██║██║  ██║
  ███████║   ██║   ██║██║ ╚████║╚██████╔╝██║  ██║██████╔╝
  ╚══════╝   ╚═╝   ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝╚═════╝

        Active Directory Penetration Testing Tool
             by the Stingrai.io's R&D Labs
              For Authorized Security Testing
`
	fmt.Println(Header(banner))
}

// PrintAuthContext prints authentication context information
func PrintAuthContext(domain, user string, autoDetected bool) {
	if autoDetected {
		PrintInfo("Auto-detected domain: %s", domain)
		if user != "" {
			PrintInfo("Current user: %s", user)
		}
		PrintWarning("Note: Using explicit credentials required for now")
	}
}

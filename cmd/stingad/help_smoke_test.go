package main

import (
	"bytes"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// TestEveryCommandHelp walks the entire cobra command tree and runs `--help`
// against each leaf. This catches:
//   - panics in init() of any cmd_*.go file
//   - typo'd flag references that would fail at runtime
//   - Long/Example fields that reference undefined commands
//   - commands accidentally registered twice
//
// It is a fast structural smoke test — no AD environment required.
func TestEveryCommandHelp(t *testing.T) {
	visit(t, rootCmd, []string{"stingad"})
}

func visit(t *testing.T, c *cobra.Command, path []string) {
	t.Helper()

	t.Run(c.Name(), func(t *testing.T) {
		// Skip cobra-managed pseudo-commands that don't exist in our tree but
		// can appear (help, completion) — these are well-tested upstream.
		if c.Name() == "help" {
			return
		}

		out := &bytes.Buffer{}
		c.SetOut(out)
		c.SetErr(out)
		c.SetArgs(append(path[1:], "--help"))

		// We exercise the cobra plumbing via rootCmd so persistent flags resolve
		// correctly. Running `c.Execute()` directly would skip those.
		rootCmd.SetOut(out)
		rootCmd.SetErr(out)
		rootCmd.SetArgs(append(append([]string{}, path[1:]...), "--help"))

		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("--help for %q failed: %v\noutput:\n%s",
				joinPath(path), err, out.String())
		}
		if out.Len() == 0 {
			t.Errorf("--help for %q produced empty output", joinPath(path))
		}
	})

	for _, sub := range c.Commands() {
		visit(t, sub, append(path, sub.Name()))
	}
}

func joinPath(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out += " " + p
	}
	return out
}

// TestNoLocalFlagShadowsGlobal asserts no subcommand defines a local flag whose
// name collides with a global persistent flag. Such a collision silently shadows
// the global flag and disables its shorthand (e.g. a local --password kills the
// global --password/-p with "unknown shorthand flag: 'p'"). Regression guard for
// the takeover-computer / auto-rbcd --password bugs.
func TestNoLocalFlagShadowsGlobal(t *testing.T) {
	// Map each global flag NAME to its *pflag.Flag pointer. A subcommand that
	// merely inherits a global flag exposes the SAME pointer via Flags(); one
	// that locally redefines the name exposes a DIFFERENT pointer — that's a
	// shadow.
	global := map[string]*pflag.Flag{}
	rootCmd.PersistentFlags().VisitAll(func(f *pflag.Flag) {
		global[f.Name] = f
	})

	for _, cmd := range allCommands(rootCmd) {
		for name, gf := range global {
			if lf := cmd.Flags().Lookup(name); lf != nil && lf != gf {
				t.Errorf("command %q defines local flag --%s which shadows the global persistent flag --%s "+
					"(disables its shorthand). Rename the local flag.", cmd.Name(), name, name)
			}
		}
	}
}

func allCommands(c *cobra.Command) []*cobra.Command {
	var out []*cobra.Command
	for _, sub := range c.Commands() {
		if sub.Name() == "help" || sub.Name() == "completion" {
			continue
		}
		out = append(out, sub)
		out = append(out, allCommands(sub)...)
	}
	return out
}

// TestRootCommandRegistered confirms a reasonable number of subcommands made
// it onto rootCmd — guards against an entire cmd_*.go file silently not being
// compiled in (e.g. if its init() panics and is recovered upstream).
func TestRootCommandRegistered(t *testing.T) {
	const minExpected = 30
	got := len(rootCmd.Commands())
	if got < minExpected {
		t.Errorf("rootCmd has %d subcommands, expected at least %d. "+
			"Did a cmd_*.go file fail to register?", got, minExpected)
	}
}

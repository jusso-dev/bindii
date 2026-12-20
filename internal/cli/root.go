// Package cli implements the bindii command tree.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/spf13/cobra"
)

// BuildInfo is injected at link time by cmd/bindii.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// Exit codes shared by every subcommand.
const (
	ExitOK          = 0
	ExitFailure     = 1
	ExitValidation  = 2
	ExitUnreachable = 3
)

// ExitError carries a process exit code.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

// globalOptions are flags shared by every subcommand.
type globalOptions struct {
	configPath string
	logLevel   string
}

// NewRoot builds the root command.
func NewRoot(info BuildInfo) *cobra.Command {
	g := &globalOptions{}
	root := &cobra.Command{
		Use:           "bindii",
		Short:         "Behavioural firewall for AI-driven and agentic attacks",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVar(&g.configPath, "config", defaultConfigPath(), "path to the YAML configuration file")
	root.PersistentFlags().StringVar(&g.logLevel, "log-level", "", "override logging.level (debug, info, warn, error)")

	root.AddCommand(newVersionCmd(info))
	root.AddCommand(newServeCmd(g, info))
	root.AddCommand(newConfigCmd(g))
	root.AddCommand(newScenariosCmd(g))
	root.AddCommand(newRolloutCmd(g))
	root.AddCommand(newBouncersCmd(g))
	root.AddCommand(newFeedsCmd(g, info))
	root.AddCommand(newCollabCmd(g, info))
	return root
}

// Execute runs the command tree and returns the process exit code.
func Execute(info BuildInfo, args []string, stdout, stderr io.Writer) int {
	root := NewRoot(info)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	if err := root.Execute(); err != nil {
		var ee *ExitError
		if errors.As(err, &ee) {
			if ee.Err != nil {
				_, _ = fmt.Fprintln(stderr, "error:", ee.Err)
			}
			return ee.Code
		}
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return ExitFailure
	}
	return ExitOK
}

func defaultConfigPath() string {
	if p := os.Getenv("BINDII_CONFIG"); p != "" {
		return p
	}
	return ""
}

func newVersionCmd(info BuildInfo) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "bindii %s\ncommit: %s\nbuilt: %s\ngo: %s\n",
				orUnknown(info.Version), orUnknown(info.Commit), orUnknown(info.Date), runtime.Version())
			return err
		},
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// Package cli implements the bindii command tree.
package cli

import (
	"encoding/json"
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
	adminURL   string
	output     string
}

// wantJSON reports whether output should be JSON: --output json, or a
// command's own --json flag.
func (g *globalOptions) wantJSON(local bool) bool { return local || g.output == "json" }

// emit writes v as JSON in JSON mode, otherwise the human text (a format
// and arguments). Every command's result goes through it or wantJSON, so
// --output json is honoured everywhere.
func (g *globalOptions) emit(cmd *cobra.Command, v any, format string, args ...any) error {
	if g.wantJSON(false) {
		return writeJSON(cmd.OutOrStdout(), v)
	}
	// Escape string arguments: they may come from a feed manifest, the
	// daemon or traffic.
	for i, a := range args {
		if s, ok := a.(string); ok {
			args[i] = safe(s)
		}
	}
	_, err := fmt.Fprintf(cmd.OutOrStdout(), format, args...)
	return err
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
	root.PersistentFlags().StringVar(&g.adminURL, "admin-url", "", "Admin API URL (default: the admin.socket Unix socket, then server.admin_listen)")
	root.PersistentFlags().StringVarP(&g.output, "output", "o", "table", "output format: table or json")
	root.PersistentPreRunE = func(*cobra.Command, []string) error {
		if g.output != "table" && g.output != "json" {
			return &ExitError{Code: ExitValidation, Err: fmt.Errorf("--output must be table or json (got %q)", g.output)}
		}
		return nil
	}

	root.AddCommand(newVersionCmd(g, info))
	root.AddCommand(newServeCmd(g, info))
	root.AddCommand(newConfigCmd(g))
	root.AddCommand(newScenariosCmd(g))
	root.AddCommand(newRolloutCmd(g))
	root.AddCommand(newBouncersCmd(g))
	root.AddCommand(newFeedsCmd(g, info))
	root.AddCommand(newCollabCmd(g, info))
	root.AddCommand(newStatusCmd(g))
	root.AddCommand(newHealthcheckCmd(g))
	root.AddCommand(newDecisionsCmd(g))
	root.AddCommand(newTarpitCmd(g))
	root.AddCommand(newDecoysCmd(g))
	root.AddCommand(newAllowlistCmd(g))
	root.AddCommand(newSupportCmd(g, info))
	root.AddCommand(newDashboardCmd(g))
	root.AddCommand(newCompletionCmd())
	root.CompletionOptions.DisableDefaultCmd = true
	return root
}

// Execute runs the command tree and returns the process exit code.
func Execute(info BuildInfo, args []string, stdout, stderr io.Writer) int {
	root := NewRoot(info)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	if err := root.Execute(); err != nil {
		code, msg := ExitFailure, err.Error()
		var ee *ExitError
		if errors.As(err, &ee) {
			code, msg = ee.Code, ""
			if ee.Err != nil {
				msg = ee.Err.Error()
			}
		}
		if msg != "" {
			if jsonRequested(args) {
				// Scripts using --output json can parse failures too.
				b, _ := json.Marshal(map[string]any{"error": msg, "code": code})
				_, _ = fmt.Fprintln(stderr, string(b))
			} else {
				_, _ = fmt.Fprintln(stderr, "error:", msg)
			}
		}
		return code
	}
	return ExitOK
}

// jsonRequested reports whether the arguments ask for JSON output.
func jsonRequested(args []string) bool {
	for i, a := range args {
		switch {
		case a == "--output=json" || a == "-o=json" || a == "-ojson" || a == "--json":
			return true
		case (a == "--output" || a == "-o") && i+1 < len(args) && args[i+1] == "json":
			return true
		}
	}
	return false
}

func defaultConfigPath() string {
	if p := os.Getenv("BINDII_CONFIG"); p != "" {
		return p
	}
	return ""
}

func newVersionCmd(g *globalOptions, info BuildInfo) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if g.wantJSON(false) {
				return writeJSON(cmd.OutOrStdout(), map[string]string{"version": orUnknown(info.Version), "commit": orUnknown(info.Commit),
					"built": orUnknown(info.Date), "go": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH})
			}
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

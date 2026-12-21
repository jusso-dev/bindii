package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/jusso-dev/bindii/internal/config"
)

func newConfigCmd(g *globalOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Inspect and validate configuration",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "validate [file]",
		Short: "Validate a configuration file and report every error",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := g.configPath
			if len(args) == 1 {
				path = args[0]
			}
			if path == "" {
				return &ExitError{Code: ExitValidation, Err: errors.New("no configuration file given (use --config or an argument)")}
			}
			snap, err := config.Load(path, os.Environ(), g.flagOverrides())
			out := cmd.OutOrStdout()
			if err != nil {
				var errs config.Errors
				if errors.As(err, &errs) && g.wantJSON(false) {
					msgs := make([]string, 0, len(errs))
					for _, e := range errs {
						msgs = append(msgs, e.Error())
					}
					_ = writeJSON(out, map[string]any{"file": path, "valid": false, "errors": msgs})
					return &ExitError{Code: ExitValidation}
				}
				if errors.As(err, &errs) {
					for _, e := range errs {
						_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s: %s\n", path, e.Error())
					}
					return &ExitError{Code: ExitValidation, Err: fmt.Errorf("%d configuration error(s)", len(errs))}
				}
				return &ExitError{Code: ExitValidation, Err: err}
			}
			if g.wantJSON(false) {
				return writeJSON(out, map[string]any{"file": path, "valid": true, "errors": []string{}, "warnings": append([]string{}, snap.Warnings...)})
			}
			for _, w := range snap.Warnings {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
			}
			_, err = fmt.Fprintf(out, "%s: configuration is valid\n", path)
			return err
		},
	})
	return cmd
}

// flagOverrides maps global flags onto dotted config paths.
func (g *globalOptions) flagOverrides() map[string]string {
	m := map[string]string{}
	if g.logLevel != "" {
		m["logging.level"] = g.logLevel
	}
	return m
}

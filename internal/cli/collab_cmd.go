package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/spf13/cobra"

	"github.com/jusso-dev/bindii/internal/collab"
	"github.com/jusso-dev/bindii/internal/proxy"
)

// The collab commands read the daemon's node key and signal queue from the
// data directory (the daemon saves the queue every batch interval and on
// shutdown). They never create a key, write the queue or contact the
// community service, and they never print the private key.

func newCollabCmd(g *globalOptions, info BuildInfo) *cobra.Command {
	cmd := &cobra.Command{Use: "collab", Short: "Opt-in collaborative signal sharing: status and privacy preview"}
	cmd.AddCommand(newCollabStatusCmd(g, info), newCollabPreviewCmd(g, info))
	return cmd
}

// openCollab opens the daemon's client read-only. It returns nil when no
// node key exists yet (sharing has never been enabled).
func openCollab(g *globalOptions, info BuildInfo) (*collab.Client, bool, error) {
	cfg, err := loadConfigForCLI(g)
	if err != nil {
		return nil, false, &ExitError{Code: ExitValidation, Err: err}
	}
	enabled := cfg.Collab.Enabled && cfg.Collab.ShareSignals
	if cfg.Collab.Endpoint == "" {
		return nil, enabled, nil
	}
	o := proxy.CollabOptions(cfg, info.Version, nil)
	o.ReadOnly = true
	c, err := collab.NewClient(o)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, enabled, nil
	}
	if err != nil {
		return nil, enabled, &ExitError{Code: ExitFailure, Err: err}
	}
	return c, enabled, nil
}

func newCollabStatusCmd(g *globalOptions, info BuildInfo) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show opt-in state, node id, queue size and last upload",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, enabled, err := openCollab(g, info)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			var st collab.Status
			if c != nil {
				st = c.Status()
			}
			if g.wantJSON(asJSON) {
				return writeJSON(out, map[string]any{"enabled": enabled, "node_key": c != nil, "status": st})
			}
			if !enabled {
				_, _ = fmt.Fprintln(out, "sharing:      off (opt in with collab.enabled and collab.share_signals)")
			} else {
				_, _ = fmt.Fprintln(out, "sharing:      on")
			}
			if c == nil {
				_, _ = fmt.Fprintln(out, "node:         no node key yet (created when the daemon starts with sharing on)")
				return nil
			}
			_, _ = fmt.Fprintf(out, "node id:      %s\n", st.NodeID)
			_, _ = fmt.Fprintf(out, "endpoint:     %s\n", safe(st.Endpoint))
			_, _ = fmt.Fprintf(out, "queued:       %d signals (%d dropped when the queue was full)\n", st.Queued, st.Dropped)
			_, _ = fmt.Fprintf(out, "uploaded:     %d signals\n", st.Uploaded)
			_, _ = fmt.Fprintf(out, "registered:   %t\n", st.Registered)
			if st.Revoked {
				_, _ = fmt.Fprintln(out, "revoked:      the service refused this node key; delete the key file and restart")
			}
			if st.Pending {
				_, _ = fmt.Fprintln(out, "pending:      a signed batch is awaiting acknowledgement")
			}
			if st.LastUpload.IsZero() {
				_, _ = fmt.Fprintln(out, "last upload:  never")
			} else {
				_, _ = fmt.Fprintf(out, "last upload:  %s\n", st.LastUpload.Format(time.RFC3339))
			}
			if st.LastError != "" {
				_, _ = fmt.Fprintf(out, "last error:   %s\n", safe(st.LastError))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func newCollabPreviewCmd(g *globalOptions, info BuildInfo) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "preview",
		Short: "Print exactly what the next upload would share",
		Long: "Print the signals the next batch would carry, in the exact wire format (before signing), so the\n" +
			"shared fields can be audited. Signals younger than privacy.min_report_delay are held back; --all\n" +
			"includes them.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := openCollab(g, info)
			if err != nil {
				return err
			}
			if c == nil {
				return writeJSON(cmd.OutOrStdout(), &collab.Batch{Signals: []collab.Signal{}})
			}
			b := c.Preview(all)
			if b.Signals == nil {
				b.Signals = []collab.Signal{}
			}
			return writeJSON(cmd.OutOrStdout(), b)
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "include signals still inside the report delay")
	return cmd
}

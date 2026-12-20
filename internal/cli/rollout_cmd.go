package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/jusso-dev/bindii/internal/rollout"
)

// The rollout commands work on the daemon's state directory: the daemon
// saves the shadow report and rollback state there every minute and picks
// up resume requests within a few seconds. The directory's permissions are
// the access control (the Admin API in issue #11 adds a socket transport).

func newRolloutCmd(g *globalOptions) *cobra.Command {
	cmd := &cobra.Command{Use: "rollout", Short: "Shadow reporting, rollout status and rollback recovery"}
	cmd.AddCommand(newRolloutStatusCmd(g), newRolloutReportCmd(g), newRolloutResumeCmd(g))
	return cmd
}

func rolloutDataDir(g *globalOptions) (string, error) {
	cfg, err := loadConfigForCLI(g)
	if err != nil {
		return "", &ExitError{Code: ExitValidation, Err: err}
	}
	return cfg.State.DataDir, nil
}

func newRolloutStatusCmd(g *globalOptions) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the rollout mode and rollback state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfigForCLI(g)
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			st, err := rollout.LoadState(cfg.State.DataDir)
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			out := cmd.OutOrStdout()
			if asJSON {
				return writeJSON(out, map[string]any{
					"configured_mode": cfg.Mode, "canary_percent": cfg.Rollout.CanaryPercent,
					"canary_key": cfg.Rollout.CanaryKey, "state": st,
				})
			}
			_, _ = fmt.Fprintf(out, "mode:            %s\n", cfg.Mode)
			if cfg.Mode == "canary" {
				_, _ = fmt.Fprintf(out, "canary:          %d%% by %s\n", cfg.Rollout.CanaryPercent, cfg.Rollout.CanaryKey)
			}
			if st.UpdatedAt.IsZero() {
				_, _ = fmt.Fprintln(out, "daemon state:    none saved yet")
				return nil
			}
			_, _ = fmt.Fprintf(out, "state saved:     %s\n", st.UpdatedAt.Format(time.RFC3339))
			if st.Breaker.Tripped {
				_, _ = fmt.Fprintf(out, "rollback:        ACTIVE since %s (enforcement forced to shadow)\n", st.Breaker.TrippedAt.Format(time.RFC3339))
				_, _ = fmt.Fprintf(out, "reason:          %s\n", st.Breaker.Reason)
				_, _ = fmt.Fprintln(out, "resume with:     bindii rollout resume")
			} else {
				_, _ = fmt.Fprintln(out, "rollback:        inactive")
			}
			if !st.ShadowSince.IsZero() {
				until := st.ShadowUntil
				if until.IsZero() {
					until = time.Now()
				}
				_, _ = fmt.Fprintf(out, "shadow observed: %s (since %s)\n", until.Sub(st.ShadowSince).Round(time.Minute), st.ShadowSince.Format(time.RFC3339))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func newRolloutReportCmd(g *globalOptions) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Summarise would-be actions to decide when to move from shadow to canary to enforce",
		Long: `Summarise the shadow data the daemon has recorded: would-be actions by
scenario, the top affected IPs, ASNs, paths and user agents, allowlisted
clients that detections would have hit, and possible false positives
(clients that would have been enforced and afterwards kept completing normal
requests). The daemon saves the report to state.data_dir every minute.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, err := rolloutDataDir(g)
			if err != nil {
				return err
			}
			rep, ok, err := rollout.LoadReport(dir)
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			if !ok {
				return &ExitError{Code: ExitUnreachable, Err: fmt.Errorf("no rollout report in %s yet (the daemon saves one every minute)", dir)}
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), rep)
			}
			printReport(cmd.OutOrStdout(), rep)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func printReport(out io.Writer, rep rollout.Report) {
	_, _ = fmt.Fprintf(out, "Report from %s to %s\n", rep.Since.Format(time.RFC3339), rep.GeneratedAt.Format(time.RFC3339))
	rate := 0.0
	if rep.Requests > 0 {
		rate = float64(rep.WouldEnforce) / float64(rep.Requests) * 100
	}
	_, _ = fmt.Fprintf(out, "Requests: %d, would enforce: %d (%.2f%%)\n", rep.Requests, rep.WouldEnforce, rate)
	_, _ = fmt.Fprintf(out, "Flagged clients: %d, possible false positives: %d\n", rep.FlaggedClients, rep.PossibleFalsePositives)
	section := func(title string, rows []rollout.Counted) {
		if len(rows) == 0 {
			return
		}
		_, _ = fmt.Fprintf(out, "\n%s\n", title)
		tw := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
		for _, r := range rows {
			_, _ = fmt.Fprintf(tw, "  %s\t%d\n", r.Key, r.Count)
		}
		_ = tw.Flush()
	}
	section("By outcome", rep.ByOutcome)
	section("By action", rep.ByAction)
	section("By scenario", rep.ByScenario)
	section("Top IPs", rep.TopIPs)
	section("Top ASNs", rep.TopASNs)
	section("Top paths", rep.TopPaths)
	section("Top user agents", rep.TopUserAgents)
	section("Allowlisted clients that would have been hit", rep.Allowlisted)
	if len(rep.FalsePositives) > 0 {
		_, _ = fmt.Fprintln(out, "\nPossible false positives (clean requests after being flagged)")
		tw := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
		for _, f := range rep.FalsePositives {
			_, _ = fmt.Fprintf(tw, "  %s\tflagged %s\t%d clean\n", f.IP, f.FlaggedAt.Format(time.RFC3339), f.CleanAfter)
		}
		_ = tw.Flush()
	}
}

func newRolloutResumeCmd(g *globalOptions) *cobra.Command {
	var wait time.Duration
	cmd := &cobra.Command{
		Use:   "resume",
		Short: "Clear forced shadow after an automatic rollback",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, err := rolloutDataDir(g)
			if err != nil {
				return err
			}
			st, err := rollout.LoadState(dir)
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			if !st.Breaker.Tripped {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "rollback is not active; nothing to resume")
				return nil
			}
			if err := rollout.RequestResume(dir); err != nil {
				return &ExitError{Code: ExitFailure, Err: fmt.Errorf("request resume: %w", err)}
			}
			deadline := time.Now().Add(wait)
			for time.Now().Before(deadline) {
				time.Sleep(500 * time.Millisecond)
				st, err := rollout.LoadState(dir)
				if err == nil && !st.Breaker.Tripped {
					_, _ = fmt.Fprintln(cmd.OutOrStdout(), "enforcement resumed")
					return nil
				}
			}
			rollout.CancelResume(dir)
			return &ExitError{Code: ExitUnreachable, Err: errors.New("the daemon did not confirm the resume, so the request was withdrawn; is bindii running with this state directory?")}
		},
	}
	cmd.Flags().DurationVar(&wait, "wait", 15*time.Second, "how long to wait for the daemon to confirm")
	return cmd
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

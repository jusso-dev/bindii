package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/jusso-dev/bindii/internal/admin"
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
	if err := actAsOwner(g, cfg.State.DataDir); err != nil {
		return "", &ExitError{Code: ExitFailure, Err: err}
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
			if g.wantJSON(asJSON) {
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
				_, _ = fmt.Fprintf(out, "reason:          %s\n", safe(st.Breaker.Reason))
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
	var since time.Duration
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Summarise would-be actions to decide when to move from shadow to canary to enforce",
		Long: `Summarise the shadow data the daemon has recorded: would-be actions by
scenario, the top affected IPs, ASNs, paths and user agents, allowlisted
clients that detections would have hit, and possible false positives
(clients that would have been enforced and afterwards kept completing normal
requests). The daemon saves the report to state.data_dir every minute.

The saved report covers everything since shadow data was last reset. With
--since (up to 24h) the running daemon reports would-be actions and the top
clients, ASNs, scenarios and paths for that window instead.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if since > 0 {
				if since > 24*time.Hour {
					return &ExitError{Code: ExitValidation, Err: errors.New("--since can be at most 24h (the daemon keeps 24 hours of per-minute counters)")}
				}
				var top admin.Top
				if err := adminDo(cmd.Context(), g, http.MethodGet, "/admin/v1/top?since="+url.QueryEscape(since.String()), &top); err != nil {
					return err
				}
				if g.wantJSON(asJSON) {
					return writeJSON(cmd.OutOrStdout(), top)
				}
				printTop(cmd.OutOrStdout(), top)
				return nil
			}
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
			if g.wantJSON(asJSON) {
				return writeJSON(cmd.OutOrStdout(), rep)
			}
			printReport(cmd.OutOrStdout(), rep)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	cmd.Flags().DurationVar(&since, "since", 0, "report a recent window (up to 24h) from the running daemon")
	return cmd
}

func printTop(out io.Writer, t admin.Top) {
	_, _ = fmt.Fprintf(out, "Detections since %s\n", t.Since.Format(time.RFC3339))
	section := func(title string, rows []admin.CountedEntry) {
		if len(rows) == 0 {
			return
		}
		_, _ = fmt.Fprintf(out, "\n%s\n", title)
		tw := newTable(out)
		for _, r := range rows {
			row(tw, "  "+r.Key, r.Count)
		}
		_ = tw.Flush()
	}
	section("By scenario", t.Scenarios)
	section("Top IPs", t.Clients)
	section("Top ASNs", t.ASNs)
	section("Top paths", t.Paths)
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
			_, _ = fmt.Fprintf(tw, "  %s\t%d\n", safe(r.Key), r.Count)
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
			_, _ = fmt.Fprintf(tw, "  %s\tflagged %s\t%d clean\n", safe(f.IP), f.FlaggedAt.Format(time.RFC3339), f.CleanAfter)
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
			// Through the Admin API when the daemon is reachable (audited,
			// immediate); otherwise through the state directory.
			if c, err := g.adminClient(); !fallBackLocally(err) {
				if err != nil {
					return err
				}
				var res struct {
					Resumed bool `json:"resumed"`
				}
				err := c.do(cmd.Context(), http.MethodPost, "/admin/v1/rollout/resume", nil, &res)
				if err == nil {
					return resumeResult(g, cmd, res.Resumed)
				}
				if !errors.Is(err, errDaemonUnreachable) {
					return err
				}
			}
			dir, err := rolloutDataDir(g)
			if err != nil {
				return err
			}
			st, err := rollout.LoadState(dir)
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			if !st.Breaker.Tripped {
				return resumeResult(g, cmd, false)
			}
			if err := rollout.RequestResume(dir); err != nil {
				return &ExitError{Code: ExitFailure, Err: fmt.Errorf("request resume: %w", err)}
			}
			deadline := time.Now().Add(wait)
			for time.Now().Before(deadline) {
				time.Sleep(500 * time.Millisecond)
				st, err := rollout.LoadState(dir)
				if err == nil && !st.Breaker.Tripped {
					return resumeResult(g, cmd, true)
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

func resumeResult(g *globalOptions, cmd *cobra.Command, resumed bool) error {
	if resumed {
		return g.emit(cmd, map[string]bool{"resumed": true}, "enforcement resumed\n")
	}
	return g.emit(cmd, map[string]bool{"resumed": false}, "rollback is not active; nothing to resume\n")
}

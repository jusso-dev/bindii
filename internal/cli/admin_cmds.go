package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/jusso-dev/bindii/internal/admin"
	"github.com/jusso-dev/bindii/internal/decision"
)

// safe makes a value from the daemon (which may come from an attacker:
// paths, user agents, scenario names, reasons) safe to print in a
// terminal: control characters, including escape sequences, are shown as
// \uXXXX, and tabs and newlines cannot break table layout. So are characters
// that are invisible or change the direction of what follows.
func safe(s string) string {
	if strings.IndexFunc(s, hidden) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case !hidden(r):
			b.WriteRune(r)
		case r > 0xffff:
			fmt.Fprintf(&b, "\\U%08x", r)
		default:
			fmt.Fprintf(&b, "\\u%04x", r)
		}
	}
	return b.String()
}

func hidden(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point) ||
		r == unicode.ReplacementChar || r == '\u2800' // a Braille pattern without dots
}

func newTable(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 2, 2, ' ', 0) }

func row(w io.Writer, cells ...any) {
	parts := make([]string, len(cells))
	for i, c := range cells {
		parts[i] = safe(fmt.Sprint(c))
	}
	_, _ = fmt.Fprintln(w, strings.Join(parts, "\t"))
}

func countsLine(m map[string]uint64) string {
	if len(m) == 0 {
		return "0"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] || (m[keys[i]] == m[keys[j]] && keys[i] < keys[j]) })
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, safe(k)+" "+humanInt(m[k]))
	}
	return strings.Join(parts, ", ")
}

func humanInt(n uint64) string {
	s := strconv.FormatUint(n, 10)
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String()
}

func ago(t time.Time, now time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

// --- status ---

func newStatusCmd(g *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show the running daemon's status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := g.adminClient()
			if err != nil {
				return err
			}
			var st admin.Status
			if err := c.do(cmd.Context(), http.MethodGet, "/admin/v1/status", nil, &st); err != nil {
				return err
			}
			if g.wantJSON(false) {
				return writeJSON(cmd.OutOrStdout(), st)
			}
			writeStatus(cmd.OutOrStdout(), st, time.Now())
			return nil
		},
	}
}

func writeStatus(w io.Writer, st admin.Status, now time.Time) {
	_, _ = fmt.Fprintf(w, "Bindii %s  uptime %s  mode %s\n", safe(st.Version), safe(st.Uptime), safe(st.Mode))
	_, _ = fmt.Fprintf(w, "Requests (24h): %s   Would act: %s   Enforced: %s\n", humanInt(st.Window.Requests),
		countsLine(st.Window.WouldAction), countsLine(st.Window.Enforced))
	origins := map[string]uint64{}
	for k, v := range st.Decisions.ByOrigin {
		origins[k] = uint64(max(v, 0)) // #nosec G115 -- non-negative count
	}
	_, _ = fmt.Fprintf(w, "Active decisions: %d (%s)\n", st.Decisions.Active, countsLine(origins))
	if len(st.Feeds) == 0 {
		_, _ = fmt.Fprintln(w, "Feeds: none")
	}
	for _, f := range st.Feeds {
		state := "verified"
		if !f.Verified {
			state = "not installed"
		}
		line := fmt.Sprintf("Feeds: %s %s %s, checked %s", safe(f.Source), safe(orDash(f.Version)), state, ago(f.LastCheck, now))
		if f.LastError != "" {
			line += " (last error: " + safe(f.LastError) + ")"
		}
		_, _ = fmt.Fprintln(w, line)
	}
	_, _ = fmt.Fprintf(w, "Tarpit: %d active connections\n", st.Tarpit.Active)
	if st.Rollback.ForcedShadow {
		_, _ = fmt.Fprintf(w, "Rollback: ACTIVE since %s: %s (resume with: bindii rollout resume)\n", st.Rollback.TrippedAt.Format(time.RFC3339), safe(st.Rollback.Reason))
	} else {
		_, _ = fmt.Fprintln(w, "Rollback: inactive")
	}
	keys := make([]string, 0, len(st.Health))
	for k := range st.Health {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var bad []string
	for _, k := range keys {
		if st.Health[k] != "ok" {
			bad = append(bad, safe(k)+": "+safe(st.Health[k]))
		}
	}
	if len(bad) == 0 {
		_, _ = fmt.Fprintln(w, "Health: all components ok")
	} else {
		_, _ = fmt.Fprintln(w, "Health: "+strings.Join(bad, "; "))
	}
}

// --- decisions ---

func newDecisionsCmd(g *globalOptions) *cobra.Command {
	cmd := &cobra.Command{Use: "decisions", Short: "List, add, delete and inspect decisions in the running daemon"}
	cmd.AddCommand(newDecisionsListCmd(g), newDecisionsAddCmd(g), newDecisionsDeleteCmd(g), newDecisionsInspectCmd(g))
	return cmd
}

func newDecisionsListCmd(g *globalOptions) *cobra.Command {
	var scope, origin, action string
	var includeExpired bool
	var limit int
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List active decisions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := g.adminClient()
			if err != nil {
				return err
			}
			q := url.Values{}
			for k, v := range map[string]string{"scope": scope, "origin": origin, "action": action} {
				if v != "" {
					q.Set(k, v)
				}
			}
			q.Set("limit", strconv.Itoa(limit))
			if includeExpired {
				q.Set("include_expired", "true")
			}
			var out admin.DecisionList
			if err := c.do(cmd.Context(), http.MethodGet, "/admin/v1/decisions?"+q.Encode(), nil, &out); err != nil {
				return err
			}
			if g.wantJSON(false) {
				return writeJSON(cmd.OutOrStdout(), out)
			}
			w := newTable(cmd.OutOrStdout())
			row(w, "ID", "SCOPE", "VALUE", "ACTION", "ORIGIN", "SCENARIO", "EXPIRES", "NOTE")
			now := time.Now()
			for _, d := range out.Decisions {
				row(w, d.ID, d.Scope, d.Value, d.Action, d.Origin, orDash(d.Scenario), "in "+d.ExpiresAt.Sub(now).Round(time.Second).String(), note(d))
			}
			for _, r := range out.Expired {
				row(w, r.ID, r.Scope, r.Value, r.Action, r.Origin, orDash(r.Scenario), r.Cause+" "+ago(r.RemovedAt, now), note(r.Decision))
			}
			if err := w.Flush(); err != nil {
				return err
			}
			if out.More {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "there are more than these %d; --limit shows more\n", len(out.Decisions))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&scope, "scope", "", "only this scope (ip, cidr, client, correlation, session, ja4, asn)")
	cmd.Flags().StringVar(&origin, "origin", "", "only this origin (manual, scenario, scoring, decoy, feed, collab)")
	cmd.Flags().StringVar(&action, "action", "", "only this action (log, challenge, tarpit, block)")
	cmd.Flags().BoolVar(&includeExpired, "include-expired", false, "also list recently expired and deleted decisions")
	cmd.Flags().IntVar(&limit, "limit", 100, "maximum number of decisions")
	return cmd
}

func note(d decision.Decision) string {
	var n []string
	if d.Shadow {
		n = append(n, "shadow")
	}
	if d.EnforceInShadow {
		n = append(n, "enforced in shadow")
	}
	if d.Exempt {
		n = append(n, "allowlisted (L7 only)")
	}
	if len(n) == 0 {
		return "-"
	}
	return strings.Join(n, ", ")
}

func newDecisionsAddCmd(g *globalOptions) *cobra.Command {
	var req admin.AddDecision
	var dur time.Duration
	cmd := &cobra.Command{
		Use:     "add",
		Short:   "Add a manual decision",
		Example: `  bindii decisions add --scope ip --value 203.0.113.7 --action block --duration 4h --reason "credential stuffing"`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if req.Scope == "" || req.Value == "" || req.Action == "" {
				return &ExitError{Code: ExitValidation, Err: errors.New("--scope, --value and --action are required")}
			}
			if dur <= 0 {
				return &ExitError{Code: ExitValidation, Err: errors.New("--duration must be positive")}
			}
			req.Duration = dur.String()
			c, err := g.adminClient()
			if err != nil {
				return err
			}
			var d decision.Decision
			if err := c.do(cmd.Context(), http.MethodPost, "/admin/v1/decisions", req, &d); err != nil {
				return err
			}
			if g.wantJSON(false) {
				return writeJSON(cmd.OutOrStdout(), d)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "decision %d: %s %s %s until %s\n", d.ID, safe(d.Action), safe(string(d.Scope)), safe(d.Value), d.ExpiresAt.Format(time.RFC3339))
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar((*string)(&req.Scope), "scope", "", "ip, cidr, client (address|correlation key), correlation, session, ja4 or asn")
	f.StringVar(&req.Value, "value", "", "the address, network, key or number")
	f.StringVar(&req.Action, "action", "", "log, challenge, tarpit or block")
	f.DurationVar(&dur, "duration", 4*time.Hour, "how long the decision lasts")
	f.StringVar(&req.Reason, "reason", "", "why (recorded and shown to operators)")
	f.BoolVar(&req.EnforceInShadow, "enforce-in-shadow", false, "enforce even in shadow mode and during a rollback")
	return cmd
}

func newDecisionsDeleteCmd(g *globalOptions) *cobra.Command {
	var scope, value string
	cmd := &cobra.Command{
		Use:   "delete <id> | --scope <scope> --value <value>",
		Short: "Delete a decision by id, or every decision for a scope and value",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var path string
			switch {
			case len(args) == 1 && scope == "" && value == "":
				if _, err := strconv.ParseInt(args[0], 10, 64); err != nil {
					return &ExitError{Code: ExitValidation, Err: fmt.Errorf("invalid decision id %q", args[0])}
				}
				path = "/admin/v1/decisions/" + args[0]
			case len(args) == 0 && scope != "" && value != "":
				path = "/admin/v1/decisions?" + url.Values{"scope": {scope}, "value": {value}}.Encode()
			default:
				return &ExitError{Code: ExitValidation, Err: errors.New("give a decision id, or --scope and --value")}
			}
			c, err := g.adminClient()
			if err != nil {
				return err
			}
			var out struct {
				Deleted []decision.Decision `json:"deleted"`
			}
			if err := c.do(cmd.Context(), http.MethodDelete, path, nil, &out); err != nil {
				return err
			}
			if g.wantJSON(false) {
				return writeJSON(cmd.OutOrStdout(), out)
			}
			for _, d := range out.Deleted {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "deleted decision %d (%s %s %s, origin %s)\n", d.ID, safe(d.Action), safe(string(d.Scope)), safe(d.Value), safe(d.Origin))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&scope, "scope", "", "scope of the decisions to delete")
	cmd.Flags().StringVar(&value, "value", "", "value of the decisions to delete")
	return cmd
}

func newDecisionsInspectCmd(g *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "inspect <ip|correlation-key>",
		Short: "Show every decision, allowlist verdict and recent behaviour for a client",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := g.adminClient()
			if err != nil {
				return err
			}
			var in admin.Inspect
			if err := c.do(cmd.Context(), http.MethodGet, "/admin/v1/inspect/"+url.PathEscape(args[0]), nil, &in); err != nil {
				return err
			}
			if g.wantJSON(false) {
				return writeJSON(cmd.OutOrStdout(), in)
			}
			w := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(w, "%s %s", safe(in.Kind), safe(in.Key))
			if in.ASN != 0 {
				_, _ = fmt.Fprintf(w, "  AS%d", in.ASN)
			}
			_, _ = fmt.Fprintln(w)
			if in.Allowlisted != "" {
				_, _ = fmt.Fprintln(w, "allowlisted: "+safe(in.Allowlisted))
			}
			if in.Effective != nil {
				_, _ = fmt.Fprintf(w, "effective: %s (decision %d, %s %s)\n", safe(in.Effective.Action), in.Effective.ID, safe(string(in.Effective.Scope)), safe(in.Effective.Value))
			} else {
				_, _ = fmt.Fprintln(w, "effective: none")
			}
			t := newTable(w)
			if len(in.Decisions) > 0 {
				row(t, "ID", "SCOPE", "VALUE", "ACTION", "ORIGIN", "SCENARIO", "EXPIRES", "NOTE")
				for _, d := range in.Decisions {
					row(t, d.ID, d.Scope, d.Value, d.Action, d.Origin, orDash(d.Scenario), d.ExpiresAt.Format(time.RFC3339), note(d))
				}
			}
			for _, r := range in.Removed {
				row(t, r.ID, r.Scope, r.Value, r.Action, r.Origin, orDash(r.Scenario), r.Cause+" "+r.RemovedAt.Format(time.RFC3339), "-")
			}
			_ = t.Flush()
			if len(in.Behaviour) > 0 {
				keys := make([]string, 0, len(in.Behaviour))
				for k := range in.Behaviour {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				parts := make([]string, 0, len(keys))
				for _, k := range keys {
					parts = append(parts, fmt.Sprintf("%s=%g", k, in.Behaviour[k]))
				}
				_, _ = fmt.Fprintln(w, "behaviour: "+strings.Join(parts, " "))
			}
			for _, e := range in.Recent {
				_, _ = fmt.Fprintf(w, "%s  %s %s %s %s %s\n", e.Time.Format(time.RFC3339), safe(e.Kind), safe(e.Action), safe(e.Outcome), safe(e.Scenario), safe(e.Path))
			}
			return nil
		},
	}
}

// --- tarpit, decoys ---

func newTarpitCmd(g *globalOptions) *cobra.Command {
	cmd := &cobra.Command{Use: "tarpit", Short: "Tarpit statistics"}
	cmd.AddCommand(&cobra.Command{
		Use:   "stats",
		Short: "Show active tarpit connections and totals",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := g.adminClient()
			if err != nil {
				return err
			}
			var t admin.TarpitStatus
			if err := c.do(cmd.Context(), http.MethodGet, "/admin/v1/tarpit", nil, &t); err != nil {
				return err
			}
			if g.wantJSON(false) {
				return writeJSON(cmd.OutOrStdout(), t)
			}
			w := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(w, "active: %d  served: %s  gave up early: %s  limit fallbacks: %s  held: %s\n", t.Active, humanInt(t.Served),
				humanInt(t.EarlyDisconnect), humanInt(t.Fallbacks), (time.Duration(t.HeldSeconds) * time.Second).String())
			if len(t.TopClients) > 0 {
				tw := newTable(w)
				row(tw, "CLIENT", "ACTIVE")
				for _, c := range t.TopClients {
					row(tw, c.Key, c.Count)
				}
				return tw.Flush()
			}
			return nil
		},
	})
	return cmd
}

func newDecoysCmd(g *globalOptions) *cobra.Command {
	cmd := &cobra.Command{Use: "decoys", Short: "Decoy routes and hits"}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List decoys with their hit counts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := g.adminClient()
			if err != nil {
				return err
			}
			var r admin.DecoyReport
			if err := c.do(cmd.Context(), http.MethodGet, "/admin/v1/decoys", nil, &r); err != nil {
				return err
			}
			if g.wantJSON(false) {
				return writeJSON(cmd.OutOrStdout(), r)
			}
			w := newTable(cmd.OutOrStdout())
			row(w, "PATH", "MATCH", "RESPONSE", "CANARY", "HITS", "STATE")
			for _, d := range r.Decoys {
				state := "active"
				if d.Disabled != "" {
					state = "disabled: " + d.Disabled
				}
				row(w, d.Path, d.Match, d.Response, d.Canary, d.Hits, state)
			}
			if err := w.Flush(); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "canaries issued: %d  canary reuse: %s\n", r.Canaries, humanInt(r.CanaryReuse))
			return nil
		},
	})
	return cmd
}

// --- allowlist ---

func newAllowlistCmd(g *globalOptions) *cobra.Command {
	cmd := &cobra.Command{Use: "allowlist", Short: "Show and test the allowlist"}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "Show the active allowlist",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := g.adminClient()
			if err != nil {
				return err
			}
			var a admin.AllowList
			if err := c.do(cmd.Context(), http.MethodGet, "/admin/v1/allowlist", nil, &a); err != nil {
				return err
			}
			if g.wantJSON(false) {
				return writeJSON(cmd.OutOrStdout(), a)
			}
			w := newTable(cmd.OutOrStdout())
			row(w, "KIND", "ENTRY")
			for _, x := range a.CIDRs {
				row(w, "cidr", x)
			}
			for _, x := range a.CIDRFiles {
				row(w, "cidr file", x)
			}
			for _, x := range a.ASNs {
				row(w, "asn", x)
			}
			for _, x := range a.ASNFiles {
				row(w, "asn file", x)
			}
			for _, x := range a.Paths {
				row(w, "path", x)
			}
			for _, x := range a.UserAgents {
				row(w, "user agent", x)
			}
			row(w, "verified crawlers", a.VerifiedBots)
			row(w, "web bot auth", a.WebBotAuth)
			row(w, "remembered addresses", a.Remembered)
			return w.Flush()
		},
	}, &cobra.Command{
		Use:   "check <ip>",
		Short: "Check whether an address is allowlisted (address and network rules)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := g.adminClient()
			if err != nil {
				return err
			}
			var r admin.AllowCheck
			if err := c.do(cmd.Context(), http.MethodGet, "/admin/v1/allowlist/check/"+url.PathEscape(args[0]), nil, &r); err != nil {
				return err
			}
			if g.wantJSON(false) {
				return writeJSON(cmd.OutOrStdout(), r)
			}
			if r.Allowlisted {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s is allowlisted: %s\n", safe(r.IP), safe(r.Reason))
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s is not allowlisted by address or network (user agent, path and crawler rules need a request)\n", safe(r.IP))
			}
			return nil
		},
	})
	return cmd
}

// adminDo is a helper for commands that call one endpoint.
func adminDo(ctx context.Context, g *globalOptions, method, path string, out any) error {
	c, err := g.adminClient()
	if err != nil {
		return err
	}
	return c.do(ctx, method, path, nil, out)
}

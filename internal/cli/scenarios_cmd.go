package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/proxy"
	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
)

func newScenariosCmd(g *globalOptions) *cobra.Command {
	cmd := &cobra.Command{Use: "scenarios", Short: "List, validate and test behavioural scenarios"}
	cmd.AddCommand(newScenariosListCmd(g), newScenariosValidateCmd(), newScenariosTestCmd(g))
	return cmd
}

// loadConfigForCLI loads the configuration if one is given, else defaults.
func loadConfigForCLI(g *globalOptions) (*config.Config, error) {
	if g.configPath == "" {
		c := config.Defaults()
		return &c, nil
	}
	snap, err := config.Load(g.configPath, os.Environ(), g.flagOverrides())
	if err != nil {
		return nil, err
	}
	return snap.Config(), nil
}

func newScenariosListCmd(g *globalOptions) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List loaded scenarios with source, version and decision",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfigForCLI(g)
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			rep := scenario.NewLoader(proxy.LoaderOptionsFromConfig(cfg, slog.New(slog.DiscardHandler))).Load()
			for _, e := range rep.Errors {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "error:", e.Error())
			}
			out := cmd.OutOrStdout()
			if asJSON {
				type row struct {
					Name, Type, Origin, Source, Action, Scope, Duration string
					Version                                             int
					Enabled                                             bool
				}
				rows := make([]row, 0, len(rep.Loaded))
				for _, s := range rep.Loaded {
					rows = append(rows, row{s.Name, s.Type, s.Origin, s.Source, s.Action(), s.Scope().String(), time.Duration(s.Decision.Duration).String(), s.Version, !s.Disabled})
				}
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(rows)
			}
			tw := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "NAME\tTYPE\tSOURCE\tVERSION\tENABLED\tDECISION")
			for _, s := range rep.Loaded {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%t\t%s %s for %s\n", s.Name, s.Type, s.Origin, s.Version, !s.Disabled,
					s.Action(), s.Scope().String(), time.Duration(s.Decision.Duration))
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			if len(rep.Errors) > 0 {
				return &ExitError{Code: ExitValidation, Err: fmt.Errorf("%d scenario error(s)", len(rep.Errors))}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func newScenariosValidateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "validate [paths...]",
		Short: "Parse and compile scenario files, reporting errors with file, line and field",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var files []string
			for _, a := range args {
				st, err := os.Stat(a)
				if err != nil {
					return &ExitError{Code: ExitValidation, Err: err}
				}
				if !st.IsDir() {
					files = append(files, a)
					continue
				}
				_ = filepath.WalkDir(a, func(p string, d os.DirEntry, err error) error {
					if err == nil && !d.IsDir() && (strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
						files = append(files, p)
					}
					return nil
				})
			}
			bad, good := 0, 0
			for _, f := range files {
				data, err := os.ReadFile(f) // #nosec G304 -- operator supplied path
				if err != nil {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s: %v\n", f, err)
					bad++
					continue
				}
				list, errs := scenario.ParseFile(f, data)
				for _, e := range errs {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), e.Error())
				}
				bad += len(errs)
				good += len(list)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d valid scenario(s), %d error(s)\n", good, bad)
			if bad > 0 {
				return &ExitError{Code: ExitValidation}
			}
			return nil
		},
	}
}

// replayEvent is the JSONL format accepted by "scenarios test".
type replayEvent struct {
	Time           time.Time `json:"time"`
	IP             string    `json:"ip"`
	CorrelationKey string    `json:"correlation_key"`
	CommonKey      bool      `json:"common_key"`
	JA4            string    `json:"ja4"`
	UserAgent      string    `json:"user_agent"`
	SessionKey     string    `json:"session_key"`
	Method         string    `json:"method"`
	Host           string    `json:"host"`
	Path           string    `json:"path"`
	Query          string    `json:"query"`
	Body           string    `json:"body"`
	ContentType    string    `json:"content_type"`
	Status         int       `json:"status"`
	Decoy          bool      `json:"decoy"`
	Score          float64   `json:"score"`
}

func (r *replayEvent) toEvent() (scoring.Event, error) {
	var c identity.Client
	if r.IP != "" {
		a, err := netip.ParseAddr(r.IP)
		if err != nil {
			return scoring.Event{}, fmt.Errorf("invalid ip %q", r.IP)
		}
		c.IP = a.Unmap()
		c.Prefix = identity.DefaultPrefix(c.IP)
	}
	c.CorrelationKey, c.CommonKey, c.JA4, c.UserAgent = r.CorrelationKey, r.CommonKey, r.JA4, r.UserAgent
	if r.Method == "" {
		r.Method = "GET"
	}
	np, id := scoring.NormalisePath(r.Path)
	return scoring.Event{
		Time: r.Time, Client: c, Method: r.Method, Host: r.Host, Path: np, RawPath: r.Path,
		QueryKeys: scoring.QueryKeys(r.Query), Status: r.Status, SessionKey: r.SessionKey, Decoy: r.Decoy,
		PayloadSig:  scoring.PayloadSignature(np, r.Query, []byte(r.Body)),
		PayloadHash: scoring.PayloadHash(np, r.Query, []byte(r.Body)),
		Encoding:    scoring.EncodingIndicators(r.Path + "?" + r.Query + " " + r.Body),
		ContentType: scoring.MediaType(r.ContentType), IDValue: id, IsAsset: scoring.IsAssetPath(np),
		BrowserLike: scoring.IsBrowserLike(r.UserAgent),
	}, nil
}

func newScenariosTestCmd(g *globalOptions) *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "test <scenario> <events.jsonl>",
		Short: "Replay recorded events through a scenario and print matches",
		Long: `Replay recorded events through one scenario (by name, or "all") and print its matches.
Events are JSON lines with fields: time, ip, correlation_key, common_key, ja4, user_agent,
session_key, method, host, path, query, body, content_type, status, decoy, score.
Use --file to test a scenario file that is not installed.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, eventsPath := args[0], args[1]
			var list []*scenario.Scenario
			if file != "" {
				data, err := os.ReadFile(file) // #nosec G304 -- operator supplied path
				if err != nil {
					return &ExitError{Code: ExitValidation, Err: err}
				}
				var errs scenario.Errors
				list, errs = scenario.ParseFile(file, data)
				if len(errs) > 0 {
					return &ExitError{Code: ExitValidation, Err: errs}
				}
			} else {
				cfg, err := loadConfigForCLI(g)
				if err != nil {
					return &ExitError{Code: ExitValidation, Err: err}
				}
				list = scenario.NewLoader(proxy.LoaderOptionsFromConfig(cfg, slog.New(slog.DiscardHandler))).Load().Loaded
			}
			var sel []*scenario.Scenario
			for _, s := range list {
				if name == "all" || s.Name == name {
					sel = append(sel, s)
				}
			}
			if len(sel) == 0 {
				return &ExitError{Code: ExitValidation, Err: fmt.Errorf("scenario %q not found", name)}
			}
			eng := scenario.NewEngine(scenario.EngineOptions{Budget: time.Second})
			eng.SetScenarios(sel)
			f, err := os.Open(eventsPath) // #nosec G304 -- operator supplied path
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			defer func() { _ = f.Close() }()
			n, matches, err := replay(f, eng, cmd.OutOrStdout())
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d event(s), %d match(es)\n", n, matches)
			return nil
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "scenario file to test instead of the installed scenarios")
	return cmd
}

func replay(r io.Reader, eng *scenario.Engine, out io.Writer) (int, int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	n, matches := 0, 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		n++
		var re replayEvent
		if err := json.Unmarshal([]byte(line), &re); err != nil {
			return n, matches, fmt.Errorf("line %d: %w", n, err)
		}
		ev, err := re.toEvent()
		if err != nil {
			return n, matches, fmt.Errorf("line %d: %w", n, err)
		}
		for _, m := range eng.Process(&ev, re.Score) {
			matches++
			_, _ = fmt.Fprintf(out, "%s line %d: %s -> %s %s=%s for %s\n", m.Time.UTC().Format(time.RFC3339), n, m.Scenario, m.Action, m.Key.Kind, m.Key.Val, m.Duration)
		}
	}
	if err := sc.Err(); err != nil {
		return n, matches, err
	}
	if n == 0 {
		return 0, 0, errors.New("no events")
	}
	return n, matches, nil
}

package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/jusso-dev/bindii/internal/admin"
	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/proxy"
	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
)

func newScenariosCmd(g *globalOptions) *cobra.Command {
	cmd := &cobra.Command{Use: "scenarios", Short: "List, validate and test behavioural scenarios"}
	cmd.AddCommand(newScenariosListCmd(g), newScenariosValidateCmd(g), newScenariosTestCmd(g), newScenariosReloadCmd(g))
	return cmd
}

// loadConfigForCLI loads the configuration as serve does: without a file it
// is the defaults and the environment.
func loadConfigForCLI(g *globalOptions) (*config.Config, error) {
	return loadConfig(g, os.Environ())
}

func loadConfig(g *globalOptions, env []string) (*config.Config, error) {
	if g.configPath == "" && packagedUnreadable() {
		g.warn("cannot read " + packagedConfig + "; using the default settings. Run as root or as a member of the group bindii, or use --config")
	}
	snap, err := config.Load(g.configPath, env, g.flagOverrides())
	if err != nil {
		return nil, err
	}
	return snap.Config(), nil
}

// daemonConfig is loadConfigForCLI for commands that only need to know where
// the daemon listens. It keeps running when its file is broken by an edit, so
// they must keep working too, unless the user named another file: that may be
// another daemon's. Variables that are no settings do not stop them either.
func daemonConfig(g *globalOptions) (*config.Config, error) {
	env := config.SettingsOnly(os.Environ())
	cfg, err := loadConfig(g, env)
	if err == nil || g.configPath != packagedConfig {
		return cfg, err
	}
	snap, derr := config.Load("", env, nil)
	if derr != nil {
		return nil, err
	}
	g.warn(fmt.Sprintf("%v; looking for the daemon at the default addresses", err))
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
			for _, w := range rep.Warnings {
				g.warn(w)
			}
			out := cmd.OutOrStdout()
			if g.wantJSON(asJSON) {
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
				if err := enc.Encode(rows); err != nil || len(rep.Errors) == 0 {
					return err
				}
				return &ExitError{Code: ExitValidation}
			}
			tw := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "NAME\tTYPE\tSOURCE\tVERSION\tENABLED\tDECISION")
			for _, s := range rep.Loaded {
				row(tw, s.Name, s.Type, s.Origin, s.Version, !s.Disabled,
					fmt.Sprintf("%s %s for %s", s.Action(), s.Scope().String(), time.Duration(s.Decision.Duration)))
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

func newScenariosValidateCmd(g *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "validate [paths...]",
		Short: "Parse and compile scenario files, reporting errors with file, line and field",
		Long: `Parse and compile scenario files or directories. With no paths, validate
the scenarios the configuration loads (bundled, local and feed scenarios).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				cfg, err := loadConfigForCLI(g)
				if err != nil {
					return &ExitError{Code: ExitValidation, Err: err}
				}
				rep := scenario.NewLoader(proxy.LoaderOptionsFromConfig(cfg, slog.New(slog.DiscardHandler))).Load()
				for _, w := range rep.Warnings {
					g.warn(w)
				}
				msgs := []string{}
				for _, e := range rep.Errors {
					msgs = append(msgs, e.Error())
				}
				if g.wantJSON(false) {
					_ = writeJSON(cmd.OutOrStdout(), map[string]any{"valid": len(rep.Loaded), "errors": msgs})
				} else {
					for _, m := range msgs {
						_, _ = fmt.Fprintln(cmd.ErrOrStderr(), m)
					}
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d valid scenario(s), %d error(s)\n", len(rep.Loaded), len(msgs))
				}
				if len(msgs) > 0 {
					return &ExitError{Code: ExitValidation}
				}
				return nil
			}
			good := 0
			msgs := []string{}
			add := func(list []*scenario.Scenario, errs scenario.Errors) {
				good += len(list)
				for _, s := range list {
					for _, w := range s.Warnings() {
						g.warn(safe(w))
					}
				}
				for _, e := range errs {
					msgs = append(msgs, e.Error())
				}
			}
			for _, a := range args {
				st, err := os.Stat(a)
				if err != nil {
					return &ExitError{Code: ExitValidation, Err: err}
				}
				if st.IsDir() {
					// As the daemon loads it: which files count, what links lead
					// to, and what is there twice.
					rep := scenario.NewLoader(scenario.LoaderOptions{Sources: []scenario.Source{{Dir: a, Origin: "local"}},
						Log: slog.New(slog.DiscardHandler)}).Load()
					add(rep.Loaded, rep.Errors)
					continue
				}
				data, err := os.ReadFile(a) // #nosec G304 -- operator supplied path
				if err != nil {
					msgs = append(msgs, fmt.Sprintf("%s: %v", a, err))
					continue
				}
				add(scenario.ParseFile(a, data))
			}
			bad := len(msgs)
			if g.wantJSON(false) {
				_ = writeJSON(cmd.OutOrStdout(), map[string]any{"valid": good, "errors": msgs})
			} else {
				for _, m := range msgs {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), m)
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d valid scenario(s), %d error(s)\n", good, bad)
			}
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
	// Headers are those that matter: Authorization, Cookie, API keys, Referer.
	Headers      map[string]string `json:"headers"`
	Status       int               `json:"status"`
	ResponseType string            `json:"response_type"`
	Location     string            `json:"location"`
	Broken       bool              `json:"broken"`
	Outage       bool              `json:"outage"`
	Known        bool              `json:"known_endpoint"`
	TookMS       float64           `json:"took_ms"`
	Decoy        bool              `json:"decoy"`
	ByBindii     bool              `json:"by_bindii"`
	Score        float64           `json:"score"`
}

// unknownFields returns the names in a line of a recording that mean nothing, for
// example because they are misspelt. A log that was turned into a recording may have
// others on purpose, so that is no error.
func unknownFields(line []byte) (names []string) {
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(line, &fields)
	t := reflect.TypeFor[replayEvent]()
	for name := range fields {
		known := false
		for i := range t.NumField() {
			known = known || strings.EqualFold(name, t.Field(i).Tag.Get("json")) // as json.Unmarshal does
		}
		if !known {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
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
	h := http.Header{}
	for name, value := range r.Headers {
		h.Set(name, value)
	}
	if r.UserAgent == "" {
		r.UserAgent = h.Get("User-Agent")
		c.UserAgent = r.UserAgent
	}
	if r.ContentType == "" {
		r.ContentType = h.Get("Content-Type")
	}
	h.Set("Content-Type", r.ContentType)
	ev := scoring.Event{
		Time: r.Time, Took: time.Duration(r.TookMS * float64(time.Millisecond)), Client: c, Method: r.Method, Host: r.Host, Status: r.Status, SessionKey: r.SessionKey, Decoy: r.Decoy, ByBindii: r.ByBindii,
		ContentType: scoring.MediaType(r.ContentType), BrowserLike: scoring.IsBrowserLike(r.UserAgent), AcceptsHTML: scoring.AcceptsHTML(h.Get("Accept")),
		Broken: r.Broken, Known: r.Known,
	}
	if r.Outage {
		ev.Worked = 2
	}
	// In the order of the service, see buildEvent and completeEvent in the proxy.
	if user, password, ok := (&http.Request{Header: h}).BasicAuth(); ok {
		ev.SetBasicAuth(user, password)
	}
	ev.SetHeaders(h)
	ev.SetText(r.Path, r.Query, []byte(r.Body))
	ev.SearchGuess(r.Query, []byte(r.Body), false)
	ev.SetAnswer(r.ResponseType, r.Location)
	return ev, nil
}

func newScenariosTestCmd(g *globalOptions) *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "test <scenario> <events.jsonl>",
		Short: "Replay recorded events through a scenario and print matches",
		Long: `Replay recorded events through one scenario (by name, or "all") and print its matches.
Events are JSON lines with fields: time, ip, correlation_key, common_key, ja4, user_agent,
session_key, method, host, path, query, body, content_type, headers (an object), status,
decoy, score, took_ms until the request was answered, and by_bindii for one that Bindii
answered itself. Other fields have no effect, and are named in a warning. How the application answered is in response_type, location (of a
redirect), known_endpoint (it has the endpoint), broken (a server error that is not the
fault of the request) and outage (exactly the same request worked before).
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
			var found []scenario.Match
			n, matches, err := replay(f, eng, g.warn, func(m scenario.Match, line int) {
				if g.wantJSON(false) {
					found = append(found, m)
					return
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s line %d: %s -> %s %s=%s for %s\n", m.Time.UTC().Format(time.RFC3339), line,
					safe(m.Scenario), m.Action, m.Key.Kind, safe(m.Key.Val), m.Duration)
			})
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			if g.wantJSON(false) {
				type jm struct {
					Time     time.Time `json:"time"`
					Scenario string    `json:"scenario"`
					Action   string    `json:"action"`
					Scope    string    `json:"scope"`
					Value    string    `json:"value"`
					Duration string    `json:"duration"`
				}
				out := make([]jm, 0, len(found))
				for _, m := range found {
					out = append(out, jm{m.Time.UTC(), m.Scenario, m.Action, m.Key.Kind.String(), m.Key.Val, m.Duration.String()})
				}
				return writeJSON(cmd.OutOrStdout(), map[string]any{"events": n, "matches": out})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d event(s), %d match(es)\n", n, matches)
			return nil
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "scenario file to test instead of the installed scenarios")
	return cmd
}

func replay(r io.Reader, eng *scenario.Engine, warn func(string), emit func(m scenario.Match, line int)) (int, int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	n, matches, at := 0, 0, 0
	warned := map[string]bool{}
	for sc.Scan() {
		at++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		n++
		var re replayEvent
		if err := json.Unmarshal([]byte(line), &re); err != nil {
			return n, matches, fmt.Errorf("line %d: %w", at, err)
		}
		for _, name := range unknownFields([]byte(line)) {
			if !warned[name] && len(warned) < 20 {
				warned[name] = true
				warn(fmt.Sprintf("line %d: the field %q is not known and has no effect", at, safe(name)))
			}
		}
		ev, err := re.toEvent()
		if err != nil {
			return n, matches, fmt.Errorf("line %d: %w", at, err)
		}
		for _, m := range eng.Process(&ev, re.Score) {
			matches++
			emit(m, at)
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

func newScenariosReloadCmd(g *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "reload",
		Short: "Reload scenarios in the running daemon now",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var rep admin.ScenarioReport
			if err := adminDo(cmd.Context(), g, http.MethodPost, "/admin/v1/scenarios/reload", &rep); err != nil {
				return err
			}
			if g.wantJSON(false) {
				return writeJSON(cmd.OutOrStdout(), rep)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d scenarios loaded, %d errors\n", len(rep.Scenarios), len(rep.Errors))
			for _, e := range rep.Errors {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "error:", safe(e))
			}
			for _, w := range rep.Warnings {
				g.warn(safe(w))
			}
			if len(rep.Errors) > 0 {
				return &ExitError{Code: ExitValidation, Err: fmt.Errorf("%d scenario error(s)", len(rep.Errors))}
			}
			return nil
		},
	}
}

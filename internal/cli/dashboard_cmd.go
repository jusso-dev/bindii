package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/jusso-dev/bindii/internal/admin"
)

func newDashboardCmd(g *globalOptions) *cobra.Command {
	var tui bool
	var interval time.Duration
	cmd := &cobra.Command{
		Use:   "dashboard",
		Short: "Open the status dashboard (web, or --tui in the terminal)",
		Long: `Without --tui, print the URL of the read-only web dashboard served on the
admin listener (sign in with the admin token from admin.token_file).

With --tui, show a live overview in the terminal: it works over SSH and
needs no browser. Press q or Ctrl-C to quit.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !tui {
				cfg, err := loadConfigForCLI(g)
				if err != nil {
					return &ExitError{Code: ExitValidation, Err: err}
				}
				if !cfg.Admin.UI {
					return &ExitError{Code: ExitValidation, Err: fmt.Errorf("the web dashboard is off (admin.ui: false); use --tui")}
				}
				scheme := "http"
				if cfg.Admin.TLS.Enabled() {
					scheme = "https"
				}
				u := fmt.Sprintf("%s://%s/ui/", scheme, cfg.Server.AdminListen)
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "sign in with the admin token; for remote access use an SSH tunnel to the admin listener")
				return g.emit(cmd, map[string]string{"url": u}, "%s\n", u)
			}
			if g.wantJSON(false) {
				return &ExitError{Code: ExitValidation, Err: fmt.Errorf("--tui is interactive; use bindii -o json status for JSON")}
			}
			c, err := g.adminClient()
			if err != nil {
				return err
			}
			return runTUI(cmd.Context(), c, cmd.OutOrStdout(), interval)
		},
	}
	cmd.Flags().BoolVar(&tui, "tui", false, "show the dashboard in the terminal")
	cmd.Flags().DurationVar(&interval, "interval", 2*time.Second, "refresh interval for --tui")
	return cmd
}

// tuiState is what the terminal dashboard shows.
type tuiState struct {
	mu      sync.Mutex
	status  admin.Status
	top     admin.Top
	recent  []admin.Event
	lastSeq uint64
	err     string
}

func runTUI(ctx context.Context, c *adminClient, out io.Writer, interval time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if interval < 500*time.Millisecond {
		interval = 500 * time.Millisecond
	}
	ctx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer cancel()
	fd := int(os.Stdin.Fd()) // #nosec G115 -- a file descriptor fits in int
	// Interactive only when both ends are a terminal: piped output gets
	// one plain frame, never escape codes or raw mode.
	interactive := term.IsTerminal(fd) && term.IsTerminal(int(os.Stdout.Fd())) && out == io.Writer(os.Stdout) // #nosec G115 -- fd fits in int
	if interactive {
		old, err := term.MakeRaw(fd)
		if err == nil {
			defer func() { _ = term.Restore(fd, old) }()
			go func() {
				b := make([]byte, 1)
				for {
					if n, err := os.Stdin.Read(b); err != nil || (n == 1 && (b[0] == 'q' || b[0] == 3)) {
						cancel()
						return
					}
				}
			}()
		}
		_, _ = fmt.Fprint(out, "\x1b[?1049h\x1b[?25l") // alternate screen, hide cursor
		defer func() { _, _ = fmt.Fprint(out, "\x1b[?25h\x1b[?1049l") }()
	}
	st := &tuiState{}
	go func() {
		for ctx.Err() == nil {
			st.mu.Lock()
			after := st.lastSeq
			st.mu.Unlock()
			_ = c.stream(ctx, "/admin/v1/events/stream?after="+strconv.FormatUint(after, 10), func(_ string, data []byte) {
				var ev admin.Event
				if json.Unmarshal(data, &ev) == nil {
					st.mu.Lock()
					if ev.Seq > st.lastSeq {
						st.lastSeq = ev.Seq
					}
					st.recent = append([]admin.Event{ev}, st.recent...)
					if len(st.recent) > 50 {
						st.recent = st.recent[:50]
					}
					st.mu.Unlock()
				}
			})
			select {
			case <-ctx.Done():
			case <-time.After(3 * time.Second):
			}
		}
	}()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		var s admin.Status
		var top admin.Top
		err := c.do(ctx, http.MethodGet, "/admin/v1/status", nil, &s)
		if err == nil {
			err = c.do(ctx, http.MethodGet, "/admin/v1/top?since=1h", nil, &top)
		}
		st.mu.Lock()
		if err != nil {
			st.err = err.Error()
		} else {
			st.status, st.top, st.err = s, top, ""
		}
		w, h := 100, 30
		if interactive {
			if cw, ch, e := term.GetSize(int(os.Stdout.Fd())); e == nil { // #nosec G115 -- fd fits in int
				w, h = cw, ch
			}
		}
		frame := renderTUI(st, w, h, time.Now())
		if !interactive {
			frame = strings.ReplaceAll(frame, "\r\n", "\n") // raw mode needs CR LF; plain output does not
		}
		st.mu.Unlock()
		if interactive {
			_, _ = fmt.Fprint(out, "\x1b[H\x1b[2J")
		}
		_, _ = io.WriteString(out, frame)
		if !interactive {
			return nil // one frame when not on a terminal (scripts, tests)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// renderTUI draws one frame. Every value from the daemon goes through
// safe(), so escape sequences in attacker-controlled fields cannot reach
// the terminal.
func renderTUI(st *tuiState, width, height int, now time.Time) string {
	var b strings.Builder
	line := func(format string, a ...any) {
		s := fmt.Sprintf(format, a...)
		if width > 0 && len([]rune(s)) > width {
			s = string([]rune(s)[:width])
		}
		b.WriteString(s)
		b.WriteString("\r\n")
	}
	if st.err != "" {
		line("Cannot reach Bindii: %s", safe(st.err))
		if st.status.Version == "" { // no answer yet
			line("")
			line("q to quit")
			return b.String()
		}
		line("This is how it was:")
		line("")
	}
	var sw strings.Builder
	writeStatus(&sw, st.status, now)
	status := strings.Split(strings.TrimRight(sw.String(), "\n"), "\n")
	for _, l := range status {
		line("%s", l)
	}
	used := len(status) + 4
	if clients := st.top.Clients[:min(len(st.top.Clients), 5)]; len(clients) > 0 {
		line("")
		line("Most detected clients in the last hour")
		for _, c := range clients {
			line("  %-40s %s", safe(c.Key), humanInt(c.Count))
		}
		used += len(clients) + 2
	}
	if len(st.recent) > 0 {
		line("")
		line("Recent")
	}
	for i, e := range st.recent {
		if height > 0 && i >= height-used {
			break
		}
		line("  %s %-9s %-24s %-9s %-14s %s %s", e.Time.Local().Format("15:04:05"), safe(e.Kind), safe(e.Client), safe(e.Action),
			safe(e.Outcome), safe(e.Scenario), safe(e.Path))
	}
	line("")
	line("q to quit")
	return b.String()
}

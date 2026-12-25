package feeds

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// modelSink keeps what is active as the proxy does. Its content outlives the
// process, like stored decisions and mirrored scenarios.
type modelSink struct{ live, staged string }

func (s *modelSink) Activate(a Activation) error {
	if a.Shadow {
		s.staged = a.Version
	} else {
		s.live, s.staged = a.Version, "" // promoted, or replaced
	}
	return nil
}
func (s *modelSink) Deactivate(string) { s.live, s.staged = "", "" }

// TestFeedStatesAgainstRules takes a feed through random histories: updates
// and rollbacks by the daemon and by the CLI, staging, expiry, revoked keys,
// changed files, damaged state and restarts. Whenever the daemon has caught
// up, what enforces must be what the state says, must verify, and must not
// have started to enforce by itself.
func TestFeedStatesAgainstRules(t *testing.T) {
	first, end := modeltest.Seeds(t, 12)
	for seed := first; seed < end; seed++ {
		r := rand.New(rand.NewPCG(uint64(seed), 17)) // #nosec G404 -- repeatable test input
		keys := []keypair{newKey(t), newKey(t)}
		fs := &feedServer{files: map[string][]byte{}}
		srv := httptest.NewTLSServer(fs)
		sink := &modelSink{}
		now := base.Add(time.Hour)
		root := t.TempDir()
		src := Source{Name: "community", URL: srv.URL + "/index.json", Trusted: []PublicKey{keys[0].pub, keys[1].pub}, Scenarios: true}
		settings := Settings{PollInterval: time.Minute, Limits: DefaultLimits(), StagingPeriod: time.Hour, ExpiredGrace: time.Hour}
		trialFails := false
		process := func(s Sink) *Updater {
			u := NewUpdater(root, settings, []Source{src}, s, slog.New(slog.DiscardHandler))
			u.client = srv.Client()
			u.now = func() time.Time { return now }
			u.stageOK = func(string, time.Time) string {
				if trialFails {
					return "too many matches"
				}
				return ""
			}
			return u
		}
		daemon := process(sink)
		revoked := map[string]bool{}
		signer := map[string]string{} // version -> key ID
		tampered := map[string]bool{}
		expires := map[string]time.Time{}
		started := map[string]bool{} // versions that may enforce: installed directly, promoted, or chosen by an operator
		var trace []string
		statePath := filepath.Join(root, "community", "state.json")
		n := 0
		before, mayStart := "", false // since the daemon last caught up
		for range 40 {
			op := ""
			switch k := r.IntN(20); {
			case k < 7: // a new version, fetched by the daemon or the CLI
				n++
				version := fmt.Sprintf("1.0.%d", n)
				key := keys[r.IntN(2)]
				m := manifest("community", version)
				m.CreatedAt, m.ExpiresAt = now.Add(-time.Minute), now.Add(time.Duration(1+r.IntN(20))*time.Hour)
				expires[version] = m.ExpiresAt
				fs.publish(t, key, version, bundle(t, key, m, v1Files), nil)
				settings.Staged = r.IntN(3) != 0
				u, who := daemon, "daemon"
				if r.IntN(3) == 0 {
					u, who = process(&modelSink{}), "cli"
				} else {
					daemon.Apply(settings, []Source{src})
				}
				force := r.IntN(3) != 0 // an operator, or a poll
				err := u.Update(context.Background(), "community", force)
				if got, _ := u.store.LoadState("community"); err == nil && got.Current == version {
					signer[version] = key.pub.ID
					if !settings.Staged {
						started[version], mayStart = true, true
					}
				}
				op = fmt.Sprintf("%s installs %s signed by %s, staged %v, forced %v: %v", who, version, key.pub.ID[:4], settings.Staged, force, err)
			case k < 11:
				d := []time.Duration{10 * time.Minute, 40 * time.Minute, 2 * time.Hour, 9 * time.Hour}[r.IntN(4)]
				now = now.Add(d)
				op = "time passes: " + d.String()
			case k < 13:
				trialFails = !trialFails
				op = fmt.Sprint("trials fail: ", trialFails)
			case k < 14:
				id := keys[r.IntN(2)].pub.ID
				revoked[id] = !revoked[id]
				settings.Revoked = nil
				settings.Revoked = map[string]bool{}
				for k, v := range revoked {
					if v {
						settings.Revoked[k] = true
					}
				}
				daemon.Apply(settings, []Source{src})
				op = fmt.Sprintf("key %s revoked: %v", id[:4], revoked[id])
			case k < 15 && n > 0:
				v := fmt.Sprintf("1.0.%d", 1+r.IntN(n))
				file := filepath.Join(root, "community", "versions", v, "indicators", "ipv4.txt")
				if _, err := os.Stat(file); err == nil && !tampered[v] {
					_ = os.WriteFile(file, []byte("192.0.2.1\n"), 0o600)
					tampered[v] = true
					op = "tampered with " + v
					daemon = process(sink) // noticed at the next start
					daemon.Restore()
				}
			case k < 17:
				u, who := daemon, "daemon"
				if r.IntN(2) == 0 {
					u, who = process(&modelSink{}), "cli"
				}
				to, err := u.Rollback("community", "operator")
				if err == nil && to != "" {
					started[to], mayStart = true, true
				}
				op = fmt.Sprintf("operator rolls back (%s) to %q: %v", who, to, err)
			case k < 18:
				good, err := os.ReadFile(statePath)
				if err != nil {
					continue
				}
				_ = os.WriteFile(statePath, good[:len(good)/2], 0o600)
				daemon = process(sink)
				daemon.Restore()
				daemon.Tick()
				if sink.live != "" {
					t.Fatalf("seed %d: %s enforces although the state cannot be read", seed, sink.live)
				}
				_ = os.WriteFile(statePath, good, 0o600)
				op = "restart with a damaged state, then repaired"
				mayStart = true // again
			default:
				daemon = process(sink)
				daemon.Restore()
				op = "restart"
			}
			if r.IntN(4) == 0 {
				trace = append(trace, op+" (and at once)")
				continue
			}
			stBefore, _ := daemon.store.LoadState("community")
			for range 3 {
				daemon.Tick()
			}
			st, err := daemon.store.LoadState("community")
			if err != nil {
				t.Fatal(err)
			}
			if stBefore.Phase == PhaseStaged && st.Phase == PhaseActive && st.Current == stBefore.Current {
				started[st.Current], mayStart = true, true // promoted
			}
			trace = append(trace, fmt.Sprintf("%-70s -> %s %s live %q, previous %v | active: live %q staged %q", op, st.Current, st.Phase, st.Live, st.Previous, sink.live, sink.staged))
			fail := func(format string, args ...any) {
				t.Helper()
				t.Fatalf("seed %d: %s\n%s", seed, fmt.Sprintf(format, args...), strings.Join(trace[max(0, len(trace)-12):], "\n"))
			}
			if sink.live != st.enforcing("").version {
				fail("%q enforces, the state says %q", sink.live, st.enforcing("").version)
			}
			if want := map[bool]string{true: st.Current}[st.Phase == PhaseStaged]; sink.staged != want {
				fail("%q is on trial, want %q", sink.staged, want)
			}
			if v := sink.live; v != "" {
				switch {
				case revoked[signer[v]]:
					fail("%s enforces although its key is revoked", v)
				case now.After(expires[v].Add(settings.ExpiredGrace)):
					fail("%s enforces past its expiry and the grace period", v)
				case tampered[v]:
					fail("%s enforces although it was changed", v)
				case st.Rejected[v] != "" && !started[v]:
					fail("%s enforces although it was rejected", v)
				case !started[v]:
					fail("%s enforces without a trial or an operator", v)
				case before == "" && !mayStart:
					fail("%s started to enforce by itself", v)
				}
			}
			before, mayStart = sink.live, false
		}
		srv.Close()
	}
}

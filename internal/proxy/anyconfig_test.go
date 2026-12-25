package proxy

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/modeltest"
)

// anyStrings are tried for every text setting: valid values of some, and
// what tends to break the code behind the others.
var anyStrings = []string{"", "x", "*", " ", "/", "//", "/a/../b", "/%zz", "/x?y#z", "\x00", "é", strings.Repeat("a", 5000),
	"127.0.0.1:0", "[::1]:0", "1.2.3.4", "0.0.0.0/0", "::/0", "::ffff:10.0.0.0/104", "10.0.0.0/8", "example.com", "*.example.com", "a..b",
	"http://127.0.0.1:1", "https://example.com", "https://", "https://%zz", "https://a b/", "http://[::1", "http://127.0.0.1:99999", "http://h/p?q#f",
	"ed25519:", "ed25519:AAAA", "ed25519:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=", "0123456789abcdef",
	"log", "challenge", "tarpit", "block", "shadow", "canary", "enforce", "open", "closed", "ip", "ja4", "correlation", "session", "prefix", "asn",
	"exact", "dotenv", "generic_404", "mcp_fake", "google", "bing", "json", "ecs", "cef", "otlp", "otlphttp", "tcp", "udp", "staged", "immediate",
	"generic", "slack", "teams", "low", "critical", "x_forwarded_for", "forwarded", "scenarios", "ipv4", "asns", "1.2", "1.3", "X-Ja4", "bindii/agentic-enumeration"}

var anyInts = []int64{-1, 0, 1, 2, 3, 8, 24, 63, 64, 100, 1000, 4096, 65535, 65536, 100000, math.MaxInt32, math.MaxInt64}

var anyDurations = []time.Duration{-1, 0, 1, time.Microsecond, time.Millisecond, 100 * time.Millisecond, time.Second, 10 * time.Second,
	time.Minute, 30 * time.Minute, time.Hour, 24 * time.Hour, 30 * 24 * time.Hour, math.MaxInt64}

var anyFloats = []float64{-1, 0, 1e-300, 0.05, 0.5, 1, 1.5, 50, 100, 1e300}

type leaf struct {
	path string
	v    reflect.Value
}

// leaves lists every setting below v that can be changed.
func leaves(v reflect.Value, path string, out *[]leaf) {
	if v.Kind() == reflect.Struct {
		for i := range v.NumField() {
			name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("yaml"), ",")
			if name != "" && name != "-" {
				leaves(v.Field(i), strings.TrimPrefix(path+"."+name, "."), out)
			}
		}
		return
	}
	// Files and listeners are about the machine, not the setting.
	for _, s := range []string{"file", "files", "dir", "dirs", "_db", "listen", "path", "socket", "socket_group"} {
		if strings.HasSuffix(path, s) && !strings.HasPrefix(path, "deception.") && path != "allowlist.paths" {
			return
		}
	}
	*out = append(*out, leaf{path, v})
	if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Struct {
		for i := range v.Len() {
			leaves(v.Index(i), fmt.Sprintf("%s[%d]", path, i), out)
		}
	}
}

func pick[T any](r *rand.Rand, s []T) T { return s[r.IntN(len(s))] }

func setAny(r *rand.Rand, v reflect.Value) {
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(r.IntN(2) == 0)
	case reflect.String:
		v.SetString(pick(r, anyStrings))
	case reflect.Int, reflect.Int32, reflect.Int64:
		if v.Type() == reflect.TypeFor[config.Duration]() {
			v.SetInt(int64(pick(r, anyDurations)))
		} else {
			v.SetInt(pick(r, anyInts))
		}
	case reflect.Uint, reflect.Uint32, reflect.Uint64:
		v.SetUint(uint64(max(0, pick(r, anyInts))) & math.MaxUint32)
	case reflect.Float64:
		v.SetFloat(pick(r, anyFloats))
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		setAny(r, v.Elem())
	case reflect.Slice:
		n := r.IntN(4)
		v.Set(reflect.MakeSlice(v.Type(), n, n))
		for i := range n {
			setAny(r, v.Index(i))
		}
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		for range r.IntN(3) {
			e := reflect.New(v.Type().Elem()).Elem()
			setAny(r, e)
			v.SetMapIndex(reflect.ValueOf(pick(r, anyStrings)).Convert(v.Type().Key()), e)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Field(i).CanSet() && r.IntN(4) != 0 {
				setAny(r, v.Field(i))
				// Validation opens no files, so one that is missing is not
				// its fault: see leaves.
				if name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("yaml"), ","); strings.HasSuffix(name, "_file") {
					v.Field(i).SetZero()
				}
			}
		}
	}
}

// fullConfig has one entry in each list, for its fields to be changed.
func fullConfig(t *testing.T) config.Config {
	cfg := testDefaults()
	cfg.Observability.DecisionsLog.File = filepath.Join(t.TempDir(), "decisions.log")
	cfg.Server.Listen, cfg.Upstream.URL = "127.0.0.1:0", "http://127.0.0.1:1"
	cfg.Server.TrustedProxies = []string{"192.0.2.1"}
	cfg.DecisionAPI.Enabled, cfg.Feeds.Enabled = true, true
	cfg.Collab.Endpoint = "https://collab.example.org"
	const key = "ed25519:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
	cfg.Proxy.Routes = []config.Route{{Host: "example.com", PathPrefix: "/", Upstream: "http://127.0.0.1:1"}}
	cfg.Feeds.Sources = []config.FeedSource{{Name: "intel", URL: "https://example.com/index.json", TrustedKeys: []string{key}}}
	cfg.Allowlist.UserAgents = []config.UAAllow{{Match: "probe", CIDRs: []string{"192.0.2.0/24"}}}
	cfg.Observability.Alerts.Webhooks = []config.Webhook{{Name: "ops", URL: "https://example.com/hook"}}
	return cfg
}

// TestValidConfigStarts: whatever validation accepts must start, and replace
// the configuration of a running server, or "bindii config validate" promises
// too much.
func TestValidConfigStarts(t *testing.T) {
	first, end := modeltest.Seeds(t, 100)
	seen, accepted := map[string]bool{}, 0
	for seed := first; seed < end; seed++ {
		r := rand.New(rand.NewPCG(uint64(seed), 1)) // #nosec G404 -- repeatable test input
		start, cfg := fullConfig(t), fullConfig(t)
		var all []leaf
		leaves(reflect.ValueOf(&cfg).Elem(), "", &all)
		var changed []string
		for range 1 + r.IntN(3) {
			l := pick(r, all)
			for range 5000 { // until validation accepts a value
				old := reflect.New(l.v.Type()).Elem()
				old.Set(l.v)
				setAny(r, l.v)
				if len(config.Validate(&cfg)) == 0 {
					changed = append(changed, fmt.Sprintf("%s=%.200s", l.path, fmt.Sprintf("%+v", l.v.Interface())))
					break
				}
				l.v.Set(old)
			}
		}
		if cfg.State.MaxMemoryMB > 1024 {
			cfg.State.MaxMemoryMB = 1024
		}
		accepted += len(changed)
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("seed %d: panic: %v\n%s", seed, p, strings.Join(changed, "\n"))
				}
			}()
			// Half are started with, half reloaded into a running server.
			var logged bytes.Buffer
			log := slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelError}))
			first := cfg
			if seed%2 == 1 {
				first = start
			}
			srv, err := NewServer(newTestProvider(t, first), NewEngine(SettingsFromConfig(&first), quietLog()), log)
			if err != nil {
				if !seen[err.Error()] {
					seen[err.Error()] = true
					t.Errorf("seed %d: valid, but does not start: %v\n%s", seed, err, strings.Join(changed, "\n"))
				}
				return
			}
			if seed%2 == 1 {
				srv.reload(&cfg)
				if e := logged.String(); e != "" && !seen[e[strings.Index(e, "msg="):]] {
					seen[e[strings.Index(e, "msg="):]] = true
					t.Errorf("seed %d: valid, but does not reload: %s\n%s", seed, e, strings.Join(changed, "\n"))
				}
			}
			for _, path := range []string{"/", "/.env"} {
				ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond) // a tarpit may hold it
				req := httptest.NewRequest(http.MethodGet, path, http.NoBody).WithContext(ctx)
				srv.Handler().ServeHTTP(httptest.NewRecorder(), req)
				cancel()
			}
			if st := srv.Engine().Stats(); st.Panics != 0 || st.InspectionErrors != 0 {
				t.Errorf("seed %d: %+v\n%s", seed, st, strings.Join(changed, "\n"))
			}
			if err := srv.Stop(context.Background()); err != nil {
				t.Errorf("seed %d: stop: %v\n%s", seed, err, strings.Join(changed, "\n"))
			}
		}()
	}
	if n := end - first; accepted < n/2 {
		t.Errorf("only %d changes accepted in %d configurations: the test proves little", accepted, n)
	}
}

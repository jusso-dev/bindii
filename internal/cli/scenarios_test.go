//go:build !windows

package cli

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, _ := os.Getwd()
	return filepath.Join(dir, "..", "..")
}

func TestScenariosList(t *testing.T) {
	code, out, errOut := run("scenarios", "list")
	if code != 0 || !strings.Contains(out, "bindii/decoy-hit") || !strings.Contains(out, "bundled") {
		t.Fatalf("exit %d out %q err %q", code, out, errOut)
	}
	code, out, _ = run("scenarios", "list", "--json")
	if code != 0 || !strings.Contains(out, `"Name": "bindii/agentic-probe-mutate-retry"`) {
		t.Fatalf("json: %d %q", code, out)
	}
}

func TestScenariosValidate(t *testing.T) {
	if code, out, errOut := run("scenarios", "validate", filepath.Join(repoRoot(t), "scenarios", "bindii")); code != 0 || !strings.Contains(out, "16 valid") {
		t.Fatalf("bundled: %d %q %q", code, out, errOut)
	}
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	_ = os.WriteFile(bad, []byte("name: x/y\ntype: leaky\nversion: 1\ncapacity: 0\nleak: 1s\ndecision: {action: log}\n"), 0o600)
	code, _, errOut := run("scenarios", "validate", bad)
	if code != ExitValidation || !strings.Contains(errOut, "bad.yaml:4: capacity") {
		t.Fatalf("bad: %d %q", code, errOut)
	}
}

// A directory is validated as the daemon loads it. A link to one, and one
// that cannot be read, had "0 errors".
func TestScenariosValidateDirectories(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "scenarios")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"a.yaml", "b.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("name: local/x\ntype: trigger\nversion: 1\nfilter: 'evt.Decoy'\ndecision: {action: log}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(what, path, want string) {
		t.Helper()
		if code, out, errOut := run("scenarios", "validate", path); code != ExitValidation || !strings.Contains(errOut, want) {
			t.Errorf("%s: exit %d, output %q, errors %q", what, code, out, errOut)
		}
	}
	check("two of one name", dir, "b.yaml")
	if err := os.WriteFile(filepath.Join(dir, "b.yaml"), []byte("name: broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink("scenarios", link); err == nil {
		check("a link", link, "b.yaml:1: name")
	}
	locked := filepath.Join(base, "locked")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadDir(locked); err != nil { // not for root, or on Windows
		check("a directory that cannot be read", locked, "locked")
	}
}

// A name in the settings that no scenario has is a typing error, and the
// scenario that was meant goes on.
func TestScenariosUnknownNames(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "bindii.yaml")
	if err := os.WriteFile(cfg, []byte("scenarios:\n  disabled: [bindii/decoy-hti]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"validate", "list"} {
		if code, out, errOut := run("--config", cfg, "scenarios", sub); code != 0 || !strings.Contains(errOut, `warning: scenarios.disabled has "bindii/decoy-hti"`) {
			t.Errorf("%s: exit %d, output %q, errors %q", sub, code, out, errOut)
		}
	}
}

// Expected match counts for the recorded replay fixtures. Update these
// deliberately when tuning scenarios.
var replayExpect = map[string]map[string]int{
	"benign.jsonl": {},
	"agentic.jsonl": {
		"bindii/agentic-api-schema-fuzzing":   1,
		"bindii/agentic-encoding-rotation":    1,
		"bindii/agentic-error-feedback-chase": 2,
		"bindii/agentic-probe-mutate-retry":   4, // the rotating client too
		"bindii/agentic-proxy-rotation":       1,
		"bindii/agentic-rapid-enumeration":    1,
		"bindii/decoy-hit":                    1,
		"bindii/mcp-endpoint-recon":           1,
		"bindii/scanner-user-agent":           1,
		"bindii/secret-file-recon":            1,
	},
}

func TestScenariosTestReplayFixtures(t *testing.T) {
	for file, want := range replayExpect {
		code, out, errOut := run("scenarios", "test", "all", filepath.Join(repoRoot(t), "test", "scenarios", file))
		if code != 0 {
			t.Fatalf("%s: %d %q", file, code, errOut)
		}
		got := map[string]int{}
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) >= 4 && strings.HasSuffix(f[2], ":") {
				got[f[3]]++
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: got %v want %v", file, got, want)
			continue
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s matched %d times, want %d", file, k, got[k], v)
			}
		}
	}
}

func TestScenariosTestWithFile(t *testing.T) {
	dir := t.TempDir()
	sc := filepath.Join(dir, "s.yaml")
	_ = os.WriteFile(sc, []byte("name: t/notfound\ntype: counter\nversion: 1\nfilter: 'evt.Status == 404'\nwindow: 1m\nthreshold: 2\ndecision: {action: log}\n"), 0o600)
	evs := filepath.Join(dir, "e.jsonl")
	_ = os.WriteFile(evs, []byte(`{"time":"2026-12-21T00:00:00Z","ip":"192.0.2.1","path":"/a","status":404}
{"time":"2026-12-21T00:00:01Z","ip":"192.0.2.1","path":"/b","status":404}
`), 0o600)
	code, out, errOut := run("scenarios", "test", "--file", sc, "t/notfound", evs)
	if code != 0 || !strings.Contains(out, "2 event(s), 1 match(es)") {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if code, _, _ := run("scenarios", "test", "--file", sc, "t/missing", evs); code != ExitValidation {
		t.Fatal("missing scenario accepted")
	}
}

// A recording may have empty lines, and requests that Bindii answered.
func TestReplayLinesAndAnswersOfBindii(t *testing.T) {
	dir := t.TempDir()
	sc, evs := filepath.Join(dir, "s.yaml"), filepath.Join(dir, "e.jsonl")
	_ = os.WriteFile(sc, []byte("name: t/rejected\ntype: trigger\nversion: 1\nfilter: 'evt.Rejected'\ndecision: {action: log}\n"), 0o600)
	_ = os.WriteFile(evs, []byte(`{"time":"2026-12-21T00:00:00Z","ip":"192.0.2.1","path":"/a","status":403,"by_bindii":true}

{"time":"2026-12-21T00:00:01Z","ip":"192.0.2.2","path":"/b","status":403}
`), 0o600)
	code, out, errOut := run("scenarios", "test", "--file", sc, "all", evs)
	if code != 0 || !strings.Contains(out, "line 3: t/rejected -> log ip=192.0.2.2") || !strings.Contains(out, "2 event(s), 1 match(es)") {
		t.Errorf("%d %q %q", code, out, errOut)
	}
	_ = os.WriteFile(evs, []byte("\n\n{broken\n"), 0o600)
	if code, _, errOut := run("scenarios", "test", "--file", sc, "all", evs); code != ExitValidation || !strings.Contains(errOut, "line 3:") {
		t.Errorf("broken line: %d %q", code, errOut)
	}
}

// A recording can hold all that the service goes by: what is in the header, how
// the application answered, and whether an error is its own fault.
func TestReplayKnowsWhatTheServiceKnows(t *testing.T) {
	type fields map[string]any
	for name, c := range map[string]struct {
		event func(i int) fields
		want  string // the scenario that matches, or none
	}{
		"passwords, the form again": {func(i int) fields {
			return fields{"method": "POST", "path": "/login", "content_type": "application/x-www-form-urlencoded", "body": fmt.Sprintf("user=cook&password=kettle%c%c", 'a'+i, 'z'-i), "status": 200, "response_type": "text/html; charset=utf-8"}
		}, "bindii/agentic-probe-mutate-retry"},
		"sent back to the form": {func(i int) fields {
			return fields{"method": "POST", "path": "/enter", "content_type": "application/x-www-form-urlencoded", "body": fmt.Sprintf("user=cook&password=kettle%c%c", 'a'+i, 'z'-i), "status": 302, "location": "/enter?error=1"}
		}, "bindii/agentic-probe-mutate-retry"},
		"sent on": {func(i int) fields {
			return fields{"method": "POST", "path": "/enter", "content_type": "application/x-www-form-urlencoded", "body": fmt.Sprintf("user=cook&password=kettle%c%c", 'a'+i, 'z'-i), "status": 302, "location": "/start"}
		}, ""},
		"basic authentication": {func(i int) fields {
			r := httptest.NewRequest("GET", "/", nil)
			r.SetBasicAuth("cook", fmt.Sprintf("kettle%c%c", 'a'+i, 'z'-i))
			return fields{"path": "/admin", "headers": fields{"authorization": r.Header.Get("Authorization")}, "status": 401}
		}, "bindii/agentic-probe-mutate-retry"},
		"injection in a cookie": {func(i int) fields {
			return fields{"path": "/items", "headers": fields{"Cookie": fmt.Sprintf("id=1' and ascii(pw)>%d-- -", 60+i)}, "status": 200 + 300*(i%2)}
		}, "bindii/agentic-probe-mutate-retry"},
		"injection that breaks the application": {func(i int) fields {
			return fields{"path": "/items", "query": fmt.Sprintf("q=kettle%c'+union+select+%c", 'a'+i, 'z'-i), "status": 500}
		}, "bindii/agentic-probe-mutate-retry"},
		"the same requests, which are not to blame": {func(i int) fields {
			return fields{"path": "/items", "query": fmt.Sprintf("q=kettle%c'+union+select+%c", 'a'+i, 'z'-i), "status": 500, "broken": true}
		}, ""},
	} {
		var lines strings.Builder
		// The slowest is noticed at the 26th request, or two later if the short hashes
		// of two numbers happen to be the same.
		for i := range 32 {
			ev := c.event(i)
			ev["time"], ev["ip"], ev["correlation_key"] = time.Unix(1798272000+int64(i), 0).UTC(), "192.0.2.1", "agent"
			b, err := json.Marshal(ev)
			if err != nil {
				t.Fatal(err)
			}
			lines.Write(append(b, '\n'))
		}
		file := filepath.Join(t.TempDir(), "events.jsonl")
		if err := os.WriteFile(file, []byte(lines.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := run("scenarios", "test", "all", file)
		if code != 0 || c.want == "" && !strings.Contains(out, " 0 match(es)") || !strings.Contains(out, c.want) {
			t.Errorf("%s: %d %q %q, want %q", name, code, out, errOut, c.want)
		}
	}
}

// A field whose name is wrong does nothing, and the scenario seems not to work.
func TestReplayNamesUnknownFields(t *testing.T) {
	dir := t.TempDir()
	evs := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(evs, []byte(`{"time":"2026-01-01T00:00:00Z","ip":"203.0.113.9","path":"/","status":200,"useragent":"curl","headers":{"X-Any":"1"}}
{"time":"2026-01-01T00:00:01Z","ip":"203.0.113.9","path":"/","Status":200,"useragent":"curl","statuscode":404}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run("scenarios", "test", "all", evs)
	if code != 0 || !strings.Contains(out, "2 event(s), 0 match(es)") {
		t.Fatalf("%d: %s%s", code, out, errOut)
	}
	for _, name := range []string{"useragent", "statuscode"} {
		if n := strings.Count(errOut, `"`+name+`"`); n != 1 {
			t.Errorf("%s is named %d times, want once:\n%s", name, n, errOut)
		}
	}
	if strings.Contains(errOut, "X-Any") || strings.Contains(errOut, `"Status"`) {
		t.Errorf("these are read:\n%s", errOut)
	}
}

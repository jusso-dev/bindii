//go:build !windows

package cli

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"unicode"
)

// TestTableOutputHasNoControlCharacters seeds values carrying terminal
// escapes and tabs (a decision reason, as an attacker can influence
// reasons, paths and user agents) and runs the table commands, asserting
// stdout holds no control character other than newline.
func TestTableOutputHasNoControlCharacters(t *testing.T) {
	cfg, _, _, _ := startDaemon(t)
	evil := "evil\x1b[2J\x1b]0;title\x07\ttab\rcr"
	// Traffic-controlled fields: a decoy request whose path and user agent
	// carry escapes (a detection recorded with them).
	raw, _ := os.ReadFile(cfg)
	listen := ""
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "listen:") {
			listen = strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "listen:")), `"`)
		}
	}
	if c, err := net.Dial("tcp", listen); err == nil {
		_, _ = fmt.Fprintf(c, "GET /.env%%1b%%5b2J/%%09x HTTP/1.1\r\nHost: x\r\nUser-Agent: ua\x1b[31m\tz\r\nConnection: close\r\n\r\n")
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
	}
	if code, out, errOut := run("--config", cfg, "decisions", "add", "--scope", "ip", "--value", "203.0.113.66", "--action", "log",
		"--reason", evil); code != 0 {
		t.Fatalf("seed: %d %q %q", code, out, errOut)
	}
	for _, args := range [][]string{
		{"status"}, {"decisions", "list"}, {"decisions", "list", "--include-expired"}, {"decisions", "inspect", "203.0.113.66"},
		{"tarpit", "stats"}, {"decoys", "list"}, {"allowlist", "list"}, {"allowlist", "check", "203.0.113.66"},
		{"scenarios", "list"}, {"feeds", "list"}, {"rollout", "status"}, {"rollout", "report", "--since", "1h"},
		{"bouncers", "list"}, {"collab", "status"}, {"dashboard", "--tui"},
	} {
		code, out, errOut := run(append([]string{"--config", cfg}, args...)...)
		if code != 0 {
			t.Fatalf("%v: %d %q", args, code, errOut)
		}
		for _, r := range out {
			if r != '\n' && unicode.IsControl(r) {
				t.Fatalf("%v: control character %U in table output:\n%q", args, r, out)
			}
		}
		if strings.Contains(out, "\x1b") {
			t.Fatalf("%v: escape sequence in output", args)
		}
	}
}

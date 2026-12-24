package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRedactEachSensitiveHeader(t *testing.T) {
	for _, name := range SensitiveHeaders {
		t.Run(name, func(t *testing.T) {
			h := http.Header{}
			h.Set(name, "super-secret-value")
			h.Set("Accept", "text/html")
			out := Redact(h)
			if got := out.Get(name); got != Redacted {
				t.Fatalf("%s = %q", name, got)
			}
			if out.Get("Accept") != "text/html" {
				t.Fatal("non-sensitive header changed")
			}
			if h.Get(name) != "super-secret-value" {
				t.Fatal("input modified")
			}

			var buf bytes.Buffer
			l := New(&buf, "json", slog.LevelDebug)
			l.Info("req", "headers", h, strings.ToLower(name), "raw-secret")
			if strings.Contains(buf.String(), "super-secret-value") || strings.Contains(buf.String(), "raw-secret") {
				t.Fatalf("secret leaked: %s", buf.String())
			}
		})
	}
}

func TestIsSensitiveHeaderCaseInsensitive(t *testing.T) {
	if !IsSensitiveHeader("authorization") || !IsSensitiveHeader("x-api-key") || IsSensitiveHeader("Accept") {
		t.Fatal("case handling")
	}
}

func TestJSONAndTextFormats(t *testing.T) {
	var buf bytes.Buffer
	Component(New(&buf, "json", slog.LevelInfo), "proxy").Info("hello")
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("not JSON: %s", buf.String())
	}
	if m["component"] != "proxy" {
		t.Fatalf("component missing: %v", m)
	}
	buf.Reset()
	New(&buf, "text", slog.LevelInfo).Info("hello", "component", "x")
	if !strings.Contains(buf.String(), "component=x") {
		t.Fatalf("text output: %s", buf.String())
	}
}

func TestRequestID(t *testing.T) {
	var buf bytes.Buffer
	ctx := WithRequestID(context.Background(), "abc123")
	ForRequest(ctx, New(&buf, "json", slog.LevelInfo)).Info("x")
	if !strings.Contains(buf.String(), `"request_id":"abc123"`) {
		t.Fatalf("request id missing: %s", buf.String())
	}
	if RequestID(context.Background()) != "" {
		t.Fatal("empty ctx")
	}
}

func TestParseLevel(t *testing.T) {
	for in, want := range map[string]slog.Level{"debug": slog.LevelDebug, "": slog.LevelInfo, "WARN": slog.LevelWarn, "error": slog.LevelError} {
		got, err := ParseLevel(in)
		if err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	if _, err := ParseLevel("loud"); err == nil {
		t.Fatal("bad level accepted")
	}
}

func TestErrorLimiter(t *testing.T) {
	l := NewErrorLimiter(time.Minute)
	now := time.Unix(0, 0)
	l.now = func() time.Time { return now }
	if !l.Allow("a") || l.Allow("a") || !l.Allow("b") {
		t.Fatal("limiter")
	}
	now = now.Add(time.Minute)
	if !l.Allow("a") {
		t.Fatal("limiter did not reset")
	}
}

func TestSetupFile(t *testing.T) {
	p := t.TempDir() + "/bindii.log"
	l, c, err := Setup(Options{Level: "info", Format: "json", File: p})
	if err != nil {
		t.Fatal(err)
	}
	l.Info("x")
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Setup(Options{Level: "nope"}); err == nil {
		t.Fatal("bad level accepted")
	}
}

// Keys can be client addresses, so their number must be bounded.
func TestErrorLimiterIsBounded(t *testing.T) {
	l := NewErrorLimiter(time.Minute)
	now := time.Unix(0, 0)
	l.now = func() time.Time { return now }
	allowed := 0
	for i := range 5 * maxLimiterKeys {
		if l.Allow(strconv.Itoa(i)) {
			allowed++
		}
	}
	if allowed != maxLimiterKeys || len(l.last) != maxLimiterKeys {
		t.Fatalf("%d allowed, %d keys", allowed, len(l.last))
	}
	now = now.Add(time.Minute)
	if !l.Allow("new") || len(l.last) != 1 {
		t.Fatalf("old keys not dropped: %d", len(l.last))
	}
}

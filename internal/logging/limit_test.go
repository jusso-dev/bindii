package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// at returns a record as a logger would make it at this place in the code.
func at(sec int64, level slog.Level, pc uintptr, msg string) slog.Record {
	return slog.NewRecord(time.Unix(sec, 0), level, msg, pc)
}

func lines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not JSON: %s", l)
		}
		out = append(out, m)
	}
	return out
}

func handle(t *testing.T, l *slog.Logger, r slog.Record) {
	t.Helper()
	if err := l.Handler().Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}
}

// Whoever sends requests decides how many lines the code writes for them. It
// must not fill the disk, nor push out what the other lines say.
func TestOneLineCannotFloodTheLog(t *testing.T) {
	var buf bytes.Buffer
	root := New(&buf, "json", slog.LevelInfo)
	l := Component(root, "scoring")
	for range 1000 {
		handle(t, l.With("request_id", "x"), at(100, slog.LevelInfo, 1, "behaviour score"))
	}
	handle(t, Component(root, "rollout"), at(100, slog.LevelError, 2, "automatic rollback"))
	got := lines(t, &buf)
	if len(got) != linesPerSecond+1 {
		t.Fatalf("%d lines", len(got))
	}
	if last := got[len(got)-1]; last["msg"] != "automatic rollback" {
		t.Fatalf("the other line is lost: %v", last)
	}

	// The next line of anybody says what is missing.
	buf.Reset()
	handle(t, Component(root, "rollout"), at(105, slog.LevelInfo, 2, "resumed"))
	got = lines(t, &buf)
	if len(got) != 2 || got[1]["msg"] != "resumed" {
		t.Fatalf("lines: %v", got)
	}
	if s := got[0]; s["msg"] != "log lines suppressed" || s["line"] != "behaviour score" || s["count"] != float64(1000-linesPerSecond) ||
		s["component"] != "logging" || s["level"] != "INFO" || s["request_id"] != nil {
		t.Fatalf("summary: %v", s)
	}
	buf.Reset()
	handle(t, l, at(106, slog.LevelInfo, 1, "behaviour score"))
	if got = lines(t, &buf); len(got) != 1 || got[0]["component"] != "scoring" {
		t.Fatalf("after the flood: %v", got)
	}
}

// What the HTTP server says about connections has another text each time, and
// comes with no place in the code.
func TestServerErrorsCannotFloodTheLog(t *testing.T) {
	var buf bytes.Buffer
	el := slog.NewLogLogger(New(&buf, "json", slog.LevelInfo).Handler(), slog.LevelWarn)
	start := time.Now()
	for i := range 5000 {
		el.Printf("http: TLS handshake error from 192.0.2.1:%d: EOF", i)
	}
	seconds := int(time.Since(start)/time.Second) + 2
	if n := len(lines(t, &buf)); n > seconds*(linesPerSecond+1) || n < linesPerSecond {
		t.Fatalf("%d lines in at most %d seconds", n, seconds)
	}
}

// Whoever asks for debug lines wants to see every request.
func TestDebugWritesEveryLine(t *testing.T) {
	var buf bytes.Buffer
	level := new(slog.LevelVar)
	level.Set(slog.LevelDebug)
	l := New(&buf, "json", level)
	for range 1000 {
		handle(t, l, at(100, slog.LevelInfo, 1, "behaviour score"))
	}
	if n := len(lines(t, &buf)); n != 1000 {
		t.Fatalf("%d of 1000 lines", n)
	}
	level.Set(slog.LevelInfo)
	buf.Reset()
	for range 1000 {
		handle(t, l, at(100, slog.LevelInfo, 1, "behaviour score"))
	}
	if n := len(lines(t, &buf)); n != linesPerSecond {
		t.Fatalf("%d lines after the level changed", n)
	}
}

// Requests at the same time are not logged in order. Around the turn of a
// second, each step back and forth must not begin a new second.
func TestTurnOfTheSecondIsNoGap(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "json", slog.LevelInfo)
	for i := range 1000 {
		handle(t, l, at(100+int64(i%2), slog.LevelInfo, 1, "behaviour score"))
	}
	if n := len(lines(t, &buf)); n > 2*linesPerSecond+1 {
		t.Fatalf("%d lines in two seconds", n)
	}
	// A clock that is set back an hour does not silence the log for an hour.
	buf.Reset()
	handle(t, l, at(101-3600, slog.LevelInfo, 1, "behaviour score"))
	if got := lines(t, &buf); len(got) != 2 || got[1]["msg"] != "behaviour score" {
		t.Fatalf("after the clock was set back: %v", got)
	}
}

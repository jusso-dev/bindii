// Package logging configures structured logging with log/slog and provides
// helpers for redacting sensitive values and limiting repeated errors.
package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Options configures the process logger.
type Options struct {
	Level  string // debug | info | warn | error
	Format string // json | text | auto; auto (or empty) picks text for terminals, else json
	File   string // empty means stderr
}

// Setup builds a logger from opts. The returned closer releases any opened
// file and must be called on shutdown.
func Setup(opts Options) (*slog.Logger, io.Closer, error) {
	level, err := ParseLevel(opts.Level)
	if err != nil {
		return nil, nil, err
	}
	return SetupWithLevel(opts, level)
}

// SetupWithLevel is like Setup but takes a level that may change at run
// time, such as a *slog.LevelVar updated on configuration reload.
func SetupWithLevel(opts Options, level slog.Leveler) (*slog.Logger, io.Closer, error) {
	var w io.Writer = os.Stderr
	var closer io.Closer = nopCloser{}
	isTTY := isTerminal(os.Stderr)
	if opts.File != "" {
		f := &logFile{path: opts.File}
		if err := f.Reopen(); err != nil {
			return nil, nil, err
		}
		w, closer, isTTY = f, f, false
	}
	format := opts.Format
	if format == "" || format == "auto" {
		format = "json"
		if isTTY {
			format = "text"
		}
	}
	return New(w, format, level), closer, nil
}

// Reopener is implemented by the closer Setup returns for a log file.
type Reopener interface {
	// Reopen opens the file at the configured path again, after rotation has
	// renamed the one in use. If that fails, the old one stays in use.
	Reopen() error
}

type logFile struct {
	path string
	mu   sync.Mutex
	f    *os.File
}

// EndsMidLine reports whether a file of lines ends within one: a full disk or
// a crash cut it short. What is appended next must begin with a newline, or it
// becomes part of the torn line, and both are lost.
func EndsMidLine(path string) bool {
	f, err := os.Open(path) // #nosec G304 -- operator supplied path
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		return false
	}
	var last [1]byte
	_, err = f.ReadAt(last[:], st.Size()-1)
	return err == nil && last[0] != '\n'
}

func (l *logFile) Reopen() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- operator supplied path
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}
	l.mu.Lock()
	old := l.f
	l.f = f
	l.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (l *logFile) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Write(b)
}

func (l *logFile) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// New returns a logger writing to w in the given format.
func New(w io.Writer, format string, level slog.Leveler) *slog.Logger {
	ho := &slog.HandlerOptions{Level: level, ReplaceAttr: redactAttr}
	var h slog.Handler
	if format == "text" {
		h = slog.NewTextHandler(w, ho)
	} else {
		h = slog.NewJSONHandler(w, ho)
	}
	return slog.New(limit(oneComponent{base: h, full: h}))
}

const componentKey = "component"

// oneComponent writes the component attribute once, with its innermost
// value. Components hand their logger to parts that name themselves, and
// some parsers reject a JSON object that has a key twice. (One log call that
// names two components still writes both.)
type oneComponent struct {
	base slog.Handler // without the component
	full slog.Handler // base with it
	name slog.Attr    // the component, if any
}

func (h oneComponent) Enabled(ctx context.Context, l slog.Level) bool { return h.base.Enabled(ctx, l) }

func (h oneComponent) Handle(ctx context.Context, r slog.Record) error {
	named := false
	r.Attrs(func(a slog.Attr) bool {
		named = a.Key == componentKey
		return !named
	})
	if named {
		return h.base.Handle(ctx, r)
	}
	return h.full.Handle(ctx, r)
}

func (h oneComponent) WithAttrs(attrs []slog.Attr) slog.Handler {
	rest := make([]slog.Attr, 0, len(attrs))
	for _, a := range attrs {
		if a.Key == componentKey {
			h.name = a
		} else {
			rest = append(rest, a)
		}
	}
	h.base = h.base.WithAttrs(rest)
	h.full = h.base
	if h.name.Key != "" {
		h.full = h.base.WithAttrs([]slog.Attr{h.name})
	}
	return h
}

// WithGroup ends the special treatment: a component inside a group is
// another key.
func (h oneComponent) WithGroup(name string) slog.Handler { return h.full.WithGroup(name) }

// ParseLevel maps a level name to a slog level.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug, nil
	case "", "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("unknown log level %q", s)
}

// Component returns a child logger tagged with a component name. Every log
// line in Bindii carries a component.
func Component(l *slog.Logger, name string) *slog.Logger {
	if l == nil {
		l = slog.Default()
	}
	return l.With(componentKey, name)
}

type ctxKey struct{}

// WithRequestID stores a request ID on ctx for request-scoped logging.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// RequestID returns the request ID stored on ctx, if any.
func RequestID(ctx context.Context) string {
	s, _ := ctx.Value(ctxKey{}).(string)
	return s
}

// ForRequest returns l with the request_id attribute from ctx, if present.
func ForRequest(ctx context.Context, l *slog.Logger) *slog.Logger {
	if id := RequestID(ctx); id != "" {
		return l.With("request_id", id)
	}
	return l
}

// SensitiveHeaders lists header names whose values are never logged.
var SensitiveHeaders = []string{
	"Authorization",
	"Cookie",
	"Set-Cookie",
	"X-Api-Key",
	"Proxy-Authorization",
}

var sensitiveSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(SensitiveHeaders))
	for _, h := range SensitiveHeaders {
		m[http.CanonicalHeaderKey(h)] = struct{}{}
	}
	return m
}()

// Redacted is the placeholder used in place of sensitive values.
const Redacted = "[REDACTED]"

// IsSensitiveHeader reports whether name is a sensitive header.
func IsSensitiveHeader(name string) bool {
	_, ok := sensitiveSet[http.CanonicalHeaderKey(name)]
	return ok
}

// Redact returns a copy of h with sensitive header values replaced. The
// input is never modified.
func Redact(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, v := range h {
		if IsSensitiveHeader(k) {
			out[k] = []string{Redacted}
			continue
		}
		out[k] = append([]string(nil), v...)
	}
	return out
}

// redactAttr scrubs http.Header values and attributes named after
// sensitive headers before they reach the handler.
func redactAttr(_ []string, a slog.Attr) slog.Attr {
	if IsSensitiveHeader(a.Key) || isSecretKey(a.Key) {
		return slog.String(a.Key, Redacted)
	}
	if a.Value.Kind() == slog.KindAny {
		switch v := a.Value.Any().(type) {
		case http.Header:
			return slog.Any(a.Key, Redact(v))
		case *http.Header:
			if v != nil {
				return slog.Any(a.Key, Redact(*v))
			}
		}
	}
	return a
}

func isSecretKey(k string) bool {
	switch strings.ToLower(k) {
	case "password", "token", "secret", "api_key", "bearer", "cookie":
		return true
	}
	return false
}

// ErrorLimiter suppresses repeated log lines with the same key within an
// interval to avoid log floods.
type ErrorLimiter struct {
	interval time.Duration
	mu       sync.Mutex
	last     map[string]time.Time
	now      func() time.Time
}

// NewErrorLimiter returns a limiter that allows one event per key per
// interval.
func NewErrorLimiter(interval time.Duration) *ErrorLimiter {
	return &ErrorLimiter{interval: interval, last: map[string]time.Time{}, now: time.Now}
}

// Allow reports whether an event for key should be emitted now.
func (l *ErrorLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	if last, ok := l.last[key]; ok && t.Sub(last) < l.interval {
		return false
	}
	if len(l.last) >= maxLimiterKeys {
		// Keys can come from clients (their addresses): keep them bounded.
		for k, last := range l.last {
			if t.Sub(last) >= l.interval {
				delete(l.last, k)
			}
		}
		if len(l.last) >= maxLimiterKeys {
			return false
		}
	}
	l.last[key] = t
	return true
}

const maxLimiterKeys = 1000

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

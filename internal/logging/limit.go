package logging

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// linesPerSecond is how many lines one place in the code may write in a
// second. Many lines are about a request or a connection, so whoever sends
// those would otherwise decide how fast the log grows, until the disk is full
// or the system's journal drops lines that matter.
const linesPerSecond = 50

// limited keeps each place in the code within linesPerSecond and counts what
// it leaves out in a summary line. At the level debug everything is written.
type limited struct {
	slog.Handler
	places *places
}

type places struct {
	out slog.Handler // for the summary lines
	mu  sync.Mutex
	sec int64
	// By program counter. The errors of the HTTP server come without one, so
	// they share a place.
	m map[uintptr]*place
}

type place struct {
	level      slog.Level
	msg        string // the last one left out
	written    int
	suppressed int
}

func limit(h slog.Handler) slog.Handler {
	return limited{Handler: h, places: &places{out: h, m: map[uintptr]*place{}}}
}

func (h limited) Handle(ctx context.Context, r slog.Record) error {
	if h.Enabled(ctx, slog.LevelDebug) {
		return h.Handler.Handle(ctx, r)
	}
	ok, before := h.places.take(r)
	for _, p := range before {
		s := slog.NewRecord(r.Time, p.level, "log lines suppressed", 0)
		s.AddAttrs(slog.String(componentKey, "logging"), slog.String("line", p.msg), slog.Int("count", p.suppressed),
			slog.Int("limit_per_second", linesPerSecond))
		_ = h.places.out.Handle(ctx, s)
	}
	if !ok {
		return nil
	}
	return h.Handler.Handle(ctx, r)
}

func (h limited) WithAttrs(attrs []slog.Attr) slog.Handler {
	return limited{Handler: h.Handler.WithAttrs(attrs), places: h.places}
}

func (h limited) WithGroup(name string) slog.Handler {
	return limited{Handler: h.Handler.WithGroup(name), places: h.places}
}

// take reports whether the record may be written, and returns the places that
// had to leave lines out in the second that is over.
func (p *places) take(r slog.Record) (ok bool, before []*place) {
	t := r.Time
	if t.IsZero() {
		t = time.Now()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// Of requests at the same time, one may be logged a little late: it counts
	// in this second. Much earlier means that the clock was set back.
	if sec := t.Unix(); sec > p.sec || sec < p.sec-5 {
		for _, e := range p.m {
			if e.suppressed > 0 {
				before = append(before, e)
			}
		}
		p.sec, p.m = sec, map[uintptr]*place{}
	}
	e := p.m[r.PC]
	if e == nil {
		e = &place{}
		p.m[r.PC] = e
	}
	if e.written < linesPerSecond {
		e.written++
		return true, before
	}
	e.suppressed++
	e.level, e.msg = r.Level, r.Message
	return false, before
}

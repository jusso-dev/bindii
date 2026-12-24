package observe

import (
	"sync"
	"time"
)

// Alert is an operational event that needs attention (for example an
// automatic rollback). Alert sinks (issue #12) subscribe to them.
type Alert struct {
	Time      time.Time
	Name      string // e.g. "rollback_tripped"
	Severity  string // "critical" | "warning" | "info"
	Message   string
	Component string
	Fields    map[string]any
}

// Alerts dispatches alerts to subscribers.
type Alerts struct {
	mu     sync.RWMutex
	sinks  map[int]func(Alert)
	nextID int
}

// DefaultAlerts is the process-wide alert dispatcher.
var DefaultAlerts = &Alerts{}

// Subscribe registers a sink and returns a function that removes it.
// Sinks run synchronously and must not block.
func (a *Alerts) Subscribe(f func(Alert)) (unsubscribe func()) {
	a.mu.Lock()
	if a.sinks == nil {
		a.sinks = map[int]func(Alert){}
	}
	id := a.nextID
	a.nextID++
	a.sinks[id] = f
	a.mu.Unlock()
	return func() {
		a.mu.Lock()
		delete(a.sinks, id)
		a.mu.Unlock()
	}
}

// Emit dispatches an alert.
func (a *Alerts) Emit(al Alert) {
	if al.Time.IsZero() {
		al.Time = time.Now()
	}
	a.mu.Lock()
	sinks := make([]func(Alert), 0, len(a.sinks))
	for _, f := range a.sinks {
		sinks = append(sinks, f)
	}
	a.mu.Unlock()
	for _, f := range sinks {
		f(al)
	}
}

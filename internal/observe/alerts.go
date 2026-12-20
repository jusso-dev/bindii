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

// Alerts dispatches alerts to subscribers and keeps the most recent ones.
type Alerts struct {
	mu     sync.RWMutex
	sinks  []func(Alert)
	recent []Alert
}

// DefaultAlerts is the process-wide alert dispatcher.
var DefaultAlerts = &Alerts{}

const maxRecentAlerts = 100

// Subscribe registers a sink. Sinks run synchronously and must not block.
func (a *Alerts) Subscribe(f func(Alert)) {
	a.mu.Lock()
	a.sinks = append(a.sinks, f)
	a.mu.Unlock()
}

// Emit dispatches an alert.
func (a *Alerts) Emit(al Alert) {
	if al.Time.IsZero() {
		al.Time = time.Now()
	}
	a.mu.Lock()
	a.recent = append(a.recent, al)
	if len(a.recent) > maxRecentAlerts {
		a.recent = a.recent[len(a.recent)-maxRecentAlerts:]
	}
	sinks := append([](func(Alert))(nil), a.sinks...)
	a.mu.Unlock()
	for _, f := range sinks {
		f(al)
	}
}

// Recent returns the most recent alerts, oldest first.
func (a *Alerts) Recent() []Alert {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]Alert(nil), a.recent...)
}

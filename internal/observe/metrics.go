// Package observe implements metrics, tracing, SIEM export and alerting.
// This file provides a small, dependency-free metrics registry with
// Prometheus text exposition. Components register counters and gauges at
// start-up; the admin listener serves them at /metrics.
package observe

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Registry holds metric families.
type Registry struct {
	mu       sync.RWMutex
	families map[string]*family
}

type family struct {
	name, help, typ string
	labels          []string
	maxSeries       int
	mu              sync.RWMutex
	series          map[string]*series
	collect         func() []Sample // for function-backed metrics
}

type series struct {
	labelVals []string
	val       atomic.Uint64 // float64 bits
}

// Sample is one value of a function-backed metric.
type Sample struct {
	Labels []string
	Value  float64
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{families: map[string]*family{}} }

// Default is the process-wide registry.
var Default = NewRegistry()

// maxSeriesPerFamily bounds label cardinality for every metric.
const maxSeriesPerFamily = 1000

func (r *Registry) family(name, help, typ string, labels []string) *family {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f, ok := r.families[name]; ok {
		return f
	}
	f := &family{name: name, help: help, typ: typ, labels: labels, maxSeries: maxSeriesPerFamily, series: map[string]*series{}}
	r.families[name] = f
	return f
}

// CounterVec is a counter with labels.
type CounterVec struct{ f *family }

// Counter registers (or returns) a counter family.
func (r *Registry) Counter(name, help string, labels ...string) *CounterVec {
	return &CounterVec{f: r.family(name, help, "counter", labels)}
}

// Add increments the series for the label values by v. Series beyond the
// cardinality cap are folded into a single "other" series.
func (c *CounterVec) Add(v float64, labelVals ...string) { c.f.get(labelVals).add(v) }

// Inc increments by one.
func (c *CounterVec) Inc(labelVals ...string) { c.Add(1, labelVals...) }

// GaugeVec is a gauge with labels.
type GaugeVec struct{ f *family }

// Gauge registers (or returns) a gauge family.
func (r *Registry) Gauge(name, help string, labels ...string) *GaugeVec {
	return &GaugeVec{f: r.family(name, help, "gauge", labels)}
}

// Set sets the gauge.
func (g *GaugeVec) Set(v float64, labelVals ...string) { g.f.get(labelVals).set(v) }

// GaugeFunc registers a gauge whose samples are read at scrape time.
func (r *Registry) GaugeFunc(name, help string, labels []string, fn func() []Sample) {
	f := r.family(name, help, "gauge", labels)
	f.mu.Lock()
	f.collect = fn
	f.mu.Unlock()
}

// CounterFunc registers a counter whose samples are read at scrape time.
func (r *Registry) CounterFunc(name, help string, labels []string, fn func() []Sample) {
	f := r.family(name, help, "counter", labels)
	f.mu.Lock()
	f.collect = fn
	f.mu.Unlock()
}

func (f *family) get(vals []string) *series {
	if len(vals) != len(f.labels) {
		vals = append(append([]string(nil), vals...), make([]string, max(0, len(f.labels)-len(vals)))...)[:len(f.labels)]
	}
	key := strings.Join(vals, "\xff")
	f.mu.RLock()
	s, ok := f.series[key]
	f.mu.RUnlock()
	if ok {
		return s
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.series[key]; ok {
		return s
	}
	if len(f.series) >= f.maxSeries {
		other := make([]string, len(f.labels))
		for i := range other {
			other[i] = "other"
		}
		okey := strings.Join(other, "\xff")
		if s, ok := f.series[okey]; ok {
			return s
		}
		s := &series{labelVals: other}
		f.series[okey] = s
		return s
	}
	s = &series{labelVals: append([]string(nil), vals...)}
	f.series[key] = s
	return s
}

func (s *series) add(v float64) {
	for {
		old := s.val.Load()
		next := math.Float64bits(math.Float64frombits(old) + v)
		if s.val.CompareAndSwap(old, next) {
			return
		}
	}
}

func (s *series) set(v float64) { s.val.Store(math.Float64bits(v)) }

// Value returns the current value of a series (for tests).
func (c *CounterVec) Value(labelVals ...string) float64 {
	return math.Float64frombits(c.f.get(labelVals).val.Load())
}

// Value returns the current value of a gauge series.
func (g *GaugeVec) Value(labelVals ...string) float64 {
	return math.Float64frombits(g.f.get(labelVals).val.Load())
}

// WritePrometheus writes every family in the Prometheus text format.
func (r *Registry) WritePrometheus(w io.Writer) error {
	r.mu.RLock()
	names := make([]string, 0, len(r.families))
	for n := range r.families {
		names = append(names, n)
	}
	r.mu.RUnlock()
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		r.mu.RLock()
		f := r.families[n]
		r.mu.RUnlock()
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", f.name, escapeHelp(f.help), f.name, f.typ)
		f.mu.RLock()
		collect := f.collect
		var samples []Sample
		if collect == nil {
			keys := make([]string, 0, len(f.series))
			for k := range f.series {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				s := f.series[k]
				samples = append(samples, Sample{Labels: s.labelVals, Value: math.Float64frombits(s.val.Load())})
			}
		}
		f.mu.RUnlock()
		if collect != nil {
			samples = collect()
			if len(samples) > f.maxSeries {
				samples = samples[:f.maxSeries]
			}
		}
		for _, s := range samples {
			b.WriteString(f.name)
			if len(f.labels) > 0 {
				b.WriteByte('{')
				for i, l := range f.labels {
					if i > 0 {
						b.WriteByte(',')
					}
					v := ""
					if i < len(s.Labels) {
						v = s.Labels[i]
					}
					fmt.Fprintf(&b, "%s=%q", l, escapeLabel(v))
				}
				b.WriteByte('}')
			}
			b.WriteByte(' ')
			b.WriteString(strconv.FormatFloat(s.Value, 'g', -1, 64))
			b.WriteByte('\n')
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Handler serves the registry at /metrics.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_ = r.WritePrometheus(w)
	})
}

func escapeHelp(s string) string {
	return strings.NewReplacer("\\", `\\`, "\n", `\n`).Replace(s)
}

// escapeLabel bounds label values; %q in the writer handles quoting.
func escapeLabel(s string) string {
	if len(s) > 128 {
		s = s[:128]
	}
	return s
}

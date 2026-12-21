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
	mu         sync.RWMutex
	families   map[string]*family
	histograms map[string]*HistogramVec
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
func NewRegistry() *Registry {
	return &Registry{families: map[string]*family{}, histograms: map[string]*HistogramVec{}}
}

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
					fmt.Fprintf(&b, "%s=\"%s\"", l, escapeLabel(v))
				}
				b.WriteByte('}')
			}
			b.WriteByte(' ')
			b.WriteString(strconv.FormatFloat(s.Value, 'g', -1, 64))
			b.WriteByte('\n')
		}
	}
	r.mu.RLock()
	hnames := make([]string, 0, len(r.histograms))
	for n := range r.histograms {
		hnames = append(hnames, n)
	}
	r.mu.RUnlock()
	sort.Strings(hnames)
	for _, n := range hnames {
		r.mu.RLock()
		h := r.histograms[n]
		r.mu.RUnlock()
		h.write(&b)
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

// escapeLabel bounds a label value and escapes it as the Prometheus text
// format requires (backslash, double quote and newline); other control
// characters are dropped and invalid UTF-8 replaced.
func escapeLabel(s string) string {
	if len(s) > 128 {
		s = s[:128]
	}
	s = strings.ToValidUTF8(s, "\ufffd")
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '"':
			b.WriteString(`\"`)
		case r == '\n':
			b.WriteString(`\n`)
		case r < 0x20 || r == 0x7f:
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// HistogramVec is a histogram family with fixed buckets.
type HistogramVec struct {
	name, help string
	labels     []string
	buckets    []float64
	mu         sync.RWMutex
	series     map[string]*histSeries
}

type histSeries struct {
	labelVals []string
	counts    []atomic.Uint64 // per bucket, plus +Inf
	count     atomic.Uint64
	sum       atomic.Uint64 // float64 bits
}

// DefBuckets are latency buckets in seconds (100 us to 10 s).
var DefBuckets = []float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// Histogram registers (or returns) a histogram family.
func (r *Registry) Histogram(name, help string, buckets []float64, labels ...string) *HistogramVec {
	r.mu.Lock()
	defer r.mu.Unlock()
	if h, ok := r.histograms[name]; ok {
		return h
	}
	h := &HistogramVec{name: name, help: help, labels: labels, buckets: append([]float64(nil), buckets...), series: map[string]*histSeries{}}
	sort.Float64s(h.buckets)
	r.histograms[name] = h
	return h
}

func (h *HistogramVec) get(vals []string) *histSeries {
	if len(vals) != len(h.labels) {
		vals = append(append([]string(nil), vals...), make([]string, max(0, len(h.labels)-len(vals)))...)[:len(h.labels)]
	}
	key := strings.Join(vals, "\xff")
	h.mu.RLock()
	s, ok := h.series[key]
	h.mu.RUnlock()
	if ok {
		return s
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if s, ok := h.series[key]; ok {
		return s
	}
	if len(h.series) >= maxSeriesPerFamily {
		other := make([]string, len(h.labels))
		for i := range other {
			other[i] = "other"
		}
		vals, key = other, strings.Join(other, "\xff")
		if s, ok := h.series[key]; ok {
			return s
		}
	}
	s = &histSeries{labelVals: append([]string(nil), vals...), counts: make([]atomic.Uint64, len(h.buckets)+1)}
	h.series[key] = s
	return s
}

// Observe records v.
func (h *HistogramVec) Observe(v float64, labelVals ...string) {
	s := h.get(labelVals)
	i := sort.SearchFloat64s(h.buckets, v) // first bucket with upper bound >= v
	s.counts[i].Add(1)
	s.count.Add(1)
	for {
		old := s.sum.Load()
		if s.sum.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+v)) {
			return
		}
	}
}

// Count returns the number of observations in a series (for tests).
func (h *HistogramVec) Count(labelVals ...string) uint64 { return h.get(labelVals).count.Load() }

func (h *HistogramVec) write(b *strings.Builder) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s histogram\n", h.name, escapeHelp(h.help), h.name)
	h.mu.RLock()
	keys := make([]string, 0, len(h.series))
	for k := range h.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	series := make([]*histSeries, 0, len(keys))
	for _, k := range keys {
		series = append(series, h.series[k])
	}
	h.mu.RUnlock()
	for _, s := range series {
		labels := func(extra string) string {
			var parts []string
			for i, l := range h.labels {
				parts = append(parts, fmt.Sprintf("%s=\"%s\"", l, escapeLabel(s.labelVals[i])))
			}
			if extra != "" {
				parts = append(parts, extra)
			}
			if len(parts) == 0 {
				return ""
			}
			return "{" + strings.Join(parts, ",") + "}"
		}
		var cum uint64
		for i, ub := range h.buckets {
			cum += s.counts[i].Load()
			fmt.Fprintf(b, "%s_bucket%s %d\n", h.name, labels(fmt.Sprintf("le=\"%s\"", strconv.FormatFloat(ub, 'g', -1, 64))), cum)
		}
		cum += s.counts[len(h.buckets)].Load()
		fmt.Fprintf(b, "%s_bucket%s %d\n", h.name, labels(`le="+Inf"`), cum)
		fmt.Fprintf(b, "%s_sum%s %s\n", h.name, labels(""), strconv.FormatFloat(math.Float64frombits(s.sum.Load()), 'g', -1, 64))
		fmt.Fprintf(b, "%s_count%s %d\n", h.name, labels(""), cum)
	}
}

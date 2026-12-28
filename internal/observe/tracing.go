package observe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/credentials"
)

// TracingOptions configure request tracing.
type TracingOptions struct {
	Exporter    string // otlp (gRPC) | otlphttp
	Endpoint    string // host:port
	Insecure    bool   // plain text (loopback only; validated in config)
	CAFile      string // extra trusted CA for the collector (private PKI)
	SampleRatio float64
	Version     string
	// SpanExporter overrides the OTLP exporter (tests use an in-memory one).
	SpanExporter sdktrace.SpanExporter
}

// AttrHeadSampled marks a request span that was head-sampled (ratio, or
// a sampled parent from a trusted proxy).
const AttrHeadSampled = "bindii.head_sampled"

// AttrDecision marks a request span whose request produced a decision
// (an enforcing intended action): such traces are always exported.
const AttrDecision = "bindii.decision"

// Tracing owns the tracer provider. Every request is traced (cheaply)
// but only exported when its trace was head-sampled at SampleRatio or the
// request produced a decision.
type Tracing struct {
	Provider *sdktrace.TracerProvider
	Tracer   trace.Tracer
	Prop     propagation.TextMapPropagator
	sampler  *ratioDecider
	tail     *tailFilter
}

// SpansShed returns child spans dropped because the tail buffer was full.
func (t *Tracing) SpansShed() uint64 {
	if t == nil || t.tail == nil {
		return 0
	}
	return t.tail.shed.Load()
}

// NewTracing builds the provider and exporter.
func NewTracing(ctx context.Context, o TracingOptions) (*Tracing, error) {
	exp := o.SpanExporter
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if o.CAFile != "" {
		pem, err := os.ReadFile(o.CAFile) // #nosec G304 -- operator configured
		if err != nil {
			return nil, fmt.Errorf("tracing ca_file: %w", err)
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("tracing ca_file %s holds no certificates", o.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	if exp == nil {
		var err error
		switch o.Exporter {
		case "otlphttp":
			opts := []otlptracehttp.Option{otlptracehttp.WithEndpoint(o.Endpoint), otlptracehttp.WithTimeout(10 * time.Second)}
			if o.Insecure {
				opts = append(opts, otlptracehttp.WithInsecure())
			} else {
				opts = append(opts, otlptracehttp.WithTLSClientConfig(tlsCfg))
			}
			exp, err = otlptracehttp.New(ctx, opts...)
		case "otlp", "":
			opts := []otlptracegrpc.Option{otlptracegrpc.WithEndpoint(o.Endpoint), otlptracegrpc.WithTimeout(10 * time.Second)}
			if o.Insecure {
				opts = append(opts, otlptracegrpc.WithInsecure())
			} else {
				opts = append(opts, otlptracegrpc.WithTLSCredentials(credentials.NewTLS(tlsCfg)))
			}
			exp, err = otlptracegrpc.New(ctx, opts...)
		default:
			return nil, fmt.Errorf("unknown trace exporter %q", o.Exporter)
		}
		if err != nil {
			return nil, err
		}
	}
	// Without a schema version, which would have to be that of the SDK: after an
	// update of one of the two, the service would lose its name.
	res, err := resource.Merge(resource.Default(), resource.NewSchemaless(semconv.ServiceName("bindii"), semconv.ServiceVersion(o.Version)))
	if err != nil {
		res = resource.Default()
	}
	d := &ratioDecider{}
	d.set(o.SampleRatio)
	tail := newTailFilter(sdktrace.NewBatchSpanProcessor(exp), d)
	tp := sdktrace.NewTracerProvider(sdktrace.WithResource(res), sdktrace.WithSampler(recordAll{}), sdktrace.WithSpanProcessor(tail))
	return &Tracing{Provider: tp, Tracer: tp.Tracer("github.com/jusso-dev/bindii"),
		Prop: propagation.TraceContext{}, sampler: d, tail: tail}, nil
}

// SetSampleRatio changes the head sampling ratio (hot reload).
func (t *Tracing) SetSampleRatio(r float64) { t.sampler.set(r) }

// Shutdown flushes and stops the exporter.
func (t *Tracing) Shutdown(ctx context.Context) error {
	if t == nil {
		return nil
	}
	return t.Provider.Shutdown(ctx)
}

// recordAll records and marks every span sampled (so a decision found
// late in the request can still keep its trace, and the exporter accepts
// the spans); the tail filter decides what is actually exported.
type recordAll struct{}

func (recordAll) ShouldSample(p sdktrace.SamplingParameters) sdktrace.SamplingResult {
	return sdktrace.SamplingResult{Decision: sdktrace.RecordAndSample, Tracestate: trace.SpanContextFromContext(p.ParentContext).TraceState()}
}

func (recordAll) Description() string { return "bindii-record-all" }

// ratioDecider head-samples trace ids at a ratio.
type ratioDecider struct {
	mu sync.RWMutex
	s  sdktrace.Sampler
}

func (d *ratioDecider) set(r float64) {
	d.mu.Lock()
	d.s = sdktrace.TraceIDRatioBased(r)
	d.mu.Unlock()
}

func (d *ratioDecider) sampled(id trace.TraceID) bool {
	d.mu.RLock()
	s := d.s
	d.mu.RUnlock()
	return s.ShouldSample(sdktrace.SamplingParameters{TraceID: id}).Decision == sdktrace.RecordAndSample
}

// sampledSpan decides on Bindii's own (random) span id rather than the
// trace id, which a client may choose freely when it sends traceparent.
func (d *ratioDecider) sampledSpan(sid trace.SpanID) bool {
	var id trace.TraceID
	copy(id[8:], sid[:])
	return d.sampled(id)
}

// tailFilter buffers the spans of a request until its local root ends,
// then exports them all if the trace was head-sampled or the root carries
// AttrDecision, and drops them otherwise. Buffers are bounded.
type tailFilter struct {
	next   sdktrace.SpanProcessor
	decide *ratioDecider
	mu     sync.Mutex
	// pending is keyed by the local root's span: requests of one page load
	// share a trace, and each decides about its own spans.
	pending map[trace.SpanID]*pendingTrace
	swept   time.Time
	shed    atomic.Uint64 // child spans dropped because the buffer was full
}

type pendingTrace struct {
	spans []sdktrace.ReadOnlySpan
	added time.Time
}

// pendingTTL drops buffered spans whose root never ended. It exceeds the
// longest a request can legitimately run (a tarpit holds a connection for
// at most an hour), so a slow decision keeps its stage spans; the trace
// count bound protects memory in the meantime.
const pendingTTL = 70 * time.Minute

const (
	maxPendingTraces = 10000
	maxSpansPerTrace = 64
)

func newTailFilter(next sdktrace.SpanProcessor, d *ratioDecider) *tailFilter {
	return &tailFilter{next: next, decide: d, pending: map[trace.SpanID]*pendingTrace{}}
}

func (f *tailFilter) OnStart(ctx context.Context, s sdktrace.ReadWriteSpan) { f.next.OnStart(ctx, s) }

func (f *tailFilter) OnEnd(s sdktrace.ReadOnlySpan) {
	id := s.SpanContext().SpanID()
	root := !s.Parent().IsValid() || s.Parent().IsRemote()
	if !root {
		id = s.Parent().SpanID() // every other span is a stage, directly below the root
	}
	now := time.Now()
	f.mu.Lock()
	if now.Sub(f.swept) > 10*time.Second {
		f.swept = now
		for k, p := range f.pending {
			if now.Sub(p.added) > pendingTTL {
				delete(f.pending, k)
			}
		}
	}
	if !root {
		p := f.pending[id]
		if p == nil && len(f.pending) < maxPendingTraces {
			p = &pendingTrace{added: now}
			f.pending[id] = p
		}
		if p != nil && len(p.spans) < maxSpansPerTrace {
			p.spans = append(p.spans, s)
		} else {
			f.shed.Add(1)
		}
		f.mu.Unlock()
		return
	}
	var children []sdktrace.ReadOnlySpan
	if p := f.pending[id]; p != nil {
		children = p.spans
	}
	delete(f.pending, id)
	f.mu.Unlock()
	keep := false
	for _, a := range s.Attributes() {
		if a.Key == AttrHeadSampled && a.Value.AsBool() {
			keep = true
		}
	}
	if !keep {
		for _, a := range s.Attributes() {
			if a.Key == AttrDecision && a.Value.AsBool() {
				keep = true
				break
			}
		}
	}
	if !keep {
		return
	}
	for _, c := range children {
		f.next.OnEnd(c)
	}
	f.next.OnEnd(s)
}

func (f *tailFilter) Shutdown(ctx context.Context) error   { return f.next.Shutdown(ctx) }
func (f *tailFilter) ForceFlush(ctx context.Context) error { return f.next.ForceFlush(ctx) }

// StartRequest starts the request span, continuing an incoming W3C trace
// context. The incoming sampled flag is honoured only from a trusted
// proxy (trustedParent); any client can set it, and honouring it would
// let one client force every request to be exported. An incoming
// traceparent is passed on to the upstream with Bindii's span id, and
// with propagate set a new one is sent when none arrived. The sampled flag
// sent upstream is the head decision, never "sampled" for everything.
func (t *Tracing) StartRequest(ctx context.Context, r *http.Request, route string, propagate, trustedParent bool) (context.Context, trace.Span) {
	incoming := r.Header.Get("traceparent") != ""
	pctx := t.Prop.Extract(ctx, propagation.HeaderCarrier(r.Header))
	psc := trace.SpanContextFromContext(pctx)
	name, method := spanMethod(r.Method)
	ctx, span := t.Tracer.Start(pctx, "bindii "+name+" "+route, trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(append(method, attribute.String("http.route", route))...))
	sc := span.SpanContext()
	var head bool
	switch {
	case psc.IsValid() && psc.IsRemote() && trustedParent:
		head = psc.IsSampled() // a trusted proxy made the decision
	case psc.IsValid() && psc.IsRemote():
		head = t.sampler.sampledSpan(sc.SpanID()) // ignore the caller's chosen trace id
	default:
		head = t.sampler.sampled(sc.TraceID())
	}
	if head {
		span.SetAttributes(attribute.Bool(AttrHeadSampled, true))
	}
	if incoming || propagate {
		flags := sc.TraceFlags().WithSampled(head)
		out := trace.ContextWithSpanContext(ctx, sc.WithTraceFlags(flags))
		r.Header.Del("traceparent")
		r.Header.Del("tracestate")
		t.Prop.Inject(out, propagation.HeaderCarrier(r.Header))
	}
	return ctx, span
}

// spanMethod returns what stands for a method in the name of a span, and its
// attributes. Tracing systems keep statistics for every name, and a client can
// make up methods without end, so only those of the convention are used there.
func spanMethod(m string) (name string, attrs []attribute.KeyValue) {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodConnect,
		http.MethodOptions, http.MethodTrace, http.MethodPatch, "QUERY":
		return m, []attribute.KeyValue{semconv.HTTPRequestMethodKey.String(m)}
	}
	return "HTTP", []attribute.KeyValue{semconv.HTTPRequestMethodOther, semconv.HTTPRequestMethodOriginal(Sanitise(m, 64))}
}

// StartStage starts a child span for a pipeline stage.
func (t *Tracing) StartStage(ctx context.Context, name string) (context.Context, func(error)) {
	ctx, span := t.Tracer.Start(ctx, "stage "+name, trace.WithAttributes(attribute.String("bindii.stage", name)))
	return ctx, func(err error) {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}
}

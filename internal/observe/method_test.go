package observe

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// Tracing systems keep statistics for every name of a span. A client can make
// up methods without end, so they must not become names.
func TestMadeUpMethodsAreNoSpanNames(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tr, err := NewTracing(t.Context(), TracingOptions{SampleRatio: 1, SpanExporter: exp, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	long := "X" + strings.Repeat("y", 500)
	for _, m := range []string{http.MethodGet, "QUERY", "PROPFIND", long} {
		_, span := tr.StartRequest(t.Context(), httptest.NewRequest(m, "/x", nil), "*/", false, false)
		span.End()
	}
	if err := tr.Provider.ForceFlush(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []struct{ name, method, original string }{
		{"bindii GET */", "GET", ""},
		{"bindii QUERY */", "QUERY", ""},
		{"bindii HTTP */", "_OTHER", "PROPFIND"},
		{"bindii HTTP */", "_OTHER", long[:64]},
	}
	spans := exp.GetSpans()
	if len(spans) != len(want) {
		t.Fatalf("%d spans, want %d", len(spans), len(want))
	}
	for i, s := range spans {
		attrs := map[string]string{}
		for _, a := range s.Attributes {
			attrs[string(a.Key)] = a.Value.AsString()
		}
		if w := want[i]; s.Name != w.name || attrs["http.request.method"] != w.method || attrs["http.request.method_original"] != w.original {
			t.Errorf("span %q, method %q, original %q; want %+v", s.Name, attrs["http.request.method"], attrs["http.request.method_original"], w)
		}
	}
}

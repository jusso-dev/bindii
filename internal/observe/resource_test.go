package observe

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// Traces are found by the name of the service.
func TestTracesNameTheService(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tr, err := NewTracing(t.Context(), TracingOptions{SpanExporter: exp, SampleRatio: 1, Version: "1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	_, span := tr.StartRequest(t.Context(), httptest.NewRequest(http.MethodGet, "/", nil), "/", false, false)
	span.End()
	if err := tr.Provider.ForceFlush(t.Context()); err != nil {
		t.Fatal(err)
	}
	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("%d spans", len(spans))
	}
	got := map[string]string{}
	for _, a := range spans[0].Resource.Attributes() {
		got[string(a.Key)] = a.Value.AsString()
	}
	if got["service.name"] != "bindii" || got["service.version"] != "1.2.3" || spans[0].Resource.SchemaURL() == "" {
		t.Errorf("resource %v, schema %q", got, spans[0].Resource.SchemaURL())
	}
	_ = tr.Shutdown(t.Context())
}

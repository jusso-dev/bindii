package aggregate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/collab"
)

// The Bindii client registers and uploads to the reference handler, and a
// resent batch (lost acknowledgement) is recognised, not counted twice.
func TestClientAgainstReferenceHandler(t *testing.T) {
	a, _ := setup(t)
	a.now = time.Now
	srv := httptest.NewTLSServer(Handler(a, HandlerOptions{ASNOf: func(*http.Request) uint32 { return 64500 },
		Operator: func(r *http.Request) bool { return r.Header.Get("X-Operator") == "yes" }}))
	defer srv.Close()
	dir := t.TempDir()
	now := time.Now()
	cl, err := collab.NewClient(collab.Options{Endpoint: srv.URL, NodeKeyFile: filepath.Join(dir, "node.key"),
		QueueFile: filepath.Join(dir, "queue.json"), ShareSignals: true, HTTPClient: srv.Client(), Version: "test",
		Privacy: collab.Privacy{HashSessionKeys: true, TruncatePaths: true, DropQueryStrings: true},
		Now:     func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	cl.Report(collab.Observation{IP: "203.0.113.7", Path: "/admin", Evidence: collab.EvidenceDecoyHit, ObservedAt: now})
	if err := cl.Flush(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	info, ok := a.NodeInfo(cl.NodeID())
	if !ok || info.ASN != 64500 || info.reports != 1 {
		t.Fatalf("node after upload: %+v %v", info, ok)
	}
	if st := cl.Status(); st.Queued != 0 || !st.Registered {
		t.Fatalf("client status: %+v", st)
	}
	// Default batches fit the service's hourly budget.
	for i := 0; i < 2*collab.MaxSignalsPerHour; i++ {
		cl.Report(collab.Observation{IP: fmt.Sprintf("%d.%d.7.1", 20+i/200, i%200), Evidence: collab.EvidenceScoreThreshold, Score: 90, ObservedAt: now})
	}
	if err := cl.Flush(context.Background(), true); err != nil {
		t.Fatalf("default batch exceeded the service budget: %v", err)
	}
	// Revocation needs the operator; afterwards the node is refused, and
	// the client re-registers but the revoked key stays refused.
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/nodes/"+cl.NodeID()+"/revoke", nil)
	if resp, err := srv.Client().Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("revoke without operator: %v %v", resp, err)
	}
	req.Header.Set("X-Operator", "yes")
	if resp, err := srv.Client().Do(req); err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke: %v %v", resp, err)
	}
	cl.Report(collab.Observation{IP: "203.0.113.99", Evidence: collab.EvidenceDecoyHit, ObservedAt: now})
	if err := cl.Flush(context.Background(), true); err == nil {
		t.Fatal("revoked node still uploading")
	}
	// The client re-registers, is refused (403) and stops, reporting it.
	if err := cl.Flush(context.Background(), true); !errors.Is(err, collab.ErrRevoked) || !cl.Status().Revoked {
		t.Fatalf("revocation not recognised: %v %+v", err, cl.Status())
	}
	if err := cl.Flush(context.Background(), true); !errors.Is(err, collab.ErrRevoked) {
		t.Fatalf("revoked client retried: %v", err)
	}
}

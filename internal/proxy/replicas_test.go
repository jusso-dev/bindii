package proxy

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/jusso-dev/bindii/internal/config"
)

// Behind a load balancer a visitor gets the challenge from one Bindii, and may
// send the solution, and later the pass, to another. That works if they have
// the same secret, as docs/operator-guide.md says, and not otherwise.
func TestReplicasShareChallenges(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	secret := filepath.Join(t.TempDir(), "shared.key")
	if err := os.WriteFile(secret, []byte("a secret that all replicas have"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, shared := range []bool{true, false} {
		replica := func() *Server {
			cfg := scoringConfig(t, up.URL, config.ModeEnforce)
			cfg.Challenge.Difficulty = 8
			if shared {
				cfg.Identity.Correlation.SecretFile = secret
			}
			srv, _ := startServer(t, cfg)
			return srv
		}
		a, b := replica(), replica()
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "203.0.113.70:1234"
		r.Header.Set("User-Agent", firefox)
		atA, atB := a.ident.Resolver.Resolve(r), b.ident.Resolver.Resolve(r)
		nonce, counter := a.chal.nonce(atA, 8), 0
		for !a.chal.verify(atA, nonce, strconv.Itoa(counter)) {
			counter++
		}
		if got := b.chal.verify(atB, nonce, strconv.Itoa(counter)); got != shared {
			t.Errorf("shared secret %t: the other replica accepts the solution: %t", shared, got)
		}
		r.AddCookie(a.chal.passCookie(atA, false))
		if got := b.chal.Passed(r, atB); got != shared {
			t.Errorf("shared secret %t: the other replica accepts the pass: %t", shared, got)
		}
		if got := atA.CorrelationKey == atB.CorrelationKey; got != shared {
			t.Errorf("shared secret %t: the same fingerprint at both: %t", shared, got)
		}
	}
}

package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestBrokenEndpoints(t *testing.T) {
	now := time.Now()
	var b brokenEndpoints
	ask := func(method, target string, status int) bool {
		now = now.Add(time.Second)
		return b.note(httptest.NewRequest(method, target, nil), status, now)
	}
	if ask("GET", "/", 200); b.m != nil {
		t.Error("an endpoint that works is remembered")
	}
	for i := range 8 {
		if got, want := ask("POST", "/graphql", 500), i >= brokenAfter; got != want {
			t.Errorf("error %d in a row: broken %t, want %t", i+1, got, want)
		}
		ask("GET", "/graphql", 200) // another endpoint
	}
	for _, c := range []struct {
		status int
		want   bool
	}{{503, true}, {429, false}, {500, true}, {0, false}, {500, true}, {400, false}, {500, false}} {
		if got := ask("POST", "/graphql", c.status); got != c.want {
			t.Errorf("then %d: broken %t, want %t", c.status, got, c.want)
		}
	}
	for i := range 6 {
		ask("GET", fmt.Sprintf("/items/%d", i), 500) // one endpoint, whatever the item
	}
	if !ask("GET", "/items/77", 500) {
		t.Error("ids make endpoints")
	}
	now = now.Add(2 * brokenFor)
	if ask("GET", "/items/78", 500) {
		t.Error("broken without an error for two minutes")
	}
	for i := range 3 * maxBroken {
		ask("GET", "/"+string(rune('a'+i%26))+fmt.Sprintf("/x%c%c", 'a'+i/26%26, 'a'+i/676), http.StatusInternalServerError)
	}
	if len(b.m) > maxBroken || int(b.n.Load()) != len(b.m) {
		t.Errorf("%d endpoints remembered, counted %d", len(b.m), b.n.Load())
	}
}

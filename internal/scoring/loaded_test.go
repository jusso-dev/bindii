package scoring

import (
	"fmt"
	"testing"
	"time"
)

// Whoever asks an application that does not look at extensions for data under
// the name of a picture gets data, and an application that answers everything
// with its start page has no such script. Neither is something that a page loads.
func TestDisguisedAsAssets(t *testing.T) {
	for _, c := range []struct {
		path, answer string
		status       int
		asset        bool
	}{
		{"/js/app.js", "text/javascript", 200, true},
		{"/js/app.js", "application/javascript; charset=utf-8", 200, true},
		{"/js/app.js", "", 200, true},
		{"/js/app.js", "", 304, true},
		{"/js/app.js.map", "application/json", 200, true},
		{"/logo.svg", "image/svg+xml", 200, true},
		{"/js/gone.js", "text/html", 404, true},
		{"/js/gone.js", "text/html; charset=utf-8", 200, false},
		{"/users/1001.css", "application/json", 200, false},
		{"/users/1001.png", "application/problem+json", 200, false},
		{"/users/1001.png", "Application/XML", 206, false},
		{"/users/1001", "image/png", 200, false},
	} {
		ev := Event{Method: "GET", Status: c.status}
		ev.SetText(c.path, "", nil)
		ev.SetAnswer(c.answer, "")
		if ev.IsAsset != c.asset {
			t.Errorf("%s answered with %d %q: asset %t", c.path, c.status, c.answer, ev.IsAsset)
		}
	}

	s := newSim(t)
	c := client("203.0.113.31", "agent")
	var peak float64
	for i := range 200 {
		ev := req(c, "GET", fmt.Sprintf("/users/%c%c.css", 'a'+i%26, 'a'+i/26), "", "", 200)
		ev.SetAnswer("application/json", "")
		peak = max(peak, s.step(ev, 100*time.Millisecond).Score)
	}
	if peak < 20 {
		t.Errorf("200 users under the names of style sheets score %.1f", peak)
	}
}

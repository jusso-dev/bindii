package scenario

import "testing"

// What Bindii answers itself says nothing about how a client fares with the
// application, and is not what it sent there last.
func TestAnswersOfBindiiAreNoHistory(t *testing.T) {
	s := newSigStore(10)
	send := func(body string, status int, byBindii bool) history {
		x := ev("203.0.113.9", 0, "/", 0)
		x.Method, x.ByBindii = "POST", byBindii
		x.SetText("/api/search", "", []byte(body))
		x.SetStatus(status)
		e := FromEvent(x, 0)
		return s.history(x, &e)["evt.Client.IP"]
	}
	send(`{"q":"kettle"}`, 200, false)
	for _, q := range []string{"teapot", "saucer", "filter"} {
		send(`{"q":"`+q+`"}`, 400, false)
	}
	for _, q := range []string{"spoon", "sugar", "beans", "tray", "bowl", "cups", "jugs", "lids", "pour", "stir"} {
		if h := send(`{"q":"`+q+`"}`, 403, true); !h.rejected || !h.changed {
			t.Fatalf("held with %s: %+v", q, h)
		}
	}
	if h := send(`{"q":"filter"}`, 400, false); !h.rejected || h.changed || !h.served {
		t.Errorf("the application is asked the same as last time: %+v", h)
	}
}

package scoring

import "testing"

func TestRejected(t *testing.T) {
	for _, c := range []struct {
		status int
		path   string
		want   bool
	}{
		{0, "/api/items", false}, // nobody answered
		{200, "/api/items", false}, {304, "/api/items", false},
		{400, "/api/items", true}, {403, "/api/items", true}, {404, "/api/items", true}, {422, "/api/items", true},
		{500, "/api/items", true}, {501, "/api/items", true},
		{401, "/api/items", false}, {401, "/graphql", false},
		{401, "/login", true}, {401, "/api/v1/Sign-In", true}, {401, "/oauth/token", true}, {401, "/users/password/reset", true},
		{408, "/api/items", false}, {429, "/login", false},
		{502, "/api/items", false}, {503, "/login", false}, {504, "/api/items", false}, {522, "/api/items", false},
	} {
		ev := Event{Status: c.status, Path: c.path}
		if got := ev.Rejected(); got != c.want {
			t.Errorf("%d for %s: rejected %t, want %t", c.status, c.path, got, c.want)
		}
		ev.ByBindii = true
		if ev.Rejected() {
			t.Errorf("Bindii's own %d for %s counts as rejected by the application", c.status, c.path)
		}
	}
}

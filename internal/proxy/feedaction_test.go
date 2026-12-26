package proxy

import (
	"testing"

	"github.com/jusso-dev/bindii/internal/config"
)

// Two settings limit what the scenarios of a feed may do, and both are
// documented. scenarios.max_feed_action did nothing: the other one is never
// empty by default, and replaced it.
func TestBothLimitsOfFeedActionsCount(t *testing.T) {
	for _, c := range []struct{ scenarios, feeds, want string }{
		{"tarpit", "tarpit", "tarpit"}, // the defaults
		{"log", "tarpit", "log"},
		{"challenge", "tarpit", "challenge"},
		{"block", "tarpit", "block"},
		{"tarpit", "block", "block"},
		{"tarpit", "log", "log"},
		{"tarpit", "", "tarpit"},
		{"challenge", "", "challenge"},
		{"challenge", "block", "challenge"}, // both set: the stricter
		{"block", "log", "log"},
	} {
		cfg := config.Defaults()
		cfg.Scenarios.MaxFeedAction, cfg.Feeds.AllowScenarioActionsAbove = c.scenarios, c.feeds
		if got := LoaderOptionsFromConfig(&cfg, quietLog()).MaxFeedAction; got != c.want {
			t.Errorf("max_feed_action %q, allow_scenario_actions_above %q: %q, want %q", c.scenarios, c.feeds, got, c.want)
		}
	}
}

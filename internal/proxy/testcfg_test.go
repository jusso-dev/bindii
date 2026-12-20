package proxy

import "github.com/jusso-dev/bindii/internal/config"

// testDefaults returns default configuration for tests: the upstream
// conflict probe for decoys is off, so test upstreams see only the
// requests a test sends.
func testDefaults() config.Config {
	c := config.Defaults()
	c.Deception.ExcludeIfUpstreamServes = false
	return c
}

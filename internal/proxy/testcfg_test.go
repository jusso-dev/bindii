package proxy

import (
	"os"
	"testing"

	"github.com/jusso-dev/bindii/internal/config"
)

var testDataRoot string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "bindii-proxy-test-")
	if err != nil {
		panic(err)
	}
	testDataRoot = dir
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// testDefaults returns default configuration for tests: the upstream
// conflict probe for decoys is off, so test upstreams see only the
// requests a test sends, and state lives in a fresh temporary directory.
func testDefaults() config.Config {
	c := config.Defaults()
	c.Deception.ExcludeIfUpstreamServes = false
	dir, err := os.MkdirTemp(testDataRoot, "data-")
	if err != nil {
		panic(err)
	}
	c.State.DataDir = dir
	return c
}

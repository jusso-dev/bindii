package proxy

import (
	"time"

	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
)

func scenarioMatchForSession(sess string) scenario.Match {
	return scenario.Match{Scenario: "t/session", Key: scoring.Key{Kind: scoring.KeySession, Val: sess},
		Action: "block", Duration: time.Hour, Time: time.Now()}
}

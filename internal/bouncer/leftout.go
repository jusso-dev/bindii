package bouncer

import (
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/bindii/pkg/client"
)

// ActionsUsage describes the flag --actions of the bouncers that block addresses for
// everything.
const ActionsUsage = "decision actions to block for (comma-separated: block, tarpit, challenge); the scenarios that come with Bindii only ask for tarpit and challenge"

// enforces reports whether a bouncer that enforces these actions, or only block if
// there are none, acts on the decision.
func enforces(actions []string, d client.Decision) bool {
	if len(actions) == 0 {
		return !d.Shadow && d.Action == "block"
	}
	return !d.Shadow && slices.Contains(actions, d.Action)
}

// leftOut passes decisions on to a bouncer and warns, once an hour, if all of them are
// about something that it does not enforce: it looks as if it protected something.
type leftOut struct {
	client.Handler
	actions []string
	log     *slog.Logger
	warned  time.Time
}

func reportsLeftOut(h client.Handler, actions []string, log *slog.Logger) client.Handler {
	return &leftOut{Handler: h, actions: actions, log: log}
}

// Snapshot implements client.Handler. The client calls it from one goroutine.
func (l *leftOut) Snapshot(ds []client.Decision) {
	l.Handler.Snapshot(ds)
	left := 0
	for _, d := range ds {
		switch {
		case enforces(l.actions, d):
			return
		case enforces([]string{"block", "tarpit", "challenge"}, d):
			left++
		}
	}
	if left == 0 || time.Since(l.warned) < time.Hour {
		return
	}
	l.warned = time.Now()
	l.log.Warn("nobody is denied here, because all decisions on addresses have another action than this bouncer enforces; add it with --actions if they should be",
		"decisions", left, "enforced", strings.Join(l.actions, ","))
}

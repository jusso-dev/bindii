// Package stopwrite interrupts response writes that are waiting for a slow
// client.
package stopwrite

import (
	"context"
	"net/http"
	"time"
)

// When makes writes on rc fail from the moment ctx ends, including one that
// is blocked then. The handler must call release before it returns: release
// waits if the interruption is under way. A response writer must not be
// touched after its handler has returned, and over HTTP/2 doing so crashes
// the process.
func When(ctx context.Context, rc *http.ResponseController) (release func()) {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = rc.SetWriteDeadline(time.Now())
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

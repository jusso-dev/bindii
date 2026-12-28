package proxy

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// Where an application has more new connections waiting than it takes, some systems
// refuse the next one with a reset. Nothing has been sent by then, so a visitor
// should not get a 502 for it, whatever they asked for.
func TestDialsAgainAfterAReset(t *testing.T) {
	fails := func(e syscall.Errno) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", e)}
	}
	for name, c := range map[string]struct {
		err    error
		times  int // it happens
		cancel bool
		dials  int // expected
		works  bool
	}{
		"no trouble":               {nil, 0, false, 1, true},
		"a full queue, once":       {fails(syscall.ECONNRESET), 1, false, 2, true},
		"a full queue, for longer": {fails(syscall.ECONNRESET), 3, false, 4, true},
		"a full queue for good":    {fails(syscall.ECONNRESET), 99, false, 4, false},
		"nobody there":             {fails(syscall.ECONNREFUSED), 99, false, 1, false},
		"the client has gone":      {fails(syscall.ECONNRESET), 99, true, 1, false},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		if c.cancel {
			cancel()
		}
		dials := 0
		conn, err := dialAgain(func(context.Context, string, string) (net.Conn, error) {
			if dials++; dials <= c.times {
				return nil, c.err
			}
			a, b := net.Pipe()
			_ = b.Close()
			return a, nil
		})(ctx, "tcp", "127.0.0.1:1")
		if conn != nil {
			_ = conn.Close()
		}
		cancel()
		if dials != c.dials || (err == nil) != c.works || err != nil && !errors.Is(err, c.err) {
			t.Errorf("%s: %d dials, %v; want %d, success %t", name, dials, err, c.dials, c.works)
		}
	}
	if total := dialWaits[0] + dialWaits[1] + dialWaits[2]; total > time.Second {
		t.Errorf("a visitor waits %s", total)
	}
}

// With several addresses, the first may reset the connection and another not answer:
// the attempt takes as long as it may then, and once is enough.
func TestDoesNotDialAgainAfterALongTime(t *testing.T) {
	dials := 0
	_, err := dialAgain(func(context.Context, string, string) (net.Conn, error) {
		dials++
		time.Sleep(dialAgainFor + 50*time.Millisecond)
		return nil, syscall.ECONNRESET
	})(t.Context(), "tcp", "app:80")
	if dials != 1 || err == nil {
		t.Errorf("%d dials, %v; want one that fails", dials, err)
	}
}

package observe

import (
	"bufio"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// collector accepts octet-counted messages and closes each connection when it
// has been idle for the given time, as collectors and load balancers do.
func collector(t *testing.T, idle time.Duration) (addr string, got <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ch := make(chan string, 100)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				for {
					_ = c.SetReadDeadline(time.Now().Add(idle))
					n, err := r.ReadString(' ')
					if err != nil {
						return
					}
					size, _ := strconv.Atoi(strings.TrimSpace(n))
					b := make([]byte, size)
					if _, err := io.ReadFull(r, b); err != nil {
						return
					}
					ch <- string(b)
				}
			}()
		}
	}()
	return ln.Addr().String(), ch
}

// A quiet site has a decision now and then. Each record has to arrive, though
// the collector has closed the connection since the last one.
func TestSyslogAfterAnIdleConnection(t *testing.T) {
	addr, got := collector(t, 50*time.Millisecond)
	sink, err := newSyslogSink(SyslogOptions{Network: "tcp", Address: addr, Host: "edge"})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.close()
	for i := range 6 {
		sink.send([]byte(strconv.Itoa(i)))
		select {
		case m := <-got:
			if !strings.HasSuffix(m, " - "+strconv.Itoa(i)) {
				t.Errorf("record %d: got %q", i, m)
			}
		case <-time.After(time.Second):
			t.Errorf("record %d is lost, dropped: %d", i, sink.dropped.Load())
		}
		time.Sleep(120 * time.Millisecond)
	}
}

// RFC 5424, section 6.2.3: at most six digits of a second.
func TestSyslogTimestamp(t *testing.T) {
	want := regexp.MustCompile(`^<134>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{1,6}Z edge bindii \d+ decision - x$`)
	for _, ns := range []int{0, 5, 123456789, 999999999, 120000000} {
		s := &syslogSink{o: SyslogOptions{Host: "edge"}}
		if got := s.message(time.Date(2026, 12, 26, 4, 5, 6, ns, time.UTC), []byte("x")); !want.MatchString(got) {
			t.Errorf("%d ns: %q", ns, got)
		}
	}
}

// If the file cannot be opened again after a rotation, records go on into the
// one that is open.
func TestDecisionLogFailedReopen(t *testing.T) {
	if os.Getuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("modes keep nobody from writing")
	}
	dir := filepath.Join(t.TempDir(), "log")
	file := filepath.Join(dir, "decisions.log")
	l, err := NewDecisionLog(DecisionLogOptions{Format: "json", File: file})
	if err != nil {
		t.Fatal(err)
	}
	failed := make(chan string, 1)
	l.OnError = func(msg string, _ error) { failed <- msg }
	rotated := filepath.Join(dir, "decisions.log.1")
	if err := os.Rename(file, rotated); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dir, 0o500)                    // #nosec G302 -- a directory
	defer func() { _ = os.Chmod(dir, 0o700) }() // #nosec G302 -- a directory
	l.Reopen()
	<-failed
	l.Log(DecisionEvent{Time: time.Now(), Kind: "decision", Action: "block"})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(rotated); !strings.Contains(string(b), `"block"`) {
		t.Errorf("the record is lost: %q", b)
	}
}

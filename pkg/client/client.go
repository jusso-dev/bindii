// Package client is the Bindii Decision API client for bouncers. It
// fetches a snapshot of active decisions, follows the server-sent event
// stream (reconnecting with Last-Event-ID), resynchronises periodically to
// repair drift, and caches decisions on disk so enforcement survives
// restarts of Bindii or of the bouncer.
//
// The client fails open by default: when Bindii is unreachable it keeps
// the last known decisions until they expire. Bouncers that prefer to fail
// closed can check Healthy.
package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Decision mirrors the Decision API's decision object.
type Decision struct {
	ID              int64  `json:"id"`
	Scope           string `json:"scope"`
	Value           string `json:"value"`
	Action          string `json:"action"`
	Scenario        string `json:"scenario,omitempty"`
	Reason          string `json:"reason,omitempty"`
	Origin          string `json:"origin"`
	Shadow          bool   `json:"shadow"`
	EnforceInShadow bool   `json:"enforce_in_shadow,omitempty"`
	// Except lists allowlisted networks inside a cidr decision, which
	// must not be blocked.
	Except    []string  `json:"except,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Deleted identifies a removed decision.
type Deleted struct {
	ID    int64  `json:"id"`
	Scope string `json:"scope"`
	Value string `json:"value"`
}

// Delta is a batch of changes.
type Delta struct {
	Cursor  int64      `json:"cursor"`
	New     []Decision `json:"new,omitempty"`
	Deleted []Deleted  `json:"deleted,omitempty"`
	Resync  bool       `json:"resync,omitempty"`
}

// Handler receives changes. Snapshot replaces everything the bouncer
// holds; Apply adds and removes. Both run on the client goroutine.
type Handler interface {
	Snapshot(decisions []Decision)
	Apply(added []Decision, deleted []Deleted)
}

// Options configure the client.
type Options struct {
	// URL is the Decision API base URL, for example http://127.0.0.1:9876.
	URL string
	// Key is the bouncer API key (bindii bouncers add).
	Key string
	// Scopes limits decisions (for example ip,cidr for a firewall bouncer).
	Scopes []string
	// CacheFile, when set, persists decisions (mode 0600).
	CacheFile string
	// Resync is the full resynchronisation interval (default 10 minutes).
	Resync time.Duration
	// HTTPClient overrides the HTTP client (for TLS settings). It must not
	// have a total timeout, because the stream is long-lived.
	HTTPClient *http.Client
	Handler    Handler
	Log        *slog.Logger
	// UserAgent identifies the bouncer.
	UserAgent string
}

// Client follows the Decision API.
type Client struct {
	o       Options
	base    *url.URL
	log     *slog.Logger
	healthy atomic.Bool
	lastOK  atomic.Int64

	mu     sync.Mutex
	set    map[int64]Decision
	cursor int64
}

// New returns a client. It loads the disk cache, if any, and hands it to
// the handler so enforcement resumes immediately.
func New(o Options) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(o.URL, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid Decision API URL %q", o.URL)
	}
	if o.Key == "" {
		return nil, errors.New("a bouncer API key is required")
	}
	if o.Handler == nil {
		return nil, errors.New("a handler is required")
	}
	if o.Resync <= 0 {
		o.Resync = 10 * time.Minute
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Transport: &http.Transport{Proxy: nil, ResponseHeaderTimeout: 30 * time.Second, IdleConnTimeout: 90 * time.Second}}
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.UserAgent == "" {
		o.UserAgent = "bindii-bouncer"
	}
	c := &Client{o: o, base: u, log: o.Log.With("component", "bouncer-client"), set: map[int64]Decision{}}
	// Healthy during an initial grace period of three resync intervals, as
	// after any later contact: a fail-closed bouncer does not deny every
	// request just because Bindii has not answered yet.
	c.lastOK.Store(time.Now().UnixNano())
	c.healthy.Store(true)
	if o.CacheFile != "" {
		if decs, cur, err := loadCache(o.CacheFile); err == nil {
			c.replace(decs, cur)
			c.log.Info("loaded cached decisions", "count", len(c.set))
		} else if !errors.Is(err, os.ErrNotExist) {
			c.log.Warn("ignoring unreadable decision cache", "error", err.Error())
		}
	}
	return c, nil
}

// Healthy reports whether the client has reached Bindii within the last
// three resync intervals (counting from New before the first contact).
func (c *Client) Healthy() bool { return c.healthy.Load() }

// Decisions returns the active decisions held.
func (c *Client) Decisions() []Decision {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Decision, 0, len(c.set))
	for _, d := range c.set {
		if d.ExpiresAt.After(now) {
			out = append(out, d)
		}
	}
	return out
}

func (c *Client) replace(decs []Decision, cursor int64) {
	now := time.Now()
	m := make(map[int64]Decision, len(decs))
	live := make([]Decision, 0, len(decs))
	for _, d := range decs {
		if d.ExpiresAt.After(now) {
			m[d.ID] = d
			live = append(live, d)
		}
	}
	c.mu.Lock()
	c.set, c.cursor = m, cursor
	c.mu.Unlock()
	c.o.Handler.Snapshot(live)
}

func (c *Client) apply(d Delta) {
	c.mu.Lock()
	for _, x := range d.Deleted {
		delete(c.set, x.ID)
	}
	for _, x := range d.New {
		c.set[x.ID] = x
	}
	c.cursor = d.Cursor
	c.mu.Unlock()
	c.o.Handler.Apply(d.New, d.Deleted)
}

// Run follows the API until ctx ends: snapshot, then stream, with
// reconnects (exponential backoff with jitter, up to a minute) and a full
// resync every Resync interval.
func (c *Client) Run(ctx context.Context) {
	backoff := time.Second
	needSnapshot, fresh := true, false
	var loaded time.Time // when the last snapshot was
	pause := func() bool {
		ok := sleep(ctx, jitter(backoff))
		backoff = min(backoff*2, time.Minute)
		return ok
	}
	go c.watchHealth(ctx)
	for ctx.Err() == nil {
		if needSnapshot {
			if err := c.snapshot(ctx); err != nil {
				c.fail(err)
				if !pause() {
					return
				}
				continue
			}
			needSnapshot, fresh, loaded = false, true, time.Now()
		}
		// The deadline runs from the snapshot, not from this connection:
		// streams that keep being cut must not put the resync off for ever.
		connected, resync, err := c.stream(ctx, loaded.Add(c.o.Resync))
		if ctx.Err() != nil {
			return
		}
		if connected {
			backoff = time.Second
		}
		if resync {
			needSnapshot = true
			// Refused right after a snapshot: another snapshot at once would
			// be refused too (two servers behind one address, for example).
			if fresh && !connected && !pause() {
				return
			}
			continue
		}
		fresh = false
		if err != nil {
			c.fail(err)
			if !pause() {
				return
			}
		}
	}
}

func (c *Client) fail(err error) {
	c.log.Warn("Decision API unreachable; keeping the last known decisions until they expire", "error", err.Error())
}

func (c *Client) watchHealth(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if time.Since(time.Unix(0, c.lastOK.Load())) > 3*c.o.Resync {
				c.healthy.Store(false)
			}
		}
	}
}

func jitter(d time.Duration) time.Duration {
	return d/2 + time.Duration(rand.Int64N(int64(d))) // #nosec G404 -- backoff jitter, not security sensitive
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (c *Client) req(ctx context.Context, path string, q url.Values) (*http.Request, error) {
	u := *c.base
	u.Path = strings.TrimRight(c.base.Path, "/") + path
	if len(c.o.Scopes) > 0 {
		q.Set("scopes", strings.Join(c.o.Scopes, ","))
	}
	u.RawQuery = q.Encode()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Authorization", "Bearer "+c.o.Key)
	r.Header.Set("User-Agent", c.o.UserAgent)
	return r, nil
}

func (c *Client) ok() {
	c.lastOK.Store(time.Now().UnixNano())
	c.healthy.Store(true)
}

// snapshot fetches every active decision.
func (c *Client) snapshot(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	r, err := c.req(ctx, "/v1/decisions", url.Values{"startup": {"true"}})
	if err != nil {
		return err
	}
	resp, err := c.o.HTTPClient.Do(r)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return statusErr(resp)
	}
	var d Delta
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512<<20)).Decode(&d); err != nil {
		return fmt.Errorf("decoding snapshot: %w", err)
	}
	c.replace(d.New, d.Cursor)
	c.ok()
	c.save()
	c.log.Info("decision snapshot loaded", "count", len(d.New), "cursor", d.Cursor)
	return nil
}

func statusErr(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return fmt.Errorf("decision API returned %s: %s", resp.Status, strings.TrimSpace(string(b)))
}

// stream follows the SSE stream until it ends, the deadline for the next
// resync passes, or the server asks for one. connected reports that the
// server accepted the stream.
func (c *Client) stream(ctx context.Context, deadline time.Time) (connected, resync bool, err error) {
	sctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	c.mu.Lock()
	cursor := c.cursor
	c.mu.Unlock()
	r, err := c.req(sctx, "/v1/decisions/stream", url.Values{})
	if err != nil {
		return false, false, err
	}
	r.Header.Set("Accept", "text/event-stream")
	r.Header.Set("Last-Event-ID", strconv.FormatInt(cursor, 10))
	resp, err := c.o.HTTPClient.Do(r)
	if err != nil {
		if sctx.Err() != nil && ctx.Err() == nil {
			return false, true, nil
		}
		return false, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusGone {
		return false, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, false, statusErr(resp)
	}
	c.ok()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 64<<20)
	var event, data string
	dirty := 0
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if data != "" {
				var d Delta
				if err := json.Unmarshal([]byte(data), &d); err != nil {
					return true, false, fmt.Errorf("decoding delta: %w", err)
				}
				if event == "resync" || d.Resync {
					return true, true, nil
				}
				switch event {
				case "snapshot":
					c.replace(d.New, d.Cursor)
				case "cursor":
					// Position only.
				default:
					c.apply(d)
				}
				c.ok()
				dirty++
				if dirty >= 100 {
					c.save()
					dirty = 0
				}
			}
			event, data = "", ""
		case strings.HasPrefix(line, ":"):
			c.ok() // keepalive: a quiet moment to save what has changed
			if dirty > 0 {
				c.save()
				dirty = 0
			}
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(line[6:])
		case strings.HasPrefix(line, "data:"):
			data += strings.TrimSpace(line[5:])
		}
	}
	if dirty > 0 {
		c.save()
	}
	if sctx.Err() != nil && ctx.Err() == nil {
		// The resync interval passed: fetch a fresh snapshot.
		return true, true, nil
	}
	if err := sc.Err(); err != nil {
		return true, false, err
	}
	return true, false, errors.New("stream closed by server")
}

type cacheFile struct {
	Cursor    int64      `json:"cursor"`
	Decisions []Decision `json:"decisions"`
}

func (c *Client) save() {
	if c.o.CacheFile == "" {
		return
	}
	c.mu.Lock()
	cf := cacheFile{Cursor: c.cursor, Decisions: make([]Decision, 0, len(c.set))}
	for _, d := range c.set {
		cf.Decisions = append(cf.Decisions, d)
	}
	c.mu.Unlock()
	b, err := json.Marshal(cf)
	if err != nil {
		return
	}
	if err := writeAtomic(c.o.CacheFile, b); err != nil {
		c.log.Warn("could not write the decision cache", "error", err.Error())
	}
}

func loadCache(path string) ([]Decision, int64, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator supplied path
	if err != nil {
		return nil, 0, err
	}
	var cf cacheFile
	if err := json.Unmarshal(b, &cf); err != nil {
		return nil, 0, err
	}
	return cf.Decisions, cf.Cursor, nil
}

func writeAtomic(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(b)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp)
		return errors.Join(werr, cerr)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

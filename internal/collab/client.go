package collab

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/internal/atomicfile"
)

// Observation is what Bindii records locally before privacy filtering.
// It carries only fields that may be shared; the correlation key is
// re-salted per report epoch before it leaves the node.
type Observation struct {
	IP         string
	ASN        uint32
	JA4        string
	H2         string
	Corr       string // local correlation key (re-salted before sharing)
	Path       string // normalised path (may still carry a query; stripped)
	Scenario   string
	Decoy      string
	Evidence   Evidence
	Score      float64
	ObservedAt time.Time
}

// Privacy controls what leaves the node.
type Privacy struct {
	HashSessionKeys  bool // correlation keys are re-salted per epoch (always on; kept for configuration clarity)
	TruncatePaths    bool // send normalised paths only (false sends no path at all)
	DropQueryStrings bool
	MinReportDelay   time.Duration
}

// Options configure the client.
type Options struct {
	Endpoint       string // https base URL
	NodeKeyFile    string
	QueueFile      string
	MaxQueue       int
	BatchInterval  time.Duration
	Privacy        Privacy
	Version        string
	HTTPClient     *http.Client
	Log            *slog.Logger
	Now            func() time.Time
	ShareSignals   bool
	MaxPerInterval int // signals per batch interval
	// ReadOnly inspects an existing node key and queue without creating
	// or writing anything (the status and preview commands).
	ReadOnly bool
}

// Client queues observations and uploads signed batches. Failures never
// affect local detection: the queue is bounded, uploads back off, and
// errors are only logged.
type Client struct {
	o    Options
	key  ed25519.PrivateKey
	log  *slog.Logger
	salt []byte // per-node secret for correlation re-salting

	mu         sync.Mutex
	queue      map[string]*queued // aggregation key -> entry
	order      []string           // insertion order, for dropping the oldest
	dropped    uint64
	lastUpload time.Time
	lastError  string
	uploaded   uint64
	nextTry    time.Time
	backoff    time.Duration
	registered bool
	revoked    bool
	paused     bool
	// pending is the signed batch being delivered. It is resent with the
	// same bytes and batch id until the service acknowledges it, so a
	// lost acknowledgement is answered with 409 rather than counted twice.
	pending *pendingBatch
}

type pendingBatch struct {
	Raw    []byte         `json:"raw"`
	SentAt time.Time      `json:"sent_at"`
	Counts map[string]int `json:"counts"` // queue key -> count included
}

// errUnregistered is a 401 from the service: it does not know the node.
var errUnregistered = errors.New("node not registered with the service")

// ErrRevoked means the service refused this node key at registration
// (it was revoked). Uploads stop until the key is replaced.
var ErrRevoked = errors.New("node key revoked by the service: delete the node key file and restart to create a new one")

// pendingMaxAge is when an unacknowledged batch is re-signed with a new id
// (the service rejects batches older than an hour as stale).
const pendingMaxAge = 45 * time.Minute

type queued struct {
	Signal Signal    `json:"signal"`
	First  time.Time `json:"first"` // first observation (report delay)
}

// merge adds more observations of the same thing. The service refuses a
// higher count than maxCount, and the whole batch with it.
func (q *queued) merge(s Signal) {
	q.Signal.Count = min(q.Signal.Count+s.Count, maxCount)
	q.Signal.Score = max(q.Signal.Score, s.Score)
}

// LoadKey reads an existing node key.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator supplied path
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s: invalid node key", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LoadOrCreateKey reads the node key, creating it (mode 0600) on first
// opt-in.
func LoadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	k, err := LoadKey(path)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return k, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator supplied path
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return LoadOrCreateKey(path)
		}
		return nil, err
	}
	_, werr := fmt.Fprintln(f, base64.StdEncoding.EncodeToString(priv.Seed()))
	if cerr := f.Close(); werr != nil || cerr != nil {
		_ = os.Remove(path)
		return nil, errors.Join(werr, cerr)
	}
	return priv, nil
}

// NewClient returns a client. The node key is created on first use.
func NewClient(o Options) (*Client, error) {
	u, err := url.Parse(o.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("collab endpoint must be an https URL")
	}
	if o.MaxQueue <= 0 {
		o.MaxQueue = 10000
	}
	if o.BatchInterval <= 0 {
		o.BatchInterval = 5 * time.Minute
	}
	if o.MaxPerInterval <= 0 {
		// Stay well inside the service's hourly budget (MaxSignalsPerHour)
		// at any batch interval.
		perHour := int(time.Hour / o.BatchInterval)
		o.MaxPerInterval = max(1, min(MaxSignalsPerBatch, MaxSignalsPerHour/max(perHour, 1)))
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	var key ed25519.PrivateKey
	if o.ReadOnly {
		key, err = LoadKey(o.NodeKeyFile)
	} else {
		key, err = LoadOrCreateKey(o.NodeKeyFile)
	}
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, key.Seed())
	m.Write([]byte("bindii-collab-correlation"))
	c := &Client{o: o, key: key, log: o.Log.With("component", "collab"), salt: m.Sum(nil),
		queue: map[string]*queued{}}
	c.load()
	return c, nil
}

// NodeID returns this node's identifier.
func (c *Client) NodeID() string { return NodeID(c.key.Public().(ed25519.PublicKey)) }

// PublicKey returns the node's public key (registered with the service).
func (c *Client) PublicKey() ed25519.PublicKey { return c.key.Public().(ed25519.PublicKey) }

// epoch is the report epoch for correlation re-salting (one day).
func epoch(t time.Time) int64 { return t.UTC().Unix() / 86400 }

// toSignal applies the privacy rules.
func (c *Client) toSignal(ob Observation) (Signal, error) {
	s := Signal{IP: ob.IP, ASN: ob.ASN, JA4: ob.JA4, H2: ob.H2, Scenario: ob.Scenario, Decoy: ob.Decoy,
		Evidence: ob.Evidence, Score: ob.Score, ObservedAt: ob.ObservedAt, Count: 1}
	if ob.Corr != "" {
		// The local correlation key never leaves the node: it is
		// re-salted with a node secret and the report epoch, so reports
		// from different epochs or nodes cannot be linked by it.
		m := hmac.New(sha256.New, c.salt)
		var e [8]byte
		binary.BigEndian.PutUint64(e[:], uint64(epoch(ob.ObservedAt)))
		m.Write(e[:])
		m.Write([]byte(ob.Corr))
		s.Corr = hex.EncodeToString(m.Sum(nil)[:16])
	}
	if ob.Path != "" && c.o.Privacy.TruncatePaths {
		p := ob.Path
		if i := strings.IndexAny(p, "?#"); i >= 0 {
			p = p[:i] // query strings and fragments never leave the node
		}
		p = redactPath(p)
		if len(p) > maxPath {
			p = p[:maxPath]
		}
		s.Path = p
	}
	if err := s.Validate(); err != nil {
		return Signal{}, err
	}
	return s, nil
}

func signalKey(s Signal) string {
	return strings.Join([]string{s.IP, string(s.Evidence), s.Scenario, s.Decoy, s.Path, s.ObservedAt.Format(time.RFC3339)}, "|")
}

// Report queues an observation. It never blocks and never fails loudly:
// invalid observations are dropped, and when the queue is full the oldest
// entry is dropped.
func (c *Client) Report(ob Observation) {
	if !c.o.ShareSignals {
		return
	}
	s, err := c.toSignal(ob)
	if err != nil {
		return
	}
	k := signalKey(s)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.paused {
		return
	}
	if q, ok := c.queue[k]; ok {
		q.merge(s)
		return
	}
	if len(c.queue) >= c.o.MaxQueue && !c.evictLocked(s.Evidence.Strength()) {
		c.dropped++ // the queue holds only stronger evidence: drop the new signal
		return
	}
	c.queue[k] = &queued{Signal: s, First: c.o.Now()}
	c.order = append(c.order, k)
}

// evictLocked makes room by dropping the oldest signals with the weakest
// evidence, if it is no stronger than the incoming signal's, so a flood of
// behavioural signals cannot push out decoy and canary evidence. Signals in
// the pending batch are not evicted. Finding them takes a pass over the
// queue, so it drops 1% of it at a time: one by one, a flood would cost a
// pass for every signal while requests wait.
func (c *Client) evictLocked(incoming int) bool {
	sent := func(k string) bool {
		if c.pending == nil {
			return false
		}
		_, ok := c.pending.Counts[k]
		return ok
	}
	c.compactLocked()
	weakest := incoming + 1
	for _, k := range c.order {
		if !sent(k) {
			weakest = min(weakest, c.queue[k].Signal.Evidence.Strength())
		}
	}
	if weakest > incoming {
		return false
	}
	left := max(c.o.MaxQueue/100, 1)
	c.order = slices.DeleteFunc(c.order, func(k string) bool {
		if left == 0 || sent(k) || c.queue[k].Signal.Evidence.Strength() != weakest {
			return false
		}
		delete(c.queue, k)
		c.dropped++
		left--
		return true
	})
	return true
}

// ready returns the signals old enough to send (min_report_delay), up to
// the per-interval cap, without removing them.
func (c *Client) ready(now time.Time) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var keys []string
	for _, k := range c.order {
		q, ok := c.queue[k]
		if !ok || now.Sub(q.First) < c.o.Privacy.MinReportDelay {
			continue
		}
		keys = append(keys, k)
		if len(keys) >= c.o.MaxPerInterval {
			break
		}
	}
	return keys
}

// Preview returns exactly the batch that would be uploaded next (before
// signing), for auditing what is shared. With all set it includes every
// queued signal, including those still inside the report delay.
func (c *Client) Preview(all bool) *Batch {
	now := c.o.Now()
	c.mu.Lock()
	pending := c.pending
	c.mu.Unlock()
	if pending != nil && !all {
		if b, err := ParseBatch(pending.Raw); err == nil {
			b.Signature = ""
			return b
		}
	}
	b := &Batch{NodeID: c.NodeID(), BatchID: "preview", SentAt: now.UTC().Truncate(time.Second), Version: c.o.Version}
	var keys []string
	if all {
		c.mu.Lock()
		keys = append(keys, c.order...)
		c.mu.Unlock()
	} else {
		keys = c.ready(now)
	}
	c.mu.Lock()
	for _, k := range keys {
		if q, ok := c.queue[k]; ok {
			b.Signals = append(b.Signals, q.Signal)
		}
	}
	c.mu.Unlock()
	return b
}

// register announces the node key to the service once (signed, so the
// service knows the node holds the key). 409 means already registered.
func (c *Client) register(ctx context.Context, now time.Time) error {
	r, err := NewRegistration(c.key, c.o.Version, now)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := c.post(ctx, "/nodes", raw); err != nil {
		return fmt.Errorf("register node: %w", err)
	}
	c.mu.Lock()
	c.registered = true
	c.mu.Unlock()
	return nil
}

// Flush uploads the ready signals now, honouring the backoff unless
// force is set. An unacknowledged batch is resent unchanged first.
func (c *Client) Flush(ctx context.Context, force bool) error {
	now := c.o.Now()
	c.mu.Lock()
	if c.paused || !force && now.Before(c.nextTry) {
		c.mu.Unlock()
		return nil
	}
	if c.revoked {
		c.mu.Unlock()
		return ErrRevoked
	}
	registered := c.registered
	pending := c.pending
	if pending != nil && now.Sub(pending.SentAt) > pendingMaxAge {
		pending, c.pending = nil, nil // too old to be accepted: re-sign
	}
	c.mu.Unlock()
	if pending == nil {
		keys := c.ready(now)
		if len(keys) == 0 {
			return nil
		}
		b := &Batch{BatchID: NewBatchID(), SentAt: now.UTC().Truncate(time.Second), Version: c.o.Version}
		counts := map[string]int{}
		c.mu.Lock()
		for _, k := range keys {
			if q, ok := c.queue[k]; ok {
				b.Signals = append(b.Signals, q.Signal)
				counts[k] = q.Signal.Count
			}
		}
		c.mu.Unlock()
		if err := b.Sign(c.key); err != nil {
			return err
		}
		raw, err := b.Marshal()
		if err != nil {
			return err
		}
		pending = &pendingBatch{Raw: raw, SentAt: now, Counts: counts}
		c.mu.Lock()
		c.pending = pending
		c.mu.Unlock()
	}
	var err error
	if !registered {
		err = c.register(ctx, now)
	}
	if err == nil {
		c.mu.Lock()
		paused := c.paused
		c.mu.Unlock()
		if paused { // while the node was registering
			return nil
		}
		err = c.post(ctx, "/signals", pending.Raw)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if errors.Is(err, ErrRevoked) {
		c.revoked = true
		c.lastError = err.Error()
		return err
	}
	if errors.Is(err, errUnregistered) {
		// The service does not know this node (it lost its registrations,
		// or revoked the key): register again on the next attempt. A
		// revoked key is refused at registration.
		c.registered = false
	}
	if err != nil {
		if c.backoff == 0 {
			c.backoff = time.Minute
		} else {
			c.backoff = min(c.backoff*2, 6*time.Hour)
		}
		c.nextTry = now.Add(c.backoff)
		c.lastError = err.Error()
		return err
	}
	// Remove what was sent; repeats reported during the upload stay
	// queued for the next batch.
	for k, sent := range pending.Counts {
		q, ok := c.queue[k]
		if !ok {
			continue
		}
		if q.Signal.Count -= sent; q.Signal.Count <= 0 {
			delete(c.queue, k)
		}
	}
	c.pending = nil
	c.compactLocked()
	c.backoff, c.nextTry, c.lastError = 0, time.Time{}, ""
	c.lastUpload = now
	c.uploaded += uint64(len(pending.Counts))
	return nil
}

func (c *Client) compactLocked() {
	out := c.order[:0]
	for _, k := range c.order {
		if _, ok := c.queue[k]; ok {
			out = append(out, k)
		}
	}
	c.order = out
}

func (c *Client) post(ctx context.Context, path string, raw []byte) error {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	u := strings.TrimRight(c.o.Endpoint, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", "bindii-collab")
	resp, err := c.o.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return fmt.Errorf("%s: %w", path, errUnregistered)
	case resp.StatusCode == http.StatusForbidden && path == "/nodes":
		return fmt.Errorf("%s: %w", path, ErrRevoked)
	case resp.StatusCode == http.StatusConflict:
		return nil // already received (a resend of an accepted batch or registration)
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return fmt.Errorf("%s: %s", path, resp.Status)
	}
	return nil
}

// SetPaused stops or resumes sharing. While paused nothing is queued, and what
// is in the queue stays there.
func (c *Client) SetPaused(paused bool) {
	c.mu.Lock()
	c.paused = paused
	c.mu.Unlock()
}

// Run flushes every batch interval and persists the queue until ctx ends.
func (c *Client) Run(ctx context.Context) {
	t := time.NewTicker(c.o.BatchInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			c.save()
			return
		case <-t.C:
			if err := c.Flush(ctx, false); err != nil {
				c.log.Warn("signal upload failed; will retry with backoff (local protection is unaffected)", "error", err.Error())
			}
			c.save()
		}
	}
}

// Status summarises the client.
type Status struct {
	NodeID     string    `json:"node_id"`
	Endpoint   string    `json:"endpoint"`
	Sharing    bool      `json:"share_signals"`
	Queued     int       `json:"queued"`
	Dropped    uint64    `json:"dropped"`
	Uploaded   uint64    `json:"uploaded"`
	Registered bool      `json:"registered"`
	Revoked    bool      `json:"revoked,omitempty"`
	Pending    bool      `json:"batch_pending"`
	LastUpload time.Time `json:"last_upload,omitzero"`
	LastError  string    `json:"last_error,omitempty"`
	NextTry    time.Time `json:"next_try,omitzero"`
}

// Status returns the current status.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Status{NodeID: c.NodeID(), Endpoint: c.o.Endpoint, Sharing: c.o.ShareSignals && !c.paused, Queued: len(c.queue), Dropped: c.dropped,
		Uploaded: c.uploaded, Registered: c.registered, Revoked: c.revoked, Pending: c.pending != nil, LastUpload: c.lastUpload, LastError: c.lastError,
		NextTry: c.nextTry}
}

type persisted struct {
	Queue      []queued      `json:"queue"`
	LastUpload time.Time     `json:"last_upload,omitzero"`
	LastError  string        `json:"last_error,omitempty"`
	Uploaded   uint64        `json:"uploaded"`
	Dropped    uint64        `json:"dropped"`
	Registered string        `json:"registered,omitempty"` // node id the service accepted
	Revoked    string        `json:"revoked,omitempty"`    // node id the service refused
	Pending    *pendingBatch `json:"pending,omitempty"`
}

// save persists the queue (mode 0600, atomic).
func (c *Client) save() {
	if c.o.QueueFile == "" || c.o.ReadOnly {
		return
	}
	c.mu.Lock()
	p := persisted{LastUpload: c.lastUpload, LastError: c.lastError, Uploaded: c.uploaded, Dropped: c.dropped, Pending: c.pending}
	if c.registered {
		p.Registered = c.NodeID()
	}
	if c.revoked {
		p.Revoked = c.NodeID()
	}
	for _, k := range c.order {
		if q, ok := c.queue[k]; ok {
			p.Queue = append(p.Queue, *q)
		}
	}
	c.mu.Unlock()
	b, err := json.Marshal(p)
	if err != nil {
		return
	}
	if err := atomicfile.Write(c.o.QueueFile, b); err != nil {
		c.log.Warn("could not save the signal queue", "error", err.Error())
	}
}

// load restores the persisted queue, re-validating every signal.
func (c *Client) load() {
	if c.o.QueueFile == "" {
		return
	}
	b, err := os.ReadFile(c.o.QueueFile) // #nosec G304 -- operator data dir
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var p persisted
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil {
		c.log.Warn("could not read the saved signal queue; signals waiting in it are lost", "file", c.o.QueueFile, "error", err.Error())
		return
	}
	c.lastUpload, c.lastError, c.uploaded, c.dropped = p.LastUpload, p.LastError, p.Uploaded, p.Dropped
	c.registered = p.Registered != "" && p.Registered == c.NodeID()
	c.revoked = p.Revoked != "" && p.Revoked == c.NodeID() // a new key starts afresh
	sort.SliceStable(p.Queue, func(i, j int) bool { return p.Queue[i].First.Before(p.Queue[j].First) })
	for _, q := range p.Queue {
		q := q
		if !c.o.Privacy.TruncatePaths {
			q.Signal.Path = "" // the privacy settings in force now apply
		}
		if q.Signal.Validate() != nil || len(c.queue) >= c.o.MaxQueue {
			continue
		}
		k := signalKey(q.Signal)
		if cur, ok := c.queue[k]; ok {
			cur.merge(q.Signal)
			continue
		}
		c.queue[k] = &q
		c.order = append(c.order, k)
	}
	// A pending batch is only resent if it still verifies against this
	// node's key and carries nothing the current settings would not share.
	if pb := p.Pending; pb != nil {
		if b, err := ParseBatch(pb.Raw); err == nil && b.Verify(c.PublicKey()) == nil && pendingAllowed(b, c.o.Privacy) {
			c.pending = pb
		}
	}
}

func pendingAllowed(b *Batch, p Privacy) bool {
	if p.TruncatePaths {
		return true
	}
	for _, s := range b.Signals {
		if s.Path != "" {
			return false
		}
	}
	return true
}

// redactPath replaces path segments that may identify a person or carry
// data (an "@", percent-encoded bytes, or anything long) with "{x}", on
// top of the identifier normalisation done before.
func redactPath(p string) string {
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if strings.ContainsAny(seg, "@%=;,") || len(seg) > 40 {
			segs[i] = "{x}"
		}
	}
	return strings.Join(segs, "/")
}

// RedactEncoded replaces the segments of an escaped path that a client must
// apply redactPath's rules to before the path is decoded: those with
// percent-encoded bytes or path parameters.
func RedactEncoded(escaped string) string {
	segs := strings.Split(escaped, "/")
	for i, seg := range segs {
		if strings.ContainsAny(seg, "%;\\") {
			segs[i] = "{x}"
		}
	}
	return strings.Join(segs, "/")
}

// Close flushes the queue to disk.
func (c *Client) Close() { c.save() }

package scoring

import (
	"container/list"
	"encoding/binary"
	"hash/maphash"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/bindii/internal/identity"
)

// KeyKind is an identity dimension behaviour is tracked under.
type KeyKind uint8

// Key kinds.
const (
	KeyIP KeyKind = iota + 1
	KeyJA4
	KeyCorrelation
	KeySession
	KeyPrefix
	KeyASN
)

var keyKindNames = map[KeyKind]string{
	KeyIP: "ip", KeyJA4: "ja4", KeyCorrelation: "correlation",
	KeySession: "session", KeyPrefix: "prefix", KeyASN: "asn",
}

// String implements fmt.Stringer.
func (k KeyKind) String() string {
	if n, ok := keyKindNames[k]; ok {
		return n
	}
	return "unknown"
}

// ParseKeyKind maps a configuration name to a KeyKind.
func ParseKeyKind(s string) (KeyKind, bool) {
	for k, n := range keyKindNames {
		if n == s {
			return k, true
		}
	}
	return 0, false
}

// Key identifies one tracked entity.
type Key struct {
	Kind KeyKind
	Val  string
}

// Window sizes.
const (
	shortBuckets = 60 // 1 second each
	longBuckets  = 30 // 1 minute each
	gapRing      = 64 // inter-arrival samples
	recentRing   = 16 // last requests kept for sequence detectors
	exactSetMax  = 32 // exact distinct items before switching to a sketch
	sketchBits   = 512
)

// Bucket counts requests in one time slot.
type Bucket struct {
	slot     int64 // absolute slot number; stale buckets are ignored
	Requests uint32
	Errors   uint32 // 4xx/5xx
	NotFound uint32
	Rejected uint32 // see Event.Rejected
	Decoy    uint32
	Loaded   uint32 // see Event.loaded
	Held     uint32 // answered by Bindii
}

// recent is a compact record of a recent request for sequence detectors.
type recent struct {
	at       int64 // unix nanos
	pathHash uint64
	payload  PayloadID
	status   uint16
	enc      EncodingFlags
	method   uint8
	ctHash   uint32
	id       int64
	asset    bool
	html     bool
	rejected bool   // see Event.Rejected
	held     bool   // answered by Bindii
	resource uint32 // a hash of the path, whatever the method
}

// Distinct counts distinct items: exactly up to exactSetMax, then with a
// fixed-size linear counting sketch. Memory is bounded per entry.
type Distinct struct {
	exact  []uint64
	sketch *[sketchBits / 64]uint64
}

// Add records a hashed item.
func (d *Distinct) Add(h uint64) {
	if d.sketch != nil {
		i := h % sketchBits
		d.sketch[i/64] |= 1 << (i % 64)
		return
	}
	for _, x := range d.exact {
		if x == h {
			return
		}
	}
	if len(d.exact) < exactSetMax {
		d.exact = append(d.exact, h)
		return
	}
	d.sketch = new([sketchBits / 64]uint64)
	for _, x := range d.exact {
		i := x % sketchBits
		d.sketch[i/64] |= 1 << (i % 64)
	}
	d.exact = nil
	d.Add(h)
}

// Has reports whether an item has been recorded. A sketch says so of others too,
// the more of them the fuller it is, and from a quarter on it says no.
func (d *Distinct) Has(h uint64) bool {
	if d.sketch == nil {
		return slices.Contains(d.exact, h)
	}
	i, set := h%sketchBits, 0
	for _, w := range d.sketch {
		set += popcount(w)
	}
	return set <= sketchBits/4 && d.sketch[i/64]&(1<<(i%64)) != 0
}

// Count estimates the number of distinct items.
func (d *Distinct) Count() int {
	if d.sketch == nil {
		return len(d.exact)
	}
	return sketchCount(d.sketch)
}

// countError returns the standard error of a count (Whang et al., 1990). The
// fuller the sketch, the less it says.
func countError(n int) float64 {
	if n <= exactSetMax {
		return 0
	}
	t := float64(n) / sketchBits
	return math.Sqrt(sketchBits * (math.Exp(t) - t - 1))
}

func sketchCount(sk *[sketchBits / 64]uint64) int {
	zeros := 0
	for _, w := range sk {
		zeros += 64 - popcount(w)
	}
	if zeros == 0 {
		return sketchBits * 8 // saturated; far above any threshold, and what any other sketch says
	}
	m := float64(sketchBits)
	return int(math.Round(-m * math.Log(float64(zeros)/m)))
}

// unionCount estimates |a ∪ b| without allocating on the exact path.
func unionCount(a, b *Distinct) int {
	if a.sketch == nil && b.sketch == nil {
		n := len(a.exact)
		for _, x := range b.exact {
			dup := false
			for _, y := range a.exact {
				if x == y {
					dup = true
					break
				}
			}
			if !dup {
				n++
			}
		}
		return n
	}
	var sk [sketchBits / 64]uint64
	for _, d := range []*Distinct{a, b} {
		if d.sketch != nil {
			for i, w := range d.sketch {
				sk[i] |= w
			}
			continue
		}
		for _, x := range d.exact {
			i := x % sketchBits
			sk[i/64] |= 1 << (i % 64)
		}
	}
	return sketchCount(&sk)
}

func popcount(x uint64) int {
	n := 0
	for x != 0 {
		x &= x - 1
		n++
	}
	return n
}

// distinctWindow keeps two generations so counts cover roughly the short
// window without unbounded growth.
type distinctWindow struct {
	cur, prev Distinct
	gen       int64
}

func (w *distinctWindow) add(h uint64, gen int64) {
	switch {
	case gen == w.gen:
		w.cur.Add(h)
	case gen == w.gen-1:
		// A late event from the previous minute (overlapping requests
		// complete out of order): record it there; never move backwards.
		w.prev.Add(h)
	case gen < w.gen-1:
		// Older than both generations: outside the window, ignore.
	default:
		if gen == w.gen+1 {
			w.prev = w.cur
		} else {
			w.prev = Distinct{}
		}
		w.cur = Distinct{}
		w.gen = gen
		w.cur.Add(h)
	}
}

// has reports whether an item was added in the last minute, or in the one before.
func (w *distinctWindow) has(h uint64, gen int64) bool {
	switch gen - w.gen {
	case 0:
		return w.cur.Has(h) || w.prev.Has(h)
	case 1:
		return w.cur.Has(h)
	case -1: // a late event, see count
		return w.prev.Has(h)
	}
	return false
}

// count returns distinct items over the current and previous generation,
// which covers at least the last minute and at most the last two.
func (w *distinctWindow) count(gen int64) int {
	switch gen - w.gen {
	case 0:
		return unionCount(&w.cur, &w.prev)
	case 1:
		return w.cur.Count()
	case -1:
		// Asked about the minute before the latest event: a slow request
		// that arrived earlier than one already recorded.
		return w.prev.Count()
	default:
		return 0
	}
}

// Window is the per-key behavioural state.
type Window struct {
	short [shortBuckets]Bucket
	long  [longBuckets]Bucket

	paths     distinctWindow
	sigs      distinctWindow
	queryKeys distinctWindow
	ips       distinctWindow
	badIPs    distinctWindow // those with a rejected request, but where a crowd gets on well (see Crowds), or a decoy hit; keys that several clients can have only
	sessions  distinctWindow // established sessions only (see Event.SessionEstablished)
	allSess   distinctWindow // every session key, for the churn guard
	uas       distinctWindow
	estUAs    distinctWindow // user agents seen with established sessions
	notFound  distinctWindow // distinct paths that returned 404
	made      distinctWindow // see Event.Created

	gaps     [gapRing]int64 // inter-arrival nanos, but of what pages load
	gapAt    [gapRing]int64 // when each gap ended
	gapN     int
	lastStep int64 // when the last of those requests came
	recent   [recentRing]recent
	recentN  int

	// Rolling detector state (short window semantics via decay).
	retryLoops     float64 // probe-mutate-retry transitions
	movedOn        float64 // the same after a request that was not rejected
	answered       recent  // the last request that the application answered, if at is not 0
	triedAt        int64   // when the last request that counted in full for one of those two came
	triedTook      time.Duration
	tries          Tries
	guesses        Guesses
	encodingShifts float64 // encoding changes between failures
	seqWalk        float64 // sequential id steps
	lastDecay      int64

	FirstSeen int64
	LastSeen  int64
}

// Summary is a read-only snapshot of a Window used by detectors.
type Summary struct {
	Key            Key
	ShortRequests  int // last 60 s
	ShortErrors    int
	ShortNotFound  int
	ShortRejected  int
	ShortDecoy     int
	ShortLoaded    int // assets that are there, see Event.loaded
	ShortHeld      int // answered by Bindii, not the application
	LongRequests   int // last 30 min
	LongErrors     int
	DistinctPaths  int
	DistinctSigs   int
	DistinctQKeys  int
	DistinctIPs    int
	DistinctBadIPs int // see Window.badIPs
	DistinctSess   int // distinct established sessions
	DistinctUAs    int
	DistinctEstUAs int // user agents seen with established sessions
	Distinct404    int
	DistinctMade   int // paths where something was created, see Event.Created
	RetryLoops     float64
	MovedOn        float64
	EncodingShifts float64
	SeqWalk        float64
	Gaps           []time.Duration // recent inter-arrival gaps, oldest first
	Recent         []RecentRequest // recent requests, oldest first
	gapBuf         [gapRing]time.Duration
	recentBuf      [recentRing]RecentRequest
	FirstSeen      time.Time
	LastSeen       time.Time
}

// RecentRequest is a recent request as seen by detectors.
type RecentRequest struct {
	At       time.Time
	PathHash uint64
	Sig      uint64
	Status   int
	Encoding EncodingFlags
	Asset    bool
	HTML     bool
}

// shortGen is the distinct-set generation (one per minute).
func shortGen(nanos int64) int64 { return nanos / int64(time.Minute) }

const decayHalfLife = 60 * time.Second

func (w *Window) decay(now int64) {
	if w.lastDecay == 0 {
		w.lastDecay = now
		return
	}
	dt := now - w.lastDecay
	if dt <= 0 {
		return
	}
	f := math.Exp2(-float64(dt) / float64(decayHalfLife))
	w.retryLoops *= f
	w.movedOn *= f
	w.encodingShifts *= f
	w.seqWalk *= f
	w.lastDecay = now
}

// observation is what the windows of one event have in common.
type observation struct {
	kind    KeyKind // of the window
	crowds  *Crowds
	drafts  *Drafts
	mistake bool // see Crowds.SameAddress and Drafts; known from the window of the address on, which comes first
}

// bucket returns the bucket for slot, or nil when the ring position
// already holds a newer slot (a late event older than the window).
func (w *Window) bucket(b []Bucket, slot int64) *Bucket {
	x := &b[int(slot%int64(len(b)))]
	if x.slot > slot {
		return nil
	}
	if x.slot != slot {
		*x = Bucket{slot: slot}
	}
	return x
}

// observe folds an event into the window. methodCode and ctHash are small
// hashes used for switching detection.
func (w *Window) observe(ev *Event, now int64, seed maphash.Seed, o *observation) {
	w.decay(now)
	if w.FirstSeen == 0 {
		w.FirstSeen = now
	}
	// Events can arrive slightly out of order (concurrent responses
	// complete in any order). Time never moves backwards for a window: a
	// late event is folded in without rewinding LastSeen or adding a gap.
	loaded := ev.loaded()
	if !loaded && now > w.lastStep {
		if w.lastStep != 0 {
			w.gaps[w.gapN%gapRing] = now - w.lastStep
			w.gapAt[w.gapN%gapRing] = now
			w.gapN++
		}
		w.lastStep = now
	}
	if now > w.LastSeen {
		w.LastSeen = now
	}

	rejected := w.guesses.Note(ev) == Guess || ev.Rejected()
	if ev.basicRefused() && w.answered.at != 0 && w.answered.payload.Sig == ev.PayloadSig {
		rejected = false // the same credentials again
	}
	gen := shortGen(now)
	ph := maphash.String(seed, Verb(ev.Method)+" "+strings.ToLower(ev.Path)) // many servers do not look at the case
	if o.kind == KeyIP {
		if o.mistake = o.crowds.SameAddress(ev, ph, rejected); !o.mistake {
			o.mistake = o.drafts.Note(ev, ph).GoesOn
		}
	}
	rejected = rejected && !o.mistake
	for _, b := range []*Bucket{w.bucket(w.short[:], now/int64(time.Second)), w.bucket(w.long[:], now/int64(time.Minute))} {
		if b == nil {
			continue
		}
		b.Requests++
		if ev.Status >= 400 {
			b.Errors++
		}
		if ev.Status == 404 {
			b.NotFound++
		}
		if rejected {
			b.Rejected++
		}
		if loaded {
			b.Loaded++
		}
		if ev.ByBindii {
			b.Held++
		}
		if ev.Decoy && !ev.Client.Picture { // somebody else may have put it on the page
			b.Decoy++
		}
	}

	if !loaded {
		w.paths.add(ph, gen)
	}
	// Hashed with the seed: anyone can compute PayloadHash, and could choose
	// payloads that a sketch would take for one.
	var pb [16]byte
	binary.LittleEndian.PutUint64(pb[:8], ev.PayloadHash)
	binary.LittleEndian.PutUint64(pb[8:], ph)
	payload := maphash.Bytes(seed, pb[:])
	again := w.sigs.has(payload, gen)
	if last := &w.answered; last.at != 0 && last.pathHash == ph && last.payload.Change(ev.PayloadID()) == OtherNumbers && OtherNumbers.Tells(w.rejectedShare(ph)) == Similar {
		again = true // as far as anybody can tell
	} else if !loaded {
		w.sigs.add(payload, gen)
	}
	if rejected && !again {
		w.tries.Note(ev, ph)
	}
	for _, k := range ev.QueryKeys {
		w.queryKeys.add(maphash.String(seed, k), gen)
	}
	crowd := o.kind == KeyCorrelation && o.crowds.SameBrowser(ev, ph, rejected)
	if ev.Client.IP.IsValid() {
		b := identity.HostNet(ev.Client.IP).Addr().As16() // an IPv6 host has a /64
		h := maphash.Bytes(seed, b[:])
		w.ips.add(h, gen)
		if o.kind != KeyIP && o.kind != KeySession && (rejected && !crowd || ev.Decoy && !ev.Client.Picture) {
			w.badIPs.add(h, gen)
		}
	}
	if ev.SessionKey != "" {
		h := maphash.String(seed, ev.SessionKey)
		// Counted from when it is recorded: a request that was kept open for
		// minutes creates a session window now.
		w.allSess.add(h, max(gen, w.allSess.gen))
		if ev.SessionEstablished {
			w.sessions.add(h, gen)
		}
	}
	if ev.Client.UserAgent != "" {
		ua := maphash.String(seed, ev.Client.UserAgent)
		w.uas.add(ua, gen)
		if ev.SessionEstablished {
			w.estUAs.add(ua, gen)
		}
	}
	if ev.Created() {
		w.made.add(maphash.String(seed, ev.RawPath), gen) // the parts of an upload are numbered
	}
	if ev.Status == 404 {
		w.notFound.add(ph, gen)
	}

	cur := recent{
		at: now, pathHash: ph, payload: ev.PayloadID(), status: uint16(min(ev.Status, 999)), enc: ev.Encoding,
		method: methodCode(ev.Method), ctHash: uint32(maphash.String(seed, ev.ContentType)),
		id: ev.IDValue, asset: ev.IsAsset, html: ev.AcceptsHTML, rejected: rejected, held: ev.ByBindii, resource: uint32(maphash.String(seed, ev.Path)), // #nosec G115 -- a hash
	}
	// What Bindii answered says nothing about how the application takes what the
	// client sends. If it counted, whoever is held would soon look harmless.
	if prev := w.answered; prev.at != 0 && !ev.ByBindii {
		w.follow(ev, &prev, &cur, again)
	}
	if !ev.ByBindii {
		w.answered = cur
	}
	// Sequential id walk on the same templated endpoint.
	if w.recentN > 0 {
		prev := &w.recent[(w.recentN-1)%recentRing]
		if d := cur.id - prev.id; prev.pathHash == cur.pathHash && prev.id != 0 && cur.id != 0 && (d == 1 || d == -1) {
			w.seqWalk++
		}
	}
	w.recent[w.recentN%recentRing] = cur
	w.recentN++
}

// follow compares a request with the one that the application answered before.
// again reports that the client has sent the payload lately.
func (w *Window) follow(ev *Event, prev, cur *recent, again bool) {
	gap := time.Duration(cur.at - prev.at).Abs() // a late event is a near-simultaneous transition, too
	if gap > retryGap {
		return
	}
	// Probe-mutate-retry: previous attempt was rejected and the next targets
	// the same endpoint with a materially different payload, quickly.
	if change := prev.payload.Change(cur.payload); prev.pathHash == cur.pathHash && change != Same {
		if change == OtherNumbers {
			change = change.Tells(w.rejectedShare(cur.pathHash))
		}
		// What a page sends at once cannot be a reaction to the answers.
		// A client could send what it tries out in batches, so it does
		// count, but less. So does a payload that is much the same.
		weight := 1.0
		if change == Similar || w.triedAt != 0 && ev.Together(time.Unix(0, w.triedAt), w.triedTook, atOnce) {
			weight = 0.1
		} else {
			w.triedAt, w.triedTook = ev.Time.UnixNano(), ev.Took
		}
		if !prev.rejected {
			w.movedOn += weight
		} else if !again || w.tries.Several(ev.Time, cur.pathHash) {
			w.retryLoops += weight
		}
	}
	// Error-feedback chasing: after a failure the client changes how
	// it encodes or structures the payload. For another resource, only
	// tricks tell that from what any client does: names differ in
	// whether they need escapes. A method that is accepted is no attempt
	// either: whoever creates a file asks whether it is there first.
	if prev.rejected {
		same := prev.resource == cur.resource
		switch {
		case prev.enc.Evasion() != cur.enc.Evasion(),
			same && prev.enc != cur.enc,
			same && cur.rejected && (prev.method != cur.method || prev.ctHash != cur.ctHash && cur.ctHash != 0):
			w.encodingShifts++
		}
	}
}

// rejectedShare returns how many of the latest eight requests to an endpoint the
// application rejected. With fewer than four there is little to go by.
func (w *Window) rejectedShare(pathHash uint64) float64 {
	n, rejected := 0, 0
	for i := w.recentN - 1; i >= max(0, w.recentN-recentRing) && n < 8; i-- {
		if r := &w.recent[i%recentRing]; r.pathHash == pathHash && !r.held {
			if n++; r.rejected {
				rejected++
			}
		}
	}
	return float64(rejected) / float64(max(n, 4))
}

// retryGap is the longest gap between a failure and a retry that counts as
// part of an automated loop.
const retryGap = 10 * time.Second

// atOnce is the longest time in which a page sends the requests it begins with.
const atOnce = time.Second

// Verb returns the method that a request to an endpoint counts under: the name
// itself for those that HTTP and WebDAV clients use, and one for all others. An
// application takes them for the same, or refuses them, and anybody can make up
// another for each request.
func Verb(method string) string {
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "QUERY",
		"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "SEARCH", "MKCALENDAR":
		return method
	}
	return "?"
}

func methodCode(m string) uint8 {
	switch m {
	case "GET":
		return 1
	case "POST":
		return 2
	case "PUT":
		return 3
	case "DELETE":
		return 4
	case "PATCH":
		return 5
	case "HEAD":
		return 6
	case "OPTIONS":
		return 7
	}
	return 8
}

func (w *Window) summary(k Key, now int64) Summary {
	s := Summary{Key: k, FirstSeen: time.Unix(0, w.FirstSeen), LastSeen: time.Unix(0, w.LastSeen)}
	sec := now / int64(time.Second)
	for i := range w.short {
		b := &w.short[i]
		if b.slot > sec-shortBuckets && b.slot <= sec {
			s.ShortRequests += int(b.Requests)
			s.ShortErrors += int(b.Errors)
			s.ShortNotFound += int(b.NotFound)
			s.ShortRejected += int(b.Rejected)
			s.ShortDecoy += int(b.Decoy)
			s.ShortLoaded += int(b.Loaded)
			s.ShortHeld += int(b.Held)
		}
	}
	mn := now / int64(time.Minute)
	for i := range w.long {
		b := &w.long[i]
		if b.slot > mn-longBuckets && b.slot <= mn {
			s.LongRequests += int(b.Requests)
			s.LongErrors += int(b.Errors)
		}
	}
	gen := shortGen(now)
	s.DistinctPaths = w.paths.count(gen)
	s.DistinctSigs = w.sigs.count(gen)
	s.DistinctQKeys = w.queryKeys.count(gen)
	s.DistinctIPs = w.ips.count(gen)
	s.DistinctBadIPs = w.badIPs.count(gen)
	s.DistinctSess = w.sessions.count(gen)
	s.DistinctUAs = w.uas.count(gen)
	s.DistinctEstUAs = w.estUAs.count(gen)
	s.Distinct404 = w.notFound.count(gen)
	s.DistinctMade = w.made.count(gen)

	f := 1.0
	if w.lastDecay != 0 && now > w.lastDecay {
		f = math.Exp2(-float64(now-w.lastDecay) / float64(decayHalfLife))
	}
	s.RetryLoops = w.retryLoops * f
	s.MovedOn = w.movedOn * f
	s.EncodingShifts = w.encodingShifts * f
	s.SeqWalk = w.seqWalk * f

	return s
}

// fill copies gaps and recent requests into the summary's own buffers.
// Only gaps from the last minute count, so an old burst does not keep a
// client looking machine-fast.
func (w *Window) fill(s *Summary, now int64) {
	n := min(w.gapN, gapRing)
	s.Gaps = s.gapBuf[:0]
	cutoff := now - int64(time.Minute)
	for i := w.gapN - n; i < w.gapN; i++ {
		if w.gapAt[i%gapRing] < cutoff {
			continue // only gaps that ended in the last minute count
		}
		s.Gaps = append(s.Gaps, time.Duration(w.gaps[i%gapRing]))
	}
	rn := min(w.recentN, recentRing)
	s.Recent = s.recentBuf[:0]
	for i := w.recentN - rn; i < w.recentN; i++ {
		r := w.recent[i%recentRing]
		if r.at < cutoff {
			continue
		}
		s.Recent = append(s.Recent, RecentRequest{At: time.Unix(0, r.at), PathHash: r.pathHash, Sig: r.payload.Sig, Status: int(r.status), Encoding: r.enc, Asset: r.asset, HTML: r.html})
	}
}

// approxWindowBytes is a conservative upper bound on a Window's footprint,
// including map and list overhead, measured at the worst case (every exact
// distinct set just below the sketch switch, in both generations, about
// 10 KB), plus a share of the established-session set. TestStoreMemoryBound checks it.
const approxWindowBytes = 11 * 1024

// StoreOptions configure a Store.
type StoreOptions struct {
	// MaxSessionsPerIP stops new session keys being created for an IP that
	// already carries this many distinct sessions in the short window, so
	// one client churning session tokens cannot flush the store. Zero
	// means 64.
	MaxSessionsPerIP int
	MaxEntries       int           // hard cap on tracked keys
	MaxMemory        int64         // bytes; caps MaxEntries further
	IdleTTL          time.Duration // entries idle longer are swept
	Shards           int
}

// StoreStats are counters for metrics.
type StoreStats struct {
	Entries   int
	Evictions uint64
	Expired   uint64
	ByKind    map[KeyKind]int
}

// MemStore is the sharded, bounded, LRU state store.
type MemStore struct {
	drafts       *Drafts
	crowds       *Crowds
	maxSessPerIP int
	shards       []*shard
	perShard     int
	idle         time.Duration
	seed         maphash.Seed
	evictions    atomic.Uint64
	expired      atomic.Uint64
	now          func() time.Time
}

type shard struct {
	mu  sync.Mutex
	m   map[Key]*list.Element
	lru *list.List // front = most recent
}

type entry struct {
	key Key
	w   Window
}

// defaultEntries is the size of a store with no limit configured.
const defaultEntries = 10000

// NewStore returns a store bounded by both MaxEntries and MaxMemory.
func NewStore(o StoreOptions) *MemStore {
	if o.Shards <= 0 {
		o.Shards = 64
	}
	limit := o.MaxEntries
	if o.MaxMemory > 0 {
		if byMem := int(o.MaxMemory / approxWindowBytes); limit <= 0 || byMem < limit {
			limit = byMem
		}
	}
	if o.MaxEntries <= 0 && o.MaxMemory <= 0 {
		limit = defaultEntries
	}
	// Every shard needs room for all keys of one client, or they would evict
	// each other when they fall into the same one. A small store therefore
	// has fewer shards, not more entries than it was given.
	limit = max(limit, maxKinds)
	o.Shards = min(o.Shards, limit/maxKinds)
	if o.IdleTTL <= 0 {
		o.IdleTTL = 30 * time.Minute
	}
	if o.MaxSessionsPerIP <= 0 {
		o.MaxSessionsPerIP = 64
	}
	s := &MemStore{maxSessPerIP: o.MaxSessionsPerIP, perShard: limit / o.Shards, idle: o.IdleTTL, seed: maphash.MakeSeed(), now: time.Now, crowds: NewCrowds(), drafts: NewDrafts()}
	for i := 0; i < o.Shards; i++ {
		s.shards = append(s.shards, &shard{m: map[Key]*list.Element{}, lru: list.New()})
	}
	return s
}

// Capacity returns the maximum number of entries.
func (s *MemStore) Capacity() int { return s.perShard * len(s.shards) }

func (s *MemStore) shardFor(k Key) *shard {
	h := maphash.String(s.seed, k.Val) ^ uint64(k.Kind)*0x9e3779b97f4a7c15
	return s.shards[h%uint64(len(s.shards))]
}

// Observe folds an event into the window of each key. Keys are processed
// in KeyKind order, so the IP window is updated before any session key.
func (s *MemStore) Observe(ev *Event, keys []Key) {
	now := ev.Time.UnixNano()
	ipSessions := 0
	o := observation{crowds: s.crowds, drafts: s.drafts}
	for _, k := range keys {
		if k.Val == "" {
			continue
		}
		sh := s.shardFor(k)
		sh.mu.Lock()
		el, ok := sh.m[k]
		if ok {
			sh.lru.MoveToFront(el)
		} else if k.Kind == KeySession && ipSessions >= s.maxSessPerIP {
			// The IP is churning sessions: do not create more windows.
			sh.mu.Unlock()
			continue
		} else {
			for sh.lru.Len() >= s.perShard {
				back := sh.lru.Back()
				delete(sh.m, back.Value.(*entry).key)
				sh.lru.Remove(back)
				s.evictions.Add(1)
			}
			el = sh.lru.PushFront(&entry{key: k})
			sh.m[k] = el
		}
		w := &el.Value.(*entry).w
		o.kind = k.Kind
		w.observe(ev, now, s.seed, &o)
		if k.Kind == KeyIP {
			ipSessions = w.allSess.count(w.allSess.gen) // this event's session is in it, if it has one
		}
		sh.mu.Unlock()
	}
}

// Get returns a summary for k.
func (s *MemStore) Get(k Key) (Summary, bool) {
	return s.GetAt(k, s.now())
}

// GetAt returns a summary for k as of t.
func (s *MemStore) GetAt(k Key, t time.Time) (Summary, bool) {
	var out Summary
	ok := s.GetInto(k, t, &out)
	return out, ok
}

// GetInto fills out with the summary for k as of t, reusing its buffers.
func (s *MemStore) GetInto(k Key, t time.Time, out *Summary) bool {
	sh := s.shardFor(k)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	el, ok := sh.m[k]
	if !ok {
		return false
	}
	w := &el.Value.(*entry).w
	now := t.UnixNano()
	*out = w.summary(k, now)
	w.fill(out, now)
	return true
}

// Len returns the number of tracked keys.
func (s *MemStore) Len() int {
	n := 0
	for _, sh := range s.shards {
		sh.mu.Lock()
		n += len(sh.m)
		sh.mu.Unlock()
	}
	return n
}

// Stats returns store counters.
func (s *MemStore) Stats() StoreStats {
	st := StoreStats{Evictions: s.evictions.Load(), Expired: s.expired.Load(), ByKind: map[KeyKind]int{}}
	for _, sh := range s.shards {
		sh.mu.Lock()
		for k := range sh.m {
			st.ByKind[k.Kind]++
		}
		st.Entries += len(sh.m)
		sh.mu.Unlock()
	}
	return st
}

// Sweep removes entries idle longer than the idle TTL. Because each shard
// is in LRU order, the sweep stops at the first live entry.
func (s *MemStore) Sweep(now time.Time) int {
	cutoff := now.Add(-s.idle).UnixNano()
	removed := 0
	for _, sh := range s.shards {
		sh.mu.Lock()
		for {
			back := sh.lru.Back()
			if back == nil || back.Value.(*entry).w.LastSeen >= cutoff {
				break
			}
			delete(sh.m, back.Value.(*entry).key)
			sh.lru.Remove(back)
			removed++
		}
		sh.mu.Unlock()
	}
	s.expired.Add(uint64(removed))
	return removed
}

// Top returns up to n keys of the given kind with the most requests in the
// short window. Used by the admin API.
func (s *MemStore) Top(kind KeyKind, n int) []Summary {
	now := s.now().UnixNano()
	var out []Summary
	for _, sh := range s.shards {
		sh.mu.Lock()
		for k, el := range sh.m {
			if k.Kind == kind {
				out = append(out, el.Value.(*entry).w.summary(k, now))
			}
		}
		sh.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ShortRequests > out[j].ShortRequests })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

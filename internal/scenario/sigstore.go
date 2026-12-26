package scenario

import (
	"container/list"
	"hash/fnv"
	"hash/maphash"
	"slices"
	"strconv"
	"strings"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// sigStore remembers per group value and groupby field what the group sent
// to its endpoints and how it fared, shared by all scenarios, so
// evt.PayloadChanged and evt.OftenRejected do not force every scenario to
// create per-group state for every event. It is bounded by an LRU.
type sigStore struct {
	max  int
	m    map[string]*list.Element
	lru  *list.List
	seed maphash.Seed
}

type sigEntry struct {
	key  string
	last []endpointSig // latest first, at most maxEndpoints
	// refused are the payloads that were rejected, whatever the endpoint, oldest
	// first, at most maxRefused.
	refused []uint32
	tries   scoring.Tries
}

// endpointSig is the signature of the latest payload sent to an endpoint, and
// the share of the latest requests to it that the application rejected.
type endpointSig struct {
	endpoint, sig uint64
	rejected      float32
}

// history is what an event looks like next to those of its group before it.
type history struct {
	changed  bool // the payload differs materially from the one before, and from those rejected before
	rejected bool // the application often rejects the group here
}

// index numbers the four kinds of history.
func (h history) index() (i int) {
	if h.changed {
		i |= 1
	}
	if h.rejected {
		i |= 2
	}
	return i
}

const (
	// rejectedWeight is that of the latest request in the share of rejected
	// ones: about the last ten count.
	rejectedWeight = 0.2
	// oftenRejected is reached with the second rejection in a row, and by a
	// client that has every other request rejected. One that has one in ten
	// rejected does not get there.
	oftenRejected = 0.3
)

// maxEndpoints bounds the endpoints remembered for a group. A page makes
// requests to many at once, and a client that probes one goes back to it.
const maxEndpoints = 16

// maxRefused bounds the rejected payloads remembered for a group. It is more
// than a page shows at once.
const maxRefused = 64

// seen records a request to the endpoint and compares it with those before
// it. The first one that an endpoint gets differs from none. One that is like
// one that was rejected before changes nothing, either, unless the client tries
// out one thing after another (scoring.Tries): a dashboard whose source of data
// is down asks for the same again and again, in turn. payload is an exact hash
// of endpoint and payload.
func (e *sigEntry) seen(ev *scoring.Event, endpoint uint64, payload uint32, rejected bool) (h history) {
	sig := ev.PayloadSig
	i := slices.IndexFunc(e.last, func(x endpointSig) bool { return x.endpoint == endpoint })
	share := float32(0)
	switch {
	case i >= 0:
		share = e.last[i].rejected
		h = history{changed: scoring.SignaturesDiffer(e.last[i].sig, sig), rejected: share >= oftenRejected}
	case len(e.last) < maxEndpoints:
		e.last = append(e.last, endpointSig{})
		i = len(e.last) - 1
	default:
		i = maxEndpoints - 1
	}
	copy(e.last[1:i+1], e.last[:i])
	share *= 1 - rejectedWeight
	if rejected {
		share += rejectedWeight
	}
	e.last[0] = endpointSig{endpoint: endpoint, sig: sig, rejected: share}
	if rejected {
		if slices.Contains(e.refused, payload) {
			h.changed = h.changed && e.tries.Several(ev.Time)
		} else {
			e.tries.Note(ev)
			if len(e.refused) >= maxRefused {
				e.refused = slices.Delete(e.refused, 0, 1)
			}
			e.refused = append(e.refused, payload)
		}
	}
	return h
}

// endpoint identifies what a request was sent to: the method and the path,
// with a wildcard for ids and for anything that does not look like a name,
// which is part of the payload: /items/7, /items/8' and /items/<b>/x are
// one endpoint, /items and /users are two.
func (s *sigStore) endpoint(ev *scoring.Event) uint64 {
	var h maphash.Hash
	h.SetSeed(s.seed)
	_, _ = h.WriteString(ev.Method)
	for seg := range strings.SplitSeq(ev.Path, "/") {
		_ = h.WriteByte('/')
		id := seg == "{int}" || seg == "{uuid}" || seg == "{hex}" || seg == "{b64}"
		if !id && plainName(seg) {
			_, _ = h.WriteString(seg)
			continue
		}
		_ = h.WriteByte('*')
		if !id {
			break // a payload may contain slashes
		}
	}
	return h.Sum64()
}

// plainName reports whether a path segment looks like a name: letters in any
// alphabet, digits, and the punctuation that names of routes are made with.
func plainName(seg string) bool {
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c < 0x80 && (c < '0' || c > '9') && (c|0x20 < 'a' || c|0x20 > 'z') && strings.IndexByte("-_.~:@+,!()", c) < 0 {
			return false
		}
	}
	return true
}

func newSigStore(max int) *sigStore {
	if max <= 0 {
		max = 40000
	}
	return &sigStore{max: max, m: map[string]*list.Element{}, lru: list.New(), seed: maphash.MakeSeed()}
}

// groupKinds lists the groupby fields that history is kept for.
var groupKinds = []string{"evt.Client.IP", "evt.Client.CorrelationKey", "evt.SessionKey", "evt.Client.Prefix", "evt.Client.JA4"}

func groupKind(field string) string {
	if field == "" {
		return "evt.Client.IP"
	}
	return field
}

// history compares the event, per groupby field, with what the same group sent
// to the same endpoint before, and records it. Requests to different
// endpoints always differ, so they are not compared: a page that loads its
// data from ten of them has not changed anything.
func (s *sigStore) history(ev *scoring.Event, e *Evt) map[string]history {
	out := make(map[string]history, len(groupKinds))
	endpoint := s.endpoint(ev)
	payload := uint32(maphash.Comparable(s.seed, [3]uint64{endpoint, ev.PayloadSig, ev.PayloadHash})) // #nosec G115 -- a hash
	for _, k := range groupKinds {
		v := groupFields[k](e)
		if v == "" {
			continue
		}
		key := k + "\x00" + v
		if el, ok := s.m[key]; ok {
			s.lru.MoveToFront(el)
			out[k] = el.Value.(*sigEntry).seen(ev, endpoint, payload, e.Rejected)
			continue
		}
		for s.lru.Len() >= s.max {
			back := s.lru.Back()
			delete(s.m, back.Value.(*sigEntry).key)
			s.lru.Remove(back)
		}
		ent := &sigEntry{key: key}
		ent.seen(ev, endpoint, payload, e.Rejected)
		s.m[key] = s.lru.PushFront(ent)
	}
	return out
}

// hash returns a hash of the scenario's full definition, used to decide
// whether state can survive a reload.
func (s *Scenario) hash() uint64 {
	h := fnv.New64a()
	w := func(parts ...string) {
		for _, p := range parts {
			_, _ = h.Write([]byte(p))
			_, _ = h.Write([]byte{0})
		}
	}
	d := s.Def
	w(d.Name, d.Type, strconv.Itoa(d.Version), d.Filter, d.GroupBy, d.Distinct, d.ClearedBy, strconv.FormatInt(int64(d.Burst), 10), d.Spread, strconv.Itoa(d.MinSpread), strconv.Itoa(d.Capacity),
		strconv.FormatInt(int64(d.Leak), 10), strconv.FormatInt(int64(d.Window), 10), strconv.Itoa(d.Threshold),
		strconv.Itoa(d.MinDistinct), strconv.FormatInt(int64(d.ReentryGuard), 10), d.Decision.Others, s.Source, s.Origin)
	for _, st := range d.Steps {
		w(st.Name, st.Filter, strconv.Itoa(st.Count), strconv.FormatInt(int64(st.Window), 10), strconv.FormatInt(int64(st.MaxGap), 10))
	}
	return h.Sum64()
}

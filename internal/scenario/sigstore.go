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

// sigStore remembers the previous payload signatures per group value and
// groupby field, shared by all scenarios, so evt.PayloadChanged does not
// force every scenario to create per-group state for every event. It is
// bounded by an LRU.
type sigStore struct {
	max  int
	m    map[string]*list.Element
	lru  *list.List
	seed maphash.Seed
}

type sigEntry struct {
	key  string
	last []endpointSig // latest first, at most maxEndpoints
}

// endpointSig is the signature of the latest payload sent to an endpoint.
type endpointSig struct{ endpoint, sig uint64 }

// maxEndpoints bounds the endpoints remembered for a group. A page makes
// requests to many at once, and a client that probes one goes back to it.
const maxEndpoints = 16

// seen records sig as the latest payload for the endpoint and reports
// whether it differs materially from the one before. The first payload an
// endpoint gets differs from none.
func (e *sigEntry) seen(endpoint, sig uint64) (changed bool) {
	i := slices.IndexFunc(e.last, func(x endpointSig) bool { return x.endpoint == endpoint })
	switch {
	case i >= 0:
		changed = scoring.SignaturesDiffer(e.last[i].sig, sig)
	case len(e.last) < maxEndpoints:
		e.last = append(e.last, endpointSig{})
		i = len(e.last) - 1
	default:
		i = maxEndpoints - 1
	}
	copy(e.last[1:i+1], e.last[:i])
	e.last[0] = endpointSig{endpoint: endpoint, sig: sig}
	return changed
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

// groupKinds lists the groupby fields PayloadChanged is computed for.
var groupKinds = []string{"evt.Client.IP", "evt.Client.CorrelationKey", "evt.SessionKey", "evt.Client.Prefix", "evt.Client.JA4"}

func groupKind(field string) string {
	if field == "" {
		return "evt.Client.IP"
	}
	return field
}

// changed returns, per groupby field, whether this event's payload differs
// materially from the previous one the same group sent to the same endpoint,
// and records it. Requests to different endpoints always differ, so they are
// not compared: a page that loads its data from ten of them has not changed
// anything.
func (s *sigStore) changed(ev *scoring.Event, e *Evt) map[string]bool {
	out := make(map[string]bool, len(groupKinds))
	endpoint := s.endpoint(ev)
	for _, k := range groupKinds {
		v := groupFields[k](e)
		if v == "" {
			continue
		}
		key := k + "\x00" + v
		if el, ok := s.m[key]; ok {
			s.lru.MoveToFront(el)
			out[k] = el.Value.(*sigEntry).seen(endpoint, ev.PayloadSig)
			continue
		}
		for s.lru.Len() >= s.max {
			back := s.lru.Back()
			delete(s.m, back.Value.(*sigEntry).key)
			s.lru.Remove(back)
		}
		s.m[key] = s.lru.PushFront(&sigEntry{key: key, last: []endpointSig{{endpoint, ev.PayloadSig}}})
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
	w(d.Name, d.Type, strconv.Itoa(d.Version), d.Filter, d.GroupBy, d.Distinct, d.Spread, strconv.Itoa(d.MinSpread), strconv.Itoa(d.Capacity),
		strconv.FormatInt(int64(d.Leak), 10), strconv.FormatInt(int64(d.Window), 10), strconv.Itoa(d.Threshold),
		strconv.Itoa(d.MinDistinct), strconv.FormatInt(int64(d.ReentryGuard), 10), s.Source, s.Origin)
	for _, st := range d.Steps {
		w(st.Name, st.Filter, strconv.Itoa(st.Count), strconv.FormatInt(int64(st.Window), 10), strconv.FormatInt(int64(st.MaxGap), 10))
	}
	return h.Sum64()
}

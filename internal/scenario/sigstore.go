package scenario

import (
	"container/list"
	"hash/fnv"
	"strconv"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// sigStore remembers the previous payload signature per group value and
// groupby field, shared by all scenarios, so evt.PayloadChanged does not
// force every scenario to create per-group state for every event. It is
// bounded by an LRU.
type sigStore struct {
	max int
	m   map[string]*list.Element
	lru *list.List
}

type sigEntry struct {
	key string
	sig uint64
}

func newSigStore(max int) *sigStore {
	if max <= 0 {
		max = 40000
	}
	return &sigStore{max: max, m: map[string]*list.Element{}, lru: list.New()}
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
// materially from the previous event of the same group, and records it.
func (s *sigStore) changed(ev *scoring.Event, e *Evt) map[string]bool {
	out := make(map[string]bool, len(groupKinds))
	for _, k := range groupKinds {
		v := groupFields[k](e)
		if v == "" {
			continue
		}
		key := k + "\x00" + v
		if el, ok := s.m[key]; ok {
			s.lru.MoveToFront(el)
			ent := el.Value.(*sigEntry)
			out[k] = scoring.SignaturesDiffer(ent.sig, ev.PayloadSig)
			ent.sig = ev.PayloadSig
			continue
		}
		for s.lru.Len() >= s.max {
			back := s.lru.Back()
			delete(s.m, back.Value.(*sigEntry).key)
			s.lru.Remove(back)
		}
		s.m[key] = s.lru.PushFront(&sigEntry{key: key, sig: ev.PayloadSig})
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
	w(d.Name, d.Type, strconv.Itoa(d.Version), d.Filter, d.GroupBy, d.Distinct, strconv.Itoa(d.Capacity),
		strconv.FormatInt(int64(d.Leak), 10), strconv.FormatInt(int64(d.Window), 10), strconv.Itoa(d.Threshold),
		strconv.Itoa(d.MinDistinct), strconv.FormatInt(int64(d.ReentryGuard), 10), s.Source, s.Origin)
	for _, st := range d.Steps {
		w(st.Name, st.Filter, strconv.Itoa(st.Count), strconv.FormatInt(int64(st.Window), 10), strconv.FormatInt(int64(st.MaxGap), 10))
	}
	return h.Sum64()
}

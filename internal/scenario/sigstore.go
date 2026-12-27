package scenario

import (
	"container/list"
	"hash/fnv"
	"hash/maphash"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// sigStore remembers per group value and groupby field what the group sent
// to its endpoints and how it fared, shared by all scenarios, so
// evt.PayloadChanged and the like do not force every scenario to
// create per-group state for every event. It is bounded by an LRU.
type sigStore struct {
	failing map[string]*failing // by host
	max     int
	used    int // about what the entries take up, in bytes
	m       map[string]*list.Element
	lru     *list.List
	seed    maphash.Seed
	crowds  *scoring.Crowds
	drafts  *scoring.Drafts
}

type sigEntry struct {
	key  string
	size int           // what it took up when it was last measured
	last []endpointSig // latest first, at most maxEndpoints
	// folders have the latest last, at most maxEndpoints: each page that is looked
	// up by its name is an endpoint of its own.
	folders []folderSig
	// refused is the share of about the latest siteOf requests, wherever they went,
	// that the application rejected, and asked how many there have been, at most siteOf.
	refused float32
	asked   uint8
	// made is the share of the latest requests that created something.
	made float32
	// guesses are those at forms.
	guesses scoring.Guesses
	// retries are those where the answer says nothing.
	retries *scoring.Retries
}

// endpointSig is the signature of the latest payload sent to an endpoint, and
// the share of the latest requests to it that the application rejected.
type endpointSig struct {
	endpoint uint64
	payload  scoring.PayloadID
	rejected float32
	longer   float32 // the same share, but of more requests: about the latest longerOf
	n        uint8   // how many there have been, at most longerOf
	served   bool    // the application has accepted a request there
}

// folderSig is the share of the latest requests for something in a folder that the
// application rejected, like that of an endpoint.
type folderSig struct {
	folder uint64
	longer float32
	n      uint8
}

// lookUp records a request for something in a folder, and reports whether the
// application has accepted most of those before it.
func (e *sigEntry) lookUp(folder uint64, rejected bool) (accepted bool) {
	x := folderSig{folder: folder}
	if i := slices.IndexFunc(e.folders, func(y folderSig) bool { return y.folder == folder }); i >= 0 {
		x = e.folders[i]
		e.folders = slices.Delete(e.folders, i, i+1)
	} else if len(e.folders) >= maxEndpoints {
		e.folders = slices.Delete(e.folders, 0, 1)
	}
	accepted = x.longer <= mostAccepted && x.n >= minAccepted
	x.n = min(x.n+1, longerOf)
	if x.longer -= x.longer / float32(x.n); rejected {
		x.longer += 1 / float32(x.n)
	}
	e.folders = append(e.folders, x)
	return accepted
}

// visit records a request to the site, and reports whether the application has
// accepted nearly all of those before it, and whether there have been enough to say.
// What belongs to a page, was neither accepted nor refused, or is excused, does not
// count.
func (e *sigEntry) visit(ev *scoring.Event, rejected, excused bool) (welcome, enough bool) {
	welcome, enough = e.refused <= siteRefused, e.asked >= minAccepted
	if excused || ev.IsAsset || !rejected && (ev.Status < 200 || ev.Status >= 400) {
		return welcome, enough
	}
	e.asked = min(e.asked+1, siteOf)
	if e.refused -= e.refused / float32(e.asked); rejected {
		e.refused += 1 / float32(e.asked)
	}
	return welcome, enough
}

// folder identifies where the last part of a path is, and the method, or returns 0
// at the top of the site: there are pages of all kinds.
func (s *sigStore) folder(ev *scoring.Event) uint64 {
	path := strings.ToLower(ev.Path)
	i := strings.LastIndexByte(path, '/')
	if i <= 0 {
		return 0
	}
	return maphash.String(s.seed, scoring.Verb(ev.Method)+" "+path[:i])
}

// history is what an event looks like next to those of its group before it.
type history struct {
	changed  bool // the payload differs from the one before
	similar  bool // but not much
	rejected bool // the application often rejects the group here, and not for what somebody among many mistypes
	accepted bool // it accepts most of what the group sends here, or if it has not got this, asks for next to it
	guess    bool // another password for a user, see scoring.Guesses; similar if that is not sure
	sprayed  bool // the same password for another user, see scoring.Guesses
	served   bool // it has accepted a request of the group here before; see Evt.ServedBefore
	creates  bool // much of what the group sends creates something
	retried  bool // the same request with another password, see scoring.Retries
}

// index numbers the kinds of history.
func (h history) index() (i int) {
	if h.changed {
		i |= 1
	}
	if h.rejected {
		i |= 2
	}
	if h.similar {
		i |= 4
	}
	if h.guess {
		i |= 8
	}
	if h.sprayed {
		i |= 16
	}
	if h.creates {
		i |= 32
	}
	if h.retried {
		i |= 64
	}
	if h.accepted {
		i |= 128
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
	// longerOf is about how many requests make up the longer share. Where a
	// department sends the same form all day, or many visitors do, two rejections in
	// a row are nothing special. mostAccepted is the longer share up to which most
	// is accepted, once there have been minAccepted requests. Passwords have rules
	// of their own, see scoring.Crowds.
	longerOf     = 16
	mostAccepted = 0.375
	minAccepted  = 8
	// siteOf and siteRefused are the same for all that an address asks the site for.
	siteOf      = 32
	siteRefused = 0.125
	// madeWeight is that of the latest request in the share of those that create
	// something, and oftenCreates is what a program reaches with the second thing
	// that it creates. It looks whether each is there before.
	madeWeight   = 0.1
	oftenCreates = 0.15
)

// maxEndpoints bounds the endpoints remembered for a group. A page makes
// requests to many at once, and a client that probes one goes back to it.
const maxEndpoints = 16

// seen records a request to the endpoint and compares it with those before
// it. The first one that an endpoint gets differs from none. What Bindii
// answered did not get there, and says nothing about how the client fares.
//
// A draft says nothing about how it fares either, and the first of that form does not
// any more.
func (e *sigEntry) seen(ev *scoring.Event, endpoint uint64, rejected bool, draft scoring.Draft) (h history) {
	h.creates = e.made >= oftenCreates
	if !ev.ByBindii {
		if e.made *= 1 - madeWeight; ev.Created() {
			e.made += madeWeight
		}
	}
	payload := ev.PayloadID()
	verdict, typing := e.guesses.Note(ev), e.guesses.Typing(ev)
	guess := verdict >= scoring.PerhapsGuess
	rejected = rejected || guess
	accepted := ev.Status >= 200 && ev.Status < 300 && !rejected
	i := slices.IndexFunc(e.last, func(x endpointSig) bool { return x.endpoint == endpoint })
	share, longer, n := float32(0), float32(0), uint8(0)
	if i >= 0 {
		share, longer, n = e.last[i].rejected, e.last[i].longer, e.last[i].n
		change := e.last[i].payload.Change(payload).Tells(float64(share))
		if typing && change == scoring.Different {
			change = scoring.Similar
		}
		h.changed, h.similar, h.rejected, h.served = change != scoring.Same, change == scoring.Similar, share >= oftenRejected && (longer > mostAccepted || ev.Guess() != 0), e.last[i].served
		h.accepted = longer <= mostAccepted && n >= minAccepted
	}
	switch {
	case ev.ByBindii:
		return h
	case i >= 0:
	case len(e.last) < maxEndpoints:
		e.last = append(e.last, endpointSig{})
		i = len(e.last) - 1
	default:
		i = maxEndpoints - 1
	}
	copy(e.last[1:i+1], e.last[:i])
	if draft.Second {
		share = max(share-rejectedWeight, 0)
		longer = max(longer-1/float32(max(n, 1)), 0)
	}
	if !draft.Typed {
		n = min(n+1, longerOf)
		share *= 1 - rejectedWeight
		longer -= longer / float32(n)
		if rejected {
			share += rejectedWeight
			longer += 1 / float32(n)
		}
	}
	e.last[0] = endpointSig{endpoint: endpoint, payload: payload, rejected: share, longer: longer, n: n, served: h.served || accepted}
	h.guess, h.sprayed, h.retried = guess, verdict == scoring.Sprayed, false
	if ev.MayRetry() {
		if e.retries == nil {
			e.retries = &scoring.Retries{}
		}
		h.retried = e.retries.Note(ev)
	}
	h.similar = h.similar || verdict == scoring.PerhapsGuess
	return h
}

// endpoint identifies what a request was sent to: the method and the path,
// with a wildcard for ids and for anything that does not look like a name,
// which is part of the payload: /items/7, /items/8' and /items/<b>/x are
// one endpoint, /items and /users are two.
func (s *sigStore) endpoint(ev *scoring.Event) uint64 {
	var h maphash.Hash
	h.SetSeed(s.seed)
	_, _ = h.WriteString(scoring.Verb(ev.Method))
	for seg := range strings.SplitSeq(strings.ToLower(ev.Path), "/") { // many servers do not look at the case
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

// failing holds where and when an application last failed for what had worked
// before. See scoring.Event.Worked.
type failing [failingKept]struct {
	endpoint    uint64
	at, touched time.Time // when it last failed for sure, and when it was last looked at
	// once are requests that had worked only once. Creating the same thing twice
	// fails as well, so a single one is no sign, but three different ones are.
	once [2]uint64
}

const (
	// failingEndpoints is how many have to fail for the whole application to
	// have an outage. One page may be broken for years.
	failingEndpoints = 3
	// failingKept is how many are remembered.
	failingKept = 8
	// failingFor is how long that is remembered.
	failingFor = 10 * time.Minute
	// maxFailing bounds the hosts remembered.
	maxFailing = 1024
)

// noteFailing remembers a request that worked before and does not any more.
func (s *sigStore) noteFailing(ev *scoring.Event) {
	if ev.Worked == 0 {
		return
	}
	f := s.failing[ev.Host]
	if f == nil {
		for old := range s.failing { // any, as the order is random
			if len(s.failing) < maxFailing {
				break
			}
			delete(s.failing, old)
		}
		f = &failing{}
		s.failing[ev.Host] = f
	}
	endpoint, x := s.endpoint(ev), &f[0]
	for i := range f {
		if f[i].endpoint == endpoint {
			x = &f[i]
			break
		}
		if f[i].touched.Before(x.touched) {
			x = &f[i]
		}
	}
	if x.endpoint != endpoint {
		x.endpoint, x.at, x.once = endpoint, time.Time{}, [2]uint64{}
	}
	if ev.Time.Sub(x.touched) > failingFor { // that was another time
		x.once = [2]uint64{}
	}
	x.touched = ev.Time
	if ev.Worked == 1 && ev.Time.Sub(x.at) > failingFor {
		for i, h := range x.once {
			if h == ev.PayloadHash {
				return
			}
			if h == 0 {
				x.once[i] = ev.PayloadHash
				return
			}
		}
	}
	x.at, x.once = ev.Time, [2]uint64{}
}

// outage reports whether the application has failed there lately for what had
// worked, or in several other places. Without that, its errors are what somebody
// gets who tries things out, from however many addresses. That others get errors
// for the same is no sign: they may all be one.
func (s *sigStore) outage(ev *scoring.Event) bool {
	f := s.failing[ev.Host]
	if f == nil {
		return false
	}
	endpoint, n := s.endpoint(ev), 0
	for i := range f {
		if ev.Time.Sub(f[i].at) > failingFor {
			continue
		}
		if n++; f[i].endpoint == endpoint {
			return true
		}
	}
	return n >= failingEndpoints
}

func newSigStore(max int) *sigStore {
	if max <= 0 {
		max = 40000
	}
	return &sigStore{max: max, m: map[string]*list.Element{}, lru: list.New(), seed: maphash.MakeSeed(), failing: map[string]*failing{}, crowds: scoring.NewCrowds(), drafts: scoring.NewDrafts()}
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
// data from ten of them has not changed anything. It tells as well what is
// no more than a mistake of one among many who sign in.
func (s *sigStore) history(ev *scoring.Event, e *Evt) map[string]history {
	s.noteFailing(ev)
	out := make(map[string]history, len(groupKinds))
	endpoint, folder := s.endpoint(ev), uint64(0)
	if !ev.ByBindii {
		folder = s.folder(ev)
	}
	draft := s.drafts.Note(ev, endpoint)
	known := false // whether the address has asked for enough itself
	for _, k := range groupKinds {
		v := groupField(k)(e)
		if v == "" {
			continue
		}
		key := k + "\x00" + v
		el, ok := s.m[key]
		if ok {
			s.lru.MoveToFront(el)
		} else {
			for s.lru.Len() >= s.max {
				s.drop(s.lru.Back())
			}
			el = s.lru.PushFront(&sigEntry{key: key})
			s.m[key] = el
		}
		ent := el.Value.(*sigEntry)
		h := ent.seen(ev, endpoint, e.Rejected, draft)
		if folder != 0 && !draft.Typed && ent.lookUp(folder, e.Rejected || h.guess) && ev.Status == http.StatusNotFound {
			h.accepted = true
		}
		if (k == "evt.Client.IP" || k == "evt.Client.CorrelationKey") && !ev.ByBindii {
			welcome, enough := ent.visit(ev, e.Rejected || h.guess, draft.Typed || h.accepted && e.mild(h.guess))
			if !known { // the address comes first
				e.MostlyAccepted = welcome && enough
			}
			known = known || enough || !welcome // or has been refused already
		}
		n := ent.takes()
		s.used += n - ent.size
		ent.size = n
		out[k] = h
	}
	if h, ok := out["evt.Client.CorrelationKey"]; ok && out["evt.Client.IP"].rejected {
		e.alone = !h.rejected && e.Evasion == ""
		h.rejected = true // others with the same browser may do well, but not this one
		out["evt.Client.CorrelationKey"] = h
	}
	if draft.GoesOn { // somebody fills in a form, and tries nothing out
		for k, h := range out {
			h.similar = h.similar || h.changed
			h.changed = h.changed && !draft.Typed // however many are at it
			out[k] = h
		}
	}
	rejected := e.Rejected || out["evt.Client.IP"].guess
	e.crowd = s.crowds.SameBrowser(ev, endpoint, rejected)
	if s.crowds.SameAddress(ev, endpoint, rejected) {
		for k, h := range out {
			h.rejected = false // nobody tries anything out
			out[k] = h
		}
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

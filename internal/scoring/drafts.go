package scoring

import (
	"bytes"
	"cmp"
	"encoding/json"
	"hash/maphash"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Drafts knows forms that are not complete yet. Many pages send what is there to
// be checked while somebody fills in a form, after each field or each few letters,
// and the application refuses it until all is right. Nobody tries anything out that
// way. Each of them goes on with one before: nothing that was in a field is
// gone, there is only more. Whoever does try things out puts something else there.
//
// A few people may be at it behind one address, so it can go on with any of the
// latest.
type Drafts struct {
	mu       sync.Mutex
	seed     maphash.Seed
	cur, old map[uint64]*desk // by address and endpoint
	fields   int              // of all drafts in cur
	// begun are when an address has begun its latest forms, at whatever endpoint:
	// whoever tries things out may have several to go to.
	begun, oldBegun map[uint64]*starts
}

// starts are when the latest forms were begun, and when the first of a form was
// last taken back.
type starts struct{ begun, taken latest }

// latest are the times of the latest maxStarts of something, in nanoseconds.
type latest struct {
	at   [maxStarts]int64
	next int
}

// add records one more, and reports whether there were fewer than maxStarts within a minute.
func (l *latest) add(now int64) bool {
	oldest := &l.at[l.next%maxStarts]
	few := now-*oldest > int64(time.Minute)
	*oldest = now
	l.next++
	return few
}

// startsOf returns when an address has begun its latest forms.
func (d *Drafts) startsOf(host string) *starts {
	key := maphash.String(d.seed, host)
	s := d.begun[key]
	if s == nil {
		if s = d.oldBegun[key]; s == nil {
			s = &starts{}
		}
		if d.begun == nil || len(d.begun) >= maxDesks {
			d.begun, d.oldBegun = map[uint64]*starts{}, d.begun
		}
		d.begun[key] = s
	}
	return s
}

// desk has the latest drafts of an address for an endpoint, the latest last.
type desk struct {
	drafts []draft
	// seen are the latest different forms, those that began one and those that went on.
	seen  []uint32
	names []uint32 // of all fields there have been
	// goOn is the share of the latest that went on with one before, of n at most
	// draftsOf. Among what somebody tries out there is always something that has all
	// of an earlier one. When people fill in forms, nearly all do.
	goOn float32
	n    uint8
}

type draft struct {
	fields []field // by name
	secret uint64  // Event.guess: for passwords there are other rules
	where  uint64  // Event.draftAt: whoever fills in a form does not change the address
	steps  int     // that it has taken
	since  int64   // when the first of them was, in nanoseconds
	// begun is whether one of the steps was new when the form began, and not only
	// what goes on with it. An empty form before each try would make all of them free.
	begun bool
	// first is whether it is the first of a form, and one of those that are free.
	first bool
	// by is who sent it: it counts for them, so nobody else can take it back. The
	// session does not matter, as it may begin with the first answer.
	by uint64
}

type field struct {
	name, value uint32 // hashes
	n           uint16 // how long the value is
}

const (
	// maxDraft is how large a form can be, in bytes, and maxDraftFields how many
	// fields there can be, for an address at an endpoint: somebody who looks for
	// fields that the application knows could add one after another.
	maxDraft       = 8 << 10
	maxDraftFields = 40
	// maxDraftName is how long all the names on the way to a value are.
	maxDraftName = 512
	// typing is how long somebody takes at least for each, on average: a page may
	// send every letter, but a program that waits for nothing is faster.
	typing = 100 * time.Millisecond
	// draftsOf is of about how many drafts the share is taken, and mostGoOn what it
	// has to be. The second one of a form gets there.
	draftsOf = 16
	mostGoOn = 0.5
	// maxDrafts is how many people are at it at the same time.
	maxDrafts = 12
	// maxSeen is how many forms are known again: as many as a scenario remembers.
	maxSeen = 128
	// maxStarts is how many forms people behind an address begin within a minute.
	// Whoever sends more things and adds a little to each tries them out.
	maxStarts = 12
	// maxDesks bounds the places remembered, as in Crowds.
	maxDesks = 2048
	// maxFields bounds the fields of all drafts, of which each takes up 12 bytes.
	maxFields = 200_000
)

// NewDrafts returns an empty memory.
func NewDrafts() *Drafts { return &Drafts{seed: maphash.MakeSeed()} }

// formValue is what is in a field.
type formValue struct{ name, value string }

// readDraft returns the fields of a form that the application has refused as not
// valid, or nothing if it is no form, or too large.
func (ev *Event) readDraft(body []byte) (all []formValue) {
	switch {
	case ev.Status != 400 && ev.Status != 422, ev.Method != "POST" && ev.Method != "PUT" && ev.Method != "PATCH", len(body) == 0 || len(body) > maxDraft:
		return nil
	case ev.ContentType == "application/x-www-form-urlencoded":
		form, err := url.ParseQuery(string(body))
		if err != nil {
			return nil
		}
		for name, values := range form {
			for i, v := range values {
				all = append(all, formValue{name + "\x00" + strconv.Itoa(i), v})
			}
		}
	case ev.ContentType == "application/json" || strings.HasSuffix(ev.ContentType, "+json"):
		d := json.NewDecoder(bytes.NewReader(body))
		d.UseNumber()
		var doc any
		if d.Decode(&doc) != nil || d.More() || sameNameTwice(body) {
			return nil
		}
		all = flatten(nil, "", doc)
	}
	if len(all) > maxDraftFields {
		return nil
	}
	return all
}

// timeNames are what pages call the time that they add.
var timeNames = map[string]bool{"_": true, "_t": true, "t": true, "ts": true, "_ts": true, "_dc": true, "cb": true, "timestamp": true, "nocache": true, "cachebuster": true}

// withoutTime returns a query without the values that are the time, in seconds or
// milliseconds: some pages add it to each request, so that nothing is cached. Only what
// is named like that is left out, as there are applications with orders that have the
// time for a number, and somebody may try those out.
func withoutTime(query string, now time.Time) string {
	parts := strings.Split(query, "&")
	for i, part := range parts {
		name, value, _ := strings.Cut(part, "=")
		n, err := strconv.ParseInt(value, 10, 64)
		if len(value) == 13 {
			n /= 1000
		}
		if err == nil && timeNames[strings.ToLower(name)] && (len(value) == 10 || len(value) == 13) && max(n-now.Unix(), now.Unix()-n) < 24*60*60 {
			parts[i] = name
		}
	}
	return strings.Join(parts, "&")
}

// sameNameTwice reports whether an object in a document has two values with the same
// name. Bindii sees the last of them, but the application may take the first.
func sameNameTwice(body []byte) bool {
	d := json.NewDecoder(bytes.NewReader(body))
	var names []map[string]struct{} // of the objects around, nil for a list
	name := false                   // whether the next one is a name
	for {
		t, err := d.Token()
		if err != nil {
			return false
		}
		if name && t != json.Delim('}') {
			s, _ := t.(string)
			if _, ok := names[len(names)-1][s]; ok {
				return true
			}
			names[len(names)-1][s], name = struct{}{}, false
			continue
		}
		switch t {
		case json.Delim('{'):
			names = append(names, map[string]struct{}{})
		case json.Delim('['):
			names = append(names, nil)
		case json.Delim('}'), json.Delim(']'):
			names = names[:len(names)-1]
		}
		name = len(names) > 0 && names[len(names)-1] != nil
	}
}

// flatten adds the values of a document, each with the names on the way to it.
// One with too many, or too deep in it, gets more than maxDraftFields.
func flatten(all []formValue, name string, doc any) []formValue {
	switch {
	case len(all) > maxDraftFields:
		return all
	case len(name) > maxDraftName:
		return make([]formValue, maxDraftFields+1)
	}
	switch x := doc.(type) {
	case map[string]any:
		for k, v := range x {
			all = flatten(all, name+"\x00"+k, v)
		}
	case []any:
		for i, v := range x {
			all = flatten(all, name+"\x01"+strconv.Itoa(i), v)
		}
	case string:
		all = append(all, formValue{name, x})
	case json.Number:
		all = append(all, formValue{name, x.String()})
	default: // a box that is on or off, or nothing
		all = append(all, formValue{name, ""})
	}
	return all
}

// Draft is what a form that the application has refused looks like next to those
// before it.
type Draft struct {
	// GoesOn is whether the address sends forms that somebody is still filling in:
	// nearly each of them is one that it has sent before, with more in it.
	GoesOn bool
	// Typed is whether this one does, and has grown no faster than somebody types.
	Typed bool
	// Second is whether it goes on with the first of a form, which nobody could tell
	// from something that is tried out. That is so for maxStarts a minute.
	Second bool
}

// Note records a form that the application has refused.
func (d *Drafts) Note(ev *Event, endpoint uint64) (is Draft) {
	if len(ev.draft) == 0 || ev.ByBindii || !ev.Client.IP.IsValid() || ev.tricks != 0 || ev.Encoding.Evasion() != 0 {
		return is
	}
	key := maphash.Comparable(d.seed, struct {
		host     string
		endpoint uint64
	}{ev.HostName(), endpoint})
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fields >= maxFields {
		d.cur, d.old, d.fields = map[uint64]*desk{}, d.cur, 0
	}
	at := d.cur[key]
	if at == nil {
		if at = d.old[key]; at == nil {
			at = &desk{}
		}
		if d.cur == nil || len(d.cur) >= maxDesks {
			d.cur, d.old, d.fields = map[uint64]*desk{}, d.cur, 0
		}
		d.cur[key] = at
		for _, x := range at.drafts {
			d.fields += len(x.fields)
		}
	}
	now := draft{secret: ev.guess(), where: ev.draftAt, steps: 1, since: ev.Time.UnixNano(), fields: make([]field, 0, len(ev.draft))}
	now.by = maphash.Comparable(d.seed, [3]string{ev.Client.IP.String(), ev.Client.CorrelationKey, ev.Client.JA4})
	values := make(map[uint32]string, len(ev.draft))
	for _, f := range ev.draft {
		x := field{name: d.hash(f.name), value: d.hash(f.value), n: uint16(len(f.value))} // #nosec G115 -- at most maxDraft
		now.fields, values[x.name] = append(now.fields, x), f.value
		if len(at.names) <= maxDraftFields && !slices.Contains(at.names, x.name) {
			at.names = append(at.names, x.name)
		}
	}
	if len(at.names) > maxDraftFields {
		return is
	}
	// The same once more is no more of it.
	slices.SortFunc(now.fields, func(a, b field) int { return cmp.Compare(a.name, b.name) })
	if slices.ContainsFunc(at.drafts, func(before draft) bool {
		return before.secret == now.secret && before.where == now.where && slices.Equal(before.fields, now.fields)
	}) {
		return is
	}
	i := slices.IndexFunc(at.drafts, func(before draft) bool {
		return before.secret == now.secret && before.where == now.where && !slices.ContainsFunc(before.fields, func(f field) bool {
			v, ok := values[f.name]
			return !ok || len(v) < int(f.n) || d.hash(v[:f.n]) != f.value
		})
	})
	form := uint32(maphash.Comparable(d.seed, [2]uint64{now.secret, now.where})) // #nosec G115 -- a hash
	for _, f := range now.fields {
		form = uint32(maphash.Comparable(d.seed, [3]uint32{form, f.name, f.value})) // #nosec G115 -- a hash
	}
	fresh := !slices.Contains(at.seen, form)
	if fresh {
		if len(at.seen) >= maxSeen {
			at.seen = slices.Delete(at.seen, 0, 1)
		}
		at.seen = append(at.seen, form)
	}
	free := i >= 0 && at.drafts[i].begun
	now.begun = free || fresh
	switch {
	case free:
	case !fresh: // many begin with the same letters, and nobody learns anything from that
		free = now.secret == 0
	default:
		// Another password or code is never a draft.
		free = d.startsOf(ev.HostName()).begun.add(ev.Time.UnixNano()) && now.secret == 0
	}
	now.first = free && i < 0
	at.n = min(at.n+1, draftsOf)
	at.goOn -= at.goOn / float32(at.n)
	if i >= 0 {
		at.goOn += 1 / float32(at.n)
		now.steps += at.drafts[i].steps
		now.since = at.drafts[i].since
		is.Second = at.drafts[i].first && at.drafts[i].by == now.by
		is.Typed = ev.Time.UnixNano()-now.since >= int64(now.steps-1)*int64(typing)
		d.fields -= len(at.drafts[i].fields)
		at.drafts = slices.Delete(at.drafts, i, i+1)
	} else if len(at.drafts) >= maxDrafts {
		d.fields -= len(at.drafts[0].fields)
		at.drafts = slices.Delete(at.drafts, 0, 1)
	}
	d.fields += len(now.fields)
	at.drafts = append(at.drafts, now)
	is.GoesOn = free && at.goOn >= mostGoOn
	is.Typed = is.Typed && is.GoesOn
	// It is worth as much as something that was accepted. Whoever sends the same few
	// forms again and again would hide among them what they try out.
	is.Second = is.Second && is.Typed && d.startsOf(ev.HostName()).taken.add(ev.Time.UnixNano())
	return is
}

func (d *Drafts) hash(s string) uint32 {
	return uint32(maphash.String(d.seed, s)) // #nosec G115 -- a hash
}

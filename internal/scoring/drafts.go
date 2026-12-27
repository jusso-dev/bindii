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
}

// desk has the latest drafts of an address for an endpoint, the latest last.
type desk struct {
	drafts []draft
	names  map[uint32]struct{} // of all fields there have been
	// goOn is the share of the latest that went on with one before, of n at most
	// draftsOf. Among what somebody tries out there is always something that has all
	// of an earlier one. When people fill in forms, nearly all do.
	goOn float32
	n    uint8
}

type draft struct {
	fields []field // by name
	secret uint64  // Event.guess: for passwords there are other rules
	steps  int     // that it has taken
}

type field struct {
	name, value uint32 // hashes
	n           int    // how long the value is
}

const (
	// maxDraft is how large a form can be, in bytes, and maxDraftFields how many
	// fields there can be, for an address at an endpoint: somebody who looks for
	// fields that the application knows could add one after another.
	maxDraft       = 8 << 10
	maxDraftFields = 40
	// maxSteps is how often a form is sent until it is complete.
	maxSteps = 150
	// draftsOf is of about how many drafts the share is taken, and mostGoOn what it
	// has to be. The second one of a form gets there.
	draftsOf = 16
	mostGoOn = 0.5
	// maxDrafts is how many people are at it at the same time.
	maxDrafts = 12
	// maxDesks bounds the places remembered, as in Crowds.
	maxDesks = 2048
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
		if d.Decode(&doc) != nil || d.More() {
			return nil
		}
		all = flatten(nil, "", doc)
	}
	if len(all) > maxDraftFields {
		return nil
	}
	return all
}

// flatten adds the values of a document, each with the names on the way to it.
func flatten(all []formValue, name string, doc any) []formValue {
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

// GoesOn records a form that the application has refused, and reports whether the
// address sends forms that somebody is still filling in: nearly each of them is one
// that it has sent before, with more in it.
func (d *Drafts) GoesOn(ev *Event, endpoint uint64) bool {
	if len(ev.draft) == 0 || ev.ByBindii || !ev.Client.IP.IsValid() || ev.tricks != 0 || ev.Encoding.Evasion() != 0 {
		return false
	}
	key := maphash.Comparable(d.seed, struct {
		host     string
		endpoint uint64
	}{ev.HostName(), endpoint})
	d.mu.Lock()
	defer d.mu.Unlock()
	at := d.cur[key]
	if at == nil {
		if at = d.old[key]; at == nil {
			at = &desk{names: map[uint32]struct{}{}}
		}
		if d.cur == nil || len(d.cur) >= maxDesks {
			d.cur, d.old = map[uint64]*desk{}, d.cur
		}
		d.cur[key] = at
	}
	now := draft{secret: ev.guess(), steps: 1}
	values := make(map[uint32]string, len(ev.draft))
	for _, f := range ev.draft {
		x := field{name: d.hash(f.name), value: d.hash(f.value), n: len(f.value)}
		now.fields, values[x.name] = append(now.fields, x), f.value
		if len(at.names) <= maxDraftFields {
			at.names[x.name] = struct{}{}
		}
	}
	if len(at.names) > maxDraftFields {
		return false
	}
	// The same once more is no more of it.
	slices.SortFunc(now.fields, func(a, b field) int { return cmp.Compare(a.name, b.name) })
	if slices.ContainsFunc(at.drafts, func(before draft) bool {
		return before.secret == now.secret && slices.Equal(before.fields, now.fields)
	}) {
		return false
	}
	i := slices.IndexFunc(at.drafts, func(before draft) bool {
		return before.secret == now.secret && before.steps < maxSteps && !slices.ContainsFunc(before.fields, func(f field) bool {
			v, ok := values[f.name]
			return !ok || len(v) < f.n || d.hash(v[:f.n]) != f.value
		})
	})
	at.n = min(at.n+1, draftsOf)
	at.goOn -= at.goOn / float32(at.n)
	if i >= 0 {
		at.goOn += 1 / float32(at.n)
		now.steps += at.drafts[i].steps
		at.drafts = slices.Delete(at.drafts, i, i+1)
	} else if len(at.drafts) >= maxDrafts {
		at.drafts = slices.Delete(at.drafts, 0, 1)
	}
	at.drafts = append(at.drafts, now)
	return at.goOn >= mostGoOn
}

func (d *Drafts) hash(s string) uint32 {
	return uint32(maphash.String(d.seed, s)) // #nosec G115 -- a hash
}

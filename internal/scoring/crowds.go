package scoring

import (
	"hash/maphash"
	"slices"
	"sync"
	"time"
)

// Crowds tells many people who sign in from one who guesses passwords. People may
// have the same browser, or be behind the same address, and at any time one or
// another mistypes a password. But for every two or three who get in, about one
// attempt is refused. Whoever guesses has many more of these, unless they have as
// many accounts of their own.
//
// It is only for signing in. Anybody can send good requests to other endpoints, as
// many as they like.
type Crowds struct {
	mu       sync.Mutex
	seed     maphash.Seed
	max      int
	cur, old map[uint64]*signIns // by what they have in common and the endpoint
}

// signIns are the attempts with the same browser, or from the same address. The
// first tally is quick to see that many have begun to guess, and in the second the
// accounts of an attacker count once, however often they are used.
type signIns [2]tally

// tally counts over one period and the one before.
type tally struct {
	period   int64
	cur, old count
}

type count struct {
	accounts int
	seen     map[uint32]struct{} // the names and passwords of the accounts
	// refused is how many attempts were refused, and by how many of them were
	// each address's, or each user's. It has as many of one as a person makes: it
	// is for the others that they are a crowd.
	refused int
	by      map[uint32]int
}

var tallyPeriods = [...]time.Duration{time.Minute, 10 * time.Minute}

const (
	// minAccounts is how many have to get in for them to be a crowd.
	minAccounts = 3
	// maxMistakes is how often somebody mistypes a password.
	maxMistakes = 4
	// maxCrowds bounds the places remembered. At least the latest of them are,
	// and at most twice as many. maxSeen bounds the names and passwords for each.
	maxCrowds = 4096
	maxSeen   = 1 << 16
)

// NewCrowds returns an empty memory.
func NewCrowds() *Crowds { return &Crowds{seed: maphash.MakeSeed(), max: maxCrowds} }

// SameBrowser records an attempt to sign in, and reports whether it was refused as
// it happens now and then to one of many visitors who have the same browser.
// rejected may say more than the event, which does not know another password for the
// same user.
func (c *Crowds) SameBrowser(ev *Event, endpoint uint64, rejected bool) bool {
	if ev.Client.CorrelationKey == "" || !ev.signsIn() {
		return false
	}
	host := uint32(maphash.String(c.seed, ev.HostName())) // #nosec G115 -- a hash
	crowd, _ := c.note(ev.Client.CorrelationKey, endpoint, host, false, ev, rejected)
	return crowd && rejected && ev.tricks == 0 && ev.Encoding.Evasion() == 0
}

// SameAddress records an attempt to sign in, and reports whether it was refused as
// it happens now and then to one of many people who sign in from the same address,
// a class for example, unless it is the same user again and again.
func (c *Crowds) SameAddress(ev *Event, endpoint uint64, rejected bool) bool {
	if !ev.Client.IP.IsValid() || !ev.signsIn() {
		return false
	}
	crowd, refused := c.note("|"+ev.HostName(), endpoint, ev.credentials.users[0], true, ev, rejected)
	return crowd && rejected && refused <= maxMistakes
}

// signsIn reports whether a user signs in with a password.
func (ev *Event) signsIn() bool {
	return ev.credentials.password != 0 && ev.credentials.users[0] != 0 && !ev.ByBindii
}

// account returns the names and passwords of whoever has got in, or nothing if that
// is not known. The form again, or a redirect back to it, may say that the password
// was wrong. If there are more names or passwords than are looked at, the right ones
// may not be among them.
func (ev *Event) account() (all []uint32) {
	c := &ev.credentials
	if ev.Status < 200 || ev.Status >= 400 || ev.formAgain || ev.sentBack || c.users[len(c.users)-1] != 0 || c.passwords[len(c.passwords)-1] != 0 {
		return nil
	}
	for _, x := range c.users {
		if x != 0 {
			all = append(all, x)
		}
	}
	for _, x := range c.passwords {
		if x != 0 {
			all = append(all, ^x)
		}
	}
	return all
}

// note records an attempt of an address, or of a user, and reports whether they are
// those of a crowd, and how often this one has been refused. forgiven says that it
// does not matter any more once they get in.
func (c *Crowds) note(common string, endpoint uint64, who uint32, forgiven bool, ev *Event, rejected bool) (crowd bool, refused int) {
	var account []uint32
	if !rejected {
		if account = ev.account(); len(account) == 0 {
			return false, 0 // nobody knows how it went
		}
	}
	key := maphash.Comparable(c.seed, struct {
		common   string
		endpoint uint64
	}{common, endpoint})
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.cur[key]
	if s == nil {
		if s = c.old[key]; s == nil {
			s = &signIns{}
		}
		if c.cur == nil || len(c.cur) >= c.max {
			c.cur, c.old = map[uint64]*signIns{}, c.cur
		}
		c.cur[key] = s
	}
	crowd = true
	for i, period := range tallyPeriods {
		var ok bool
		ok, refused = s[i].note(ev.Time.UnixNano()/int64(period), who, forgiven, account)
		crowd = crowd && ok
	}
	return crowd, refused
}

// note adds an attempt to the latest period, with the account if it got in, and
// reports whether there are about as many accounts as refusals, and how many of these
// were for this one. If there are few, somebody who mistypes the password again and
// again is no reason to doubt all others.
func (t *tally) note(period int64, who uint32, forgiven bool, account []uint32) (crowd bool, refused int) {
	switch {
	case period <= t.period: // or a late one
	case period == t.period+1:
		t.period, t.old, t.cur = period, t.cur, count{}
	default:
		*t = tally{period: period}
	}
	known := func(x uint32) bool {
		_, cur := t.cur.seen[x]
		_, old := t.old.seen[x]
		return cur || old
	}
	if len(account) > 0 && forgiven {
		delete(t.cur.by, who)
		delete(t.old.by, who)
	}
	switch {
	case max(len(t.cur.seen), len(t.cur.by)) >= maxSeen: // the count goes on as it is
	case len(account) == 0:
		if t.cur.by == nil {
			t.cur.by = map[uint32]int{}
		}
		if t.cur.by[who]++; t.cur.by[who] <= maxMistakes {
			t.cur.refused++
		}
	case !slices.ContainsFunc(account, known):
		if t.cur.seen == nil {
			t.cur.seen = map[uint32]struct{}{}
		}
		for _, x := range account {
			t.cur.seen[x] = struct{}{}
		}
		t.cur.accounts++
	}
	accounts := t.cur.accounts + t.old.accounts
	return accounts >= minAccounts && t.cur.refused+t.old.refused <= accounts+maxMistakes, t.cur.by[who] + t.old.by[who]
}

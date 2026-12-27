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
// attempt is refused. Whoever guesses has many more of these.
//
// It is only for signing in, and only compares requests that are alike in all but
// who signs in. Anybody can send good requests to other endpoints, or other ones to
// this, as many as they like. An attacker who has accounts gets a few guesses for
// each. The application decides whether somebody gets in: if it sends on whoever is
// signed in already, without a look at the password, one account can seem to be
// many. So the same user is not refused more than a few times by mistake, from
// wherever that is.
type Crowds struct {
	mu       sync.Mutex
	seed     maphash.Seed
	max      int
	cur, old map[place]*signIns
	entries  int   // in all of them, or more
	swept    int64 // when that was last put right, in minutes
}

// place is where people sign in: what they have in common, the endpoint, and what
// else is in the request.
type place struct{ common, endpoint, like uint64 }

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
	// accounts is how many got in, and refused how many attempts were refused. One
	// member, an address or a user, has no more of either than a person: it is for
	// the others that they are a crowd.
	accounts, refused int
	n                 map[mark]uint8 // how often there was each
}

// mark is a hash of something that is counted, with what it is.
type mark struct {
	of   uint32
	kind markKind
}

type markKind uint8

const (
	markUser     markKind = iota // who got in
	markPassword                 // with it; 16 bits are enough, and tell little to whoever reads the memory
	markIn                       // accounts of a member
	markOut                      // refusals of a member
	markRefused                  // refusals of a user, until they get in
)

var tallyPeriods = [...]time.Duration{time.Minute, 10 * time.Minute}

const (
	// minAccounts is how many have to get in for them to be a crowd.
	minAccounts = 3
	// maxMistakes is how often somebody mistypes a password.
	maxMistakes = 4
	// maxCrowds bounds the places remembered. At least the latest of them are,
	// and at most twice as many. maxMarks bounds the marks in all of them.
	maxCrowds = 4096
	maxMarks  = 1 << 20
)

// NewCrowds returns an empty memory.
func NewCrowds() *Crowds { return &Crowds{seed: maphash.MakeSeed(), max: maxCrowds} }

// SameBrowser records an attempt to sign in, and reports whether it was refused as
// it happens now and then to one of many visitors who have the same browser.
// rejected may say more than the event, which does not know another password for the
// same user.
func (c *Crowds) SameBrowser(ev *Event, endpoint uint64, rejected bool) bool {
	host := uint32(maphash.String(c.seed, ev.HostName())) // #nosec G115 -- a hash
	return ev.Client.CorrelationKey != "" && c.note(ev, endpoint, maphash.String(c.seed, ev.Client.CorrelationKey), host, rejected)
}

// SameAddress records an attempt to sign in, and reports whether it was refused as
// it happens now and then to one of many people who sign in from the same address,
// a class for example.
func (c *Crowds) SameAddress(ev *Event, endpoint uint64, rejected bool) bool {
	return ev.Client.IP.IsValid() && c.note(ev, endpoint, ^maphash.String(c.seed, ev.HostName()), ev.credentials.users[0], rejected)
}

// account returns marks of the names and passwords of whoever has got in, or nothing
// if that is not known. The form again, or a redirect back to it, may say that the
// password was wrong. If there are more names or passwords than are looked at, the
// right ones may not be among them.
func (ev *Event) account() (all []mark) {
	c := &ev.credentials
	if ev.Status < 200 || ev.Status >= 400 || ev.formAgain || ev.sentBack || c.users[len(c.users)-1] != 0 || c.passwords[len(c.passwords)-1] != 0 {
		return nil
	}
	for _, x := range c.users {
		if x != 0 {
			all = append(all, mark{x, markUser})
		}
	}
	for _, x := range c.passwords {
		if x != 0 {
			all = append(all, mark{x & 0xffff, markPassword})
		}
	}
	return all
}

// note records an attempt to sign in, and reports whether it is no more than a
// mistake: many others get in there, and the same user has not been refused again and
// again. Nor is there any trick in it.
func (c *Crowds) note(ev *Event, endpoint, common uint64, member uint32, rejected bool) bool {
	if ev.credentials.password == 0 || ev.credentials.users[0] == 0 || ev.like == 0 || ev.ByBindii {
		return false
	}
	var account []mark
	if !rejected {
		if account = ev.account(); len(account) == 0 {
			return false // nobody knows how it went
		}
	}
	at := place{common, endpoint, ev.like}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweep(ev.Time.UnixNano() / int64(time.Minute))
	s := c.cur[at]
	if s == nil {
		if s = c.old[at]; s == nil {
			s = &signIns{}
		}
		if c.cur == nil || len(c.cur) >= c.max {
			c.cur, c.old = map[place]*signIns{}, c.cur
		}
		c.cur[at] = s
	}
	mistake := rejected && ev.tricks == 0 && ev.Encoding.Evasion() == 0
	for i, period := range tallyPeriods {
		ok, added := s[i].note(ev.Time.UnixNano()/int64(period), member, ev.credentials.users[0], account, c.entries < maxMarks)
		mistake = mistake && ok
		c.entries += added
	}
	return mistake
}

// sweep drops the places where nobody has signed in lately, every ten minutes, and
// every minute while there are too many marks: most of them are over by then.
func (c *Crowds) sweep(minute int64) {
	if since := minute - c.swept; since < 1 || since < 10 && c.entries < maxMarks {
		return
	}
	c.swept, c.entries = minute, 0
	for _, all := range []map[place]*signIns{c.cur, c.old} {
		for at, s := range all {
			long := &s[len(s)-1]
			if minute/int64(tallyPeriods[len(s)-1]/time.Minute) > long.period+1 {
				delete(all, at)
				continue
			}
			for i := range s {
				c.entries += len(s[i].cur.n) + len(s[i].old.n)
			}
		}
	}
}

// note adds an attempt to the latest period, with the account if it got in, and
// reports whether it may be a mistake: there are about as many accounts as refusals,
// and few of these were for the same user. If there are few, somebody who mistypes the
// password again and again is no reason to doubt all others. added is how many marks
// there are more. Without room for them, nothing is a mistake.
func (t *tally) note(period int64, member, user uint32, account []mark, room bool) (mistake bool, added int) {
	switch {
	case period <= t.period: // or a late one
	case period == t.period+1:
		t.period, t.old, t.cur = period, t.cur, count{}
	default:
		*t = tally{period: period}
	}
	if !room {
		return false, 0
	}
	before := len(t.cur.n)
	if t.cur.n == nil {
		t.cur.n = map[mark]uint8{}
	}
	known := func(m mark) bool { return t.cur.n[m] > 0 || t.old.n[m] > 0 }
	add := func(m mark) uint8 {
		t.cur.n[m] = min(t.cur.n[m], 254) + 1
		return t.cur.n[m]
	}
	refused := mark{user, markRefused}
	switch {
	case len(account) == 0:
		add(refused)
		if add(mark{member, markOut}) <= maxMistakes {
			t.cur.refused++
		}
	default:
		delete(t.cur.n, refused) // whoever gets in has only mistyped it before
		delete(t.old.n, refused)
		if slices.ContainsFunc(account, known) {
			break
		}
		for _, m := range account {
			add(m)
		}
		if add(mark{member, markIn}) <= maxMistakes {
			t.cur.accounts++
		}
	}
	accounts := t.cur.accounts + t.old.accounts
	return accounts >= minAccounts && t.cur.refused+t.old.refused <= accounts+maxMistakes &&
		int(t.cur.n[refused])+int(t.old.n[refused]) <= maxMistakes, max(len(t.cur.n)-before, 0)
}

package scoring

import (
	"fmt"
	"hash/maphash"
	"regexp"
	"slices"
	"strings"
)

// attempt is what a request with a password is apart from that. It is for
// applications that answer as if all were well: many say in the data of a 200
// that a password is wrong, GraphQL always does, and Bindii does not read
// answers. But nobody sends the same request over and over with another password
// each time, except to find out which one is right.
//
// What is the same has to be so to the letter. Everything else here takes one
// number for another, and then a class that signs in with the numbers of its
// pupils would be one person.
type attempt struct {
	same uint64 // of all else, or where people sign in, of who does; 0 if it is none
	credentials
	several int // see Event.Passwords
}

var (
	// opens matches paths where a password alone is for something.
	opens = regexp.MustCompile(signInPage.String() + `|(?i)(verif|unlock|confirm|activat)`)
	// checks matches paths where passwords are looked at, and are nobody's yet.
	checks = regexp.MustCompile(`(?i)(strength|check|valid|polic|generat|breach|pwned|leak)`)
	// graphQL matches a request for GraphQL in JSON, and signsIn the words for
	// that in one.
	graphQL = regexp.MustCompile(`(?s)^\s*[\[{].*?"query"\s*:\s*"(\\[nrt]|[^"\\]){0,200}?(mutation|query|\{)`)
	signsIn = regexp.MustCompile(`(?i)(log[-_]?[io]n|sign[-_]?[io]n|authenticat|token_?auth|create_?token|token_?create|customer_?token|session)`)
)

// longestPassword is more than anybody guesses at. What is longer has been
// encrypted by the page, and is new each time.
const longestPassword = 64

// searchAttempt looks for passwords in all of a request, once it is answered.
func (ev *Event) searchAttempt(rawQuery string, body []byte) {
	page := signInPage.MatchString(ev.Path)
	if ev.Status < 200 || ev.Status >= 500 || !page && !ev.passwordField {
		return
	}
	body = Text(body, ev.fullType)
	text := plainLetters(string(body[:min(len(body), maxSearched)]))
	signs := page
	if graphQL.MatchString(text[:min(len(text), 4<<10)]) {
		// A string in a string: {"query":"mutation { login(password: \"x\") }"}.
		text = strings.ReplaceAll(text, `\"`, `"`)
		signs = signs || signsIn.MatchString(text[:min(len(text), 4<<10)])
	}

	var rest maphash.Hash
	rest.SetSeed(basicSeed)
	place := lowerASCII(ev.Host) + "\x00" + strings.ToLower(CleanPath(ev.RawPath)) + "\x00"
	_, _ = rest.WriteString(place)
	r, count, long := credentialReader{}, passwordCount{}, false
	for i, part := range []string{rawQuery[:min(len(rawQuery), maxSearched)], text} {
		f, length := fields{parts: i == 1 && ev.ContentType == "multipart/form-data"}, 0
		eachToken(part, func(w word) bool {
			name := f.next(w)
			secret := r.add(name, w.text)
			_, _ = rest.WriteString(w.before)
			if secret && r.kind == fieldPassword {
				if length = count.password(name, w.text, length); length > longestPassword {
					long = true
				}
				_ = rest.WriteByte(2)
				return true
			}
			length = 0
			count.next()
			if r.kind == fieldUser || r.kind == fieldMaybeUser {
				count.user(w.text)
			}
			_, _ = rest.WriteString(w.text)
			_ = rest.WriteByte(1)
			return true
		})
		count.next()
		r.sectionEnds()
	}
	c := r.credentials()
	if c.password == 0 {
		return
	}
	ev.attempt.credentials = c
	if signs {
		ev.attempt.several = count.most()
	}
	if ev.Status == 201 || ev.Status >= 300 || long || checks.MatchString(ev.Path) {
		return
	}
	users := slices.Concat(r.elsewhere, r.users, r.others)
	switch {
	case page && len(users) > 0: // whatever else is new each time
		ev.attempt.same = maphash.String(basicSeed, fmt.Sprintf("%s%q", place, users))
	case len(users) > 0 || opens.MatchString(ev.Path):
		ev.attempt.same = rest.Sum64()
	}
}

// passwordCount counts the passwords for each user in a request.
type passwordCount struct {
	of map[passwordFor]map[uint64]bool
	// who are the users named since the last password. If there are none, it is
	// for the same as that.
	who     uint64
	named   bool
	name    string // of the field that is being read, or "" if that is none for a password
	last    string // the one before
	field   string // what that is called without its number
	value   uint64
	tooLong bool
}

type passwordFor struct {
	field string
	who   uint64
}

// password adds a word to a password, and returns how long that is so far.
func (c *passwordCount) password(name, text string, length int) int {
	if length == 0 {
		c.name, c.value, c.tooLong = name, 0, false
	}
	c.value = chain(c.value, text)
	length += len(text)
	c.tooLong = length > longestPassword
	return length
}

// chain adds a word to the hash of those before it.
func chain(h uint64, word string) uint64 {
	return h*0x9e3779b97f4a7c15 + maphash.String(basicSeed, word)
}

func (c *passwordCount) user(text string) {
	if !c.named {
		c.named, c.who = true, 0
	}
	c.who = chain(c.who, text)
}

// next ends the password that is being read, if there is one.
func (c *passwordCount) next() {
	if c.name == "" {
		return
	}
	if c.name != c.last {
		c.last, c.field = c.name, strings.TrimRight(lowerASCII(c.name), "0123456789")
	}
	if k := (passwordFor{c.field, c.who}); c.who != 0 && !c.tooLong {
		if c.of == nil {
			c.of = map[passwordFor]map[uint64]bool{}
		}
		if c.of[k] == nil {
			c.of[k] = map[uint64]bool{}
		}
		c.of[k][c.value] = true
	}
	c.name, c.named = "", false
}

// most returns the most different ones for one user, or 0 if nobody has two.
func (c *passwordCount) most() (n int) {
	for _, values := range c.of {
		n = max(n, len(values))
	}
	if n < 2 {
		return 0
	}
	return n
}

// Passwords returns how many different ones a request to sign in has for one
// user, if there is more than one.
func (ev *Event) Passwords() int { return ev.attempt.several }

// Tried returns a hash of the user name and the password, whatever the answer
// says about them.
func (ev *Event) Tried() uint64 { return ev.attempt.all }

// Retries are the latest requests of a client that had a password.
type Retries struct {
	latest [8]retry
	n      int
}

type retry struct {
	same  uint64
	typed typedPassword
}

// Note records a request, and reports whether it was sent before with another
// password. A password that somebody still types, in a form that is checked at
// each key, is no other one. Once or twice says nothing, so it takes many to
// count.
func (r *Retries) Note(ev *Event) bool {
	t := &ev.attempt
	if t.same == 0 || ev.ByBindii {
		return false
	}
	others := uint32(t.same) // #nosec G115 -- a part of a hash
	i := slices.IndexFunc(r.latest[:], func(x retry) bool { return x.same == t.same })
	if i < 0 {
		x := retry{same: t.same}
		x.typed.next(&t.credentials, others, false)
		r.latest[r.n%len(r.latest)] = x
		r.n++
		return false
	}
	typed := &r.latest[i].typed
	again := typed.value == t.typed
	return !typed.next(&t.credentials, others, again) && !again
}

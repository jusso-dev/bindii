package scoring

import (
	"bytes"
	"hash/maphash"
	"regexp"
	"slices"
	"strconv"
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
	same uint64 // of all else, or 0 if it is no try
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

// maxAttemptNames bounds the different names of fields that are looked at.
const maxAttemptNames = 500

// searchAttempt looks for passwords in all of a request, once it is answered. cut
// reports that the request was longer than what is known of it.
func (ev *Event) searchAttempt(rawQuery string, body []byte, cut bool) {
	page := signInPage.MatchString(ev.Path)
	ev.like = 0
	if ev.Status < 200 || ev.Status >= 500 || !page && !ev.passwordField {
		return
	}
	body = Text(body, ev.fullType)
	// Some applications read what no browser sends: a semicolon between fields, or
	// parts of a form in another encoding.
	cut = cut || max(len(body), len(rawQuery)) > maxSearched || ev.unreadable || strings.Contains(rawQuery, ";") ||
		ev.ContentType == "application/x-www-form-urlencoded" && bytes.IndexByte(body, ';') >= 0 ||
		ev.ContentType == "multipart/form-data" && bytes.Contains(bytes.ToLower(body), []byte("content-transfer-encoding"))
	text := plainLetters(string(body[:min(len(body), maxSearched)]))
	rawQuery = rawQuery[:min(len(rawQuery), maxSearched)]
	if passwordFieldAt(text) < 0 && passwordFieldAt(rawQuery) < 0 {
		return
	}
	signs := page
	if graphQL.MatchString(text[:min(len(text), 4<<10)]) {
		// A string in a string: {"query":"mutation { login(password: \"x\") }"}.
		text = strings.ReplaceAll(text, `\"`, `"`)
		signs = signs || signsIn.MatchString(text[:min(len(text), 4<<10)])
	}

	// like is of what is neither secret nor a name, and maybe of what may be one.
	var rest, like, maybe maphash.Hash
	rest.SetSeed(basicSeed)
	like.SetSeed(basicSeed)
	maybe.SetSeed(basicSeed)
	_, _ = like.WriteString(lowerASCII(ev.Host) + "\x00" + ev.Method + "\x00" + ev.ContentType + "\x00")
	_, _ = rest.WriteString(lowerASCII(ev.Host) + "\x00" + strings.ToLower(CleanPath(ev.RawPath)) + "\x00")
	r, count, long, unclear := credentialReader{}, passwordCount{}, false, false
	known, token := map[string]attemptName{}, ""
	for i, part := range []string{rawQuery, text} {
		f, length := fields{parts: i == 1 && ev.ContentType == "multipart/form-data"}, 0
		// What stands between the words counts as well: an application that is asked for
		// action"=x or action=x, has not got the action x. But the last letters of a
		// value that is left out belong to that.
		left := false
		end := eachToken(part, func(w word) bool {
			between := w.before
			if left {
				between = between[max(strings.LastIndexAny(between, "&,\n"), 0):]
				if strings.IndexAny(between, "&,\n") != 0 {
					between = ""
				}
			}
			left = true
			name := f.next(w)
			secret := r.add(name, w.text)
			_, _ = rest.WriteString(w.before)
			is, ok := known[name]
			if !ok && len(known) <= maxAttemptNames {
				is.password, is.clear = namesPassword(name)
				is.isNew = isNew(name)
				known[name] = is
			}
			if secret && r.kind == fieldPassword {
				if is.password && (is.clear || !isInt(w.text)) {
					unclear = unclear || !is.clear
					if length = count.password(name, w.text, length); length > longestPassword {
						long = true
					}
					_ = rest.WriteByte(2)
					return true
				}
			}
			length = 0
			count.next()
			if r.kind == fieldUser || r.kind == fieldMaybeUser {
				count.user(w.text)
			}
			if !is.isNew {
				_, _ = rest.WriteString(w.text)
				switch {
				case secret || r.kind == fieldUser && name != "":
				case r.kind == fieldMaybeUser && name != "":
					_, _ = maybe.WriteString(name + "\x00" + w.text + "\x00")
				case name != "" && name == token && strings.Trim(w.before, "/:") == "": // more of the same value
				case name != "" && madeUp(w.text): // new for each page, or for each browser
					token = name
					_, _ = like.WriteString(strings.TrimRight(between, "/") + "\x00" + name + "\x00")
				default:
					left = false
					_, _ = like.WriteString(between + "\x00" + name + "\x00" + w.text + "\x00")
				}
			}
			_ = rest.WriteByte(1)
			return len(known) <= maxAttemptNames
		})
		if !left {
			_, _ = like.WriteString(part[end:])
		}
		count.next()
		r.sectionEnds()
	}
	if len(known) <= maxAttemptNames && !cut {
		if len(r.users) > 0 { // then the others say something else
			_, _ = like.WriteString(strconv.FormatUint(maybe.Sum64(), 36))
		}
		ev.like = max(like.Sum64(), 1)
	}
	c, users := r.credentials(), len(r.elsewhere)+len(r.users)+len(r.others)
	if c.password == 0 || len(known) > maxAttemptNames || unclear && (!page || users == 0) {
		return
	}
	at := &attempt{credentials: c}
	if signs {
		at.several = count.most()
	}
	switch {
	case ev.Status == 201 || ev.Status >= 300 || long || checks.MatchString(ev.Path):
	case users > 0:
		at.same = rest.Sum64()
	case opens.MatchString(ev.Path) && !severalValues(r.passwords): // but not an old one and a new one
		// Whose password it is may be in the header.
		at.same = rest.Sum64() ^ ev.sender
	}
	if at.same != 0 || at.several != 0 {
		ev.attempt = at
	}
}

// madeUp reports a value that a program has made: a token, an id, or a time. There
// are too many names for these to know them all.
func madeUp(s string) bool {
	switch classify(s) {
	case "{uuid}", "{hex}", "{b64}":
		return true
	case "{int}":
		return len(s) >= 10
	}
	var upper, lower, digit bool
	for i := range len(s) {
		upper, lower, digit = upper || 'A' <= s[i] && s[i] <= 'Z', lower || 'a' <= s[i] && s[i] <= 'z', digit || '0' <= s[i] && s[i] <= '9'
	}
	return len(s) >= 10 && upper && lower && digit
}

// attemptName is what the name of a field says about it.
type attemptName struct{ password, clear, isNew bool }

// namesPassword reports whether a field is for a password, going by its name
// alone, and whether that is clear. What is called pass may be a ticket, or how
// many did, and parola is any word in Italian.
func namesPassword(name string) (yes, clear bool) {
	switch last, _ := lastWord(name); last {
	case "id", "ids", "no", "nr", "number", "num", "count", "type", "kind", "encrypted", "encoding", "token", "hint", "length", "policy", "date", "expires", "expiry":
		return false, false
	}
	lower := lowerASCII(name)
	for _, s := range passwordFields {
		if s != "parola" && s != "haslo" && strings.Contains(lower, s) {
			return true, true
		}
	}
	return true, false
}

// isNew reports names of fields that have another value in each request without
// anybody changing it.
func isNew(name string) bool {
	if noSecret(name) {
		return true
	}
	switch last, _ := lastWord(name); last {
	case "nonce", "timestamp", "ts":
		return true
	}
	return false
}

func severalValues(all [][]byte) bool {
	return slices.ContainsFunc(all, func(v []byte) bool { return !bytes.Equal(v, all[0]) })
}

// passwordCount counts the passwords for each user in a request.
type passwordCount struct {
	of map[passwordFor]map[uint64]bool
	// who are the users named since the last password. If there are none, it is
	// for the same as that.
	who    uint64
	named  bool
	name   string // of the field that is being read, or "" if that is none for a password
	last   string // the one before
	field  string // what that is called without its number
	value  uint64
	length int
}

type passwordFor struct {
	field string
	who   uint64
}

// password adds a word to a password, and returns how long that is so far.
func (c *passwordCount) password(name, text string, length int) int {
	if length == 0 {
		c.name, c.value = name, 0
	}
	c.value = chain(c.value, text)
	c.length = length + len(text)
	return c.length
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
	if k := (passwordFor{c.field, c.who}); c.who != 0 && c.length >= minSecret && c.length <= longestPassword { // a bank may ask for single letters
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
func (ev *Event) Passwords() int {
	if ev.attempt == nil {
		return 0
	}
	return ev.attempt.several
}

// Tried returns a hash of the user name and the password, whatever the answer
// says about them.
func (ev *Event) Tried() uint64 {
	if ev.attempt == nil {
		return 0
	}
	return ev.attempt.all
}

// MayRetry reports a request for Retries.
func (ev *Event) MayRetry() bool { return ev.attempt != nil && ev.attempt.same != 0 && !ev.ByBindii }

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
	if !ev.MayRetry() {
		return false
	}
	t := ev.attempt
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

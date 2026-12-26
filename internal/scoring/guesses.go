package scoring

import (
	"hash/maphash"
	"regexp"
	"strings"
	"time"
)

// credentials are what tells one guess from another: hashes of the user name
// and of the password, code or card number. They have a seed that is new at
// every start.
type credentials struct {
	user, secret uint32
	// starts are hashes of the first four letters of the secret, the first five
	// and so on, but not of all of it: a page may send a password while
	// somebody types it.
	starts [12]uint16
}

// all returns a hash of both, or 0 without a secret.
func (c credentials) all() uint64 {
	if c.secret == 0 {
		return 0
	}
	return max(maphash.Comparable(basicSeed, [2]uint32{c.user, c.secret}), 1)
}

func hash32(s string) uint32 {
	return max(uint32(maphash.String(basicSeed, s)>>32), 1) // #nosec G115 -- a hash
}

// Guesses are the latest credentials of a client that were not refused with an
// error. Many applications answer a wrong password with 200 and the form again,
// or send the visitor back to it, but some do the same if it is right, so the
// answer does not tell. Whoever guesses tries the same user with another password, or the
// same password with another user. When a class signs in, both are new each time.
type Guesses struct {
	latest [8]struct{ user, secret uint32 }
	n      int
}

// Refused records such credentials, and reports whether they look like a guess. Without a user name nothing can be said: a terminal
// that takes a PIN from one after another sends as much.
func (g *Guesses) Refused(ev *Event) (guess bool) {
	c := ev.credentials
	if !ev.passed || ev.ByBindii || c.user == 0 || c.secret == 0 {
		return false
	}
	for i := range g.latest {
		switch p := &g.latest[i]; {
		case p.user == c.user && p.secret == c.secret:
			return false // the same again, as from a page with a box to sign in
		case p.user == c.user && c.extends(p.secret):
			p.secret = c.secret // still typing
			return false
		case p.user == c.user, p.secret == c.secret:
			guess = true
		}
	}
	g.latest[g.n%len(g.latest)] = struct{ user, secret uint32 }{c.user, c.secret}
	g.n++
	return guess
}

// extends reports whether the secret begins with another one.
func (c credentials) extends(secret uint32) bool {
	for _, h := range c.starts {
		if h != 0 && h == uint16(secret) { // #nosec G115 -- a part of a hash
			return true
		}
	}
	return false
}

// credentialReader collects the credentials among the values of fields.
type credentialReader struct {
	codes      bool // whether a code is one that somebody has to know
	user       string
	secret     strings.Builder
	first      string // the first word of the secret
	words      int
	short      int // what a secret lacks to count, see minSecret
	last       string
	isSecret   bool // whether last is the name of a secret
	isUserName bool
}

// add looks at a value, and reports whether it is a part of a secret.
func (r *credentialReader) add(name, value string) bool {
	if name == "" {
		return false
	}
	if name != r.last { // a long text is one value with many words
		r.last, r.isSecret = name, isSecret(name, r.codes)
		r.isUserName = !r.isSecret && isUser(name)
	}
	switch {
	case r.isSecret:
		if r.words++; r.words == 1 {
			r.first = value
			if lower := lowerASCII(name); strings.Contains(lower, "cvv") || strings.Contains(lower, "cvc") {
				r.short = -1 // it has three digits
			}
		}
		_, _ = r.secret.WriteString(value)
		_ = r.secret.WriteByte(0)
	case r.isUserName && (r.words == 0 || r.user == ""):
		r.user = name + "\x00" + value // the last before the secret, or the first after it
	}
	return r.isSecret
}

func (r *credentialReader) credentials() (c credentials) {
	if r.secret.Len()-r.words < minSecret+r.short {
		return c
	}
	if r.user != "" {
		c.user = hash32(r.user)
	}
	if r.words > 1 {
		c.secret = hash32(r.secret.String())
		return c
	}
	c.secret = hash32(r.first)
	for i := range min(len(c.starts), len(r.first)-minSecret) {
		c.starts[i] = max(uint16(hash32(r.first[:minSecret+i])), 1) // #nosec G115 -- a part of a hash
	}
	return c
}

// SearchGuess looks for a password or a code in all of a long request, once the
// answer says something about it. SetText reads the start and the end, because
// it is called for every request.
//
// cut reports that the request was longer than what is known of it. Nobody has
// to send so much to sign in, so each is a guess of its own.
func (ev *Event) SearchGuess(rawQuery string, body []byte, cut bool) {
	mayBeRefused := ev.judged() || ev.isForm() && ev.Status >= 200 && ev.Status <= 303
	if ev.guess() != 0 || !mayBeRefused {
		return
	}
	for _, text := range []string{rawQuery, string(body)} {
		if len(text) < maxTokens {
			continue
		}
		text = plainLetters(text)
		at := passwordFieldAt(text)
		if at < 0 {
			continue
		}
		const around = 256
		r := credentialReader{codes: true}
		words, _ := tokens(text[max(0, at-around):min(len(text), at+around)])
		f := fields{parts: ev.ContentType == "multipart/form-data"}
		for _, w := range words {
			r.add(f.next(w), w.text)
		}
		if ev.credentials = r.credentials(); ev.guess() != 0 {
			ev.passwordField, ev.Credentials = true, true
			ev.SetStatus(ev.Status)
			return
		}
	}
	if cut && ev.judged() && signIn.MatchString(ev.Path) {
		ev.credentials.secret = hash32(ev.Time.Format(time.RFC3339Nano))
		ev.PayloadHash ^= ev.credentials.all()
	}
}

func (ev *Event) isForm() bool {
	return ev.Method == "POST" && (ev.ContentType == "application/x-www-form-urlencoded" || ev.ContentType == "multipart/form-data")
}

// noSecret matches names of tokens that a page has, and nobody has to know.
var noSecret = regexp.MustCompile(`(?i)(csrf|xsrf|authenticity|antiforgery|requestverification|captcha|viewstate)`)

// secretToken matches names of tokens that somebody gets by message or from a
// device.
var secretToken = regexp.MustCompile(`(?i)(^|([2m]fa|otp|verif|confirm|activat|reset|login|pin|sms)[a-z]*[-_]?)(code)?token$`)

// isSecret reports whether a name is that of a field for a password, a code or
// what is on a card. Every digit counts in its value.
func isSecret(name string, codes bool) bool {
	if name == "" || len(name) > 60 || noSecret.MatchString(name) {
		return false
	}
	if hasPasswordField(name + ":") {
		return true
	}
	lower := lowerASCII(name)
	return strings.Contains(lower, "cardnum") || strings.Contains(lower, "card_num") || strings.Contains(lower, "ccnum") ||
		codes && (strings.HasSuffix(lower, "code") || strings.Contains(lower, "secret") || secretToken.MatchString(name))
}

// isUser reports whether a name is that of a field for whoever signs in.
func isUser(name string) bool {
	if name == "" || len(name) > 60 {
		return false
	}
	name = lowerASCII(name)
	switch name {
	case "log", "id", "uid", "name":
		return true
	}
	for _, s := range []string{"user", "login", "mail", "account", "phone", "member"} {
		if strings.Contains(name, s) {
			return true
		}
	}
	return false
}

// minSecret is the shortest that a password or a code is. The pin of a connector
// is shorter.
const minSecret = 4

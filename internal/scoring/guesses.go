package scoring

import (
	"bytes"
	"hash/maphash"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// credentials are what tells one guess from another. They are hashes with a
// seed that is new at every start.
type credentials struct {
	all      uint64           // of the user names and all that is secret, or 0 if nothing is
	password uint32           // of the passwords alone, or 0: a code is new each time
	users    [maxUsers]uint32 // of every field with a user name, up to the first 0
	// cuts are hashes of the password without its last letter, without the last
	// two and so on: a page may send a password while somebody types it.
	cuts [12]uint16
}

// maxUsers is how many fields for a user name a form has. If there are more,
// somebody has something to hide.
const maxUsers = 5

func hash32(s string) uint32 {
	return max(uint32(maphash.String(basicSeed, s)>>32), 1) // #nosec G115 -- a hash
}

// Guesses are the latest passwords of a client that were not refused with an
// error. Many applications answer a wrong password with 200 and the form again,
// or send the visitor back to it, but some do the same if it is right, so the
// answer does not tell. Whoever guesses tries another password for the same
// user. When a class signs in, the user is another one each time.
type Guesses struct {
	latest [8]struct{ user, password uint32 }
	n      int
	// typed is the latest of all, while somebody may still be typing.
	typed struct {
		password uint32
		cuts     [12]uint16
		shorter  bool // it was made shorter, or sent before
	}
}

// Note records a password that was not refused with an error. It reports
// whether that looks like a guess, or else like the same password for one user
// after another.
//
// The latter is what an application has that gives everybody the same password
// to begin with. So it takes an answer with the form again, and even then it is
// little to go by.
func (g *Guesses) Note(ev *Event) (guess, sprayed bool) {
	c := ev.credentials
	if !ev.passed || ev.ByBindii || c.users[0] == 0 {
		return false, false
	}
	// Known is somebody who has sent the password before. Some pages have a box
	// to sign in that stays filled in, and another one to search for colleagues.
	known, typing := false, false
	for _, user := range c.users {
		if user == 0 {
			break
		}
		for _, p := range g.latest {
			switch {
			case p.user == user && p.password == c.password:
				known = true
			case p.user == user:
				guess = true
				typing = typing || p.password == g.typed.password
			case p.password == c.password && p.user != 0:
				sprayed = ev.formAgain
			}
		}
	}
	last := g.typed
	g.typed.password, g.typed.cuts, g.typed.shorter = c.password, c.cuts, known
	if known {
		return false, false
	}
	for _, user := range c.users {
		if user != 0 {
			g.latest[g.n%len(g.latest)] = struct{ user, password uint32 }{user, c.password}
			g.n++
		}
	}
	if typing {
		switch {
		case slices.Contains(last.cuts[:], uint16(c.password)): // #nosec G115 -- a part of a hash
			g.typed.shorter = true
			return false, false
		case slices.Contains(c.cuts[:], uint16(last.password)) && !last.shorter: // #nosec G115 -- a part of a hash
			return false, false
		}
	}
	return guess, sprayed && !guess
}

// credentialReader collects the credentials among the values of fields.
type credentialReader struct {
	codes bool // whether a code is one that somebody has to know
	last  string
	kind  fieldKind
	// known are the kinds of the latest names: somebody may send thousands.
	known [4]struct {
		name string
		kind fieldKind
	}
	names int
	// Values of several words are put together again.
	secrets, passwords, users, others [][]byte
	digits                            bool // on a card: there are three
}

type fieldKind uint8

const (
	fieldOther    fieldKind = iota
	fieldPassword           // or a part of one, or a phrase
	fieldCode               // a pin, one for a single use, what is on a card
	fieldUser               // who signs in
	fieldMaybeUser
)

// maxSecrets bounds the values that are kept apart.
const maxSecrets = 16

// add looks at a value, and reports whether it is a part of a secret.
func (r *credentialReader) add(name, value string) (secret bool) {
	if name == "" {
		r.last = ""
		return false
	}
	more := name == r.last // a long text is one value with many words
	if !more {
		r.last, r.kind = name, r.kindOf(name)
	}
	put := func(to *[][]byte) {
		if n := len(*to); n > 0 && (more || n >= maxSecrets) {
			(*to)[n-1] = append(append((*to)[n-1], 0), value...)
			return
		}
		*to = append(*to, []byte(value))
	}
	switch r.kind {
	case fieldPassword:
		put(&r.passwords)
		put(&r.secrets)
	case fieldCode:
		put(&r.secrets)
		lower := lowerASCII(name)
		r.digits = r.digits || strings.Contains(lower, "cvv") || strings.Contains(lower, "cvc")
	case fieldUser:
		// A button has the name of what it does, and comes after the rest.
		if lower := lowerASCII(name); len(r.secrets) > 0 && !more && strings.HasSuffix(strings.TrimRight(lower, "]"), "login") && isCaption(value) {
			r.kind = fieldOther
			return false
		}
		put(&r.users)
	case fieldMaybeUser:
		put(&r.others)
	}
	return r.kind == fieldPassword || r.kind == fieldCode
}

func (r *credentialReader) kindOf(name string) fieldKind {
	for _, k := range r.known {
		if k.name == name {
			return k.kind
		}
	}
	k := &r.known[r.names%len(r.known)]
	r.names++
	k.name, k.kind = name, kindOf(name, r.codes)
	return k.kind
}

func (r *credentialReader) credentials() (c credentials) {
	secret, letters := joinValues(r.secrets)
	if least := minSecret; letters < least && (!r.digits || letters < least-1) {
		return c
	}
	users := r.users
	if len(users) == 0 {
		users = r.others
	}
	c.all = max(maphash.String(basicSeed, secret+"\x02"+string(bytes.Join(users, []byte{1}))), 1)
	password, letters := joinValues(r.passwords)
	if letters < minSecret {
		return c
	}
	c.password = hash32(password)
	n := 0
	for _, user := range users {
		u := userName(string(user))
		if u == "" {
			continue
		}
		h := hash32(u)
		if slices.Contains(c.users[:n], h) {
			continue
		}
		if n == maxUsers {
			c.users = [maxUsers]uint32{1} // as if it were always the same
			break
		}
		c.users[n] = h
		n++
	}
	for i := range c.cuts {
		if len(password)-i-1 < minSecret {
			break
		}
		c.cuts[i] = uint16(hash32(password[:len(password)-i-1])) // #nosec G115 -- a part of a hash
	}
	return c
}

// joinValues returns different values as one, and how many letters they have.
// Who chooses a password has to write it twice.
func joinValues(values [][]byte) (all string, letters int) {
	var b strings.Builder
	for i, v := range values {
		if slices.ContainsFunc(values[:i], func(w []byte) bool { return bytes.Equal(v, w) }) {
			continue
		}
		if b.Len() > 0 {
			_ = b.WriteByte(1)
		}
		_, _ = b.Write(v)
		letters += len(v) - bytes.Count(v, []byte{0})
	}
	return b.String(), letters
}

// userName returns a user name as most applications read it, or nothing if it is
// none but the state of a box.
func userName(s string) string {
	if strings.IndexByte(s, '%') >= 0 {
		if u, err := url.PathUnescape(s); err == nil {
			s = u
		}
	}
	s = strings.ToLower(strings.Trim(s, "+ \x00\t"))
	switch s {
	case "0", "1", "on", "off", "true", "false", "yes", "no", "null":
		return ""
	}
	return s
}

// isCaption reports what stands on a button to sign in, in a few languages.
func isCaption(value string) bool {
	value = lowerASCII(value)
	if strings.ContainsAny(value, "+ ") && !strings.Contains(value, "@") && !strings.Contains(value, "%40") || strings.Contains(value, "%20") {
		return true
	}
	switch strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == '!' {
			return -1
		}
		return r
	}, value) {
	case "login", "logon", "signin", "submit", "send", "ok", "go", "enter", "next", "continue", "confirm", "unlock", "verify",
		"anmelden", "einloggen", "weiter", "senden", "connexion", "connecter", "valider", "entrar", "acceder", "ingresar", "enviar",
		"accedi", "entra", "invia", "inloggen", "aanmelden", "verder", "logga", "loggain", "logind", "zaloguj":
		return true
	}
	return false
}

// SearchGuess looks for a password or a code in all of a long request, once the
// answer says something about it. SetText reads the start and the end, because
// it is called for every request, and what is there may be meant to be found.
//
// cut reports that the request was longer than what is known of it. Nobody has
// to send so much to sign in, so each is a guess of its own.
func (ev *Event) SearchGuess(rawQuery string, body []byte, cut bool) {
	if ev.searched || !ev.judged() && (!ev.isForm() || ev.Status < 200 || ev.Status > 303) {
		return
	}
	ev.searched = true
	if len(body) > maxSearched {
		body, cut = body[:maxSearched], true
	}
	rawQuery = rawQuery[:min(len(rawQuery), maxSearched)]
	if cut && ev.Status >= 400 && signIn.MatchString(ev.Path) {
		ev.credentials = credentials{all: maphash.String(basicSeed, ev.Time.Format(time.RFC3339Nano))}
		ev.PayloadHash ^= ev.credentials.all
		return
	}
	if len(rawQuery) < maxTokens && len(body) < maxTokens {
		return
	}
	r, found := credentialReader{codes: ev.credentials.all != 0 || takesCodes.MatchString(ev.Path)}, false
	for _, text := range []string{rawQuery, string(body)} {
		if text = plainLetters(text); passwordFieldAt(text) < 0 {
			continue
		}
		found = true
		f := fields{parts: ev.ContentType == "multipart/form-data"}
		eachToken(text, func(w word) bool {
			r.add(f.next(w), w.text)
			return true
		})
	}
	if !found {
		return
	}
	if c := r.credentials(); c.all != 0 {
		ev.credentials, ev.passwordField, ev.Credentials = c, true, true
		ev.SetStatus(ev.Status)
	}
}

// maxSearched is how much SearchGuess reads. It takes a millisecond.
const maxSearched = 64 << 10

func (ev *Event) isForm() bool {
	return ev.Method == "POST" && (ev.ContentType == "application/x-www-form-urlencoded" || ev.ContentType == "multipart/form-data")
}

// noSecret matches names of tokens that a page has, and nobody has to know.
var noSecret = regexp.MustCompile(`(?i)(csrf|xsrf|authenticity|antiforgery|requestverification|captcha|viewstate|^logintoken$|^session_code$)`)

// secretToken matches names of tokens that somebody gets by message or from a
// device.
var secretToken = regexp.MustCompile(`(?i)(^|([2m]fa|otp|verif|confirm|activat|reset|login|pin|sms)[a-z]*[-_]?)(code)?token$`)

// kindOf tells from the name of a field what it is for. Every digit counts in a
// password and in a code.
func kindOf(name string, codes bool) fieldKind {
	if len(name) > 60 || noSecret.MatchString(name) {
		return fieldOther
	}
	lower := lowerASCII(name)
	if hasPasswordField(name + ":") {
		if passcode := strings.Contains(lower, "passcode"); !passcode && (fieldAt(name+":", passwordFields, false) >= 0 || fieldAt(name+":", []string{"pass", "pw"}, true) >= 0) {
			return fieldPassword
		}
		return fieldCode
	}
	if strings.Contains(lower, "cardnum") || strings.Contains(lower, "card_num") || strings.Contains(lower, "ccnum") ||
		codes && (strings.HasSuffix(lower, "code") || strings.Contains(lower, "secret") || secretToken.MatchString(name)) {
		return fieldCode
	}
	return userKind(name)
}

// userKind tells whether a field is for whoever signs in. It goes by the last
// word of its name: user[login] and txtUserName are, but user[remember_me] and
// userType are not. An account may be that of a whole office, so it counts only
// if nothing else does.
func userKind(name string) fieldKind {
	last, rest := lastWord(name)
	switch last {
	case "name", "id", "address", "addr", "nr", "no", "number", "field", "input", "text", "box", "value": // of what?
		of, _ := lastWord(rest)
		switch {
		case isUserWord(of):
			return fieldUser
		case last == "id" || last == "name" || last == "number" || last == "nr" || last == "no":
			return fieldMaybeUser
		}
	case "account", "acct", "member", "customer", "phone", "mobile", "tel", "telephone", "uid", "nick", "nickname", "handle":
		return fieldMaybeUser
	}
	if isUserWord(last) {
		return fieldUser
	}
	return fieldOther
}

func isUserWord(w string) bool {
	switch w {
	case "log", "mail", "uname", "usr", "logon", "loginid", "loginname", "loginfmt", "userid", "identifier", "benutzer", "benutzername",
		"kennung", "utilisateur", "identifiant", "usuario", "utente", "gebruiker", "gebruikersnaam", "correo", "courriel":
		return true
	}
	for _, s := range []string{"user", "username", "login", "email"} {
		if strings.HasSuffix(w, s) {
			return true
		}
	}
	return false
}

// lastWord returns the last word of a name, in lower case, and what is before
// it. Digits belong to none.
func lastWord(name string) (word, rest string) {
	letter := func(c byte) bool { return isLetter(c | 0x20) }
	upper := func(c byte) bool { return 'A' <= c && c <= 'Z' }
	end := len(name)
	for end > 0 && !letter(name[end-1]) {
		end--
	}
	start := end
	for start > 0 && letter(name[start-1]) {
		start--
		// userName, but USERNAME, and userID
		if upper(name[start]) && start > 0 && !upper(name[start-1]) {
			break
		}
	}
	return lowerASCII(name[start:end]), name[:start]
}

// minSecret is the shortest that a password or a code is. The pin of a connector
// is shorter.
const minSecret = 4

package scoring

import (
	"bytes"
	"fmt"
	"hash/maphash"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// credentials are what tells one guess from another. They are hashes with a
// seed that is new at every start.
type credentials struct {
	all      uint64 // of the user names and all that is secret, or 0 if nothing is
	password uint32 // of the passwords alone, or 0: a code is new each time
	// passwords are of each field with one, up to the first 0, or of the first few.
	passwords [4]uint32
	users     [maxUsers]uint32 // of every field with a user name, up to the first 0
	// typed is of the password, or else of a code. cuts are hashes of it without
	// its last letter, without the last two and so on: a page may send it while
	// somebody types it.
	typed uint32
	cuts  [12]uint32
	rest  uint32 // of all that is not secret in the request
	marks uint64 // of what is between the words, whether there is a password or not
}

// maxUsers is how many fields for a user name are looked at.
const maxUsers = 5

func hash32(s string) uint32 {
	return max(uint32(maphash.String(basicSeed, s)>>32), 1) // #nosec G115 -- a hash
}

// Guesses are the latest passwords of a client that were not refused with an
// error. Many applications answer a wrong password with 200 and the form again,
// or send the visitor back to it. But some do the same when it is right, when
// they ask for a code next for example. So it takes both to call it a guess: such
// an answer, and another password for the same user. When a class signs in, the
// user is another one each time.
type Guesses struct {
	latest [8]struct{ user, users, password uint32 }
	n      int
	// typed is the latest of all, while somebody may still be typing, and checked
	// is that of those that were refused as not good enough.
	typed, checked typedPassword
}

type typedPassword struct {
	others, value uint32 // others is of all else in the request
	cuts          [12]uint32
	shorter       bool // it was made shorter, or sent before
}

// goesOn reports whether somebody goes on typing a password, or takes letters
// back, and remembers the state. Whoever does the former after the latter has
// another one. Otherwise the start of a list of guesses, before each of them,
// would do. Nothing else in the request changes meanwhile.
func (t *typedPassword) goesOn(ev *Event, known bool) bool {
	return t.next(&ev.credentials, hash32(fmt.Sprint(ev.credentials.rest, ev.tricks)), known)
}

// next is goesOn with what is not secret in the request as others.
func (t *typedPassword) next(c *credentials, others uint32, known bool) bool {
	last := *t
	*t = typedPassword{others: others, value: c.typed, cuts: c.cuts, shorter: known || last.value == c.typed}
	switch {
	case last.value == 0 || last.others != t.others:
		return false
	case slices.Contains(last.cuts[:], c.typed):
		t.shorter = true
		return true
	}
	return !last.shorter && slices.Contains(c.cuts[:], last.value)
}

// Typing reports whether a password, a code or a card number is that of somebody
// who still types it, in a form that is checked at each key. The answer is 400 or 422 as long as the
// password is not good enough, and that is no guess at another one's.
func (g *Guesses) Typing(ev *Event) bool {
	if ev.Status != 400 && ev.Status != 422 || ev.ByBindii || ev.credentials.typed == 0 {
		return false
	}
	return g.checked.goesOn(ev, false)
}

// Verdict is what a password looks like that was not refused with an error.
type Verdict uint8

const (
	// NoGuess is what most of them are.
	NoGuess Verdict = iota
	// Sprayed is the same password as for another user before. That is what an
	// application has that gives everybody the same one to begin with. So it
	// takes the form again as the answer, and even then it is little to go by.
	Sprayed
	// PerhapsGuess is another password where some of the fields for a user name
	// are the same and others are not. Forms have fields that are the same for
	// everybody, and attackers add some that are new each time.
	PerhapsGuess
	// Guess is another password for the same user.
	Guess
)

// Note records a password that was not refused with an error, and tells what it
// looks like.
func (g *Guesses) Note(ev *Event) Verdict {
	c := ev.credentials
	if !ev.passed || ev.ByBindii || c.users[0] == 0 {
		return NoGuess
	}
	all := hash32(fmt.Sprint(c.users))
	var added [maxUsers]uint32
	verdict := NoGuess
	known, longer := false, false
	for i, user := range c.users {
		if user == 0 {
			break
		}
		same, latest := false, uint32(0)
		for j := range g.latest {
			p := g.latest[(g.n+j)%len(g.latest)] // the latest is the last
			switch {
			case p.user == user && p.password == c.password:
				same, latest = true, p.password
			case p.user == user:
				latest = p.password
				if verdict = max(verdict, PerhapsGuess); p.users == all {
					verdict = Guess
				}
			case p.password == c.password && p.user != 0 && ev.formAgain:
				verdict = max(verdict, Sprayed)
			}
		}
		if same {
			known = true
			continue
		}
		added[i] = user
		longer = longer || latest != 0 && latest != g.typed.value && slices.Contains(c.cuts[:], latest)
	}
	typing := g.typed.goesOn(ev, known)
	for _, user := range added {
		if user != 0 {
			g.latest[g.n%len(g.latest)] = struct{ user, users, password uint32 }{user, all, c.password}
			g.n++
		}
	}
	// Somebody who types a password, or two who do that at the same time.
	switch {
	case typing, longer:
		return NoGuess
	case known && (verdict == Sprayed || added == [maxUsers]uint32{}): // the same as before
		return NoGuess
	case verdict >= PerhapsGuess && !ev.formAgain && !ev.sentBack:
		return NoGuess
	}
	return verdict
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
	passwords, codeValues, users, others [][]byte
	elsewhere                            [][]byte // users in the query, if the password is in the body
	digits                               bool     // on a card: there are three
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
	case fieldCode:
		put(&r.codeValues)
		lower := lowerASCII(name)
		r.digits = r.digits || strings.Contains(lower, "cvv") || strings.Contains(lower, "cvc")
	case fieldUser, fieldMaybeUser:
		if !more && strings.EqualFold(value, name) { // the name of the form itself, in JSF
			r.kind = fieldOther
			return false
		}
	}
	switch r.kind {
	case fieldUser:
		// A button has the name of what it does, and comes after the rest. A box
		// is on or off.
		if !more && (isSwitch(value) || len(r.passwords)+len(r.codeValues) > 0 && strings.HasSuffix(strings.TrimRight(lowerASCII(name), "]"), "login") && isCaption(value)) {
			r.kind = fieldOther
			return false
		}
		put(&r.users)
	case fieldMaybeUser:
		if !more && isSwitch(value) {
			r.kind = fieldOther
			return false
		}
		put(&r.others)
	}
	return r.kind == fieldPassword || r.kind == fieldCode
}

// sectionEnds tells that the query ends, or the body. Whoever signs in is named
// where the password is, and what is in the address may be the same for all.
func (r *credentialReader) sectionEnds() {
	r.last = ""
	if len(r.passwords) == 0 {
		r.elsewhere, r.users, r.others = append(r.elsewhere, r.users...), nil, nil
	}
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
	secrets := slices.Clone(r.passwords)
	for _, code := range r.codeValues {
		if code = plainCode(code); len(code) <= longestCode || isInt(string(code)) {
			secrets = append(secrets, code)
		}
	}
	secret, letters := joinValues(secrets)
	if least := minSecret; letters < least && (!r.digits || letters < least-1) {
		return c
	}
	users := r.users
	if len(users) == 0 {
		users = r.others
	}
	if len(users) == 0 {
		users = r.elsewhere
	}
	c.all = max(maphash.String(basicSeed, secret+"\x02"+string(bytes.Join(users, []byte{1}))), 1)
	password, letters := joinValues(r.passwords)
	typed := password
	if letters < minSecret {
		typed = secret
	}
	c.typed = hash32(typed)
	for i := range c.cuts {
		if len(typed)-i-1 < minSecret {
			break
		}
		c.cuts[i] = hash32(typed[:len(typed)-i-1])
	}
	if letters < minSecret {
		return c
	}
	c.password = hash32(password)
	for i, p := range r.passwords[:min(len(r.passwords), len(c.passwords))] {
		c.passwords[i] = hash32(string(p))
	}
	n := 0
	for i, user := range users {
		if i > 0 && i == maxSecrets-1 { // all that did not fit, see add
			break
		}
		u := userName(string(user))
		if u == "" {
			continue
		}
		h := hash32(u)
		if slices.Contains(c.users[:n], h) {
			continue
		}
		if n == maxUsers {
			break
		}
		c.users[n] = h
		n++
	}
	return c
}

// longestCode is more than any code has that somebody types. A longer one is a
// token that nobody could guess. When it has expired, everybody in an office sends
// another one that is refused. More digits than that are a code with zeros before
// it.
const longestCode = 20

// escaped matches characters that are no letters or digits, as forms and JSON
// have them.
var escaped = regexp.MustCompile(`%[2-7][0-9a-fA-F]|%0[0-9a-fA-F]|\\u00[0-7][0-9a-fA-F]|\\[a-z"/\\]`)

// plainCode returns the letters and digits of a code. Applications take away what
// is around them, and some of them what is between. If it begins with digits
// alone, words may come after it that have nothing to do with it, as in GraphQL:
// verify(otp: 4711) { token }. But 4711:9f8e... is the token of user 4711.
func plainCode(code []byte) []byte {
	code = escaped.ReplaceAll(code, nil)
	const longestWord = 30
	out, digits, token := make([]byte, 0, len(code)), 0, false
	for word := range bytes.SplitSeq(code, []byte{0}) {
		n := len(out)
		for _, c := range word {
			if isAlnum(c) || c >= 0x80 {
				out = append(out, c)
			}
		}
		if digits == n && isInt(string(out[n:])) {
			digits = len(out)
		}
		token = token || len(out)-n > longestWord
	}
	if digits >= minSecret-1 && (!token || digits == len(out)) {
		return out[:digits]
	}
	return out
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

// removed matches what WordPress takes out of a user name, so that an attacker
// can write the same one in many ways: tags, entities and escapes. It also turns
// letters with accents into those without.
var (
	removed = regexp.MustCompile(`(?s)<[^>]*(>|$)|&.+?;|%[0-9A-Fa-f]{2}`)
	accents = strings.NewReplacer("à", "a", "á", "a", "â", "a", "ã", "a", "ä", "a", "å", "a", "ā", "a", "ă", "a", "ą", "a", "ç", "c", "ć", "c", "č", "c", "ď", "d", "đ", "d",
		"è", "e", "é", "e", "ê", "e", "ë", "e", "ē", "e", "ė", "e", "ę", "e", "ě", "e", "ğ", "g", "ģ", "g", "ì", "i", "í", "i", "î", "i", "ï", "i", "ī", "i", "į", "i", "ı", "i",
		"ķ", "k", "ł", "l", "ļ", "l", "ľ", "l", "ñ", "n", "ń", "n", "ņ", "n", "ň", "n", "ò", "o", "ó", "o", "ô", "o", "õ", "o", "ö", "o", "ø", "o", "ō", "o", "ő", "o",
		"ŕ", "r", "ř", "r", "ś", "s", "ş", "s", "š", "s", "ť", "t", "ţ", "t", "ù", "u", "ú", "u", "û", "u", "ü", "u", "ū", "u", "ů", "u", "ű", "u", "ų", "u", "ý", "y", "ÿ", "y",
		"ź", "z", "ż", "z", "ž", "z")
)

// userName returns a user name as most applications read it.
func userName(s string) string {
	if strings.IndexByte(s, '%') >= 0 {
		if u, err := url.PathUnescape(s); err == nil {
			s = u
		}
	}
	if strings.ContainsAny(s, "<&%") {
		s = removed.ReplaceAllString(s, "")
	}
	// Many applications leave out what nobody can see.
	s = strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Z, unicode.Mn) {
			return -1
		}
		return unicode.ToLower(r)
	}, strings.Trim(escaped.ReplaceAllString(s, ""), "+ "))
	if strings.IndexFunc(s, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0 {
		s = accents.Replace(s)
	}
	return s
}

// isSwitch reports the state of a box, which is nobody's name.
func isSwitch(value string) bool {
	switch lowerASCII(value) {
	case "0", "1", "on", "off", "true", "false", "yes", "no", "null", "forever":
		return true
	}
	return false
}

// isCaption reports what stands on a button to sign in, in a few languages.
func isCaption(value string) bool {
	value = lowerASCII(value)
	if strings.ContainsAny(value, "+ ") && !strings.Contains(value, "@") && !strings.Contains(value, "%40") || strings.Contains(value, "%20") {
		return true
	}
	for i := range len(value) { // in letters that names to sign in with hardly ever have
		if value[i] >= 0x80 || value[i] == '%' && i+1 < len(value) && value[i+1] >= '8' {
			return true
		}
	}
	switch strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == '!' {
			return -1
		}
		return r
	}, value) {
	case "login", "logon", "signin", "usernamepassword", "submit", "send", "ok", "go", "enter", "next", "continue", "confirm", "unlock", "verify",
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
	ev.searchAttempt(rawQuery, body, cut)
	if ev.draft = nil; !cut && len(rawQuery) <= maxDraft {
		if ev.draft = ev.readDraft(body); len(ev.draft) > 0 {
			ev.draftAt = maphash.String(basicSeed, ev.RawPath+"?"+withoutTime(rawQuery, ev.Time))
		}
	}
	if !ev.passwordInURL && len(rawQuery) > maxSignInText && signIn.MatchString(ev.Path) { // SetText has not read all of it
		ev.passwordInURL = passwordFieldAt(plainLetters(rawQuery[:min(len(rawQuery), maxSearched)])) >= 0
	}
	if ev.searched || !ev.judged() && (!ev.isForm() || ev.Status < 200 || ev.Status > 303) {
		return
	}
	ev.searched = true
	body = Text(body, ev.fullType)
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
		r.sectionEnds()
	}
	if !found {
		return
	}
	if c := r.credentials(); c.all != 0 {
		c.rest, c.marks = ev.credentials.rest, ev.credentials.marks
		ev.credentials, ev.passwordField, ev.Credentials = c, true, true
		ev.SetStatus(ev.Status)
	}
}

// maxSearched is how much SearchGuess reads. It takes a millisecond.
const maxSearched = 64 << 10

// isForm reports whether the request sends a form. The client chooses the method,
// and many applications do not care: servlets, and older pages in PHP and ASP.NET,
// take from the address what a form has in its body. Elsewhere than where people
// sign in, that is how programs show who they are, and some of them name the type
// of a form with every request, also if it has no body.
func (ev *Event) isForm() bool {
	form := ev.ContentType == "application/x-www-form-urlencoded" || ev.ContentType == "multipart/form-data"
	return form && (ev.Method == "POST" || ev.bodyBytes > 0) || ev.passwordInURL && signIn.MatchString(ev.Path)
}

// namesThing matches names of codes that stand for a place or a thing, and that
// everybody may know.
var namesThing = regexp.MustCompile(`(?i)(post|postal|zip|bar|country|lang|language|locale|currency|area|city|state|region|colou?r|product|item|article|status|error)[-_]?code$`)

// noSecret reports names of tokens that a page has, and nobody has to know. It is
// asked for every name that looks like a secret, of which a body can have
// thousands, so it is no regular expression.
func noSecret(name string) bool {
	lower := lowerASCII(name)
	if lower == "logintoken" || lower == "session_code" {
		return true
	}
	for _, s := range []string{"csrf", "xsrf", "authenticity", "antiforgery", "requestverification", "captcha", "viewstate"} {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

// secretToken matches names of tokens that somebody gets by message or from a
// device.
var secretToken = regexp.MustCompile(`(?i)(^|([2m]fa|otp|verif|confirm|activat|reset|login|pin|sms)[a-z]*[-_]?)(code)?token$`)

// kindOf tells from the name of a field what it is for. Every digit counts in a
// password and in a code.
func kindOf(name string, codes bool) fieldKind {
	if len(name) > 60 {
		return fieldOther
	}
	kind := secretKind(name, codes)
	if kind != fieldOther && noSecret(name) { // last, because somebody may send thousands of names
		return fieldOther
	}
	if kind == fieldOther {
		return userKind(name)
	}
	return kind
}

func secretKind(name string, codes bool) fieldKind {
	lower, field := lowerASCII(name), name+":"
	switch {
	case fieldAt(field, passwordFields, false) >= 0:
		if strings.Contains(lower, "passcode") {
			return fieldCode
		}
		return fieldPassword
	case fieldAt(field, codeFields, true) >= 0:
		if fieldAt(field, []string{"pass", "pw"}, true) >= 0 {
			return fieldPassword
		}
		return fieldCode
	case strings.Contains(lower, "cardnum") || strings.Contains(lower, "card_num") || strings.Contains(lower, "ccnum"),
		codes && (strings.HasSuffix(lower, "code") && !namesThing.MatchString(name) || strings.Contains(lower, "secret") || strings.HasSuffix(lower, "token") && secretToken.MatchString(name)):
		return fieldCode
	}
	return fieldOther
}

// userKind tells whether a field is for whoever signs in. It goes by the last
// word of its name: user[login] and txtUserName are, but user[remember_me] and
// userType are not. An account may be that of a whole office, so it counts only
// if nothing else does.
func userKind(name string) fieldKind {
	if isUserWord(lowerASCII(name)) {
		return fieldUser
	}
	last, rest := lastWord(name)
	switch last {
	case "name", "id", "address", "addr", "nr", "no", "number", "field", "input", "text", "box", "value": // of what?
		of, _ := lastWord(rest)
		switch {
		case isUserWord(of):
			return fieldUser
		case isAccountWord(of) || of == "" && (last == "id" || last == "name"): // but not form_id
			return fieldMaybeUser
		}
		return fieldOther
	}
	if isAccountWord(last) {
		return fieldMaybeUser
	}
	if isUserWord(last) {
		return fieldUser
	}
	return fieldOther
}

func isAccountWord(w string) bool {
	switch w {
	case "account", "acct", "member", "customer", "person", "staff", "employee", "student", "phone", "mobile", "tel", "telephone", "uid",
		"nick", "nickname", "handle", "kunde", "kunden":
		return true
	}
	return false
}

func isUserWord(w string) bool {
	switch w {
	case "log", "mail", "wpname", "usernamefld", "uname", "usr", "logon", "loginid", "loginname", "loginfmt", "userid", "identifier", "benutzer", "benutzername",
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

package scoring

import (
	"hash/maphash"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// PayloadID tells how much a payload differs from another one.
type PayloadID struct {
	Sig     uint64 // Event.PayloadSig
	hash    uint32 // of Event.PayloadHash
	guess   uint16 // of Event.Guess
	numbers uint16 // of Event.numbers
	marks   uint16 // of what is between the words
}

// OnlyNumbers reports whether two payloads are the same but for numbers, as those
// of a dashboard that shows another hour. The words are the same as well if only
// a bracket is new, and that is what somebody tries out.
func (p PayloadID) OnlyNumbers(q PayloadID) bool {
	return p.Sig == q.Sig && p.marks == q.marks && p.Change(q) == Similar
}

// Change is how much a payload differs from another.
type Change uint8

// Changes. Most of a similar payload is the same: a long text that is saved
// every few seconds, the next event for a webhook, the next value of a sensor.
// But someone who tries things out can surround them with as much that stays the
// same, so that counts as well, but less.
//
// OtherNumbers is the same but for numbers that a database may calculate with.
// Whoever reads a password that way sends the same words each time: is the third
// letter after 96? But so does a page that asks for one order after another in
// GraphQL. The answers tell: see Tells.
const (
	Same Change = iota
	Similar
	OtherNumbers
	Different
)

// Tells returns what a change is where an endpoint has rejected this share of the
// latest requests. Nobody reads anything out of a database if the answer is the
// same each time, so other numbers are not much of a change then.
func (c Change) Tells(rejected float64) Change {
	switch {
	case c != OtherNumbers:
		return c
	case rejected >= 0.7:
		return Similar
	}
	return Different
}

// PayloadID returns that of the event.
func (ev *Event) PayloadID() PayloadID {
	fold := func(h uint64) uint32 { return uint32(h ^ h>>32) } // #nosec G115 -- a hash
	short := func(h uint64) uint16 {
		if h == 0 {
			return 0
		}
		return uint16(fold(h)) | 1 // #nosec G115 -- a part of a hash
	}
	return PayloadID{Sig: ev.PayloadSig, hash: fold(ev.PayloadHash), guess: short(ev.Guess()), numbers: short(ev.numbers), marks: short(ev.credentials.marks)}
}

// Change compares two payloads. Another password, or the same one for another
// user, is always different, whatever else is in the request.
func (p PayloadID) Change(q PayloadID) Change {
	switch {
	case p.hash != 0 && p.hash == q.hash:
		return Same
	case p.guess != 0 && q.guess != 0 && p.guess != q.guess, SignaturesDiffer(p.Sig, q.Sig):
		return Different
	case p.numbers != 0 && q.numbers != 0 && p.numbers != q.numbers:
		return OtherNumbers
	case p.hash == 0 || q.hash == 0: // nothing more is known
		return Same
	}
	return Similar
}

// word is a part of a text between delimiters.
type word struct {
	before string // the delimiters between the last word and this one
	text   string
}

// value reports whether the word before is the name of this one: a=b, "a":"b".
func (w word) value() bool {
	switch w.before {
	case "=", `":"`, `": "`, `":`, `": `:
		return true
	}
	return false
}

// tokens splits text on common delimiters, and returns what is left after
// maxTokens, or after the last of them.
func tokens(s string) (out []word, rest string) {
	out = make([]word, 0, 16)
	end := eachToken(s, func(w word) bool {
		out = append(out, w)
		return len(out) < maxTokens
	})
	return out, s[end:]
}

// eachToken calls f for each word of a text as long as it returns true, and
// returns where the last of them ends.
func eachToken(s string, f func(word) bool) (end int) {
	start := -1
	for i := 0; i <= len(s); i++ {
		delim := i == len(s)
		if !delim {
			switch s[i] {
			case '/', '?', '&', '=', ',', ';', ' ', '"', '\'', '{', '}', '[', ']', ':', '\n', '\r', '\t', '<', '>', '(', ')':
				delim = true
			}
		}
		if !delim {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			w := word{s[end:start], s[start:i]}
			start, end = -1, i
			if !f(w) {
				break
			}
		}
	}
	return end
}

// normToken replaces id-like values so cache busters, timestamps and
// object ids do not change the payload signature. name is the word before.
func normToken(name string, w word) string {
	t := w.text
	id := t
	if strings.IndexByte(t, '%') >= 0 { // base64 has characters that a form escapes
		if u, err := url.PathUnescape(t); err == nil {
			id = u
		}
	}
	switch ph := classify(id); {
	case ph != "":
		return ph
	case isTime(t):
		return "{time}"
	case len(t) >= 18 && strings.HasPrefix(t, "--"): // between the parts of a form
		return "{boundary}"
	case w.value() && numbersRequests[strings.ToLower(name)] && isPlain(t):
		return "{id}"
	}
	return t
}

// numbersRequests are names of values that are new with every request, whatever
// it is about. An application has no use for them but to tell requests apart, or
// to name a function in the answer.
var numbersRequests = map[string]bool{
	"requestid": true, "request_id": true, "request-id": true, "reqid": true, "req_id": true, "x-request-id": true,
	"correlationid": true, "correlation_id": true, "traceid": true, "trace_id": true, "spanid": true, "span_id": true,
	"nonce": true, "cachebuster": true, "cache_buster": true, "callback": true, "jsonp": true, "_": true,
}

// isPlain reports a word of letters, digits, hyphens and underscores.
func isPlain(t string) bool {
	for i := range len(t) {
		if !isAlnum(t[i]) && t[i] != '-' && t[i] != '_' {
			return false
		}
	}
	return true
}

// isTime reports a date and a time as tokens leaves them, in ISO format
// (2026-12-26T08, 07.123Z, 07-05, 20261226T080007Z) or in fractions of seconds
// since 1970 with their unit (1735200000000ms). Other numbers with a hyphen or
// a point may be codes, or a part of an address.
func isTime(t string) bool {
	digits := func(s string) int {
		n := 0
		for n < len(s) && s[n] >= '0' && s[n] <= '9' {
			n++
		}
		return n
	}
	n := digits(t)
	rest := t[n:]
	switch {
	case n == 4 && len(rest) >= 6 && rest[0] == '-' && digits(rest[1:]) == 2 && rest[3] == '-' && digits(rest[4:]) == 2:
		rest = rest[6:]
		return rest == "" || len(rest) == 3 && rest[0]|0x20 == 't' && digits(rest[1:]) == 2
	case n == 8 && len(rest) >= 7 && rest[0]|0x20 == 't' && digits(rest[1:]) == 6:
		return rest[7:] == "" || strings.EqualFold(rest[7:], "z")
	case n >= 10:
		return rest == "ms" || rest == "us" || rest == "ns" || rest == "s"
	case n != 2 || t[:2] > "60" || rest == "":
		return false
	}
	// Seconds, and what follows them. A fraction alone has to be a usual one.
	exact := false
	if rest[0] == '.' {
		n = digits(rest[1:])
		exact, rest = n == 3 || n == 6 || n == 9, rest[1+n:]
	}
	return rest == "" && exact || strings.EqualFold(rest, "z") ||
		len(rest) == 3 && (rest[0] == '+' || rest[0] == '-') && digits(rest[1:]) == 2 && rest[1:] <= "14"
}

// hasSyntax reports whether a text has characters that mean something to a
// database, a shell or a browser, plain or escaped. Then a small number may be
// what somebody tries out: ORDER BY 7--.
func hasSyntax(s string) bool {
	const chars = "'()<>;|`"
	if strings.ContainsAny(s, chars) || strings.Contains(s, "--") || strings.Contains(s, "/*") {
		return true
	}
	for i := strings.IndexByte(s, '%'); i >= 0 && i+2 < len(s); {
		if c, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil && strings.IndexByte(chars, byte(c)) >= 0 {
			return true
		}
		n := strings.IndexByte(s[i+1:], '%')
		if n < 0 {
			break
		}
		i += 1 + n
	}
	return false
}

// plainLetters decodes escaped letters and digits (%69, \u0069), which need no
// escape: whoever writes a name like that has something to hide. Brackets in a
// name are escaped by browsers (user%5Bpin%5D).
func plainLetters(s string) string {
	if strings.IndexByte(s, '%') < 0 && !strings.Contains(s, `\u00`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		n := 0 // where the two digits are
		if s[i] == '%' {
			n = i + 1
		} else if s[i] == '\\' && strings.HasPrefix(s[i:], `\u00`) {
			n = i + 4
		}
		if n > 0 && n+2 <= len(s) {
			if c, err := strconv.ParseUint(s[n:n+2], 16, 8); err == nil && (isAlnum(byte(c)) || strings.IndexByte("_-.[]", byte(c)) >= 0) {
				b.WriteByte(byte(c))
				i = n + 1
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// takesCodes matches the paths where a code is one that somebody has to know. In
// other places it may be that of a country or of goods.
var takesCodes = regexp.MustCompile(signIn.String() + `|(?i)(verif|unlock|confirm|activat)`)

// codePath matches the end of a path that is a code: /api/unlock/4711.
var codePath = regexp.MustCompile(`(?i)(verif|unlock|confirm|activat|otp|2fa|mfa|pin|code)[^/]*/[0-9]{4,10}/?$`)

// codeInPath returns the path if it ends with a code.
func codeInPath(rawPath string) string {
	if n := len(strings.TrimSuffix(rawPath, "/")); n == 0 || rawPath[n-1] < '0' || rawPath[n-1] > '9' || !codePath.MatchString(rawPath) {
		return ""
	}
	return rawPath
}

// isNumber reports a number as a database reads it: 64, 64.0, 6.4e1, 0x40, also
// with what comes after it: 64--. Times are none, nor are 5m and 7a3f.
func isNumber(s string) bool {
	if s == "" || s[0] < '0' || s[0] > '9' || isTime(s) || isDotted(s) {
		return false
	}
	if len(s) > 2 && s[0] == '0' && s[1]|0x20 == 'x' {
		return isHexRun(s[2:])
	}
	return strings.Trim(s, "0123456789.eE+-") == ""
}

// numbers returns a hash of the numbers in values that may tell a database or a
// shell to calculate something, or 0. Whoever reads a password that way sends the
// same words each time: is the 3rd letter after 96? Numbers of ten digits are
// times, and those of two after a colon are minutes.
func numbers(rawPath, rawQuery string, body []byte, contentType string) uint64 {
	var h maphash.Hash
	h.SetSeed(basicSeed)
	found := false
	value := func(s string) {
		if !strings.ContainsAny(s, "0123456789") || !mayCalculate(s) {
			return
		}
		_ = h.WriteByte(1)
		_ = eachToken(s, func(w word) bool {
			if t := strings.TrimLeft(w.text, "0"); isNumber(w.text) && len(t) < 10 && (len(w.text) != 2 || w.before != ":") {
				found = true
				_, _ = h.WriteString(t)
				_ = h.WriteByte(0)
			}
			return true
		})
	}
	escaped := func(s string) {
		for pair := range strings.SplitSeq(s, "&") {
			_, v, _ := strings.Cut(pair, "=")
			if u, err := url.QueryUnescape(v); err == nil {
				v = u
			}
			value(v)
		}
	}
	if mayCalculate(rawPath) {
		if p, err := url.PathUnescape(rawPath); err == nil {
			rawPath = p
		}
		value(keyInPath.ReplaceAllString(rawPath, ""))
	}
	escaped(truncEscaped(rawQuery, maxQueryText))
	text := string(body[:min(len(body), maxBodySignature)])
	switch {
	case isFile(contentType, body):
	case contentType == "application/x-www-form-urlencoded":
		escaped(text)
	case isJSON(strings.TrimLeft(text, " \t\r\n")):
		eachString(text, value)
	default: // each line, because the parts of a form are not only their values
		for line := range strings.SplitSeq(text, "\n") {
			if !strings.HasPrefix(line, "--") && !strings.HasPrefix(line, "Content-") {
				value(line)
			}
		}
	}
	if !found {
		return 0
	}
	return max(h.Sum64(), 1)
}

// isFile reports whether a body is a file that nobody types. The client says what
// it is, and many applications read JSON whatever it says. So what begins like
// data is some.
func isFile(mediaType string, body []byte) bool {
	switch mediaType {
	case "application/octet-stream", "application/zip", "application/gzip", "application/pdf":
	default:
		if !strings.HasPrefix(mediaType, "image/") && !strings.HasPrefix(mediaType, "video/") && !strings.HasPrefix(mediaType, "audio/") {
			return false
		}
	}
	return !beginsLikeData.Match(body[:min(len(body), 256)])
}

// beginsLikeData matches the start of JSON, XML, or a form.
var beginsLikeData = regexp.MustCompile(`^\s*(?:[{\["<]|--|[\w.%\[\]-]{1,100}=)`)

// fields follows the names of the values in a text. It is generous: parsers are,
// too, and whoever wants to hide a password writes "pin" : 4711.
type fields struct {
	parts  bool   // in a multipart form
	last   string // the word before
	value  string // the field that it was a value of
	list   string // the field of a JSON array: "otp":["4","8"]
	head   bool   // in the head of a part of a multipart form
	part   string // the field of that part
	in     bool   // its value has begun
	direct bool   // the word before began a value: what comes after another colon belongs to it
}

// joins reports whether delimiters are what stands between a name and its
// value, or the first of a list of values.
func joins(before string) (value, list bool) {
	n := 0
	for i := range len(before) {
		switch before[i] {
		case '=', ':':
			n++
		case ' ', '\t', '\r', '\n', '"', '\'', ']':
		case '[':
			if n == 0 {
				return false, false
			}
			list = true
		default:
			return strings.TrimSpace(before) == ">", false // <pin>4711</pin>
		}
	}
	return n == 1, n == 1 && list
}

// next returns the name of the field that a word is a value of, or nothing.
func (f *fields) next(w word) (name string) {
	list := ""
	value, isList := joins(w.before)
	goesOn := f.direct && (w.before == ":" || w.before == "=")
	f.direct = false
	switch {
	case f.in && strings.Contains(w.before, "\n") && strings.HasPrefix(w.text, "--"):
		f.part, f.head, f.in = "", false, false // the next part
	case f.in:
		name = f.part
	case f.part != "" && (strings.Contains(w.before, "\r\n\r\n") || strings.Contains(w.before, "\n\n")):
		name, f.in = f.part, true
	case f.parts && strings.EqualFold(w.text, "form-data"):
		f.head = true
	case f.head && value && strings.EqualFold(f.last, "name"):
		f.part = w.text
	case goesOn:
		name, f.direct = f.value, true
	case value:
		name, f.direct = f.last, true
		if isList {
			list = f.last
		}
	case f.list != "" && strings.Trim(w.before, "\", \t\r\n") == "":
		name, list = f.list, f.list
	case f.value != "" && !strings.ContainsAny(w.before, "&\"<\r\n"): // of several words, or ab/cd
		name = f.value
	}
	f.last, f.value, f.list = w.text, name, list
	return name
}

// isMeasure reports a number that may have a point and a unit: 21.5, 37ms.
func isMeasure(t string) bool {
	i := 0
	for i < len(t) && (t[i] >= '0' && t[i] <= '9' || t[i] == '.' && i > 0) {
		i++
	}
	return i > 0 && len(t)-i <= 3 && !isDotted(t) && strings.Trim(lowerASCII(t[i:]), "abcdefghijklmnopqrstuvwxyz%") == ""
}

// maxTail is how much of the end of a long text is read, too. It has no more
// words than maxTokens.
const maxTail = 2 * maxTokens

// Payload fingerprints the normalised path, query and body prefix in two
// ways. Id-like values are normalised first, so cache busters, timestamps
// and object ids change neither.
//
// sig is a 64-bit simhash: structural or payload mutations move it, and the
// Hamming distance measures how different two payloads are. hash is exact:
// any other change gives a new value, for distinct counting.
func Payload(normPath, rawQuery string, body []byte) (sig, hash uint64) {
	sig, hash, _ = payload(normPath, "", rawQuery, body, 0, "", "", &objectID{n: -1})
	return sig, hash
}

// payload is Payload with the path parameters that Path leaves out. They
// have a section and limits of their own, like the query and the body, so
// that filling one does not push out another. basic is a hash of basic
// credentials, or 0. c are the user name and the password or code alone, if there
// is one of the latter. object gets the numbers in the query and in the body.
//
// Numbers with a unit, case, and what is between the tokens do not count in sig,
// nor does the content of a file. In hash they do, and so does what comes after
// the limits, as it is. It has a seed: nobody can choose payloads that have the
// same, or learn a password from it.
func payload(normPath, params, rawQuery string, body []byte, basic uint64, contentType, boundary string, object *objectID) (sig, hash uint64, c credentials) {
	file := isFile(contentType, body)
	var v [64]int32
	add := func(prefix, tok string, weight int32) {
		x := fnvString(fnvString(fnvOffset, prefix), tok)
		for i := range v {
			v[i] += weight * (int32(x>>uint(i)&1)*2 - 1)
		}
	}
	var h maphash.Hash
	h.SetSeed(basicSeed)
	// rest is of all but the passwords and codes: whoever still types one of them
	// changes nothing else.
	var rest maphash.Hash
	rest.SetSeed(basicSeed)
	// marks is of what is between the words.
	var marks maphash.Hash
	marks.SetSeed(basicSeed)
	add("p:", normPath, 2)
	_, _ = h.WriteString(normPath)
	if basic != 0 {
		add("a:", strconv.FormatUint(basic, 36), 3) // more than the path: often nothing else differs
		_ = h.WriteByte(0)
		_, _ = h.WriteString(strconv.FormatUint(basic, 36))
	}
	r := credentialReader{codes: (rawQuery != "" || len(body) > 0) && takesCodes.MatchString(normPath)}
	// A password may be at the end of a long form.
	end := func(text string) {
		words, _ := tokens(plainLetters(text[max(0, len(text)-maxTail):]))
		f := fields{parts: contentType == "multipart/form-data"}
		for _, w := range words {
			r.add(f.next(w), w.text)
		}
	}
	section := func(prefix, text string) {
		_ = h.WriteByte(0)
		_, _ = h.WriteString(prefix)
		words, tail := tokens(text)
		literal := hasSyntax(text)
		f := fields{parts: prefix == "b:" && contentType == "multipart/form-data"}
		var parts []span
		if f.parts {
			parts = files(text, boundary)
		}
		at := 0
		for _, w := range words {
			at += len(w.before) + len(w.text)
			last := f.last
			name := f.next(w)
			object.named(name, w.text)
			t := normToken(last, w)
			for len(parts) > 0 && at > parts[0].to {
				parts = parts[1:]
			}
			content := prefix == "b:" && file || len(parts) > 0 && at-len(w.text) >= parts[0].from
			if !content {
				if isMeasure(t) {
					add(prefix, "{int}", 1)
				} else {
					add(prefix, strings.ToLower(t), 1)
				}
			}
			// Longer numbers are times.
			secret := r.add(name, w.text)
			if secret || literal && t == "{int}" && len(strings.TrimLeft(w.text, "0")) < 10 {
				t = w.text
			}
			if !secret {
				_, _ = rest.WriteString(w.before)
				_, _ = rest.WriteString(t)
				_ = rest.WriteByte(1)
			}
			_, _ = marks.WriteString(w.before)
			_ = marks.WriteByte(1)
			_, _ = h.WriteString(w.before)
			_ = h.WriteByte(1)
			_, _ = h.WriteString(t)
			_ = h.WriteByte(1)
		}
		_, _ = h.WriteString(tail)
		if len(words) == maxTokens { // else it has no letters
			_, _ = rest.WriteString(tail)
			end(tail)
		}
		r.sectionEnds()
	}
	if params != "" {
		section("m:", params)
	}
	sample := sampleQuery(rawQuery)
	q := truncEscaped(sample, maxQueryText)
	if dq, err := url.QueryUnescape(q); err == nil {
		q = dq
	}
	if q != "" {
		section("q:", q)
	}
	if len(sample) < len(rawQuery) {
		_, _ = h.WriteString(rawQuery)
		_, _ = rest.WriteString(rawQuery)
		end(rawQuery)
	}
	if n := min(len(body), maxBodySignature); n > 0 {
		text := string(body[:n])
		quotes := func(s string) string { return s }
		if strings.Contains(text, `\"`) && graphQL.MatchString(text[:min(n, 1<<10)]) {
			quotes = plainQuotes
		}
		if boundary == "" || !strings.HasPrefix(text, "--"+boundary) { // nobody escapes letters between the parts of a form
			text = quotes(plainLetters(text))
		}
		section("b:", text)
		if len(body) > n {
			_, _ = h.Write(body[n:])
			_, _ = rest.Write(body[n:])
			end(quotes(string(body[max(n, len(body)-maxTail):])))
		}
	}
	for i := range v {
		if v[i] > 0 {
			sig |= 1 << uint(i)
		}
	}
	c = r.credentials()
	c.rest, c.marks = uint32(rest.Sum64()), marks.Sum64() // #nosec G115 -- a part of a hash
	return sig, max(h.Sum64(), 1), c
}

// graphQL matches the beginning of a request for GraphQL in JSON.
var graphQL = regexp.MustCompile(`^[\s\[]*\{[^{}]{0,300}?"query"\s*:\s*"(\\[nrt]|[^"\\]){0,200}?(mutation|query|\{)`)

// plainQuotes takes the backslashes from the quotes in GraphQL, where a string
// is one in another string: {"query":"mutation { login(password: \"x\") }"}.
func plainQuotes(text string) string { return strings.ReplaceAll(text, `\"`, `"`) }

// PayloadSignature returns the simhash part of Payload.
func PayloadSignature(normPath, rawQuery string, body []byte) uint64 {
	sig, _ := Payload(normPath, rawQuery, body)
	return sig
}

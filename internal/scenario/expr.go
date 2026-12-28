// Package scenario implements declarative YAML behavioural scenarios that
// match sequences and aggregates of HTTP events and produce decisions.
package scenario

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/vm"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// Expression limits. Scenarios can come from feeds, so compilation is
// sandboxed: a fixed environment, no builtins beyond the helpers below,
// RE2 regular expressions with constant, length-capped patterns, and a
// bounded AST.
const (
	MaxExprLen     = 2048
	MaxExprNodes   = 256
	MaxRegexLen    = 512
	MaxRegexOps    = 8    // matches operators per expression
	maxFieldBytes  = 4096 // string fields are truncated before evaluation
	maxMemoryUnits = 10000
)

// Client is the identity exposed to expressions.
type Client struct {
	IP             string
	JA4            string
	H2Fingerprint  string
	HeaderFP       string
	UserAgent      string
	ASN            int
	ASNOrg         string
	Country        string
	Prefix         string
	IsDatacenter   bool
	IsTorExit      bool
	CorrelationKey string
	CommonKey      bool
}

// Evt is the event exposed to expressions as `evt`. Only these fields are
// reachable; unknown fields fail compilation.
type Evt struct {
	host  string // Client.IP, or its /64: see scoring.Event.HostName
	crowd bool   // refused as it happens to one of many who sign in with the same browser; see scoring.Crowds
	alone bool   // often refused, but not the others with the same browser

	Time           int64 // unix seconds
	TimeMs         int64 // unix milliseconds
	Client         Client
	Method         string
	Host           string
	Path           string // normalised
	RawPath        string
	QueryKeys      []string
	Status         int
	RespBytes      int
	PayloadSig     int
	PayloadChanged bool // payload differs from the group's previous one to the same endpoint
	PayloadSimilar bool // it does, but most of it is the same
	OftenRejected  bool // the application often rejects what the group sends to the endpoint
	OftenAccepted  bool // the application accepts most of what the group sends to the endpoint
	MostlyAccepted bool // the application accepts nearly all that the address asks it for
	ServedBefore   bool // the application has accepted a request to the endpoint from the address before
	Outage         bool // it has, answers with a server error now, and fails there for requests that worked before
	SessionKey     string
	MatchedRule    string
	IDValue        int  // last numeric path segment (object id), 0 when none
	Object         int  // see scoring.Event.Object
	OftenCreates   bool // a good part of what the group sends creates something
	Decoy          bool
	Rejected       bool // see scoring.Event.Rejected
	KnownEndpoint  bool // see scoring.Event.Known
	Guess          int  // see scoring.Event.Guess
	Key            int  // see scoring.Event.Key
	Sprayed        bool // the password was that of another user a moment ago; see scoring.Guesses
	// PasswordRetried reports the same request as before with another password,
	// see scoring.Retries, and Passwords how many it has for one user, see
	// scoring.Event.Passwords.
	PasswordRetried bool
	Passwords       int
	Encoding        string // comma-separated encoding indicators
	Evasion         string // see scoring.Event.Evasion
	ContentType     string
	IsAsset         bool
	BrowserLike     bool
	Score           float64 // behaviour score from the scoring engine, 0..100
}

// maybeBroken reports an error of the application at an endpoint where it has
// served the same address before. That may be an attack. But if there is an
// outage, it is what every visitor gets.
func (e *Evt) maybeBroken() bool { return e.Status >= 500 && e.ServedBefore }

// mild reports a refusal as people get them now and then: a form with something
// wrong in it, or a thing that is not there.
func (e *Evt) mild(guess bool) bool {
	switch e.Status {
	case 400, 404, 409, 412, 422:
		return e.Rejected && !guess && e.Guess == 0 && e.Evasion == ""
	}
	return false
}

// env is the expression environment: the event plus pure helper
// functions. Helpers are methods so their types are checked at compile
// time.
type env struct {
	Evt Evt `expr:"evt"`
}

func (env) Lower(s string) string { return strings.ToLower(s) }

func (env) Upper(s string) string { return strings.ToUpper(s) }

func (env) Contains(s, sub string) bool { return strings.Contains(s, sub) }

func (env) HasPrefix(s, p string) bool { return strings.HasPrefix(s, p) }

func (env) HasSuffix(s, p string) bool { return strings.HasSuffix(s, p) }

func (env) Len(s string) int { return len(s) }

// Entropy returns the Shannon entropy of s in bits per byte (0..8).
func (env) Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	if len(s) > 4096 {
		s = s[:4096]
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	var h float64
	n := float64(len(s))
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// EncodingDepth returns how many times s can be percent-decoded before it
// stops changing (at most 5).
func (env) EncodingDepth(s string) int {
	if len(s) > 4096 {
		s = s[:4096]
	}
	d := 0
	for d < 5 {
		u, err := url.PathUnescape(s)
		if err != nil || u == s {
			break
		}
		s = u
		d++
	}
	return d
}

// HasEncoding reports whether the event carries an encoding indicator, for
// example hasEncoding(evt.Encoding, "double").
func (env) HasEncoding(list, name string) bool {
	for _, x := range strings.Split(list, ",") {
		if x == name {
			return true
		}
	}
	return false
}

// helperNames maps expression helper names (lower camel case, as written
// in YAML) to the env method names.
var helperNames = map[string]string{
	"lower": "Lower", "upper": "Upper", "contains": "Contains", "hasPrefix": "HasPrefix",
	"hasSuffix": "HasSuffix", "len": "Len", "entropy": "Entropy", "encodingDepth": "EncodingDepth",
	"hasEncoding": "HasEncoding",
}

var vmPool = sync.Pool{New: func() any { return &vm.VM{} }}

// Filter is a compiled boolean expression over evt.
type Filter struct {
	src  string
	prog *vm.Program
	// UsesHistory reports a reference to one of historyFields (found in the
	// AST, so string literals do not count).
	UsesHistory bool
	// usesGuesses reports one to a guessField in the same way.
	usesGuesses bool
}

// String returns the source.
func (f *Filter) String() string {
	if f == nil {
		return "true"
	}
	return f.src
}

// historyFields are those that depend on what the group sent before.
var historyFields = []string{"PayloadChanged", "PayloadSimilar", "OftenRejected", "OftenAccepted", "OftenCreates"}

// guessFields depend on the passwords that the group sent before.
var guessFields = []string{"Sprayed", "PasswordRetried"}

// CompileFilter compiles a boolean expression. Empty means always true.
func CompileFilter(src string) (*Filter, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil, nil
	}
	if len(src) > MaxExprLen {
		return nil, fmt.Errorf("expression longer than %d characters", MaxExprLen)
	}
	rewritten := rewriteHelpers(src)
	v := &guard{}
	prog, err := expr.Compile(rewritten,
		expr.Env(env{}),
		expr.AsBool(),
		expr.DisableAllBuiltins(),
		expr.MaxNodes(MaxExprNodes),
		expr.Patch(v),
	)
	if err != nil {
		return nil, errors.New(strings.ReplaceAll(err.Error(), "\n", " "))
	}
	if v.err != nil {
		return nil, v.err
	}
	return &Filter{src: src, prog: prog, UsesHistory: v.usesHistory, usesGuesses: v.usesGuesses}, nil
}

// rewriteHelpers maps helper calls such as lower(x) to the env methods.
// Only identifiers directly followed by "(" are rewritten, and only those
// in helperNames.
func rewriteHelpers(src string) string {
	var b strings.Builder
	inStr := byte(0)
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr != 0 {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(src) {
				i++
				b.WriteByte(src[i])
			} else if c == inStr {
				inStr = 0
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			inStr = c
			b.WriteByte(c)
			continue
		}
		if isIdentStart(c) && (i == 0 || !isIdentChar(src[i-1]) && src[i-1] != '.') {
			j := i
			for j < len(src) && isIdentChar(src[j]) {
				j++
			}
			word := src[i:j]
			k := j
			for k < len(src) && src[k] == ' ' {
				k++
			}
			if m, ok := helperNames[word]; ok && k < len(src) && src[k] == '(' {
				b.WriteString(m)
			} else {
				b.WriteString(word)
			}
			i = j - 1
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isIdentStart(c byte) bool { return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isIdentChar(c byte) bool  { return isIdentStart(c) || c >= '0' && c <= '9' }

// guard rejects regex operators with non-constant or oversized patterns
// and validates patterns as RE2 at load time.
type guard struct {
	err         error
	regexes     int
	usesHistory bool // see Filter.UsesHistory
	usesGuesses bool
}

func (g *guard) Visit(node *ast.Node) {
	if g.err != nil {
		return
	}
	if m, ok := (*node).(*ast.MemberNode); ok {
		if p, ok := m.Property.(*ast.StringNode); ok {
			g.usesHistory = g.usesHistory || slices.Contains(historyFields, p.Value)
			g.usesGuesses = g.usesGuesses || slices.Contains(guessFields, p.Value)
		}
	}
	b, ok := (*node).(*ast.BinaryNode)
	if !ok || b.Operator != "matches" {
		return
	}
	g.regexes++
	if g.regexes > MaxRegexOps {
		g.err = fmt.Errorf("at most %d matches operators per expression", MaxRegexOps)
		return
	}
	s, ok := b.Right.(*ast.StringNode)
	if !ok {
		g.err = errors.New("matches requires a constant string pattern")
		return
	}
	if len(s.Value) > MaxRegexLen {
		g.err = fmt.Errorf("regular expression longer than %d characters", MaxRegexLen)
		return
	}
	if _, err := regexp.Compile(s.Value); err != nil { // Go regexp is RE2: linear time
		g.err = fmt.Errorf("invalid regular expression: %w", err)
	}
}

// input is one event prepared for evaluation. The expression VM takes its
// environment as an interface, so converting the event for every filter
// would copy the whole struct to the heap each time. It is converted once
// here and shared by every scenario that sees the same event: expressions
// cannot modify their environment.
type input struct {
	evt *Evt
	env any // env, boxed
}

func newInput(e *Evt) input { return input{evt: e, env: env{Evt: *e}} }

// Match evaluates the filter. A nil filter matches everything. Evaluation
// errors (which a compiled, type-checked filter should not produce) count
// as no match.
func (f *Filter) Match(e *Evt) (bool, error) {
	if f == nil {
		return true, nil
	}
	return f.match(newInput(e))
}

func (f *Filter) match(in input) (bool, error) {
	if f == nil {
		return true, nil
	}
	m := vmPool.Get().(*vm.VM)
	defer vmPool.Put(m)
	m.MemoryBudget = maxMemoryUnits
	out, err := m.Run(f.prog, in.env)
	if err != nil {
		return false, err
	}
	b, _ := out.(bool)
	return b, nil
}

// FromEvent converts a scoring event to the expression event, without what
// depends on earlier ones (historyFields).
func FromEvent(ev *scoring.Event, score float64) Evt {
	c := ev.Client
	// String inputs are truncated once here, so a filter's cost depends on
	// the event shape rather than on attacker-chosen lengths.
	tr := func(s string) string {
		if len(s) > maxFieldBytes {
			return s[:maxFieldBytes]
		}
		return s
	}
	e := Evt{
		Time: ev.Time.Unix(), TimeMs: ev.Time.UnixMilli(), Method: tr(ev.Method), Host: tr(ev.Host), Path: tr(ev.Path), RawPath: tr(ev.RawPath),
		QueryKeys: ev.QueryKeys, Status: ev.Status, RespBytes: int(ev.RespBytes), PayloadSig: int(cmp.Or(ev.PayloadHash, ev.PayloadSig)), // #nosec G115 -- a hash
		SessionKey: ev.SessionKey, MatchedRule: ev.MatchedRule, Decoy: ev.Decoy, Rejected: ev.Rejected(), KnownEndpoint: ev.Known, Guess: guessOf(ev), Passwords: ev.Passwords(), Key: int(ev.Key()), // #nosec G115 -- a hash

		IDValue:  int(ev.IDValue),
		Object:   int(ev.Object), // #nosec G115 -- a hash
		Encoding: ev.Encoding.String(), Evasion: ev.Evasion().String(), ContentType: ev.ContentType, IsAsset: ev.IsAsset, BrowserLike: ev.BrowserLike,
		Score: score,
		Client: Client{
			JA4: c.JA4, H2Fingerprint: c.H2Fingerprint, HeaderFP: c.HeaderFP, UserAgent: tr(c.UserAgent),
			ASN: int(c.ASN), ASNOrg: c.ASNOrg, Country: c.Country, IsDatacenter: c.IsDatacenter,
			IsTorExit: c.IsTorExit, CorrelationKey: c.CorrelationKey, CommonKey: c.CommonKey,
		},
	}
	if c.IP.IsValid() {
		e.Client.IP, e.host = c.IP.String(), ev.HostName()
	}
	if c.Prefix.IsValid() {
		e.Client.Prefix = c.Prefix.String()
	}
	return e
}

// guessOf returns scoring.Event.Guess, or what it would be for a request with
// several passwords, whatever the answer says.
func guessOf(ev *scoring.Event) int {
	g := ev.Guess()
	if g == 0 && ev.Passwords() > 0 {
		g = ev.Tried()
	}
	return int(g) // #nosec G115 -- a hash
}

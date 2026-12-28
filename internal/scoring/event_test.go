package scoring

import (
	"fmt"
	"math/rand/v2"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// The patterns the hand-written matchers implement.
var (
	oracleUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	oracleHex  = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	oracleB64  = regexp.MustCompile(`^[A-Za-z0-9_\-+/]{24,}={0,2}$`)
	oracleInt  = regexp.MustCompile(`^[0-9]+$`)
	oracleHTML = regexp.MustCompile(`&#[xX]?[0-9a-fA-F]+;|&(lt|gt|quot|apos);`)
	// An escaped escape, an escape of a character that needs none, and an
	// empty comment.
	oracleDouble   = regexp.MustCompile(`%25[0-9a-fA-F]{2}`)
	oracleNeedless = regexp.MustCompile(`\\u00([2-7][0-9a-f])`)
	oracleComment  = regexp.MustCompile(`(/|%2f)(\*|%2a)((\*|%2a)(/|%2f)|!)`)
)

func FuzzTextMatchers(f *testing.F) {
	for _, s := range []string{"", "123", "0123456789abcdef", "550e8400-e29b-41d4-a716-446655440000", "getting-started-with-bindii",
		"QWxhZGRpbjpvcGVuIHNlc2FtZQ==", "QWxhZGRpbjpvcGVuIHNlc2FtZQ===", "&#60;", "&#x3C;", "&#x;", "&&lt;", "&#&#1;", "&#xg&amp;", "&#", "&", "=", "==",
		"%2527", "%25%2", "%25", "%25252", `\u0053`, `\u0027`, `\u001f\u007f\u00`, "/**/", "%2f*%2a/", "/*!5", "%2f%2a"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		lower := strings.ToLower(s)
		needless := slices.ContainsFunc(oracleNeedless.FindAllStringSubmatch(lower, -1), func(m []string) bool {
			return !slices.Contains(strings.Fields("22 26 27 2b 3c 3d 3e 60 7f"), m[1])
		})
		for name, c := range map[string][2]bool{
			"double":   {hasDoubleEscape(lower), oracleDouble.MatchString(lower)},
			"needless": {hasNeedlessEscape(lower), needless},
			"comment":  {hasInlineComment(lower), oracleComment.MatchString(lower)},
			"int":      {isInt(s), oracleInt.MatchString(s)},
			"uuid":     {isUUID(s), oracleUUID.MatchString(s)},
			"hex":      {len(s) >= 16 && isHexRun(s), oracleHex.MatchString(s)},
			"base64":   {isBase64(s), oracleB64.MatchString(s)},
			"html":     {hasHTMLEntity(s), oracleHTML.MatchString(s)},
		} {
			if c[0] != c[1] {
				t.Errorf("%s(%q) = %v, want %v", name, s, c[0], c[1])
			}
		}
	})
}

func FuzzEventText(f *testing.F) {
	f.Add("/a/1", "q=%27&b=2", "{\"a\":1}")
	f.Add("/%2e%2e/", "%", "\x00\xff")
	f.Add("", "&&&=&a=%zz", strings.Repeat("a,", 300))
	f.Fuzz(func(t *testing.T, path, query, body string) {
		ev, again := text(path, query, body), text(path, query, body)
		if !strings.HasPrefix(ev.Path, "/") {
			t.Errorf("path %q", ev.Path)
		}
		keys := ev.QueryKeys
		if len(keys) > MaxQueryKeys || !slices.IsSorted(keys) || len(slices.Compact(slices.Clone(keys))) != len(keys) {
			t.Errorf("keys %q", keys)
		}
		if ev.PayloadSig != again.PayloadSig || ev.PayloadHash != again.PayloadHash {
			t.Error("payload fingerprint is not deterministic")
		}
	})
}

func TestQueryKeysDeduplicatesTruncatedNames(t *testing.T) {
	long := strings.Repeat("k", maxTokenLen)
	if got := QueryKeys(long + "1=a&" + long + "2=b&x=1&x=2"); !slices.Equal(got, []string{long, "x"}) {
		t.Fatalf("%q", got)
	}
}

func TestTruncEscapedKeepsWholeEscapes(t *testing.T) {
	for in, want := range map[string]string{"ab%41": "ab", "abc%41": "abc", "a%41bc": "a%41", "abcdef": "abcd", "ab%4": "ab%4", "a%4142": "a%41"} {
		if got := truncEscaped(in, 4); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
}

func text(path, query, body string) Event {
	var ev Event
	ev.SetText(path, query, []byte(body))
	return ev
}

// Padding one part of a request must not hide another, nor one parameter
// the rest of the query.
func TestPaddingDoesNotHideTheRest(t *testing.T) {
	for name, pad := range map[string]string{"value": "pad=" + strings.Repeat("a", 30<<10), "separators": strings.Repeat("&", 30<<10)} {
		if got := text("/search", pad, `{"q":"1/**/UNION ../../etc"}`).Encoding; got&EncComment == 0 || got&EncTraversal == 0 {
			t.Errorf("%s: body indicators lost: %s", name, got)
		}
		if got := text("/a/..;/b", pad, "").Encoding; got&EncTraversal == 0 {
			t.Errorf("%s: path indicators lost: %s", name, got)
		}
		one, two := text("/search", pad+"&q=one", ""), text("/search", pad+"&q=..%2f", "")
		if one.PayloadHash == two.PayloadHash || two.Encoding&EncTraversal == 0 || !slices.Contains(two.QueryKeys, "q") {
			t.Errorf("%s: later parameter lost: %q %s", name, two.QueryKeys, two.Encoding)
		}
		if text("/search", pad, `{"q":"one"}`).PayloadHash == text("/search", pad, `{"q":"two"}`).PayloadHash {
			t.Errorf("%s: body change lost", name)
		}
	}
}

// Whatever fills one part, a change in another gives another PayloadHash.
// (PayloadSig is a majority vote of the tokens, so enough constant filler
// keeps it where it is. The detectors count distinct hashes too.)
func TestFillerDoesNotHideMutations(t *testing.T) {
	many := strings.Repeat("&a", 254)
	for name, c := range map[string][2]string{ // path and query, with %s for the payload
		"path parameters":         {"/items;" + strings.Repeat("a,", 1000), "q=%s"},
		"a long query parameter":  {"/items", "q=%s&z=" + strings.Repeat("A", 20<<10)},
		"many parameters":         {"/items", "q=" + "xx%s" + many + "&z=" + strings.Repeat("A", 20<<10)},
		"a long parameter before": {"/items", "z=" + strings.Repeat("A", 20<<10) + "&q=%s"},
		"a query":                 {"/items;id=%s", "z=" + strings.Repeat("A,", 10<<10)},
	} {
		fill := func(p string) Event {
			return text(strings.Replace(c[0], "%s", p, 1), strings.Replace(c[1], "%s", p, 1), "")
		}
		if one, two := fill("UNION-SELECT"), fill("SLEEP-CALL"); one.PayloadHash == two.PayloadHash {
			t.Errorf("%s hides the payload", name)
		}
	}
}

// A long query is sampled, but its start is still read in full.
func TestLongQuerySampling(t *testing.T) {
	inside := text("/s", "q="+strings.Repeat("a", 600)+"../../etc/passwd&x="+strings.Repeat("b", 9<<10), "")
	if inside.Encoding&EncTraversal == 0 {
		t.Errorf("traversal inside a long parameter missed: %s", inside.Encoding)
	}
	// Twenty padded parameters do not use up the sample.
	var q strings.Builder
	for i := range 20 {
		fmt.Fprintf(&q, "p%d=%s&", i, strings.Repeat("a", 1<<10))
	}
	if ev := text("/s", q.String()+"last=1", ""); !slices.Contains(ev.QueryKeys, "last") {
		t.Errorf("last parameter lost: %q", ev.QueryKeys)
	}
	for name, c := range crafted {
		if n := len(sampleQuery(c[0])); n > maxQueryText {
			t.Errorf("%s: sampled %d bytes", name, n)
		}
	}
}

func TestRequestPathIsBounded(t *testing.T) {
	long := strings.Repeat("a", 1<<20)
	for name, c := range map[string]struct {
		u    url.URL
		want string
	}{
		"plain":       {url.URL{Path: "/a b"}, "/a%20b"},
		"raw":         {url.URL{Path: "/a/b", RawPath: "/a%2Fb"}, "/a%2Fb"},
		"long":        {url.URL{Path: "/" + long}, "/" + long[:maxPathText-1]},
		"long escape": {url.URL{Path: "/" + strings.Repeat(" ", 1<<20)}, "/" + strings.Repeat("%20", (maxPathText-1)/3)},
		"long raw":    {url.URL{Path: "/" + long, RawPath: "/%2F" + long}, "/%2F" + long[:maxPathText-4]},
	} {
		if got := RequestPath(&c.u); got != c.want {
			t.Errorf("%s: %d bytes %.20q, want %d bytes %.20q", name, len(got), got, len(c.want), c.want)
		}
	}
}

// crafted are requests shaped to make inspection expensive. The embedded
// middleware sees whatever header size its server allows (1 MB by default).
var crafted = map[string][2]string{
	"separators": {strings.Repeat("&", 1<<20), strings.Repeat(",", 64<<10)},
	"keys":       {strings.Repeat("a&", 512<<10), strings.Repeat("a,", 32<<10)},
	"escapes":    {strings.Repeat("%41", 340<<10), strings.Repeat("%25", 20<<10)},
	"entities":   {strings.Repeat("&#", 512<<10), strings.Repeat("&#", 32<<10)},
	"hex tokens": {strings.Repeat(strings.Repeat("a", 63)+",", 16<<10), strings.Repeat(strings.Repeat("a", 63)+",", 1<<10)},
	"long hex":   {strings.Repeat("a", 1<<20), strings.Repeat("a", 64<<10)},
}

func inspectText(query string, body []byte) {
	u := url.URL{Path: "/" + query}
	var ev Event
	ev.SetText(RequestPath(&u), query, body)
}

// Inspection cost must not grow with the size of the request, or a client
// could push it past the budget at will.
func TestInspectionCostIsBounded(t *testing.T) {
	modeltest.Simulation(t)
	if runtime.GOOS == "windows" {
		t.Skip("the clock is too coarse")
	}
	best := func(q string, b []byte) time.Duration {
		m := time.Hour
		for i := 0; i < 20; i++ {
			t0 := time.Now()
			inspectText(q, b)
			m = min(m, time.Since(t0))
		}
		return m
	}
	for name, c := range crafted {
		body := []byte(c[1])
		small, large := best(c[0][:32<<10], body), best(c[0], body)
		// 32 times the query; allow for noise.
		if large > 4*small+time.Millisecond {
			t.Errorf("%s: %s for a 1 MB query, %s for 32 KB", name, large, small)
		}
	}
}

func BenchmarkInspectText(b *testing.B) {
	b.Run("plain", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			inspectText("q=hello&page=2", []byte(`{"a":1}`))
		}
	})
	for name, c := range crafted {
		body := []byte(c[1])
		b.Run(fmt.Sprintf("crafted %s", name), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				inspectText(c[0], body)
			}
		})
	}
}

// What is new with every request, whatever it is about, does not make another
// payload. Everything else does.
func TestPayloadIgnoresWhatNumbersRequests(t *testing.T) {
	hash := func(query, body string) uint64 {
		_, h := Payload("/api/query", query, []byte(body))
		return h
	}
	for _, c := range []struct {
		a, b string // queries
		same bool
	}{
		{"requestId=SQR101", "requestId=SQR102", true},
		{"traceId=a-1&q=tea", "traceId=b_2&q=tea", true},
		{"callback=jQuery18_1", "callback=jQuery18_2", true},
		{"from=2026-12-26T08:00:07.123Z", "from=2026-12-26T08:00:12.9Z", true},
		{"from=2026-12-26T08:00:07%2B11:00", "from=2026-12-26T09:13:07%2B11:00", true},
		{"day=2026-12-26", "day=2026-12-27", true},

		{"requestId=SQR101&q=tea", "requestId=SQR102&q=cup", false},
		{"requestId='or 1", "requestId='and 1", false},
		{"requestId=1'or sleep(1)", "requestId=1'or char(1)", false},
		{"requestId=$ne", "requestId=$gt", false},
		{"code=SAVE101", "code=SAVE102", false},
		{"code=482-913", "code=482-914", false},
		{"code=48.29", "code=48.30", false},
		{"from=1735200000000ms", "from=1735200010000ms", true},
		{"from=20261226T080000Z", "from=20261226T080105Z", true},
		{"from=2026-12-26T08:00:07-05:00", "from=2026-12-26T08:00:09-05:00", true},
		{"nonce=&password=summer", "nonce=&password=winter", false},
		{"user=cook1", "user=cook2", false},
		{"url=127.0.0.1", "url=169.254.169.254", false},
		{"day=2026-12-26", "day=2026-12-26'", false},
		{"q=tea", "q=Tea", false},
		{"id=1", "id=2", true},
		{"id=1'", "id=1')", false},
		{"q=1 order by 3--", "q=1 order by 4--", false},
		{"q=ascii(substr(x,3,1))>64", "q=ascii(substr(x,3,1))>96", false},
		{"from=1798272008626&q=rate(x)", "from=1798272013626&q=rate(x)", true},
		{"day=2026-12-26", "day=2026-12-26x", false},
	} {
		if got := hash(c.a, "") == hash(c.b, ""); got != c.same {
			t.Errorf("queries %s and %s: same %t", c.a, c.b, got)
		}
		ja, jb := `{"`+strings.Replace(c.a, "=", `":"`, 1)+`"}`, `{"`+strings.Replace(c.b, "=", `":"`, 1)+`"}`
		if got := hash("", ja) == hash("", jb); got != c.same && !strings.Contains(c.a, "%") && !strings.Contains(c.a, "&") {
			t.Errorf("bodies %s and %s: same %t", ja, jb, got)
		}
	}
}

func TestDistinctHas(t *testing.T) {
	var d Distinct
	r := rand.New(rand.NewPCG(5, 6)) // #nosec G404 -- reproducible
	var in []uint64
	for range 2000 {
		h := r.Uint64()
		wrong := 0
		for range 50 {
			if d.Has(r.Uint64()) {
				wrong++
			}
		}
		if wrong > 30 { // a quarter, give or take
			t.Fatalf("after %d items it claims to have %d of 50 others", len(in), wrong)
		}
		d.Add(h)
		in = append(in, h)
		if len(in) <= 100 && !d.Has(in[r.IntN(len(in))]) {
			t.Fatalf("an item is missing after %d", len(in))
		}
	}
	if d.Has(in[0]) {
		t.Error("a sketch that is full claims to know")
	}
}

// An attacker may put such a name in front of what changes, where nobody reads
// it. Only its own value is left out.
func TestNamesOfNumbersHideNothing(t *testing.T) {
	for _, c := range [][3]string{
		{"", "--x\r\nContent-Disposition: form-data; name=\"password\"; nonce=\"\"\r\n\r\n%s\r\n--x--", ""},
		{"", `<login><password nonce="">%s</password></login>`, ""},
		{"", `<login><password nonce="1">%s</password></login>`, ""},
		{"", `{"nonce":["%s"]}`, ""},
		{"", `{"password[nonce]":{"$eq":"%s"}}`, ""},
		{"password[nonce]=%s", "", ""},
		{"nonce[]=%s", "", ""},
		{"id=1%%20--%%20nonce%%0A%s%%20--%%20nonce%%0Aselect", "", ""},
		{"id=1/*nonce*/%s/*nonce*/select", "", ""},
		{"nonce=1%%20%s", "", ""},
	} {
		sig := func(word string) uint64 {
			q, b := c[0], c[1]
			if q != "" {
				q = fmt.Sprintf(q, word)
			} else {
				b = fmt.Sprintf(b, word)
			}
			_, h := Payload("/login", q, []byte(b))
			return h
		}
		if sig("summer") == sig("winter") {
			t.Errorf("%s%s: a name hides what comes after it", c[0], c[1])
		}
	}
}

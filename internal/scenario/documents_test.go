package scenario

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Source code, templates and articles about them are full of what attackers
// use to hide a payload: entities, escapes and comments. Whoever copies a
// project to a share, or edits it on a page, was in the tarpit for half an hour
// after a few files.
func TestDocumentsAreNoEncodingTricks(t *testing.T) {
	texts := []string{
		"<p>Fish &amp; chips, 5 &lt; 6, &#x27;quoted&#x27;</p>",
		"/* style */ a { color: red } /**/ b { top: 0 }",
		`{"name": "\u0053\u0061\u006d", "letter": "\u0041"}`,
		"location = '/next?to=%252Fhome%2527s'",
		"<!-- &lt;b&gt; --> /* and */ <script>/**/</script> &#x41;",
		"SeLeCt is a word in this test, and so is UnIoN, sElEcT",
		`x = "\u0041\u0042" /**/ + '%2527' // &lt;`,
	}
	long := strings.Repeat("Some more of the same file, as it goes on for pages.\n", 60)
	escaped := []string{"%26amp%3B", "a/**/b", "%u0053", "%2527", "SeLeCt", "%u0053/**/", "%2527/**/"}
	type flow struct {
		method, path string
		status       int
		gap          time.Duration
		body         func(i int) string
		inURL        bool
		back         bool // the address has one trick of its own, always the same
	}
	run := func(f flow) (names []string) {
		e := bundled(t)
		for i := range 40 {
			path := f.path
			if strings.Contains(path, "%d") {
				path = fmt.Sprintf(path, i)
			}
			x := ev("192.0.2.1", time.Duration(i)*f.gap, path, f.status)
			x.Method, x.ContentType, x.Client.CorrelationKey = f.method, "text/plain", "k"
			query := ""
			if f.inURL {
				query = "q=" + escaped[i%7]
			}
			if f.back {
				query = "back=%252Fdocs%252Fguide"
			}
			x.SetText(path, query, []byte(f.body(i)))
			names = append(names, acted(e.Process(x, 0))...)
		}
		return names
	}
	for name, f := range map[string]flow{
		"copying a project to a share":      {"PUT", "/dav/src/file-%d.x", 201, 100 * time.Millisecond, func(i int) string { return texts[i%7] }, false, false},
		"copying it again":                  {"PUT", "/dav/src/file-%d.x", 204, 100 * time.Millisecond, func(i int) string { return texts[i%7] + long }, false, false},
		"an editor that knows the way back": {"POST", "/api/files/save", 200, 4 * time.Second, func(i int) string { return texts[i%7] + long }, false, true},
		"an editor on a page":               {"POST", "/api/files/save", 200, 4 * time.Second, func(i int) string { return texts[i%7] + long }, false, false},
	} {
		if got := run(f); len(got) > 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
	const rule = "bindii/agentic-encoding-rotation"
	for name, f := range map[string]flow{
		"an attack that is accepted":        {"POST", "/api/search", 200, time.Second, func(i int) string { return texts[i%7] }, false, false},
		"an attack that is refused":         {"POST", "/api/search", 400, time.Second, func(i int) string { return texts[i%7] }, false, false},
		"an attack that is refused, padded": {"POST", "/api/search", 403, time.Second, func(i int) string { return texts[i%7] + long }, false, false},
		"an attack in the URL, padded":      {"POST", "/api/search", 200, time.Second, func(int) string { return long }, true, false},
		"an attack on a PUT":                {"PUT", "/api/items/7", 422, time.Second, func(i int) string { return texts[i%7] }, false, false},
	} {
		if got := run(f); !slices.Contains(got, rule) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

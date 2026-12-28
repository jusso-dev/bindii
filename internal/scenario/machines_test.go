package scenario

import (
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/scoring"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// Programs that use a site for what it is there for: container registries,
// file shares, build caches, repositories, and pages that do much. Many ask for a file before they
// create it, or without a password before they send one, and some for files of
// their own that no server has. None of them can solve a challenge.
func TestMachineClientsMatchNothing(t *testing.T) {
	modeltest.Simulation(t)
	r := rand.New(rand.NewPCG(3, 4)) // #nosec G404 -- reproducible
	sum := func(i int) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(strconv.Itoa(i)))) }
	base32 := func(i int) string {
		h := sha256.Sum256([]byte(strconv.Itoa(i)))
		for j := range h {
			h[j] = "0123456789abcdfghijklmnpqrsvwxyz"[h[j]%32]
		}
		return string(h[:])
	}
	words := strings.Fields("kettle teapot saucer mug filter beans sugar spoon tray cup jug lid invoice report holiday notes budget recipe letter plan")
	name := func(i int) string { return words[i%20] + "%20" + words[(i/20+i*7)%20] + words[(i*3+i/7)%20] }
	slug := func(i int) string { return strings.ReplaceAll(name(i), "%20", "-") }
	for what, c := range map[string]struct {
		gap     time.Duration
		matches bool
		send    func(i int) string // method, path, status and content type (or another host) of requests, separated by commas
	}{
		"docker push": {40 * time.Millisecond, false, func(i int) string {
			blob, upload := "/v2/team/app/blobs/sha256:"+sum(i), "/v2/team/app/blobs/uploads/"+sum(i)[:32]
			return "HEAD " + blob + " 404, POST /v2/team/app/blobs/uploads/ 202, PATCH " + upload + "?_state=" + sum(i + 1)[:40] + " 202 application/octet-stream, " +
				"PUT " + upload + "?_state=" + sum(i + 2)[:40] + "&digest=sha256:" + sum(i) + " 201, HEAD " + blob + " 200"
		}},
		"docker push of layers that are there": {60 * time.Millisecond, false, func(i int) string { return "HEAD /v2/team/app/blobs/sha256:" + sum(i) + " 200" }},
		"nix binary cache":                     {15 * time.Millisecond, false, func(i int) string { return "GET /" + base32(i) + ".narinfo 404" }},
		"build cache": {30 * time.Millisecond, false, func(i int) string {
			return "GET /ac/" + sum(i) + " 404, PUT /cas/" + sum(i+9) + " 201 application/octet-stream"
		}},
		"rclone to WebDAV": {120 * time.Millisecond, false, func(i int) string {
			p := "/remote.php/dav/files/sam/" + name(i) + ".odt"
			return "PROPFIND " + p + " 404 text/xml, PUT " + p + " 201 application/octet-stream, PROPFIND " + p + " 207 text/xml"
		}},
		"rclone to S3": {100 * time.Millisecond, false, func(i int) string {
			p := "/backup/" + name(i) + ".odt"
			return "HEAD " + p + " 404, PUT " + p + "?x-id=PutObject 200 application/octet-stream"
		}},
		"Finder opens a folder": {30 * time.Millisecond, false, func(i int) string { return "PROPFIND /dav/._" + name(i) + ".odt 404 text/xml" }},
		"Finder copies files": {40 * time.Millisecond, false, func(i int) string {
			p, q := "/dav/"+name(i)+".odt", "/dav/._"+name(i)+".odt"
			return "PROPFIND " + p + " 404 text/xml, PUT " + p + " 201, LOCK " + p + " 200 text/xml, PROPFIND " + q + " 404 text/xml, PUT " + q + " 201, " +
				"PROPPATCH " + p + " 207 text/xml, PUT " + p + " 204, UNLOCK " + p + " 204"
		}},
		"Windows Explorer": {60 * time.Millisecond, false, func(i int) string {
			return "PROPFIND /dav/" + name(i) + " 207, PROPFIND /dav/" + name(i) + "/desktop.ini 404"
		}},
		"git, many private repositories": {400 * time.Millisecond, false, func(i int) string {
			p := "/team/" + slug(i) + ".git"
			return "GET " + p + "/info/refs?service=git-upload-pack 401, GET " + p + "/info/refs?service=git-upload-pack 200, " +
				"POST " + p + "/git-upload-pack 200 application/x-git-upload-pack-request"
		}},
		// Files on a static host: git asks for every object before it looks
		// for packs.
		"git without a git server": {10 * time.Millisecond, false, func(i int) string {
			return "GET /app.git/objects/" + sum(i)[:2] + "/" + sum(i)[2:40] + " 404"
		}},
		"apt with a password": {50 * time.Millisecond, false, func(i int) string {
			p := "/debian/pool/" + slug(i) + "_1.2_amd64.deb"
			return "GET " + p + " 401, GET " + p + " 200"
		}},
		"page whose session has expired": {40 * time.Millisecond, false, func(i int) string { return "GET /api/" + slug(i%60) + " 401" }},
		"chat that opens a big room": {15 * time.Millisecond, false, func(i int) string {
			return "GET /_matrix/client/v3/rooms/!" + strings.Repeat(string(rune('a'+i%26)), 9) + "KcZotuqLJ" + string(rune('A'+i/26)) + "%3Aexample.org/state/m.room.avatar 404"
		}},
		// Build tools ask a company's own repository for what the public ones
		// have, too.
		"pip with a second index": {30 * time.Millisecond, false, func(i int) string {
			return "GET /api/packages/acme/pypi/simple/" + slug(i) + "/ 404"
		}},
		"Composer with a second repository": {10 * time.Millisecond, false, func(i int) string {
			return "GET /p2/open/" + slug(i) + ".json 404, GET /p2/open/" + slug(i) + "~dev.json 404"
		}},
		"Go with a second proxy": {20 * time.Millisecond, false, func(i int) string {
			// About as many hosts as a big project has modules from.
			host := []string{"github.com", "golang.org", "example.net", "k8s.io", "go.uber.org", "gopkg.in"}[i%6]
			return "GET /" + host + "/x/" + slug(i) + "/@v/list 404, GET /" + host + "/" + slug(i) + "/@latest 404, GET /" + host + "/" + slug(i) + "/@v/v1.2.3.mod 404"
		}},
		"Gradle with a second repository": {20 * time.Millisecond, false, func(i int) string {
			p := "/repository/maven/net/example/" + slug(i) + "/2.1." + strconv.Itoa(i) + "/" + slug(i) + "-2.1." + strconv.Itoa(i)
			return "GET " + p + ".pom 404, HEAD " + p + ".jar 404"
		}},
		"NuGet with a second source": {10 * time.Millisecond, false, func(i int) string {
			return "GET /repository/nuget/v3/content/" + slug(i) + "/index.json 403"
		}},
		// What stands before the name of a package is as good a guess as any.
		"scripts before a package":   {30 * time.Millisecond, true, func(i int) string { return "GET /" + slug(i) + ".php/simple/a/ 404" }},
		"scripts before a module":    {30 * time.Millisecond, true, func(i int) string { return "GET /" + slug(i) + ".php/a/@v/list 404" }},
		"services before a module":   {30 * time.Millisecond, true, func(i int) string { return "GET /" + slug(i) + ".asmx/a/@v/list 404" }},
		"files before a module":      {30 * time.Millisecond, true, func(i int) string { return "GET /" + slug(i) + ".backup/a/@latest 404" }},
		"scripts before a namespace": {30 * time.Millisecond, true, func(i int) string { return "GET /" + slug(i) + ".php/p2/a/a.json 404" }},
		"folders before a module":    {30 * time.Millisecond, true, func(i int) string { return "GET /" + slug(i) + "/@v/list 404" }},
		"folders before a list":      {30 * time.Millisecond, true, func(i int) string { return "GET /" + slug(i) + "/maven-metadata.xml 404" }},
		"folders before a repository": {30 * time.Millisecond, true, func(i int) string {
			return "GET /" + slug(i) + "/maven/a/1/a-1.pom 403"
		}},
		"enumeration below a folder": {100 * time.Millisecond, true, func(i int) string { return "GET /files/" + slug(i) + "/ 404" }},
		"fast enumeration":           {2 * time.Millisecond, true, func(i int) string { return "GET /" + slug(i) + " 404" }},
		"enumeration":                {100 * time.Millisecond, true, func(i int) string { return "GET /" + slug(i) + " 404" }},
		"padded enumeration":         {100 * time.Millisecond, true, func(i int) string { return "GET / 200, GET /" + slug(i) + " 404" }},
		"enumeration, preflighted":   {100 * time.Millisecond, true, func(i int) string { return "GET /" + slug(i) + " 404, OPTIONS /" + slug(i) + " 204" }},
		"enumeration, cancelled":     {100 * time.Millisecond, true, func(i int) string { return "GET /" + slug(i) + " 404, GET /" + slug(i) + " 0" }},
		"enumeration at one of two hosts": {100 * time.Millisecond, true, func(i int) string {
			return "GET /" + slug(i) + " 404, GET /" + slug(i) + " 200 app.example.org"
		}},
		"long numbers in a row":   {100 * time.Millisecond, true, func(i int) string { return fmt.Sprintf("GET /invoices/%016d.pdf 404", 2026000000001000+i) }},
		"enumeration, redirected": {100 * time.Millisecond, true, func(i int) string { return "GET /" + slug(i) + " 404, GET //" + slug(i) + " 301" }},
	} {
		e := bundled(t)
		s := scoring.NewEngine(scoring.DefaultSettings(), scoring.Options{SessionSalt: []byte("test")})
		start := time.Now().Add(-10 * time.Minute)
		at, n, best := start, 0, scoring.Result{}
		matched := ""
		for i := range 400 {
			for _, line := range strings.Split(c.send(i), ", ") {
				f := append(strings.Fields(line), "")
				path, query, _ := strings.Cut(f[1], "?")
				status, _ := strconv.Atoi(f[2])
				n++
				x := scoring.Event{Time: at, Took: c.gap / 3, Method: f[0], ContentType: f[3], Host: "example.org"}
				if strings.HasPrefix(f[3], "app.") {
					x.Host, x.ContentType = f[3], ""
				}
				if strings.HasPrefix(what, "page") || strings.HasPrefix(what, "chat") {
					x.Took = 120 * time.Millisecond // so they send many at once
				}
				x.SetText(path, query, nil)
				x.Client.IP, x.Client.CorrelationKey, x.Client.UserAgent = ev("198.51.100.77", 0, "/", 0).Client.IP, "machine", "client/1.0"
				if res := s.Score(&x); res.Score > best.Score {
					best = res
				}
				x.SetStatus(status)
				s.ObserveSync(x)
				if got := acted(e.Process(&x, 0)); len(got) > 0 && matched == "" {
					matched = fmt.Sprintf("%v after %d requests, %s", got, n, at.Sub(start).Round(time.Second))
				}
				at = at.Add(c.gap/2 + time.Duration(r.Int64N(int64(c.gap))))
			}
		}
		if (matched != "") != c.matches {
			t.Errorf("%s: %s", what, matched)
		}
		if limit := scoring.DefaultSettings().Thresholds.Challenge; best.Score >= limit {
			t.Errorf("%s: score %.0f, %v", what, best.Score, best.Reasons)
		}
		_ = s.Close(t.Context())
	}
}

// A counter takes a value out again that comes to match cleared_by.
func TestClearedBy(t *testing.T) {
	y := `
name: t/cleared
type: counter
version: 1
filter: "evt.Status == 404"
groupby: evt.Client.IP
distinct: evt.Path
cleared_by: "evt.Status == 201"
window: 1m
threshold: 3
decision: {action: log}
`
	e := engineWith(t, mustParse(t, y))
	got := ""
	for i, c := range strings.Fields("a404 b404 a201 b404 c404 x201 c200 d404") {
		status, _ := strconv.Atoi(c[1:])
		x := ev("192.0.2.1", time.Duration(i)*time.Second, "/", status)
		x.SetText("/"+c[:1], "", nil)
		if len(e.Process(x, 0)) > 0 {
			got += c
		}
		other := ev("192.0.2.2", time.Duration(i)*time.Second, "/", 201) // somebody else's success is none
		other.SetText("/"+c[:1], "", nil)
		e.Process(other, 0)
	}
	if got != "d404" {
		t.Errorf("matches at %q, want d404", got)
	}
	for change, want := range map[string]string{
		"evt.Status == 201 -> evt.Nothing":                                    "cleared_by",
		"distinct: evt.Path\n -> ":                                            "requires type counter and distinct",
		"window: 1m -> window: 1m\nspread: evt.Client.IP\nmin_spread: 2":      "spread",
		"type: counter -> type: leaky\ncapacity: 3\nleak: 1s":                 "requires type counter",
		"{action: log} -> {action: tarpit, scope: correlation, others: none}": "others",
	} {
		from, to, _ := strings.Cut(change, " -> ")
		if _, errs := ParseFile("t.yaml", []byte(strings.Replace(y, from, to, 1))); len(errs) == 0 || !strings.Contains(errs.Error(), want) {
			t.Errorf("%q: %v, want %q", change, errs, want)
		}
	}
}

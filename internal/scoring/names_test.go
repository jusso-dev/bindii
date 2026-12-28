package scoring

import (
	"fmt"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/modeltest"
)

// Names that nobody chose are ids, also with an extension or an algorithm.
func TestNormalisePathOfGeneratedNames(t *testing.T) {
	const sum = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	for in, want := range map[string]string{
		"/v2/app/blobs/sha256:" + sum:                         "/v2/app/blobs/sha256:{hex}",
		"/v2/app/manifests/latest":                            "/v2/app/manifests/latest",
		"/0c3ib0bydp0vmpjlnpmksnqpbd5j8fg0.narinfo":           "/{b64}.narinfo",
		"/nar/" + sum + ".nar.xz":                             "/nar/{hex}.nar.xz",
		"/app.git/objects/3f/" + sum[:38]:                     "/app.git/objects/{hex}/{hex}",
		"/app.git/objects/07/" + sum[:38]:                     "/app.git/objects/{hex}/{hex}",
		"/packages/3f/2b/" + sum[:60] + "/tool-1.2.tar.gz":    "/packages/{hex}/{hex}/{hex}/tool-1.2.tar.gz",
		"/cache/c/29/" + sum[:32]:                             "/cache/{hex}/{hex}/{hex}",
		"/a/b/c/d/e/" + sum[:32]:                              "/a/b/{hex}/{hex}/{hex}/{hex}", // three at most
		"/orders/12/" + sum[:32]:                              "/orders/{hex}/{hex}",
		"/orders/1234/" + sum[:32]:                            "/orders/{int}/{hex}",
		"/3f/2b/readme":                                       "/3f/2b/readme",
		"/f/8f14e45f-ceea-467f-a0e6-1c2d3e4f5a6b.json":        "/f/{uuid}.json",
		"/backup-2024-01-01-database-full.sql":                "/backup-2024-01-01-database-full.sql",
		"/reportfortheyear2024summary.pdf":                    "/reportfortheyear2024summary.pdf",
		"/wp-config.php.bak":                                  "/wp-config.php.bak",
		"/time:" + sum[:8]:                                    "/time:" + sum[:8],
		"/" + sum + ".' or 1=1":                               "/" + sum + ".' or 1=1",
		"/rooms/!KcZotuqLJQgVvCnjFz:example.org/state":        "/rooms/!{b64}/state",
		"/rooms/$1Kq7hE2zUqLm0dZ3bYb8Zm3XkQwT9fVnRjP5sAaBcDe": "/rooms/${b64}",
		"/rooms/!short:example.org":                           "/rooms/!short:example.org",
		"/.env":                                               "/.env",
		"/123.json":                                           "/123.json",
	} {
		if got, _ := NormalisePath(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// Many files, sent once each, are not many versions of a payload, however
// roughly they are counted.
func TestManyFilesAreNoPayloadVariants(t *testing.T) {
	modeltest.Simulation(t)
	for _, n := range []int{100, 400, 1000, 2000, 4000, 10000} {
		for start := range 5 {
			s := newSim(t)
			var r Result
			for i := range n {
				r = s.step(req(client("198.51.100.7", "sync"), "PUT", fmt.Sprintf("/docs/kettle-%s.odt", letters(start*100000+i)), "", "x", 201), 50*time.Second/time.Duration(n))
			}
			if hasReason(r, "payload_mutation") {
				t.Errorf("%d files: %v", n, r.Reasons)
			}
		}
	}
}

func letters(i int) string {
	s := ""
	for ; i > 0; i /= 26 {
		s += string(rune('a' + i%26))
	}
	return s
}

// Whoever asks for a file before creating it, or for files whose names need
// escapes or do not, is not changing how it writes a payload.
func TestCreatingFilesIsNoFeedback(t *testing.T) {
	s := newSim(t)
	c := client("198.51.100.7", "sync")
	for i := range 60 {
		p := "/docs/" + letters(1000+i)
		if i%2 == 0 {
			p += "%20copy"
		}
		s.step(req(c, "HEAD", p, "", "", 404), 100*time.Millisecond)
		s.step(req(c, "HEAD", p+"%20(1)", "", "", 404), 100*time.Millisecond)
		if r := s.step(req(c, "PUT", p, "", "x", 201), 100*time.Millisecond); hasReason(r, "error_feedback") {
			t.Fatalf("after %d files: %v", i, r.Reasons)
		}
	}
	// Someone who tries methods on what is refused is.
	s = newSim(t)
	var r Result
	for i := range 60 {
		r = s.step(req(c, []string{"GET", "POST", "PUT"}[i%3], "/admin", "", "", 403), 100*time.Millisecond)
	}
	if !hasReason(r, "error_feedback") {
		t.Errorf("methods in turn: %v", r.Reasons)
	}
}

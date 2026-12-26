package scoring

import (
	"bytes"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// What is taken for a file has to be one for an application as well, or an
// attacker could hide a field there. Go's own reader is the judge.
func FuzzFiles(f *testing.F) {
	const head = "Content-Disposition: form-data; name=\"id\""
	for _, form := range []string{
		"--b\r\n" + head + "; filename=\"a\"\r\n\r\ntea\r\n--b\r\n" + head + "\r\n\r\ncups\r\n--b--\r\n",
		"--x\r\n" + head + "; filename=\"a\"\r\n\r\n\r\n--b\r\n" + head + "\r\n\r\ncups\r\n--b--\r\n",
		"--b\r\n" + head + "; x=\"; filename=y\"\r\n\r\ntea\r\n--b--\r\n", "--b\n" + head + "; filename=a\n\ntea\n--b--\n",
		"--b\r\n" + head + "; filename=\"a\"\r\n\r\ntea\r\n--bb\r\n" + head + "\r\n\r\ncups\r\n--b \r\n" + head + "\r\n\r\nmugs", "--b--\r\n--b\r\n" + head + "; filename=a\r\n\r\ntea",
		"\r\n--b\r\nX: y\r\n" + head + ";\r\n filename=a\r\n\r\ntea\r\n--b--", "--b\r\n\r\ntea\r\n--b--",
		"--b\r\n" + head + "\r\n\r\ntea\n--b\r\n" + head + "; filename=y\r\n\r\ncups\r\n--b--\r\n", "--b\r\n" + head + "; filename=y\r\n\r\ntea\n--b\r\n" + head + "\r\n\r\ncups\r\n--b--\r\n",
		"--b\nContent-Disposition:form-dAtA;filenAme=\"0\"\n\r\n-", "--b\n\rContent-Disposition:form-dAtA;filenAme=0\n\r\n0",
	} {
		f.Add(form)
	}
	f.Fuzz(func(t *testing.T, form string) {
		var want []string
		r := multipart.NewReader(strings.NewReader(form), "b")
		for {
			p, err := r.NextRawPart()
			if err != nil {
				break
			}
			content, err := io.ReadAll(p)
			if p.FileName() != "" {
				want = append(want, string(bytes.TrimRight(content, "\r\n")))
			}
			if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
		}
		for _, s := range files(form, "b") {
			got := strings.TrimRight(form[s.from:s.to], "\r\n")
			if s.to == len(form) { // cut off, and then Go waits for the rest of what may be a boundary
				if slices.ContainsFunc(want, func(w string) bool { return strings.HasPrefix(got, w) }) {
					continue
				}
			}
			if !slices.Contains(want, got) {
				t.Errorf("%q has %q for a file, and Go reads %q", form, got, want)
			}
		}
	})
}

func TestBoundary(t *testing.T) {
	for contentType, want := range map[string]string{
		"multipart/form-data; boundary=b": "b", "multipart/form-data;boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW": "----WebKitFormBoundary7MA4YWxkTrZu0gW", `multipart/form-data; boundary="a-b"`: "a-b",
		"multipart/form-data; xboundary=real; boundary=fake": "", `multipart/form-data; charset="boundary=real"; boundary=fake`: "", `multipart/form-data; boundary="a\"b"`: "", "multipart/form-data; boundary*=us-ascii''fake": "",
		"multipart/form-data; boundary=" + strings.Repeat("b", 71): "", "multipart/form-data; boundary=b ": "", "multipart/mixed; boundary=b": "", "multipart/form-data": "", "application/json; boundary=b": "", "multipart/": "", "": "",
	} {
		if got := boundaryOf(http.Header{"Content-Type": {contentType}}); got != want {
			t.Errorf("%q: %q", contentType, got)
		}
	}
	// An ordinary form, as a browser sends it, and what is in its files.
	const file, field = "Content-Disposition: form-data; name=\"photo\"; filename=\"a b.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n", "Content-Disposition: form-data; name=\"note\"\r\n\r\n"
	form := "--b\r\n" + file + "te\na\r\n--b\r\n" + field + "black\r\n--b\r\n" + file + "\r\n--b\r\n" + file + "cups\r\nmugs\r\n--b--\r\n"
	var got []string
	for _, s := range files(form, "b") {
		got = append(got, form[s.from:s.to])
	}
	if !slices.Equal(got, []string{"te\na", "cups\r\nmugs"}) {
		t.Errorf("files: %q", got)
	}
	if s := files(form[:strings.Index(form, "mugs")+2], "b"); len(s) != 2 || form[s[1].from:s[1].to] != "cups\r\nmu" {
		t.Errorf("the start of a form: %v", s)
	}
	if got := boundaryOf(http.Header{"Content-Type": {"multipart/form-data; boundary=b", "multipart/form-data; boundary=c"}}); got != "" {
		t.Errorf("two types: %q", got)
	}
	if got := files("--b\r\nContent-Disposition: form-data; name=\"a\"; filename=\"b\"\r\n\r\ntea\r\n--b--", ""); got != nil {
		t.Errorf("without a boundary: %v", got)
	}
}

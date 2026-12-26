package scoring

import (
	"net/http"
	"regexp"
	"strings"
)

// Applications differ in how they read a form that is not written as browsers
// write it: spaces, quotes in quotes, a second boundary, a file without a type.
// What one takes for a file is a field to another. So only the usual way counts.
var (
	usualForm = regexp.MustCompile(`^multipart/form-data; ?boundary=(?:([0-9A-Za-z_.+-]{1,70})|"([0-9A-Za-z_.+-]{1,70})")$`)
	usualFile = regexp.MustCompile(`^form-data; name="[^"\\]*"; filename="[^"\\]+"$`)
)

// boundaryOf returns what stands between the parts of a form, or nothing.
func boundaryOf(header http.Header) string {
	ct := header["Content-Type"]
	if len(ct) != 1 {
		return ""
	}
	if m := usualForm.FindStringSubmatch(ct[0]); m != nil {
		return m[1] + m[2]
	}
	return ""
}

// span is a part of a text, from the one to before the other.
type span struct{ from, to int }

// files returns where in a form files are, which nobody types. An attacker would
// like a field to be taken for one. So only a form that is as it should be has any:
// each boundary is a line of its own, and all lines but those of files end as they
// have to.
func files(form, boundary string) (out []span) {
	if boundary == "" {
		return nil
	}
	const line = "\r\n"
	delimiter := "--" + boundary
	rest, ok := strings.CutPrefix(form, delimiter+line)
	plain := 1
	for ok {
		var head string
		if head, rest, ok = strings.Cut(rest, line+line); !ok {
			break
		}
		from := len(form) - len(rest)
		to := len(form)
		content, after, more := strings.Cut(rest, line+delimiter)
		if more {
			to, plain = from+len(content), plain+1
		}
		if from < to && namesFile(head) {
			out = append(out, span{from, to})
		}
		if !more {
			break
		}
		if rest, ok = strings.CutPrefix(after, line); !ok && !strings.HasPrefix("--"+line, after) && !strings.HasPrefix(after, "--"+line) { // the end, maybe cut off
			return nil
		}
	}
	if strings.Count(form, delimiter) != plain {
		return nil
	}
	return out
}

// namesFile reports whether the head of a part is that of a file: what it is
// called, and its type.
func namesFile(head string) bool {
	disposition, kind := "", ""
	for line := range strings.SplitSeq(head, "\r\n") {
		name, value, ok := strings.Cut(line, ": ")
		to := &disposition
		switch lowerASCII(name) {
		case "content-disposition":
		case "content-type":
			to = &kind
		case "content-length":
			continue
		default:
			return false
		}
		if !ok || *to != "" {
			return false
		}
		*to = value
	}
	return kind != "" && usualFile.MatchString(disposition)
}

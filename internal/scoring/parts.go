package scoring

import (
	"mime"
	"net/http"
	"strings"
)

// boundaryOf returns what stands between the parts of a form, or nothing.
func boundaryOf(header http.Header) string {
	if ct := header.Get("Content-Type"); len(ct) >= 10 && strings.EqualFold(ct[:10], "multipart/") {
		if _, params, err := mime.ParseMediaType(ct); err == nil {
			return params["boundary"]
		}
	}
	return ""
}

// span is a part of a text, from the one to before the other.
type span struct{ from, to int }

// files returns where in a form files are, which nobody types. An attacker would
// like a field to be taken for one, and applications differ in what they make of
// a form that is not as it should be. So only one that is has any: each boundary
// is a line of its own, and all lines but those of files end as they have to.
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

// namesFile reports whether the head of a part gives a name for a file. There may
// be no second line for that, and none that goes on in the next. Go reads
// filename* as well, but PHP does not.
func namesFile(head string) bool {
	disposition := ""
	for line := range strings.SplitSeq(head, "\r\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || name == "" || strings.Trim(lowerASCII(name), "abcdefghijklmnopqrstuvwxyz-") != "" || strings.ContainsAny(value, "\r\n") {
			return false
		}
		if strings.EqualFold(name, "Content-Disposition") {
			if disposition != "" {
				return false
			}
			disposition = strings.TrimSpace(value)
		}
	}
	if strings.Contains(lowerASCII(disposition), "filename*") {
		return false
	}
	kind, params, err := mime.ParseMediaType(disposition)
	return err == nil && kind == "form-data" && params["filename"] != ""
}

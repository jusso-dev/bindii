package scoring

import (
	"hash/maphash"
	"strings"
)

// objectID collects the numbers that say which object a request is about:
// /invoices/1001, ?user_id=7, {"orderId":12}. They can be guessed. A hash or a
// UUID cannot, and caches ask for thousands that are not there.
type objectID struct {
	h maphash.Hash
	n int
}

// tileNumbers is how many numbers the address of a piece of a map has: how
// close, and where. A map asks for those of the sea as well.
const tileNumbers = 3

func newObjectID(path, rawPath string) (o objectID) {
	o.h.SetSeed(basicSeed)
	_, _ = o.h.WriteString(path)
	if strings.Count(path, "{int}") >= tileNumbers {
		o.n = -1
		return o
	}
	// The digits in /objects/12/34ab... are part of a hash, and path says so.
	kinds := strings.Split(path, "/")
	for i, seg := range strings.Split(CleanPath(rawPath), "/") {
		if i >= len(kinds) {
			break
		}
		stem, _, file := strings.Cut(seg, ".") // 1001.pdf
		if kinds[i] == "{int}" || file && kinds[i] == seg {
			o.add(stem)
		}
	}
	return o
}

// named adds the value of a field if it says which object it is.
func (o *objectID) named(name, value string) {
	if name == "" || !isInt(value) {
		return
	}
	switch last, _ := lastWord(name); last {
	case "id", "ids", "uid", "pid", "no", "nr", "num", "number", "ref", "account", "user", "customer", "order", "invoice":
		o.add(value)
	}
}

func (o *objectID) add(number string) {
	if o.n < 0 || len(number) > 18 || !isInt(number) {
		return
	}
	o.n++
	_ = o.h.WriteByte(0)
	_, _ = o.h.WriteString(strings.TrimLeft(number, "0"))
}

// sum returns a hash of the object, or 0 if there is none.
func (o *objectID) sum() uint64 {
	if o.n <= 0 {
		return 0
	}
	return max(o.h.Sum64(), 1)
}

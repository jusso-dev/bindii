// Package deception implements decoy routes, per-client canary values,
// slow-drip tarpits and uniform responses for flagged clients.
package deception

import (
	"net/url"
	"path"
	"strings"
)

// Match kinds.
const (
	MatchExact  = "exact"
	MatchPrefix = "prefix"
)

// Decoy is a configured decoy route.
type Decoy struct {
	Path     string   // normalised, lower-case
	Match    string   // exact | prefix
	Response string   // template name
	Canary   bool     // embed per-client canary values
	Methods  []string // empty means any
	disabled bool     // set by the upstream conflict check
	reason   string
}

// Disabled reports whether the upstream conflict check disabled the decoy.
func (d *Decoy) Disabled() (bool, string) { return d.disabled, d.reason }

// maxPathLen bounds decoy matching input.
const maxPathLen = 2048

// NormalisePath prepares a request path for decoy matching: decode
// percent-encoding once, strip path parameters (";..." segments used in
// traversal tricks such as "/..;/"), collapse duplicate slashes, resolve
// "." and "..", and lower-case. The result always starts with "/".
func NormalisePath(raw string) string {
	if len(raw) > maxPathLen {
		raw = raw[:maxPathLen]
	}
	if dec, err := url.PathUnescape(raw); err == nil {
		raw = dec
	}
	raw = strings.ReplaceAll(raw, "\\", "/")
	segs := strings.Split(raw, "/")
	for i, s := range segs {
		if j := strings.IndexByte(s, ';'); j >= 0 {
			segs[i] = s[:j]
		}
	}
	p := path.Clean("/" + strings.Join(segs, "/"))
	return strings.ToLower(p)
}

// VariantSuffixes are path suffixes that also match an exact decoy, such
// as "/.env.bak" and "/.env.local" for "/.env". The upstream conflict
// check probes every one of them.
var VariantSuffixes = []string{".bak", ".old", ".orig", ".save", ".swp", "~", ".local", ".dev", ".prod", ".production", ".example", ".dist", ".txt", ".backup", ".1", ".tmp"}

// Matcher matches normalised paths against decoys.
type Matcher struct {
	exact  map[string]*Decoy
	prefix []*Decoy // longest first
}

// Key identifies a decoy for probe results: match kind plus normalised
// path.
func (d *Decoy) Key() string { return d.Match + " " + NormalisePath(d.Path) }

// NewMatcher builds a matcher from copies of decoys (paths normalised);
// the inputs are never modified, so a matcher is immutable once built.
func NewMatcher(decoys []*Decoy) *Matcher {
	return NewMatcherExcluding(decoys, nil)
}

// NewMatcherExcluding builds a matcher that skips decoys whose Key is in
// disabled (the upstream conflict check results).
func NewMatcherExcluding(decoys []*Decoy, disabled map[string]string) *Matcher {
	m := &Matcher{exact: map[string]*Decoy{}}
	for _, src := range decoys {
		d := *src
		d.Path = NormalisePath(d.Path)
		if reason, off := disabled[src.Key()]; off || src.disabled {
			d.disabled = true
			if off {
				d.reason = reason
			}
		}
		dp := &d
		if d.Match == MatchPrefix {
			if !strings.HasSuffix(d.Path, "/") && d.Path != "/" {
				// "/admin-backup/" normalises to "/admin-backup"; keep the
				// segment boundary so "/admin-backups" does not match.
				d.Path += "/"
			}
			m.prefix = append(m.prefix, dp)
			continue
		}
		m.exact[d.Path] = dp
	}
	for i := 1; i < len(m.prefix); i++ {
		for j := i; j > 0 && len(m.prefix[j].Path) > len(m.prefix[j-1].Path); j-- {
			m.prefix[j], m.prefix[j-1] = m.prefix[j-1], m.prefix[j]
		}
	}
	return m
}

// Match returns the decoy for a raw request path and method, or nil.
func (m *Matcher) Match(rawPath, method string) *Decoy {
	if m == nil {
		return nil
	}
	p := NormalisePath(rawPath)
	if d := m.lookup(p, method); d != nil {
		return d
	}
	// Variants: backup and environment suffixes of exact decoys.
	for _, suf := range VariantSuffixes {
		if strings.HasSuffix(p, suf) {
			if d := m.exactFor(strings.TrimSuffix(p, suf), method); d != nil {
				return d
			}
		}
	}
	return nil
}

func (m *Matcher) lookup(p, method string) *Decoy {
	if d := m.exactFor(p, method); d != nil {
		return d
	}
	for _, d := range m.prefix {
		if (p+"/" == d.Path || strings.HasPrefix(p, d.Path)) && methodOK(d, method) && !d.disabled {
			return d
		}
	}
	return nil
}

func (m *Matcher) exactFor(p, method string) *Decoy {
	if d, ok := m.exact[p]; ok && methodOK(d, method) && !d.disabled {
		return d
	}
	return nil
}

func methodOK(d *Decoy, method string) bool {
	if len(d.Methods) == 0 {
		return true
	}
	for _, m := range d.Methods {
		if strings.EqualFold(m, method) {
			return true
		}
	}
	return false
}

// All returns every decoy.
func (m *Matcher) All() []*Decoy {
	out := make([]*Decoy, 0, len(m.exact)+len(m.prefix))
	for _, d := range m.exact {
		out = append(out, d)
	}
	out = append(out, m.prefix...)
	return out
}

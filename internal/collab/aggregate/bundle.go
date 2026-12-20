package aggregate

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/jusso-dev/bindii/internal/feeds"
)

// Bundle publishes entries as a signed community feed bundle in the
// issue #9 format (indicators/ipv4.txt and ipv6.txt, plus a CHANGELOG.md
// of the given changes), valid for validity. Each line carries a reason
// naming the reporter count and strongest evidence; the action is left to
// the subscriber (community_feed.action).
func Bundle(feed, version string, entries []Entry, changes []Change, now time.Time, validity time.Duration, priv ed25519.PrivateKey) ([]byte, error) {
	var v4, v6 bytes.Buffer
	sorted := append([]Entry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].IP < sorted[j].IP })
	for _, e := range sorted {
		a, err := netip.ParseAddr(e.IP)
		if err != nil {
			return nil, fmt.Errorf("entry %q: %w", e.IP, err)
		}
		line := fmt.Sprintf("%s reason=community:%d-reporters:%s\n", a, e.Reporters, e.Evidence)
		if a.Is4() {
			v4.WriteString(line)
		} else {
			v6.WriteString(line)
		}
	}
	var log strings.Builder
	log.WriteString("# Community feed " + version + "\n\n")
	for _, c := range changes {
		fmt.Fprintf(&log, "- %s %s %s: %s\n", c.At.UTC().Format(time.RFC3339), c.Op, c.IP, sanitiseReason(c.Reason))
	}
	files := map[string][]byte{
		"indicators/ipv4.txt": v4.Bytes(),
		"indicators/ipv6.txt": v6.Bytes(),
		"CHANGELOG.md":        []byte(log.String()),
	}
	m := &feeds.Manifest{Feed: feed, Version: version, CreatedAt: now.UTC().Truncate(time.Second),
		ExpiresAt: now.UTC().Add(validity).Truncate(time.Second)}
	raw, err := feeds.Build(m, files, func(m *feeds.Manifest) error { return feeds.Sign(m, priv) })
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := feeds.Pack(&out, raw, files); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func sanitiseReason(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

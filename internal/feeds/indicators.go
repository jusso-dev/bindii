package feeds

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// IndicatorKind is the type of an indicator file.
type IndicatorKind string

// Indicator kinds.
const (
	KindIPv4        IndicatorKind = "ipv4"
	KindIPv6        IndicatorKind = "ipv6"
	KindASN         IndicatorKind = "asns"
	KindJA4         IndicatorKind = "ja4"
	KindCorrelation IndicatorKind = "correlation"
)

// Indicator is one parsed indicator. Lines may carry optional metadata
// columns after whitespace: "action=tarpit" and "reason=...". Others are
// ignored. Indicators last as long as the bundle is valid.
type Indicator struct {
	Kind   IndicatorKind
	Value  string // canonical: masked prefix, ASN number, JA4, key
	Action string
	Reason string
}

// Broad CIDR limits for feed indicators.
const (
	FeedMinBitsV4 = 16
	FeedMinBitsV6 = 48 // a /32 is a whole provider allocation
)

var (
	ja4RE   = regexp.MustCompile(`^[tqd][0-9a-z]{2}[di][0-9]{2}[0-9]{2}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)
	corrRE  = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
	tokenRE = regexp.MustCompile(`^[a-z_]{1,16}=[^\s]{0,256}$`)
)

func stripComment(line string) string {
	if i := strings.IndexByte(line, '#'); i >= 0 {
		return line[:i]
	}
	return line
}

// ParseIndicators parses one indicator file. Every line must be valid: a
// feed with a malformed entry is rejected as a whole rather than loaded
// partially.
func ParseIndicators(kind IndicatorKind, b []byte, allowBroad bool) ([]Indicator, error) {
	var out []Indicator
	for n, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(stripComment(raw))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		in := Indicator{Kind: kind}
		v, err := canonicalIndicator(kind, fields[0], allowBroad)
		if err != nil {
			return nil, fmt.Errorf("indicators/%s.txt line %d: %w", kind, n+1, err)
		}
		in.Value = v
		for _, f := range fields[1:] {
			if !tokenRE.MatchString(f) {
				return nil, fmt.Errorf("indicators/%s.txt line %d: invalid column %q", kind, n+1, f)
			}
			k, val, _ := strings.Cut(f, "=")
			switch k {
			case "action":
				switch val {
				case "log", "challenge", "tarpit", "block":
					in.Action = val
				default:
					return nil, fmt.Errorf("indicators/%s.txt line %d: invalid action %q", kind, n+1, val)
				}
			case "reason":
				in.Reason = val
			default:
				// Unknown metadata columns are ignored for forward
				// compatibility.
			}
		}
		out = append(out, in)
	}
	return out, nil
}

// internal reports an address of a kind that is not routed on the internet.
func internal(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLinkLocalUnicast() || sharedSpace.Contains(a)
}

// sharedSpace is for carrier-grade NAT, and used by overlay networks.
var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

func canonicalIndicator(kind IndicatorKind, s string, allowBroad bool) (string, error) {
	switch kind {
	case KindIPv4, KindIPv6:
		var p netip.Prefix
		if strings.Contains(s, "/") {
			var err error
			if p, err = netip.ParsePrefix(s); err != nil {
				return "", fmt.Errorf("invalid CIDR %q", s)
			}
		} else {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return "", fmt.Errorf("invalid address %q", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return "", fmt.Errorf("invalid address %q", s)
		}
		if (kind == KindIPv4) != p.Addr().Is4() {
			return "", fmt.Errorf("%q is in the wrong address family file", s)
		}
		p = p.Masked()
		if p.Addr().IsUnspecified() || p.Addr().IsLoopback() {
			return "", fmt.Errorf("refusing %s", p)
		}
		if !allowBroad && ((p.Addr().Is4() && p.Bits() < FeedMinBitsV4) || (p.Addr().Is6() && p.Bits() < FeedMinBitsV6)) {
			return "", fmt.Errorf("CIDR %s is broader than policy allows (/%d for IPv4, /%d for IPv6)", p, FeedMinBitsV4, FeedMinBitsV6)
		}
		if !allowBroad && !p.IsSingleIP() && internal(p.Addr()) {
			// Lists of addresses that cannot come from the internet have
			// them. Here they are the visitors from the operator's own
			// network, or everyone behind its load balancer.
			return "", fmt.Errorf("refusing %s, an internal network (allow_broad_cidrs permits it)", p)
		}
		return p.String(), nil
	case KindASN:
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(s), "AS"), 10, 32)
		if err != nil || n == 0 {
			return "", fmt.Errorf("invalid ASN %q", s)
		}
		return strconv.FormatUint(n, 10), nil
	case KindJA4:
		if !ja4RE.MatchString(s) {
			return "", fmt.Errorf("invalid JA4 %q", s)
		}
		return s, nil
	case KindCorrelation:
		if !corrRE.MatchString(s) {
			return "", fmt.Errorf("invalid correlation key %q", s)
		}
		return s, nil
	}
	return "", fmt.Errorf("unknown indicator kind %q", kind)
}

func newJSONEncoder(w io.Writer) *json.Encoder {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc
}

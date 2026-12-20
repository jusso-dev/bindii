package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// Limits for ClientHello parsing.
const (
	maxRecordLen    = 16 << 10 // TLS record payload limit (2^14)
	maxHelloLen     = 64 << 10 // reassembled handshake message cap
	maxCaptureBytes = 64 << 10 // bytes peeked from a connection
)

// ClientHello holds the fields of a TLS ClientHello needed for
// fingerprinting. GREASE values are kept here and filtered when
// fingerprints are computed.
type ClientHello struct {
	LegacyVersion     uint16
	CipherSuites      []uint16
	Extensions        []uint16 // in wire order
	SupportedVersions []uint16
	SignatureAlgs     []uint16
	SupportedGroups   []uint16
	ECPointFormats    []uint8
	ALPN              []string
	ServerName        string
	HasSNI            bool
}

var (
	errShort     = errors.New("clienthello: truncated")
	errNotHello  = errors.New("clienthello: not a TLS ClientHello")
	errTooLarge  = errors.New("clienthello: exceeds size limit")
	errMalformed = errors.New("clienthello: malformed")
)

// isGREASE reports whether v is a GREASE value (RFC 8701): 0x?a?a with both
// bytes equal.
func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

// ReadHelloMessage reassembles the ClientHello handshake message from the
// start of a TLS byte stream, handling a message split across records. It
// returns the handshake body (after the 4 byte handshake header) and the
// number of stream bytes consumed. needMore is true when buf ends before the
// message is complete.
func ReadHelloMessage(buf []byte) (body []byte, needMore bool, err error) {
	var msg []byte
	want := -1
	for off := 0; ; {
		if len(buf)-off < 5 {
			return nil, true, nil
		}
		if buf[off] != 0x16 { // handshake
			return nil, false, errNotHello
		}
		if buf[off+1] != 0x03 {
			return nil, false, errNotHello
		}
		rl := int(buf[off+3])<<8 | int(buf[off+4])
		if rl == 0 || rl > maxRecordLen {
			return nil, false, errMalformed
		}
		if len(buf)-off-5 < rl {
			return nil, true, nil
		}
		msg = append(msg, buf[off+5:off+5+rl]...)
		off += 5 + rl
		if want < 0 && len(msg) >= 4 {
			if msg[0] != 0x01 { // client_hello
				return nil, false, errNotHello
			}
			want = int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
			if want > maxHelloLen {
				return nil, false, errTooLarge
			}
		}
		if want >= 0 && len(msg)-4 >= want {
			return msg[4 : 4+want], false, nil
		}
		if len(msg) > maxHelloLen+4 {
			return nil, false, errTooLarge
		}
	}
}

// ParseClientHello parses a ClientHello handshake body. All lengths are
// bounds checked; malformed input returns an error and never panics.
func ParseClientHello(b []byte) (*ClientHello, error) {
	r := reader{b: b}
	ch := &ClientHello{}
	var ok bool
	if ch.LegacyVersion, ok = r.u16(); !ok {
		return nil, errShort
	}
	if !r.skip(32) { // random
		return nil, errShort
	}
	sid, ok := r.vec8()
	if !ok || len(sid) > 32 {
		return nil, errMalformed
	}
	cs, ok := r.vec16()
	if !ok || len(cs)%2 != 0 {
		return nil, errMalformed
	}
	for i := 0; i+1 < len(cs); i += 2 {
		ch.CipherSuites = append(ch.CipherSuites, uint16(cs[i])<<8|uint16(cs[i+1]))
	}
	if _, ok = r.vec8(); !ok { // compression methods
		return nil, errMalformed
	}
	if r.empty() {
		return ch, nil // no extensions (pre TLS 1.2 style)
	}
	exts, ok := r.vec16()
	if !ok {
		return nil, errMalformed
	}
	er := reader{b: exts}
	for !er.empty() {
		typ, ok1 := er.u16()
		data, ok2 := er.vec16()
		if !ok1 || !ok2 {
			return nil, errMalformed
		}
		ch.Extensions = append(ch.Extensions, typ)
		if err := ch.parseExtension(typ, data); err != nil {
			return nil, err
		}
	}
	return ch, nil
}

func (ch *ClientHello) parseExtension(typ uint16, data []byte) error {
	r := reader{b: data}
	switch typ {
	case 0x0000: // server_name
		ch.HasSNI = true
		list, ok := r.vec16()
		if !ok {
			return nil // presence matters; tolerate an empty body
		}
		lr := reader{b: list}
		for !lr.empty() {
			nt, ok1 := lr.u8()
			name, ok2 := lr.vec16()
			if !ok1 || !ok2 {
				return errMalformed
			}
			if nt == 0 && ch.ServerName == "" && len(name) <= 255 {
				ch.ServerName = string(name)
			}
		}
	case 0x0010: // application_layer_protocol_negotiation
		list, ok := r.vec16()
		if !ok {
			return errMalformed
		}
		lr := reader{b: list}
		for !lr.empty() {
			p, ok := lr.vec8()
			if !ok {
				return errMalformed
			}
			if len(ch.ALPN) < 16 {
				ch.ALPN = append(ch.ALPN, string(p))
			}
		}
	case 0x002b: // supported_versions
		list, ok := r.vec8()
		if !ok || len(list)%2 != 0 {
			return errMalformed
		}
		for i := 0; i+1 < len(list); i += 2 {
			ch.SupportedVersions = append(ch.SupportedVersions, uint16(list[i])<<8|uint16(list[i+1]))
		}
	case 0x000d: // signature_algorithms
		list, ok := r.vec16()
		if !ok || len(list)%2 != 0 {
			return errMalformed
		}
		for i := 0; i+1 < len(list); i += 2 {
			ch.SignatureAlgs = append(ch.SignatureAlgs, uint16(list[i])<<8|uint16(list[i+1]))
		}
	case 0x000a: // supported_groups
		list, ok := r.vec16()
		if !ok || len(list)%2 != 0 {
			return errMalformed
		}
		for i := 0; i+1 < len(list); i += 2 {
			ch.SupportedGroups = append(ch.SupportedGroups, uint16(list[i])<<8|uint16(list[i+1]))
		}
	case 0x000b: // ec_point_formats
		list, ok := r.vec8()
		if !ok {
			return errMalformed
		}
		ch.ECPointFormats = append(ch.ECPointFormats, list...)
	}
	return nil
}

// JA4 computes the JA4 TLS client fingerprint (FoxIO, BSD 3-Clause) for a
// ClientHello received over TCP.
func (ch *ClientHello) JA4() string {
	a, b, c := ch.ja4Parts()
	return a + "_" + hash12(b) + "_" + hash12(c)
}

// JA4Raw returns the unhashed (sorted) JA4 form, for debugging.
func (ch *ClientHello) JA4Raw() string {
	a, b, c := ch.ja4Parts()
	return a + "_" + b + "_" + c
}

func (ch *ClientHello) ja4Parts() (a, b, c string) {
	var sb strings.Builder
	sb.WriteByte('t')
	sb.WriteString(tlsVersion(ch))
	if ch.HasSNI {
		sb.WriteByte('d')
	} else {
		sb.WriteByte('i')
	}
	ciphers := filterGREASE(ch.CipherSuites)
	exts := filterGREASE(ch.Extensions)
	sb.WriteString(count2(len(ciphers)))
	sb.WriteString(count2(len(exts)))
	sb.WriteString(alpnChars(ch.ALPN))
	a = sb.String()

	slices.Sort(ciphers)
	b = hexList(ciphers)

	sortedExt := make([]uint16, 0, len(exts))
	for _, e := range exts {
		if e != 0x0000 && e != 0x0010 {
			sortedExt = append(sortedExt, e)
		}
	}
	slices.Sort(sortedExt)
	c = hexList(sortedExt)
	if sigs := filterGREASE(ch.SignatureAlgs); len(sigs) > 0 && c != "" {
		c += "_" + hexList(sigs)
	}
	return a, b, c
}

func tlsVersion(ch *ClientHello) string {
	v := ch.LegacyVersion
	if sv := filterGREASE(ch.SupportedVersions); len(sv) > 0 {
		v = slices.Max(sv)
	}
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

func alpnChars(alpn []string) string {
	if len(alpn) == 0 || alpn[0] == "" {
		return "00"
	}
	p := alpn[0]
	first, last := p[0], p[len(p)-1]
	if isAlnum(first) && isAlnum(last) {
		return string([]byte{first, last})
	}
	h := hex.EncodeToString([]byte(p))
	return string([]byte{h[0], h[len(h)-1]})
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

func count2(n int) string {
	if n > 99 {
		n = 99
	}
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

func filterGREASE(in []uint16) []uint16 {
	out := make([]uint16, 0, len(in))
	for _, v := range in {
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

func hexList(vs []uint16) string {
	var sb strings.Builder
	sb.Grow(len(vs) * 5)
	const digits = "0123456789abcdef"
	for i, v := range vs {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteByte(digits[v>>12])
		sb.WriteByte(digits[v>>8&0xf])
		sb.WriteByte(digits[v>>4&0xf])
		sb.WriteByte(digits[v&0xf])
	}
	return sb.String()
}

func hash12(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

// reader is a bounds-checked byte reader.
type reader struct {
	b []byte
}

func (r *reader) empty() bool { return len(r.b) == 0 }

func (r *reader) skip(n int) bool {
	if len(r.b) < n {
		return false
	}
	r.b = r.b[n:]
	return true
}

func (r *reader) u8() (uint8, bool) {
	if len(r.b) < 1 {
		return 0, false
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v, true
}

func (r *reader) u16() (uint16, bool) {
	if len(r.b) < 2 {
		return 0, false
	}
	v := uint16(r.b[0])<<8 | uint16(r.b[1])
	r.b = r.b[2:]
	return v, true
}

func (r *reader) vec8() ([]byte, bool) {
	n, ok := r.u8()
	if !ok || len(r.b) < int(n) {
		return nil, false
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v, true
}

func (r *reader) vec16() ([]byte, bool) {
	n, ok := r.u16()
	if !ok || len(r.b) < int(n) {
		return nil, false
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v, true
}

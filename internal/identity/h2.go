package identity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"golang.org/x/net/http2/hpack"
)

// h2Preface is the HTTP/2 client connection preface.
const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// H2Fingerprint is the passive HTTP/2 client fingerprint, in the format
// popularised by Akamai's research: SETTINGS|WINDOW_UPDATE|PRIORITY|
// PSEUDO_HEADER_ORDER. The format is a description of observable protocol
// behaviour, not licensed code.
type H2Fingerprint struct {
	Settings     []H2Setting
	WindowUpdate uint32
	Priority     []string // "streamID:exclusive:dependency:weight"
	PseudoOrder  string   // for example "m,a,s,p"
	complete     bool
}

// H2Setting is one SETTINGS parameter.
type H2Setting struct {
	ID    uint16
	Value uint32
}

// String renders the raw fingerprint.
func (f *H2Fingerprint) String() string {
	if f == nil || !f.complete {
		return ""
	}
	var sb strings.Builder
	for i, s := range f.Settings {
		if i > 0 {
			sb.WriteByte(';')
		}
		sb.WriteString(strconv.FormatUint(uint64(s.ID), 10))
		sb.WriteByte(':')
		sb.WriteString(strconv.FormatUint(uint64(s.Value), 10))
	}
	sb.WriteByte('|')
	if f.WindowUpdate > 0 {
		sb.WriteString(strconv.FormatUint(uint64(f.WindowUpdate), 10))
	} else {
		sb.WriteString("00")
	}
	sb.WriteByte('|')
	if len(f.Priority) == 0 {
		sb.WriteByte('0')
	} else {
		sb.WriteString(strings.Join(f.Priority, ","))
	}
	sb.WriteByte('|')
	sb.WriteString(f.PseudoOrder)
	return sb.String()
}

// Hash returns the first 12 hex characters of the SHA-256 of String.
func (f *H2Fingerprint) Hash() string {
	s := f.String()
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

const (
	frameData         = 0x0
	frameHeaders      = 0x1
	framePriority     = 0x2
	frameSettings     = 0x4
	frameContinuation = 0x9
	frameWindowUpdate = 0x8

	flagEndHeaders = 0x4
	flagPadded     = 0x8
	flagPriority   = 0x20

	maxH2Frames    = 32
	maxH2FrameSize = 16 << 10
)

// ParseH2Fingerprint parses the start of a client HTTP/2 byte stream
// (preface included) up to and including the first complete HEADERS block.
// It never panics; malformed input returns nil. When the capture ends
// before the HEADERS block (for example a very large cookie header), the
// SETTINGS, WINDOW_UPDATE and PRIORITY parts already parsed are kept and
// the pseudo-header order is left empty.
func ParseH2Fingerprint(b []byte) *H2Fingerprint {
	f, complete := parseH2(b)
	if f == nil {
		return nil
	}
	if !complete {
		if len(f.Settings) == 0 {
			return nil
		}
		f.complete = true
	}
	return f
}

// h2HeadersComplete reports whether b holds the full first HEADERS block.
func h2HeadersComplete(b []byte) bool {
	_, complete := parseH2(b)
	return complete
}

func parseH2(b []byte) (*H2Fingerprint, bool) {
	if !bytes.HasPrefix(b, []byte(h2Preface)) {
		return nil, false
	}
	b = b[len(h2Preface):]
	f := &H2Fingerprint{}
	var block []byte
	inHeaders := false
	for n := 0; n < maxH2Frames && len(b) >= 9; n++ {
		length := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
		typ, flags := b[3], b[4]
		stream := uint32(b[5]&0x7f)<<24 | uint32(b[6])<<16 | uint32(b[7])<<8 | uint32(b[8])
		if length > maxH2FrameSize {
			return nil, false
		}
		if len(b) < 9+length {
			return f, false // capture ended mid-frame
		}
		p := b[9 : 9+length]
		b = b[9+length:]
		switch typ {
		case frameSettings:
			if flags&0x1 != 0 || stream != 0 { // ACK or bad stream
				continue
			}
			if len(p)%6 != 0 || len(f.Settings) > 0 {
				continue
			}
			for i := 0; i+5 < len(p); i += 6 {
				f.Settings = append(f.Settings, H2Setting{
					ID:    uint16(p[i])<<8 | uint16(p[i+1]),
					Value: uint32(p[i+2])<<24 | uint32(p[i+3])<<16 | uint32(p[i+4])<<8 | uint32(p[i+5]),
				})
			}
		case frameWindowUpdate:
			if stream == 0 && len(p) == 4 && f.WindowUpdate == 0 {
				f.WindowUpdate = (uint32(p[0])<<24 | uint32(p[1])<<16 | uint32(p[2])<<8 | uint32(p[3])) & 0x7fffffff
			}
		case framePriority:
			if len(p) == 5 && len(f.Priority) < 16 {
				f.Priority = append(f.Priority, priorityString(stream, p))
			}
		case frameHeaders:
			if inHeaders {
				return nil, false
			}
			if flags&flagPadded != 0 {
				if len(p) < 1 || int(p[0]) > len(p)-1 {
					return nil, false
				}
				pad := int(p[0])
				p = p[1 : len(p)-pad]
			}
			if flags&flagPriority != 0 {
				if len(p) < 5 {
					return nil, false
				}
				p = p[5:]
			}
			block = append(block, p...)
			if flags&flagEndHeaders != 0 {
				f.PseudoOrder = pseudoOrder(block)
				f.complete = true
				return f, true
			}
			inHeaders = true
		case frameContinuation:
			if !inHeaders || len(block)+len(p) > maxH2FrameSize*2 {
				return nil, false
			}
			block = append(block, p...)
			if flags&flagEndHeaders != 0 {
				f.PseudoOrder = pseudoOrder(block)
				f.complete = true
				return f, true
			}
		case frameData:
			// DATA before HEADERS is a protocol error; stop.
			return nil, false
		}
	}
	return f, false
}

func priorityString(stream uint32, p []byte) string {
	excl := 0
	if p[0]&0x80 != 0 {
		excl = 1
	}
	dep := uint32(p[0]&0x7f)<<24 | uint32(p[1])<<16 | uint32(p[2])<<8 | uint32(p[3])
	weight := int(p[4]) + 1
	return strconv.FormatUint(uint64(stream), 10) + ":" + strconv.Itoa(excl) + ":" +
		strconv.FormatUint(uint64(dep), 10) + ":" + strconv.Itoa(weight)
}

// pseudoOrder decodes an HPACK block and returns the pseudo-header order as
// single letters (m=:method, a=:authority, s=:scheme, p=:path).
func pseudoOrder(block []byte) string {
	var order []string
	dec := hpack.NewDecoder(4096, func(hf hpack.HeaderField) {
		if len(order) >= 8 || !strings.HasPrefix(hf.Name, ":") {
			return
		}
		switch hf.Name {
		case ":method":
			order = append(order, "m")
		case ":authority":
			order = append(order, "a")
		case ":scheme":
			order = append(order, "s")
		case ":path":
			order = append(order, "p")
		case ":protocol":
			order = append(order, "x")
		}
	})
	dec.SetMaxStringLength(8 << 10)
	if _, err := dec.Write(block); err != nil {
		return ""
	}
	return strings.Join(order, ",")
}

package identity

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"strings"
)

var proxyV2Sig = []byte("\r\n\r\n\x00\r\nQUIT\n")

// readProxyHeader reads a PROXY protocol v1 or v2 header. It returns the
// source address, or an invalid address for LOCAL/UNKNOWN connections
// (health checks), in which case the TCP peer is kept.
func readProxyHeader(r *bufio.Reader) (netip.Addr, error) {
	peek, err := r.Peek(12)
	if err != nil {
		return netip.Addr{}, errProxyHeader
	}
	if bytes.Equal(peek, proxyV2Sig) {
		return readProxyV2(r)
	}
	if string(peek[:6]) == "PROXY " {
		return readProxyV1(r)
	}
	return netip.Addr{}, errProxyHeader
}

func readProxyV1(r *bufio.Reader) (netip.Addr, error) {
	// A v1 header is at most 107 bytes including CRLF.
	var line []byte
	for len(line) < 108 {
		b, err := r.ReadByte()
		if err != nil {
			return netip.Addr{}, errProxyHeader
		}
		line = append(line, b)
		if b == '\n' {
			break
		}
	}
	s := string(line)
	if !strings.HasSuffix(s, "\r\n") {
		return netip.Addr{}, errProxyHeader
	}
	f := strings.Fields(strings.TrimSuffix(s, "\r\n"))
	if len(f) >= 2 && f[1] == "UNKNOWN" {
		return netip.Addr{}, nil
	}
	if len(f) != 6 || (f[1] != "TCP4" && f[1] != "TCP6") {
		return netip.Addr{}, errProxyHeader
	}
	src, err := netip.ParseAddr(f[2])
	if err != nil || (f[1] == "TCP4") != src.Is4() {
		return netip.Addr{}, errProxyHeader
	}
	return src, nil
}

func readProxyV2(r *bufio.Reader) (netip.Addr, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return netip.Addr{}, errProxyHeader
	}
	verCmd, fam := hdr[12], hdr[13]
	length := int(binary.BigEndian.Uint16(hdr[14:16]))
	if verCmd>>4 != 2 || length > 512 {
		return netip.Addr{}, errProxyHeader
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return netip.Addr{}, errProxyHeader
	}
	switch verCmd & 0x0f {
	case 0x0: // LOCAL: keep the TCP peer
		return netip.Addr{}, nil
	case 0x1: // PROXY
	default:
		return netip.Addr{}, errProxyHeader
	}
	switch fam >> 4 {
	case 0x1: // AF_INET
		if len(body) < 12 {
			return netip.Addr{}, errProxyHeader
		}
		return netip.AddrFrom4([4]byte(body[0:4])), nil
	case 0x2: // AF_INET6
		if len(body) < 36 {
			return netip.Addr{}, errProxyHeader
		}
		return netip.AddrFrom16([16]byte(body[0:16])), nil
	default: // AF_UNSPEC or AF_UNIX: keep the TCP peer
		return netip.Addr{}, nil
	}
}

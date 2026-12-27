package identity

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/http2/hpack"
)

// JA4 reference values. Fixtures are ClientHello records extracted from the
// pcaps in github.com/FoxIO-LLC/ja4 (pcap/). sigalg-grease matches the
// published Zeek baseline (zeek/testing/Baseline/tests.ja4-tls-grease) and
// the Chrome hellos match the worked example in technical_details/JA4.md.
var ja4Vectors = map[string]string{
	"sigalg-grease-01.bin": "t13d1517h2_8daaf6152771_cb7bf5808d99", // Chrome with GREASE signature algorithms
	"browsers-x509-01.bin": "t13d1516h2_8daaf6152771_e5627efa2ab1", // Edge, spec example
	"tls-handshake-06.bin": "t13d1516h1_8daaf6152771_e5627efa2ab1", // http/1.1 ALPN
	"tls-handshake-07.bin": "t13d151400_8daaf6152771_de4a06bb82e3", // no ALPN
	"tls-alpn-h2-01.bin":   "t12d4605h2_85626a9a5f7f_aaf95bb78ec9", // TLS 1.2, no supported_versions
	"latest-02.bin":        "t12d190800_d83cc789557e_7af1ed941c26", // TLS 1.2 client
}

func loadHello(t testing.TB, name string) *ClientHello {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "clienthello", name))
	if err != nil {
		t.Fatal(err)
	}
	body, more, err := ReadHelloMessage(b)
	if err != nil || more {
		t.Fatalf("%s: %v more=%v", name, err, more)
	}
	ch, err := ParseClientHello(body)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return ch
}

func TestJA4ReferenceVectors(t *testing.T) {
	for name, want := range ja4Vectors {
		if got := loadHello(t, name).JA4(); got != want {
			t.Errorf("%s: JA4 %s, want %s", name, got, want)
		}
	}
}

func TestJA4SpecWorkedExample(t *testing.T) {
	ch := &ClientHello{
		LegacyVersion:     0x0303,
		SupportedVersions: []uint16{0x0304},
		CipherSuites:      []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions:        []uint16{0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015},
		SignatureAlgs:     []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
		ALPN:              []string{"h2"},
		HasSNI:            true,
	}
	if got := ch.JA4(); got != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatalf("got %s", got)
	}
	ch.SignatureAlgs = nil
	if got := ch.JA4(); !strings.HasSuffix(got, "_6d807ffa2a79") {
		t.Fatalf("no sigalgs: %s", got)
	}
	empty := &ClientHello{LegacyVersion: 0x0303}
	if got := empty.JA4(); got != "t12i000000_000000000000_000000000000" {
		t.Fatalf("empty: %s", got)
	}
}

func TestALPNChars(t *testing.T) {
	cases := map[string]string{"h2": "h2", "http/1.1": "h1", "": "00", "x": "xx", "\xab": "ab", "\x20\x61": "21", "\x30\xab": "3b", "\x30\xab\xcd\x31": "01"}
	for in, want := range cases {
		var alpn []string
		if in != "" {
			alpn = []string{in}
		}
		if got := alpnChars(alpn); got != want {
			t.Errorf("%q: %s want %s", in, got, want)
		}
	}
}

func TestGREASE(t *testing.T) {
	for _, v := range []uint16{0x0a0a, 0x1a1a, 0xfafa} {
		if !isGREASE(v) {
			t.Errorf("%04x", v)
		}
	}
	for _, v := range []uint16{0x0a1a, 0x1301, 0x0000} {
		if isGREASE(v) {
			t.Errorf("%04x", v)
		}
	}
}

func TestHelloSplitAcrossRecords(t *testing.T) {
	raw, _ := os.ReadFile("testdata/clienthello/sigalg-grease-01.bin")
	body := raw[5:]
	var split []byte
	for i := 0; i < len(body); i += 300 {
		end := min(i+300, len(body))
		split = append(split, 0x16, 0x03, 0x01, byte((end-i)>>8), byte(end-i))
		split = append(split, body[i:end]...)
	}
	msg, more, err := ReadHelloMessage(split)
	if err != nil || more {
		t.Fatal(err, more)
	}
	ch, err := ParseClientHello(msg)
	if err != nil || ch.JA4() != ja4Vectors["sigalg-grease-01.bin"] {
		t.Fatalf("split hello: %v", err)
	}
	if _, more, _ := ReadHelloMessage(split[:len(split)-10]); !more {
		t.Fatal("truncated stream not reported as incomplete")
	}
}

func TestMalformedHellos(t *testing.T) {
	cases := [][]byte{
		nil, {0x17, 3, 1, 0, 5}, {0x16, 3, 1, 0xff, 0xff}, {0x16, 3, 1, 0, 0},
		{0x16, 3, 1, 0, 4, 2, 0, 0, 0}, // not a client_hello
	}
	for _, c := range cases {
		if _, _, err := ReadHelloMessage(c); err == nil && len(c) >= 5 {
			t.Errorf("accepted %x", c)
		}
	}
	if _, err := ParseClientHello([]byte{3, 3}); err == nil {
		t.Fatal("short body accepted")
	}
}

func FuzzParseClientHello(f *testing.F) {
	for name := range ja4Vectors {
		b, _ := os.ReadFile(filepath.Join("testdata", "clienthello", name))
		f.Add(b)
	}
	f.Add([]byte{0x16, 3, 1, 0, 1, 1})
	f.Fuzz(func(_ *testing.T, b []byte) {
		body, _, err := ReadHelloMessage(b)
		if err != nil {
			return
		}
		if ch, err := ParseClientHello(body); err == nil {
			_ = ch.JA4()
			_ = ch.JA4Raw()
		}
	})
}

// h2Stream builds a client HTTP/2 stream: preface, SETTINGS, WINDOW_UPDATE,
// optional PRIORITY and a HEADERS frame with the given pseudo-headers.
func h2Stream(t testing.TB, settings [][2]uint32, window uint32, pseudo []string, split bool) []byte {
	t.Helper()
	var b bytes.Buffer
	b.WriteString(h2Preface)
	frame := func(typ, flags byte, stream uint32, p []byte) {
		var h [9]byte
		h[0], h[1], h[2] = byte(len(p)>>16), byte(len(p)>>8), byte(len(p))
		h[3], h[4] = typ, flags
		binary.BigEndian.PutUint32(h[5:], stream)
		b.Write(h[:])
		b.Write(p)
	}
	var sp []byte
	for _, s := range settings {
		sp = binary.BigEndian.AppendUint16(sp, uint16(s[0]))
		sp = binary.BigEndian.AppendUint32(sp, s[1])
	}
	frame(frameSettings, 0, 0, sp)
	if window > 0 {
		frame(frameWindowUpdate, 0, 0, binary.BigEndian.AppendUint32(nil, window))
	}
	frame(framePriority, 0, 3, []byte{0, 0, 0, 0, 200})
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	vals := map[string]string{":method": "GET", ":authority": "example.com", ":scheme": "https", ":path": "/"}
	for _, p := range pseudo {
		_ = enc.WriteField(hpack.HeaderField{Name: p, Value: vals[p]})
	}
	_ = enc.WriteField(hpack.HeaderField{Name: "user-agent", Value: "test"})
	block := hb.Bytes()
	if split {
		frame(frameHeaders, flagPriority, 1, append([]byte{0, 0, 0, 0, 255}, block[:3]...))
		frame(frameContinuation, flagEndHeaders, 1, block[3:])
	} else {
		frame(frameHeaders, flagEndHeaders, 1, block)
	}
	return b.Bytes()
}

func TestH2Fingerprint(t *testing.T) {
	chrome := h2Stream(t, [][2]uint32{{1, 65536}, {2, 0}, {4, 6291456}, {6, 262144}}, 15663105, []string{":method", ":authority", ":scheme", ":path"}, false)
	f := ParseH2Fingerprint(chrome)
	if f == nil {
		t.Fatal("no fingerprint")
	}
	if got := f.String(); got != "1:65536;2:0;4:6291456;6:262144|15663105|3:0:0:201|m,a,s,p" {
		t.Fatalf("raw %q", got)
	}
	if len(f.Hash()) != 12 {
		t.Fatal("hash length")
	}
	firefox := h2Stream(t, [][2]uint32{{1, 65536}, {4, 131072}, {5, 16384}}, 12517377, []string{":method", ":path", ":authority", ":scheme"}, true)
	g := ParseH2Fingerprint(firefox)
	if g == nil || g.PseudoOrder != "m,p,a,s" || g.Hash() == f.Hash() {
		t.Fatalf("firefox: %+v", g)
	}
	if ParseH2Fingerprint([]byte("GET / HTTP/1.1\r\n")) != nil || ParseH2Fingerprint(chrome[:len(h2Preface)+5]) != nil {
		t.Fatal("non-h2 or truncated input produced a fingerprint")
	}
	// Capture that ends inside HEADERS keeps SETTINGS and WINDOW_UPDATE.
	partial := ParseH2Fingerprint(chrome[:len(chrome)-4])
	if partial == nil || partial.PseudoOrder != "" || !strings.HasPrefix(partial.String(), "1:65536;2:0;4:6291456;6:262144|15663105|") {
		t.Fatalf("partial: %+v", partial)
	}
}

func FuzzParseH2Frames(f *testing.F) {
	f.Add(h2Stream(f, [][2]uint32{{1, 65536}}, 1000, []string{":method", ":path"}, false))
	f.Add(h2Stream(f, [][2]uint32{{4, 1}}, 0, []string{":method"}, true))
	f.Add([]byte(h2Preface))
	f.Fuzz(func(_ *testing.T, b []byte) {
		if fp := ParseH2Fingerprint(b); fp != nil {
			_ = fp.Hash()
		}
	})
}

func TestHTTP1HeaderOrder(t *testing.T) {
	names, proto := parseHTTP1HeaderOrder([]byte("GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: a\r\nAccept: */*\r\n\r\n"))
	if strings.Join(names, ",") != "host,user-agent,accept" || proto != "HTTP/1.1" {
		t.Fatalf("%v %s", names, proto)
	}
	if n, _ := parseHTTP1HeaderOrder([]byte("GET / HTTP/1.1\r\nHost: x\r\n")); n != nil {
		t.Fatal("incomplete head parsed")
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept", "*/*")
	a := HeaderFingerprint(req, []string{"host", "accept"})
	b := HeaderFingerprint(req, []string{"accept", "host"})
	c := HeaderFingerprint(req, nil)
	if a == b || a == c || len(a) != 12 {
		t.Fatalf("header fingerprints %s %s %s", a, b, c)
	}
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}
	peerT := netip.MustParseAddr("10.0.0.1")
	peerU := netip.MustParseAddr("192.0.2.9")
	h := func(kv ...string) http.Header {
		out := http.Header{}
		for i := 0; i+1 < len(kv); i += 2 {
			out.Add(kv[i], kv[i+1])
		}
		return out
	}
	cases := []struct {
		name    string
		peer    netip.Addr
		hdr     http.Header
		want    string
		wantSrc string
	}{
		{"untrusted peer ignores headers", peerU, h("X-Forwarded-For", "6.6.6.6"), "192.0.2.9", SourceRemoteAddr},
		{"xff rightmost untrusted", peerT, h("X-Forwarded-For", "6.6.6.6, 203.0.113.5, 10.0.0.7"), "203.0.113.5", SourceXForwardedFor},
		{"xff multiple headers", peerT, h("X-Forwarded-For", "6.6.6.6", "X-Forwarded-For", "203.0.113.5"), "203.0.113.5", SourceXForwardedFor},
		{"forwarded first", peerT, h("Forwarded", `for=198.51.100.7;proto=https, for="[2001:db8::1]:443"`, "X-Forwarded-For", "6.6.6.6"), "2001:db8::1", SourceForwarded},
		{"forwarded skips trusted", peerT, h("Forwarded", "for=198.51.100.7, for=10.1.1.1"), "198.51.100.7", SourceForwarded},
		{"garbage stops walk", peerT, h("X-Forwarded-For", "203.0.113.5, junk, 10.0.0.7"), "10.0.0.7", SourceXForwardedFor},
		{"mapped v6 normalised", peerT, h("X-Forwarded-For", "::ffff:203.0.113.8"), "203.0.113.8", SourceXForwardedFor},
		{"obfuscated forwarded falls back to xff", peerT, h("Forwarded", "for=_hidden", "X-Forwarded-For", "203.0.113.9"), "203.0.113.9", SourceXForwardedFor},
		{"no headers", peerT, h(), "10.0.0.1", SourceRemoteAddr},
	}
	both := []string{HeaderForwarded, HeaderXForwardedFor}
	for _, c := range cases {
		ip, src := ClientIPFrom(c.peer, SourceRemoteAddr, c.hdr, trusted, both)
		if ip.String() != c.want || src != c.wantSrc {
			t.Errorf("%s: got %s %s, want %s %s", c.name, ip, src, c.want, c.wantSrc)
		}
	}
	// Default: X-Forwarded-For only, so a client-supplied Forwarded header
	// passed through by the proxy cannot choose the address.
	if ip, src := ClientIP(peerT, SourceRemoteAddr, h("Forwarded", "for=1.2.3.4", "X-Forwarded-For", "203.0.113.5"), trusted); ip.String() != "203.0.113.5" || src != SourceXForwardedFor {
		t.Fatalf("default trusted Forwarded: %s %s", ip, src)
	}
	if ip, _ := ClientIP(netip.MustParseAddr("::ffff:10.0.0.1"), SourceRemoteAddr, h("X-Forwarded-For", "203.0.113.5"), trusted); ip.String() != "203.0.113.5" {
		t.Fatalf("mapped peer not unmapped: %s", ip)
	}
}

func TestProxyProtocol(t *testing.T) {
	v1 := "PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\nGET /"
	src, err := readProxyHeader(bufio.NewReader(strings.NewReader(v1)))
	if err != nil || src.String() != "203.0.113.7" {
		t.Fatalf("v1: %s %v", src, err)
	}
	v16 := "PROXY TCP6 2001:db8::5 2001:db8::1 1 2\r\n"
	if src, err := readProxyHeader(bufio.NewReader(strings.NewReader(v16))); err != nil || src.String() != "2001:db8::5" {
		t.Fatalf("v1 tcp6: %s %v", src, err)
	}
	if src, err := readProxyHeader(bufio.NewReader(strings.NewReader("PROXY UNKNOWN\r\n"))); err != nil || src.IsValid() {
		t.Fatalf("unknown: %s %v", src, err)
	}
	var v2 bytes.Buffer
	v2.Write(proxyV2Sig)
	v2.Write([]byte{0x21, 0x11, 0, 12, 198, 51, 100, 9, 10, 0, 0, 1, 0xc8, 0x00, 0x01, 0xbb})
	if src, err := readProxyHeader(bufio.NewReader(&v2)); err != nil || src.String() != "198.51.100.9" {
		t.Fatalf("v2: %s %v", src, err)
	}
	var local bytes.Buffer
	local.Write(proxyV2Sig)
	local.Write([]byte{0x20, 0x00, 0, 0})
	if src, err := readProxyHeader(bufio.NewReader(&local)); err != nil || src.IsValid() {
		t.Fatalf("v2 local: %s %v", src, err)
	}
	for _, bad := range []string{"GET / HTTP/1.1\r\n\r\n", "PROXY TCP4 nope 1 2 3\r\n", "PROXY TCP4 2001:db8::1 1.2.3.4 1 2\r\n", strings.Repeat("PROXY ", 30)} {
		if _, err := readProxyHeader(bufio.NewReader(strings.NewReader(bad))); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestNormaliseUserAgent(t *testing.T) {
	cases := map[string]string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.7444.60 Safari/537.36":         "chrome/142",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.1": "edge/142",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 15_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15":          "safari/26",
		"Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0":                                                      "firefox/145",
		"curl/8.11.1":             "curl/8",
		"python-requests/2.32.3":  "python-requests/2",
		"Go-http-client/1.1":      "go-http-client/1",
		"SomeBot/3.2 (+http://x)": "somebot/3",
		"":                        "",
	}
	for in, want := range cases {
		if got := NormaliseUserAgent(in); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
}

func TestCorrelatorKeyAndCommon(t *testing.T) {
	c := NewCorrelator([]byte("deployment-a"), 24*time.Hour, 3, time.Minute, 1000)
	now := time.Unix(1_000_000, 0)
	c.now = func() time.Time { return now }
	k1 := c.Key("ja4", "h2", "hfp", "chrome/142", "en-au")
	if len(k1) != 16 || k1 != c.Key("ja4", "h2", "hfp", "chrome/142", "en-au") {
		t.Fatal("key not stable")
	}
	if k1 == c.Key("ja4", "h2", "hfp", "chrome/141", "en-au") {
		t.Fatal("key ignores user agent")
	}
	for i := 1; i <= 3; i++ {
		if c.Observe(k1, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})) {
			t.Fatalf("common after %d IPs", i)
		}
	}
	if !c.Observe(k1, netip.MustParseAddr("198.51.100.4")) {
		t.Fatal("not common after 4 IPs")
	}
	if !c.Observe(k1, netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("repeat IP reset the count")
	}
	now = now.Add(2 * time.Minute)
	if c.Observe(k1, netip.MustParseAddr("198.51.100.9")) {
		t.Fatal("window did not expire old IPs")
	}
	// Salt rotation changes keys.
	now = now.Add(25 * time.Hour)
	if c.Key("ja4", "h2", "hfp", "chrome/142", "en-au") == k1 {
		t.Fatal("salt did not rotate")
	}
	other := NewCorrelator([]byte("deployment-b"), 24*time.Hour, 3, time.Minute, 1000)
	other.now = c.now
	if other.Key("ja4", "h2", "hfp", "chrome/142", "en-au") == c.Key("ja4", "h2", "hfp", "chrome/142", "en-au") {
		t.Fatal("keys comparable across deployments")
	}
	replica := NewCorrelator([]byte("deployment-a"), 24*time.Hour, 3, time.Minute, 1000)
	replica.now = c.now
	if replica.Key("ja4", "h2", "hfp", "chrome/142", "en-au") != c.Key("ja4", "h2", "hfp", "chrome/142", "en-au") {
		t.Fatal("replicas sharing a secret disagree")
	}
}

func TestCommonFlagSurvivesRotation(t *testing.T) {
	c := NewCorrelator([]byte("d"), time.Hour, 2, time.Hour, 1000)
	now := time.Unix(10_000_000, 0)
	c.now = func() time.Time { return now }
	key := c.Key("a", "b", "c", "chrome/142", "")
	for i := 1; i <= 3; i++ {
		c.ObserveInputs(key, "inputs", netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}))
	}
	if !c.ObserveInputs(key, "inputs", netip.MustParseAddr("198.51.100.4")) {
		t.Fatal("not common")
	}
	now = now.Add(time.Hour)
	key2 := c.Key("a", "b", "c", "chrome/142", "")
	if key2 == key {
		t.Fatal("no rotation")
	}
	if !c.ObserveInputs(key2, "inputs", netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("common flag lost at rotation")
	}
}

func TestTrackerBounded(t *testing.T) {
	tr := newDistinctTracker(1000, 50)
	_ = tr
	now := time.Unix(0, 0)
	for i := 0; i < 5000; i++ {
		tr.observe(strings.Repeat("k", 3)+string(rune(i)), netip.MustParseAddr("192.0.2.1"), now, time.Minute)
	}
	if len(tr.keys) > 1000 {
		t.Fatalf("keys %d", len(tr.keys))
	}
	for i := 0; i < 3000; i++ {
		tr.observe("one", netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}), now, time.Hour)
	}
	if n := len(tr.keys["one"].seen); n > maxIPsPerKey {
		t.Fatalf("ips per key %d", n)
	}
}

func TestValidJA4(t *testing.T) {
	if !ValidJA4("t13d1516h2_8daaf6152771_e5627efa2ab1") {
		t.Fatal("valid rejected")
	}
	for _, bad := range []string{"", "t13d1516h2_8daaf6152771", "x13d1516h2_8daaf6152771_e5627efa2ab1", "t13d1516h2_8DAAF6152771_e5627efa2ab1", "t13d1516h2-8daaf6152771_e5627efa2ab1"} {
		if ValidJA4(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestStackFingerprintStableAcrossRequestTypes(t *testing.T) {
	order := []string{"host", "connection", "user-agent", "accept", "accept-encoding", "accept-language", "cookie"}
	page := httptest.NewRequest(http.MethodGet, "/", nil)
	img := httptest.NewRequest(http.MethodGet, "/a.png", nil)
	img.Header.Set("Referer", "https://x/")
	img.Header.Set("Sec-Fetch-Dest", "image")
	if StackFingerprint(page, order) != StackFingerprint(img, append(order, "referer", "sec-fetch-dest")) {
		t.Fatal("stack fingerprint varies with request-specific headers")
	}
	if HeaderFingerprint(page, nil) == HeaderFingerprint(img, nil) {
		t.Fatal("HeaderFP should still vary per request")
	}
	other := []string{"user-agent", "host", "accept"}
	if StackFingerprint(page, order) == StackFingerprint(page, other) {
		t.Fatal("different stacks share a fingerprint")
	}
	h2 := httptest.NewRequest(http.MethodGet, "/", nil)
	h2.ProtoMajor = 2
	if StackFingerprint(h2, nil) == StackFingerprint(page, nil) {
		t.Fatal("version not included")
	}
}

// A proxy that forwards requests may use HTTP/2 for most of them, and has to
// use HTTP/1.1 for a WebSocket. That is no trait of its visitors.
func TestVersionOfTheProxyIsNobodys(t *testing.T) {
	r := NewResolver(ResolverOptions{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, IncludeUserAgent: true, IncludeAcceptLanguage: true},
		nil, NewCorrelator([]byte("secret"), 24*time.Hour, 50, time.Hour, 100))
	key := func(peer string, major int) string {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr, req.ProtoMajor = peer+":1234", major
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0")
		return r.Resolve(req).CorrelationKey
	}
	if key("10.0.0.1", 1) != key("10.0.0.1", 2) {
		t.Error("the key of a visitor depends on how the proxy speaks to Bindii")
	}
	if key("203.0.113.9", 1) == key("203.0.113.9", 2) {
		t.Error("the version of the visitor's own connection does not count")
	}
}

// A client must not swallow what the proxy appends by leaving a quote open.
func TestForwardedOpenQuoteCannotHideProxy(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	h := http.Header{"Forwarded": {`for=192.0.2.10;x=", for=203.0.113.66`}}
	ip, src := ClientIPFrom(netip.MustParseAddr("10.0.0.1"), SourceRemoteAddr, h, trusted, []string{HeaderForwarded})
	if ip.String() == "192.0.2.10" {
		t.Fatalf("client chose its own address: %s (%s); the proxy reported 203.0.113.66", ip, src)
	}
}

func TestTrustedLinkLocalProxy(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("fe80::/10")}
	h := http.Header{"X-Forwarded-For": {"203.0.113.5"}}
	if ip, _ := ClientIP(netip.MustParseAddr("fe80::1%eth0"), SourceRemoteAddr, h, trusted); ip.String() != "203.0.113.5" {
		t.Fatalf("trusted proxy not recognised: client resolved to %s", ip)
	}
}

// What pages of other sites make a browser send is a client of its own. What
// somebody opens by a click, wherever the link is, is their own request.
func TestEmbedded(t *testing.T) {
	r := NewResolver(ResolverOptions{IncludeUserAgent: true, IncludeAcceptLanguage: true}, nil, NewCorrelator([]byte("secret"), 24*time.Hour, 50, time.Hour, 100))
	resolve := func(fetch ...string) Client {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		for i, name := range []string{"Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-User"} {
			if i < len(fetch) && fetch[i] != "" {
				req.Header.Set(name, fetch[i])
			}
		}
		return r.Resolve(req)
	}
	own := resolve().CorrelationKey
	for _, c := range []struct {
		fetch []string
		want  bool
	}{
		{nil, false}, {[]string{"none", "navigate", "document", "?1"}, false}, {[]string{"same-origin", "cors", "empty"}, false}, {[]string{"same-site", "no-cors", "image"}, false},
		{[]string{"cross-site", "navigate", "document", "?1"}, false}, // a link, from a search engine for example
		{[]string{"cross-site", "navigate", "document"}, true}, {[]string{"cross-site", "navigate", "iframe", "?1"}, true}, {[]string{"cross-site", "no-cors", "image"}, true},
		{[]string{"cross-site", "cors", "empty"}, true}, {[]string{"cross-site", "websocket", "websocket"}, true}, {[]string{"cross-site"}, true},
	} {
		if got := resolve(c.fetch...); got.Embedded != c.want || got.Embedded != (got.Part() == Embedded) || (got.CorrelationKey != own) != c.want {
			t.Errorf("%q: embedded %t, key %s (own %s)", c.fetch, got.Embedded, got.CorrelationKey, own)
		}
	}
	// Pictures on pages of this site are requests like others, but can be told.
	for _, dest := range []string{"image", "video", "audio", "track"} {
		if got := resolve("same-origin", "no-cors", dest); got.Part() != Pictures || got.CorrelationKey != own {
			t.Errorf("%s: %q, key %s", dest, got.Part(), got.CorrelationKey)
		}
		if got := resolve("cross-site", "no-cors", dest); got.Part() != Embedded || got.Picture {
			t.Errorf("%s of another site: %q", dest, got.Part())
		}
	}
	for _, dest := range []string{"", "document", "script", "style", "font", "empty", "iframe"} {
		if got := resolve("same-origin", "no-cors", dest); got.Part() != "" {
			t.Errorf("%q: %q", dest, got.Part())
		}
	}
}

// Not everything that a page of another site makes a browser send has a mark that
// says so.
func TestEmbeddedWithoutTheMark(t *testing.T) {
	for name, c := range map[string]struct {
		header map[string]string
		want   bool
	}{
		"a WebSocket of this site":       {map[string]string{"Upgrade": "websocket", "Origin": "https://shop.example"}, false},
		"with a port":                    {map[string]string{"Upgrade": "WebSocket", "Origin": "http://SHOP.example"}, false},
		"a WebSocket of another site":    {map[string]string{"Upgrade": "websocket", "Origin": "https://kittens.example"}, true},
		"from a frame with a sandbox":    {map[string]string{"Upgrade": "WebSocket", "Origin": "null"}, true},
		"a program without an origin":    {map[string]string{"Upgrade": "websocket"}, false},
		"a WebSocket that says so":       {map[string]string{"Upgrade": "websocket", "Origin": "https://shop.example", "Sec-Fetch-Site": "same-origin"}, false},
		"a form from another site":       {map[string]string{"Origin": "https://kittens.example"}, false}, // an API that programs of others use
		"loaded in advance":              {map[string]string{"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Purpose": "prefetch"}, true},
		"and shown in advance":           {map[string]string{"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Purpose": "prefetch;prerender"}, true},
		"in advance, by the site":        {map[string]string{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Purpose": "prefetch"}, false},
		"an address that somebody types": {map[string]string{"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-User": "?1"}, false},
	} {
		req := httptest.NewRequest(http.MethodGet, "https://shop.example/", nil)
		for k, v := range c.header {
			req.Header.Set(k, v)
		}
		if got := embedded(req); got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// What was decided on a fingerprint applies with the mark, too, and one that
// everybody has is as popular with it.
func TestOwnKeyOfEmbedded(t *testing.T) {
	r := NewResolver(ResolverOptions{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, ForwardedHeaders: []string{"x_forwarded_for"}, IncludeUserAgent: true}, nil,
		NewCorrelator([]byte("secret"), 24*time.Hour, 3, time.Hour, 100))
	resolve := func(ip string, embedded bool) Client {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "10.0.0.1:1"
		req.Header.Set("X-Forwarded-For", ip)
		if embedded {
			req.Header.Set("Sec-Fetch-Site", "cross-site")
		}
		return r.Resolve(req)
	}
	own, marked := resolve("192.0.2.1", false), resolve("192.0.2.1", true)
	if own.OwnKey != "" || marked.OwnKey != own.CorrelationKey || marked.CorrelationKey == own.CorrelationKey || marked.CommonKey {
		t.Errorf("own %+v, marked %+v", own, marked)
	}
	for i := range 5 {
		resolve(fmt.Sprintf("192.0.2.%d", i+1), false)
	}
	if c := resolve("192.0.2.1", true); !c.CommonKey {
		t.Error("a browser that everybody has is none with the mark")
	}
}

// What is kept of a long header does not keep all of it.
func TestTruncateLetsGo(t *testing.T) {
	long := strings.Repeat("a", 1000)
	if short := truncate(long, 10); short != long[:10] || unsafe.StringData(short) == unsafe.StringData(long) {
		t.Errorf("%q is a part of the header", short)
	}
}

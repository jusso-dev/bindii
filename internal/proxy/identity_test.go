package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/identity"
)

type clientRecorder struct {
	mu   sync.Mutex
	last identity.Client
	n    int
}

func (c *clientRecorder) Observe(rc *RequestContext) {
	c.mu.Lock()
	c.last = rc.Client
	c.n++
	c.mu.Unlock()
}

func (c *clientRecorder) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// get returns the most recent client. Observers run after the response
// has been written, so callers wait for the observation count to advance.
func (c *clientRecorder) get() identity.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last
}

// after waits until more than n requests have been observed and returns
// the latest client.
func (c *clientRecorder) after(t *testing.T, n int) identity.Client {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for c.count() <= n {
		if time.Now().After(deadline) {
			t.Fatal("request not observed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return c.get()
}

func identityConfig(t *testing.T, upstream string) config.Config {
	t.Helper()
	dir := t.TempDir()
	certA := writeCert(t, dir, "a", "bindii-test")
	cfg := testDefaults()
	cfg.Server.Listen = "127.0.0.1:0"
	cfg.Upstream.URL = upstream
	cfg.TLS.Enabled = true
	cfg.TLS.Listen = "127.0.0.1:0"
	cfg.TLS.Certificates = []config.Certificate{certA}
	cfg.Identity.GeoIP = config.GeoIP{}
	cfg.Identity.DatacenterASNsFile = ""
	cfg.Identity.TorExitsFile = ""
	return cfg
}

func startServer(t *testing.T, cfg config.Config) (*Server, *clientRecorder) {
	t.Helper()
	return startServerWith(t, cfg, func(*Server) {})
}

// startServerWith is startServer with changes to the server before it starts.
func startServerWith(t *testing.T, cfg config.Config, change func(*Server)) (*Server, *clientRecorder) {
	t.Helper()
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	rec := &clientRecorder{}
	srv.Engine().AddObserver(rec)
	change(srv)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Stop(context.Background()) })
	return srv, rec
}

func TestIdentityThroughTLSProxy(t *testing.T) {
	var seen *http.Request
	var seenBody string
	var mu sync.Mutex
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen, seenBody = r.Clone(context.Background()), string(b)
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	defer up.Close()
	srv, rec := startServer(t, identityConfig(t, up.URL))
	plainAddr, tlsAddr := srv.Addrs()[0].String(), srv.Addrs()[1].String()

	// HTTP/2 over TLS.
	h2 := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}} // #nosec G402 -- test
	n0 := rec.count()
	resp, err := h2.Post("https://"+tlsAddr+"/submit?x=1", "text/plain", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("client spoke %s", resp.Proto)
	}
	c := rec.after(t, n0)
	if !identity.ValidJA4(c.JA4) || !strings.HasPrefix(c.JA4, "t13i") { // dialled by IP: no SNI
		t.Fatalf("JA4 %q", c.JA4)
	}
	if len(c.H2Fingerprint) != 12 || len(c.HeaderFP) != 12 || len(c.CorrelationKey) != 16 {
		t.Fatalf("fingerprints h2=%q hfp=%q key=%q", c.H2Fingerprint, c.HeaderFP, c.CorrelationKey)
	}
	if c.IP.String() != "127.0.0.1" || c.IPSource != identity.SourceRemoteAddr || c.Prefix.String() != "127.0.0.0/24" {
		t.Fatalf("ip %s %s %s", c.IP, c.IPSource, c.Prefix)
	}
	mu.Lock()
	if seen.URL.RequestURI() != "/submit?x=1" || seenBody != "payload" || seen.Method != http.MethodPost {
		t.Fatalf("upstream got %s %s %q", seen.Method, seen.URL.RequestURI(), seenBody)
	}
	mu.Unlock()
	ja4h2 := c.JA4

	// HTTP/1.1 over TLS: JA4 differs (ALPN), header order captured.
	h1 := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}}} // #nosec G402 -- test
	n1 := rec.count()
	resp, err = h1.Get("https://" + tlsAddr + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	c = rec.after(t, n1)
	if resp.ProtoMajor != 1 || c.JA4 == "" || c.JA4 == ja4h2 || c.H2Fingerprint != "" || len(c.HeaderFP) != 12 {
		t.Fatalf("h1 tls: proto %s ja4 %q h2 %q hfp %q", resp.Proto, c.JA4, c.H2Fingerprint, c.HeaderFP)
	}

	// Plain HTTP: no JA4.
	n2 := rec.count()
	resp, err = http.Get("http://" + plainAddr + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if c = rec.after(t, n2); c.JA4 != "" || len(c.HeaderFP) != 12 {
		t.Fatalf("plain: %+v", c)
	}
}

func TestHeaderOrderFingerprintDiffers(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	cfg := identityConfig(t, up.URL)
	cfg.TLS = config.Defaults().TLS
	srv, rec := startServer(t, cfg)
	addr := srv.Addrs()[0].String()
	send := func(head string) string {
		n := rec.count()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, head)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return rec.after(t, n).HeaderFP
	}
	a := send("GET / HTTP/1.1\r\nHost: x\r\nAccept: */*\r\nUser-Agent: u\r\n\r\n")
	b := send("GET / HTTP/1.1\r\nUser-Agent: u\r\nHost: x\r\nAccept: */*\r\n\r\n")
	if a == "" || a == b {
		t.Fatalf("header order not reflected: %q %q", a, b)
	}
}

func TestProxyProtocolAndJA4Header(t *testing.T) {
	var gotJA4Header string
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { gotJA4Header = r.Header.Get("X-JA4") }))
	defer up.Close()
	cfg := identityConfig(t, up.URL)
	cfg.TLS = config.Defaults().TLS
	cfg.Server.TrustedProxies = []string{"127.0.0.1"}
	cfg.Server.ProxyProtocol = true
	cfg.Identity.JA4Header = "X-JA4"
	srv, rec := startServer(t, cfg)
	addr := srv.Addrs()[0].String()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	n := rec.count()
	fmt.Fprintf(conn, "PROXY TCP4 203.0.113.50 127.0.0.1 40000 80\r\nGET / HTTP/1.1\r\nHost: x\r\nX-JA4: t13d1516h2_8daaf6152771_e5627efa2ab1\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	c := rec.after(t, n)
	if c.IP.String() != "203.0.113.50" || c.IPSource != identity.SourceProxyProtocol {
		t.Fatalf("proxy protocol: %s %s", c.IP, c.IPSource)
	}
	// Header trust is decided on the TCP peer (the trusted load balancer),
	// not the address it claimed in the PROXY header, so the JA4 header is
	// honoured; it is stripped before forwarding either way.
	if c.JA4 != "t13d1516h2_8daaf6152771_e5627efa2ab1" || gotJA4Header != "" {
		t.Fatalf("trusted LB JA4 header: used %q, forwarded %q", c.JA4, gotJA4Header)
	}

	// From a trusted peer without PROXY header: the connection is dropped
	// because a trusted peer must send one when proxy_protocol is on.
	conn2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn2.Close() }()
	_ = conn2.SetDeadline(time.Now().Add(7 * time.Second))
	_, _ = io.WriteString(conn2, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if _, err := http.ReadResponse(bufio.NewReader(conn2), nil); err == nil {
		t.Fatal("request without PROXY header from trusted peer was served")
	}
}

func TestJA4HeaderFromTrustedProxy(t *testing.T) {
	var forwarded string
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { forwarded = r.Header.Get("X-Ja4") }))
	defer up.Close()
	cfg := identityConfig(t, up.URL)
	cfg.TLS = config.Defaults().TLS
	cfg.Server.TrustedProxies = []string{"127.0.0.1"}
	cfg.Identity.JA4Header = "X-JA4"
	srv, rec := startServer(t, cfg)
	req, _ := http.NewRequest(http.MethodGet, "http://"+srv.Addrs()[0].String()+"/", nil)
	req.Header.Set("X-JA4", "t13d1516h2_8daaf6152771_e5627efa2ab1")
	req.Header.Set("X-Forwarded-For", "198.51.100.20")
	n := rec.count()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	c := rec.after(t, n)
	if c.JA4 != "t13d1516h2_8daaf6152771_e5627efa2ab1" || c.IP.String() != "198.51.100.20" || c.IPSource != identity.SourceXForwardedFor {
		t.Fatalf("trusted LB identity: %+v", c)
	}
	if forwarded != "" {
		t.Fatalf("JA4 header forwarded upstream: %q", forwarded)
	}
}

func BenchmarkIdentityResolve(b *testing.B) {
	cfg := testDefaults()
	cfg.Identity.GeoIP = config.GeoIP{}
	cfg.Identity.DatacenterASNsFile, cfg.Identity.TorExitsFile = "", ""
	svc, err := NewIdentityService(&cfg, quietLog())
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = svc.Close(context.Background()) }()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36")
	req.Header.Set("Accept-Language", "en-AU,en;q=0.9")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = svc.Resolver.Resolve(req)
	}
}

// TestCaptureKeepsTLSSemantics proves the capture wrapper above crypto/tls
// does not change how net/http treats the connection: HTTP/2 is still
// negotiated and handlers still see Request.TLS. It fails loudly if a
// future toolchain stops detecting TLS through the wrapper.
func TestCaptureKeepsTLSSemantics(t *testing.T) {
	cfg := identityConfig(t, "http://127.0.0.1:1")
	srv, err := NewServer(newTestProvider(t, cfg), NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	var sawTLS, sawProto, sawALPN string
	var mu sync.Mutex
	srv.Engine().SetStages([]Stage{StageFunc{N: "tls-check", F: func(_ context.Context, rc *RequestContext) (Action, error) {
		mu.Lock()
		defer mu.Unlock()
		sawProto = rc.Request.Proto
		if rc.Request.TLS != nil {
			sawTLS = "yes"
			sawALPN = rc.Request.TLS.NegotiatedProtocol
		}
		return Action{}, nil
	}}})
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop(context.Background()) }()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}} // #nosec G402 -- test
	resp, err := client.Get("https://" + srv.Addrs()[1].String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if resp.ProtoMajor != 2 || sawProto != "HTTP/2.0" || sawTLS != "yes" || sawALPN != "h2" {
		t.Fatalf("TLS semantics changed by capture: client %s, server %s, TLS %q, ALPN %q", resp.Proto, sawProto, sawTLS, sawALPN)
	}
}

// TestGoClientJA4Stable pins that a given client configuration produces a
// stable JA4 across connections and that different TLS configurations
// produce different fingerprints.
func TestGoClientJA4Stable(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	srv, rec := startServer(t, identityConfig(t, up.URL))
	addr := srv.Addrs()[1].String()
	get := func(cfg *tls.Config) string {
		n := rec.count()
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, DisableKeepAlives: true}}
		resp, err := c.Get("https://" + addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return rec.after(t, n).JA4
	}
	a := get(&tls.Config{InsecureSkipVerify: true})                               // #nosec G402 -- test
	b := get(&tls.Config{InsecureSkipVerify: true})                               // #nosec G402 -- test
	c := get(&tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}) // #nosec G402 -- test
	if a == "" || a != b {
		t.Fatalf("unstable JA4: %q %q", a, b)
	}
	if c == a || !strings.HasPrefix(c, "t12") {
		t.Fatalf("TLS 1.2 client JA4 %q vs %q", c, a)
	}
}

func TestSilentProxyPeerDoesNotBlockAccept(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	cfg := identityConfig(t, up.URL)
	cfg.TLS = config.Defaults().TLS
	cfg.Server.TrustedProxies = []string{"127.0.0.1"}
	cfg.Server.ProxyProtocol = true
	srv, _ := startServer(t, cfg)
	addr := srv.Addrs()[0].String()

	// A trusted peer that connects and sends nothing.
	silent, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()

	// Another connection must still be served promptly.
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(conn, "PROXY TCP4 203.0.113.9 127.0.0.1 1 80\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
		t.Fatalf("second connection blocked behind a silent one: %v", err)
	}
}

func TestProxyProtocolTrustReloads(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	cfg := identityConfig(t, up.URL)
	cfg.TLS = config.Defaults().TLS
	cfg.Server.TrustedProxies = []string{"127.0.0.1"}
	cfg.Server.ProxyProtocol = true
	prov := newTestProvider(t, cfg)
	srv, err := NewServer(prov, NewEngine(SettingsFromConfig(&cfg), quietLog()), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	rec := &clientRecorder{}
	srv.Engine().AddObserver(rec)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop(context.Background()) }()

	cfg2 := cfg
	cfg2.Server.TrustedProxies = []string{"10.0.0.0/8"} // 127.0.0.1 no longer trusted
	prov.set(t, cfg2)
	waitFor(t, func() bool { return !srv.Capture.Trusted.Contains(netip.MustParseAddr("127.0.0.1")) })

	conn, err := net.Dial("tcp", srv.Addrs()[0].String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	n := rec.count()
	// The PROXY line is now just a malformed request line from an untrusted
	// peer, so the server answers 400 and the spoofed source is never used.
	_, _ = io.WriteString(conn, "PROXY TCP4 203.0.113.9 127.0.0.1 1 80\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || rec.count() != n {
		t.Fatalf("status %d, observed %d new requests", resp.StatusCode, rec.count()-n)
	}
}

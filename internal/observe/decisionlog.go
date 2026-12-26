package observe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jusso-dev/bindii/internal/logging"
)

// DecisionEvent is one detection or decision for the SIEM log. Every
// string field may contain attacker-controlled text; formatters sanitise
// it.
type DecisionEvent struct {
	Time        time.Time
	Kind        string // detection | decision
	RequestID   string
	Action      string // log | challenge | tarpit | block | decoy
	Outcome     string // enforced | shadow | forced_shadow | canary_excluded | allowlisted | ...
	Shadow      bool
	Scenario    string
	Origin      string // scoring | scenario | decoy | feed | manual | collab
	Reasons     []string
	Score       float64
	Duration    time.Duration // decision lifetime (decisions)
	Scope       string        // decision scope (decisions)
	Value       string        // decision value (decisions)
	ClientIP    string
	ASN         uint32
	Country     string
	JA4         string
	H2          string
	Correlation string
	Method      string
	Path        string // normalised
	Status      int
	UserAgent   string
	TraceID     string
}

// Field limits in the decision log.
const (
	maxLogPath      = 256
	maxLogUserAgent = 256
	maxLogField     = 256
)

// Sanitise makes s safe for one log line: control characters (including
// newlines and terminal escapes) become \uXXXX, invalid UTF-8 is replaced
// and the length is bounded.
func Sanitise(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	clean := true
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f || c >= 0x80 {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		switch {
		case r == utf8.RuneError && size <= 1:
			b.WriteString("\ufffd")
		case unicode.IsControl(r) || r == '\u2028' || r == '\u2029':
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// IPHasher replaces client addresses with a keyed hash when privacy
// requires it (privacy.hash_client_ip).
type IPHasher struct{ key []byte }

// NewIPHasher returns a hasher keyed by secret (nil disables hashing).
func NewIPHasher(secret []byte) *IPHasher {
	if len(secret) == 0 {
		return nil
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("bindii-log-ip"))
	return &IPHasher{key: m.Sum(nil)}
}

// Hash returns the address or its hash ("iph_" + 16 hex characters).
func (h *IPHasher) Hash(ip string) string {
	if h == nil || ip == "" {
		return ip
	}
	m := hmac.New(sha256.New, h.key)
	m.Write([]byte(ip))
	return "iph_" + hex.EncodeToString(m.Sum(nil)[:8])
}

// --- formats ---

// FormatDecision renders e in format json, ecs or cef, as one line
// without the trailing newline.
func FormatDecision(format string, e DecisionEvent, version string) []byte {
	switch format {
	case "ecs":
		return formatECS(e, version)
	case "cef":
		return formatCEF(e, version)
	}
	return formatJSON(e)
}

func s(v string) string { return Sanitise(v, maxLogField) }

func sanitiseAll(vs []string) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, s(v))
	}
	return out
}

func marshalLine(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimRight(buf.Bytes(), "\n")
}

func formatJSON(e DecisionEvent) []byte {
	m := map[string]any{
		"time": e.Time.UTC().Format(time.RFC3339Nano), "kind": e.Kind, "action": s(e.Action), "outcome": s(e.Outcome),
		"shadow": e.Shadow, "request_id": s(e.RequestID),
	}
	put := func(k, v string) {
		if v != "" {
			m[k] = v
		}
	}
	put("scenario", s(e.Scenario))
	put("origin", s(e.Origin))
	put("client_ip", s(e.ClientIP))
	put("country", s(e.Country))
	put("ja4", s(e.JA4))
	put("h2_fingerprint", s(e.H2))
	put("correlation_key", s(e.Correlation))
	put("method", s(e.Method))
	put("path", Sanitise(e.Path, maxLogPath))
	put("user_agent", Sanitise(e.UserAgent, maxLogUserAgent))
	put("trace_id", s(e.TraceID))
	put("scope", s(e.Scope))
	put("value", s(e.Value))
	if e.ASN != 0 {
		m["asn"] = e.ASN
	}
	if e.Status != 0 {
		m["status"] = e.Status
	}
	if e.Score != 0 {
		m["score"] = e.Score
	}
	if len(e.Reasons) > 0 {
		m["reasons"] = sanitiseAll(e.Reasons)
	}
	if e.Duration > 0 {
		m["duration"] = e.Duration.String()
	}
	return marshalLine(m)
}

// formatECS renders Elastic Common Schema 8 fields.
func formatECS(e DecisionEvent, version string) []byte {
	outcome := "success"
	if e.Shadow || e.Outcome != "enforced" {
		outcome = "unknown"
	}
	kind := "alert"
	if e.Kind == "decision" {
		kind = "event"
	}
	doc := map[string]any{
		"@timestamp": e.Time.UTC().Format(time.RFC3339Nano),
		"ecs":        map[string]any{"version": "8.11.0"},
		"event": map[string]any{"kind": kind, "category": []string{"intrusion_detection"}, "type": ecsType(e),
			"action": s(e.Action), "outcome": outcome, "module": "bindii", "dataset": "bindii." + e.Kind},
		"observer": map[string]any{"vendor": "jusso-dev", "product": "Bindii", "type": "waf", "version": s(version)},
	}
	if e.ClientIP != "" || e.ASN != 0 || e.Country != "" {
		src := map[string]any{}
		if e.ClientIP != "" {
			if strings.HasPrefix(e.ClientIP, "iph_") {
				src["address"] = e.ClientIP // hashed: not a valid ip field value
			} else {
				src["ip"] = s(e.ClientIP)
			}
		}
		if e.ASN != 0 {
			src["as"] = map[string]any{"number": e.ASN}
		}
		if e.Country != "" {
			src["geo"] = map[string]any{"country_iso_code": s(e.Country)}
		}
		doc["source"] = src
	}
	if e.Method != "" || e.Status != 0 {
		h := map[string]any{}
		if e.Method != "" {
			h["request"] = map[string]any{"method": s(e.Method)}
		}
		if e.Status != 0 {
			h["response"] = map[string]any{"status_code": e.Status}
		}
		doc["http"] = h
	}
	if e.Path != "" {
		doc["url"] = map[string]any{"path": Sanitise(e.Path, maxLogPath)}
	}
	if e.UserAgent != "" {
		doc["user_agent"] = map[string]any{"original": Sanitise(e.UserAgent, maxLogUserAgent)}
	}
	if e.TraceID != "" {
		doc["trace"] = map[string]any{"id": s(e.TraceID)}
	}
	b := map[string]any{"decision": map[string]any{"action": s(e.Action), "shadow": e.Shadow, "outcome": s(e.Outcome)}}
	dec := b["decision"].(map[string]any)
	if e.Duration > 0 {
		dec["duration"] = e.Duration.String()
	}
	if e.Scope != "" {
		dec["scope"], dec["value"] = s(e.Scope), s(e.Value)
	}
	if e.Origin != "" {
		dec["origin"] = s(e.Origin)
	}
	for k, v := range map[string]string{"ja4": e.JA4, "h2_fingerprint": e.H2, "correlation_key": e.Correlation, "scenario": e.Scenario, "request_id": e.RequestID} {
		if v != "" {
			b[k] = s(v)
		}
	}
	if e.Score != 0 {
		b["score"] = e.Score
	}
	if len(e.Reasons) > 0 {
		b["reasons"] = sanitiseAll(e.Reasons)
	}
	doc["bindii"] = b
	if e.Scenario != "" {
		doc["rule"] = map[string]any{"name": s(e.Scenario)}
	}
	return marshalLine(doc)
}

// ecsType is "denied" only when the action was enforced; a shadow or
// log-only record is "info" (and a decision record "creation").
func ecsType(e DecisionEvent) []string {
	switch {
	case e.Kind == "decision":
		return []string{"creation"}
	case !e.Shadow && e.Outcome == "enforced" && e.Action != "log":
		return []string{"denied"}
	}
	return []string{"info"}
}

// CEF escaping: in the header, backslash and pipe; in extension values,
// backslash, equals and newlines.
func cefHeader(v string) string {
	v = s(v)
	v = strings.ReplaceAll(v, `\`, `\\`)
	return strings.ReplaceAll(v, `|`, `\|`)
}

func cefExt(v string, max int) string {
	v = Sanitise(v, max) // control characters (incl. CR/LF) already escaped as \uXXXX
	v = strings.ReplaceAll(v, `\`, `\\`)
	return strings.ReplaceAll(v, `=`, `\=`)
}

func cefSeverity(e DecisionEvent) int {
	switch e.Action {
	case "block":
		return 8
	case "tarpit", "decoy":
		return 6
	case "challenge":
		return 5
	}
	return 3
}

// formatCEF renders ArcSight Common Event Format.
func formatCEF(e DecisionEvent, version string) []byte {
	sig := e.Scenario
	if sig == "" {
		sig = "bindii/" + e.Kind
	}
	name := e.Scenario
	if name == "" {
		name = "Bindii " + e.Kind
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CEF:0|jusso-dev|Bindii|%s|%s|%s|%d|", cefHeader(version), cefHeader(sig), cefHeader(name), cefSeverity(e))
	ext := []string{"rt=" + strconv.FormatInt(e.Time.UnixMilli(), 10), "act=" + cefExt(e.Action, 32)}
	add := func(k, v string, max int) {
		if v != "" {
			ext = append(ext, k+"="+cefExt(v, max))
		}
	}
	if strings.HasPrefix(e.ClientIP, "iph_") {
		// A hashed address is not an address: CEF src must be one.
		ext = append(ext, "flexString2Label=client_hash", "flexString2="+cefExt(e.ClientIP, 64))
	} else {
		add("src", e.ClientIP, 64)
	}
	add("requestMethod", e.Method, 16)
	add("request", e.Path, maxLogPath)
	add("requestClientApplication", e.UserAgent, maxLogUserAgent)
	add("outcome", e.Outcome, 32)
	if e.Scenario != "" {
		ext = append(ext, "cs1Label=scenario", "cs1="+cefExt(e.Scenario, maxLogField))
	}
	if e.JA4 != "" {
		ext = append(ext, "cs2Label=ja4", "cs2="+cefExt(e.JA4, 64))
	}
	if e.Correlation != "" {
		ext = append(ext, "cs3Label=correlation_key", "cs3="+cefExt(e.Correlation, 128))
	}
	if e.Origin != "" {
		ext = append(ext, "cs4Label=origin", "cs4="+cefExt(e.Origin, 32))
	}
	if len(e.Reasons) > 0 {
		ext = append(ext, "cs5Label=reasons", "cs5="+cefExt(strings.Join(e.Reasons, ","), maxLogField))
	}
	if e.H2 != "" {
		ext = append(ext, "cs6Label=h2_fingerprint", "cs6="+cefExt(e.H2, 64))
	}
	if e.Score != 0 {
		ext = append(ext, "cn1Label=score", "cn1="+strconv.FormatFloat(e.Score, 'f', -1, 64))
	}
	if e.ASN != 0 {
		ext = append(ext, "cn2Label=asn", "cn2="+strconv.FormatUint(uint64(e.ASN), 10))
	}
	if e.Status != 0 {
		ext = append(ext, "cn3Label=status", "cn3="+strconv.Itoa(e.Status))
	}
	// Shadow as a standard flex field (CEF defines cs1 to cs6 only).
	ext = append(ext, "flexString1Label=shadow", "flexString1="+strconv.FormatBool(e.Shadow))
	b.WriteString(strings.Join(ext, " "))
	return []byte(b.String())
}

// --- writer ---

// DecisionLog writes formatted records asynchronously: Log never blocks;
// when the buffer is full the record is dropped and counted.
type DecisionLog struct {
	format  atomic.Value // string
	version string
	ch      chan []byte
	dropped atomic.Uint64
	written atomic.Uint64
	errors  atomic.Uint64

	mu      sync.Mutex
	path    string // "" for stderr
	out     io.WriteCloser
	syslog  *syslogSink
	sysCh   chan []byte
	sysDone chan struct{}
	// OnError reports writer problems (reopen failures) to the operator.
	OnError func(msg string, err error)
	reopen  chan struct{}
	done    chan struct{}
	stopped chan struct{}
}

// DecisionLogOptions configure the log.
type DecisionLogOptions struct {
	Format  string
	File    string // "" or "stderr" for standard error
	Buffer  int
	Version string
	Syslog  *SyslogOptions
	// Stderr overrides standard error (tests).
	Stderr io.Writer
}

// NewDecisionLog opens the log and starts its writer.
func NewDecisionLog(o DecisionLogOptions) (*DecisionLog, error) {
	if o.Buffer <= 0 {
		o.Buffer = 10000
	}
	l := &DecisionLog{version: o.Version, ch: make(chan []byte, o.Buffer), reopen: make(chan struct{}, 1),
		done: make(chan struct{}), stopped: make(chan struct{})}
	l.format.Store(o.Format)
	if o.File != "" && o.File != "stderr" {
		l.path = o.File
	}
	if err := l.open(o.Stderr); err != nil {
		return nil, err
	}
	if o.Syslog != nil {
		// Syslog has its own queue and goroutine: a slow or unreachable
		// collector never holds up the file.
		sink, err := newSyslogSink(*o.Syslog)
		if err != nil {
			return nil, err
		}
		l.syslog = sink
		l.sysCh = make(chan []byte, o.Buffer)
		l.sysDone = make(chan struct{})
		go func() {
			defer close(l.sysDone)
			for line := range l.sysCh {
				l.syslog.send(line)
			}
			l.syslog.close()
		}()
	}
	go l.run()
	return l, nil
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func (l *DecisionLog) open(stderr io.Writer) error {
	if l.path == "" {
		if stderr == nil {
			stderr = os.Stderr
		}
		l.out = nopWriteCloser{stderr}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640) // #nosec G304 G302 -- operator configured log file, group-readable for log shippers
	if err != nil {
		return err
	}
	l.out = f
	return nil
}

// SetFormat changes the format (hot reload).
func (l *DecisionLog) SetFormat(f string) {
	if l != nil {
		l.format.Store(f)
	}
}

// Log queues one record. It never blocks.
func (l *DecisionLog) Log(e DecisionEvent) {
	if l == nil {
		return
	}
	line := FormatDecision(l.format.Load().(string), e, l.version)
	select {
	case l.ch <- line:
	default:
		l.dropped.Add(1)
	}
}

// Reopen asks the writer to reopen the file (after log rotation).
func (l *DecisionLog) Reopen() {
	if l == nil {
		return
	}
	select {
	case l.reopen <- struct{}{}:
	default:
	}
}

// SyslogDropped returns records the syslog sink dropped.
func (l *DecisionLog) SyslogDropped() uint64 {
	if l == nil || l.syslog == nil {
		return 0
	}
	return l.syslog.dropped.Load()
}

// Stats returns written, dropped and write-error counts.
func (l *DecisionLog) Stats() (written, dropped, errs uint64) {
	if l == nil {
		return 0, 0, 0
	}
	return l.written.Load(), l.dropped.Load(), l.errors.Load()
}

func (l *DecisionLog) run() {
	defer close(l.stopped)
	bw := bufio.NewWriterSize(l.out, 64<<10)
	flush := time.NewTicker(time.Second)
	defer flush.Stop()
	torn := true // the file may end within a record: after a crash, or a write that failed
	write := func(line []byte) {
		if torn && l.path != "" && logging.EndsMidLine(l.path) {
			_ = bw.WriteByte('\n')
		}
		torn = false
		_, err1 := bw.Write(line)
		err2 := bw.WriteByte('\n')
		if err1 != nil || err2 != nil {
			l.errors.Add(1)
			// bufio errors are sticky: start a fresh buffer so one failed
			// write does not discard every later record.
			bw.Reset(l.out)
			torn = true
		} else {
			l.written.Add(1)
		}
		if l.sysCh != nil {
			select {
			case l.sysCh <- line:
			default:
				l.syslog.dropped.Add(1)
			}
		}
	}
	for {
		select {
		case line := <-l.ch:
			write(line)
		case <-flush.C:
			if bw.Flush() != nil {
				l.errors.Add(1)
				bw.Reset(l.out)
				torn = true
			}
		case <-l.reopen:
			_ = bw.Flush()
			l.mu.Lock()
			if l.path != "" {
				old := l.out
				if err := l.open(nil); err != nil {
					l.errors.Add(1)
					if l.OnError != nil {
						l.OnError("decision log could not be reopened; still writing to the old file", err)
					}
				} else {
					_ = old.Close()
				}
			}
			bw = bufio.NewWriterSize(l.out, 64<<10)
			torn = true
			l.mu.Unlock()
		case <-l.done:
		drain:
			for {
				select {
				case line := <-l.ch:
					write(line)
				default:
					break drain
				}
			}
			_ = bw.Flush()
			l.mu.Lock()
			_ = l.out.Close()
			l.mu.Unlock()
			if l.sysCh != nil {
				close(l.sysCh)
				<-l.sysDone
			}
			return
		}
	}
}

// Close drains queued records and closes the log.
func (l *DecisionLog) Close() error {
	if l == nil {
		return nil
	}
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	select {
	case <-l.stopped:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("decision log did not drain in time")
	}
}

// --- syslog ---

// SyslogOptions configure the syslog sink.
type SyslogOptions struct {
	Network string // tcp | udp
	Address string
	TLS     bool
	CAFile  string
	Host    string
}

// syslogSink sends RFC 5424 messages (octet-counted framing on TCP). It
// runs on the writer goroutine; a slow or down collector drops records
// (counted) rather than stalling, and reconnects with backoff.
type syslogSink struct {
	o       SyslogOptions
	conn    net.Conn
	sent    time.Time // when conn was last used
	next    time.Time
	backoff time.Duration
	dropped atomic.Uint64
	tlsCfg  *tls.Config
}

func newSyslogSink(o SyslogOptions) (*syslogSink, error) {
	s := &syslogSink{o: o}
	if o.Host == "" {
		o.Host, _ = os.Hostname()
		s.o.Host = o.Host
	}
	if o.TLS {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if host, _, err := net.SplitHostPort(o.Address); err == nil {
			cfg.ServerName = host
		}
		if o.CAFile != "" {
			// Never fall back to the system's authorities: the operator
			// asked for this one only.
			pem, err := os.ReadFile(o.CAFile) // #nosec G304 -- operator configured
			if err != nil {
				return nil, fmt.Errorf("syslog CA file: %w", err)
			}
			cfg.RootCAs = x509.NewCertPool()
			if !cfg.RootCAs.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("syslog CA file %s holds no certificate", o.CAFile)
			}
		}
		s.tlsCfg = cfg
	}
	return s, nil
}

func (s *syslogSink) dial() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	d := net.Dialer{Timeout: 3 * time.Second}
	var c net.Conn
	var err error
	if s.tlsCfg != nil {
		td := tls.Dialer{NetDialer: &d, Config: s.tlsCfg}
		c, err = td.DialContext(ctx, "tcp", s.o.Address)
	} else {
		c, err = d.DialContext(ctx, s.o.Network, s.o.Address)
	}
	if err != nil {
		return err
	}
	s.conn = c
	return nil
}

// closed reports whether the collector has closed the connection. Collectors,
// and load balancers in front of them, do that after a while without records.
// A write would still succeed then, and the record would be lost unnoticed.
func (s *syslogSink) closed() bool {
	if s.o.Network == "udp" {
		return false
	}
	_ = s.conn.SetReadDeadline(time.Now().Add(time.Millisecond))
	_, err := s.conn.Read(make([]byte, 256)) // a collector says nothing
	return err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
}

func (s *syslogSink) send(line []byte) {
	if s.conn != nil && time.Since(s.sent) > syslogIdle && s.closed() {
		s.close()
	}
	reused := s.conn != nil
	if s.write(line) || reused && s.write(line) { // on a new connection the second time
		return
	}
	s.dropped.Add(1)
}

// syslogIdle is how long a connection is used without a look whether it is
// still open. That takes a millisecond.
const syslogIdle = 50 * time.Millisecond

// write sends one record, connecting first if need be, and reports whether
// that worked.
func (s *syslogSink) write(line []byte) bool {
	now := time.Now()
	if s.conn == nil {
		if now.Before(s.next) {
			return false
		}
		if err := s.dial(); err != nil {
			s.backoff = min(max(2*s.backoff, time.Second), time.Minute)
			s.next = now.Add(s.backoff)
			return false
		}
		s.backoff = 0
	}
	// <134> = facility local0 (16) * 8 + severity informational (6).
	msg := s.message(now, line)
	var frame string
	if s.o.Network == "udp" {
		frame = msg
	} else {
		frame = strconv.Itoa(len(msg)) + " " + msg
	}
	_ = s.conn.SetWriteDeadline(now.Add(2 * time.Second))
	if _, err := io.WriteString(s.conn, frame); err != nil {
		s.close()
		return false
	}
	s.sent = now
	return true
}

func (s *syslogSink) message(now time.Time, line []byte) string {
	const stamp = "2006-01-02T15:04:05.000000Z07:00" // RFC 5424 allows no more than microseconds
	return fmt.Sprintf("<134>1 %s %s bindii %d decision - %s", now.UTC().Format(stamp), sdName(s.o.Host), os.Getpid(), line)
}

func sdName(h string) string {
	if h == "" {
		return "-"
	}
	h = strings.Map(func(r rune) rune {
		if r < 33 || r > 126 {
			return '-'
		}
		return r
	}, h)
	if len(h) > 255 {
		h = h[:255]
	}
	return h
}

func (s *syslogSink) close() {
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
}

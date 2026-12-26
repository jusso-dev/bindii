package observe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
)

// Severities, lowest first.
var severityRank = map[string]int{"low": 1, "info": 1, "medium": 2, "warning": 2, "high": 3, "critical": 4}

// SeverityRank orders severities (unknown is 0).
func SeverityRank(s string) int { return severityRank[s] }

// Notification is one alert sent to webhooks.
type Notification struct {
	Rule      string         `json:"rule"`
	Severity  string         `json:"severity"`
	Status    string         `json:"status"` // firing | resolved
	StartedAt time.Time      `json:"started_at"`
	EndedAt   time.Time      `json:"ended_at,omitzero"`
	Summary   string         `json:"summary"`
	Instance  string         `json:"instance,omitempty"` // the host name of the Bindii that sends it
	Mode      string         `json:"mode,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
	// Campaign details (campaign_detected).
	TopScenarios []string `json:"top_scenarios,omitempty"`
	TopASNs      []uint32 `json:"top_asns,omitempty"`
	TopJA4s      []string `json:"top_ja4s,omitempty"`
	TopDecoys    []string `json:"top_decoys,omitempty"`
}

// WebhookTarget is one destination.
type WebhookTarget struct {
	Name        string
	URL         string
	Format      string // generic | slack | teams
	MinSeverity string
}

// WebhookOptions configure delivery.
type WebhookOptions struct {
	// AllowedHosts restricts destinations ("host" or "*.suffix"); empty
	// allows any host that resolves to a public address.
	AllowedHosts []string
	// Instance names this Bindii in every notification.
	Instance string
	// AllowPrivate permits private and loopback destinations (tests).
	AllowPrivate bool
	// PrivateHosts may resolve to private addresses (on-premises SOAR and
	// SIEM receivers); every other host must resolve to a public one.
	PrivateHosts []string
	Timeout      time.Duration
	Retries      int
	// HTTPClient overrides the client (tests).
	HTTPClient *http.Client
	Log        func(msg string, args ...any)
}

// Webhooks delivers notifications asynchronously with retries. URLs are
// secrets: they never appear in logs or errors, only the webhook name.
type Webhooks struct {
	o       WebhookOptions
	targets atomic.Pointer[[]WebhookTarget]
	hosts   atomic.Pointer[hostLists]
	client  *http.Client
	sent    atomic.Uint64
	failed  atomic.Uint64
	wg      sync.WaitGroup
	stop    chan struct{}
	// life ends the deliveries that Close no longer waits for.
	life context.Context
	end  context.CancelFunc
	// patience is closeTime, but in tests.
	patience time.Duration
	// queues holds one queue and worker per webhook name, so a slow or
	// dead endpoint (sleeping through retries) never delays the others.
	qmu    sync.Mutex
	queues map[string]chan delivery
}

type delivery struct {
	t WebhookTarget
	n Notification
}

// NewWebhooks starts the delivery worker.
func NewWebhooks(o WebhookOptions, targets []WebhookTarget) *Webhooks {
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.Retries <= 0 {
		o.Retries = 3
	}
	if o.Log == nil {
		o.Log = func(string, ...any) {}
	}
	w := &Webhooks{o: o, stop: make(chan struct{}), queues: map[string]chan delivery{}, patience: closeTime}
	w.life, w.end = context.WithCancel(context.Background())
	w.SetTargets(targets)
	w.SetHosts(o.AllowedHosts, o.PrivateHosts)
	w.client = o.HTTPClient
	if w.client == nil {
		w.client = &http.Client{Timeout: o.Timeout, Transport: w.transport(),
			// Redirects are never followed: a receiver could otherwise send
			// the payload (and any secret in the URL) somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return w
}

// queueFor returns the target's queue, starting its worker.
func (w *Webhooks) queueFor(name string) chan delivery {
	w.qmu.Lock()
	defer w.qmu.Unlock()
	select {
	case <-w.stop:
		return nil // closed: a nil channel never accepts, so Send drops
	default:
	}
	q, ok := w.queues[name]
	if !ok {
		q = make(chan delivery, 64)
		w.queues[name] = q
		w.wg.Add(1)
		go w.run(q)
	}
	return q
}

// SetTargets replaces the destinations (hot reload).
func (w *Webhooks) SetTargets(t []WebhookTarget) {
	cp := append([]WebhookTarget(nil), t...)
	w.targets.Store(&cp)
}

// SetHosts replaces the allowed and private host lists (hot reload).
func (w *Webhooks) SetHosts(allowed, private []string) {
	h := hostLists{allowed: append([]string(nil), allowed...), private: append([]string(nil), private...)}
	w.hosts.Store(&h)
}

type hostLists struct{ allowed, private []string }

// transport dials only allowed, public destinations. The address is
// checked after DNS resolution, at connect time, so a host name that
// resolves to a private address (DNS rebinding) is refused too.
func (w *Webhooks) transport() *http.Transport {
	public := &net.Dialer{Timeout: w.o.Timeout, Control: func(_, address string, _ syscall.RawConn) error {
		if w.o.AllowPrivate {
			return nil
		}
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		a := ap.Addr().Unmap()
		if !publicAddr(a) {
			return fmt.Errorf("webhook destination %s is not a public address", a)
		}
		return nil
	}}
	private := &net.Dialer{Timeout: w.o.Timeout}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if config.HostListed(host, w.hosts.Load().private) {
			return private.DialContext(ctx, network, addr)
		}
		return public.DialContext(ctx, network, addr)
	}
	return &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		Proxy: nil, MaxIdleConns: 4, IdleConnTimeout: 90 * time.Second, ResponseHeaderTimeout: w.o.Timeout}
}

// nonPublic lists special-purpose ranges beyond what netip classifies:
// shared address space, benchmarking, NAT64 and 6to4 (which can embed a
// private IPv4 address), and the IPv6 discard and documentation ranges.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"), // Teredo (embeds an IPv4 address)
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func publicAddr(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Send queues n for every target at or above its minimum severity. It
// never blocks.
func (w *Webhooks) Send(n Notification) {
	n.Instance = w.o.Instance
	for _, t := range *w.targets.Load() {
		min := t.MinSeverity
		if min == "" {
			min = "low"
		}
		// Resolve notifications carry the alert's severity, so a target
		// gets the resolve only for alerts it was sent.
		if SeverityRank(n.Severity) < SeverityRank(min) {
			continue
		}
		q := w.queueFor(t.Name)
		if q == nil {
			return // closed: nothing more is delivered to any target
		}
		select {
		case q <- delivery{t, n}:
		default:
			w.failed.Add(1)
			w.o.Log("alert queue full; notification dropped", "webhook", t.Name, "rule", n.Rule)
		}
	}
}

// Stats returns sent and failed counts.
func (w *Webhooks) Stats() (sent, failed uint64) { return w.sent.Load(), w.failed.Load() }

func (w *Webhooks) run(q chan delivery) {
	defer w.wg.Done()
	for {
		select {
		case <-w.stop:
			return
		case d := <-q:
			w.deliver(d)
		}
	}
}

func (w *Webhooks) deliver(d delivery) {
	if err := config.WebhookAllowed(d.t.URL, w.hosts.Load().allowed); err != nil {
		w.failed.Add(1)
		w.o.Log("alert not sent", "webhook", d.t.Name, "error", err.Error())
		return
	}
	body, ctype := Payload(d.t.Format, d.n)
	backoff := time.Second
	for attempt := 1; attempt <= w.o.Retries; attempt++ {
		ctx, cancel := context.WithTimeout(w.life, w.o.Timeout)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.t.URL, bytes.NewReader(body))
		if err != nil {
			cancel()
			w.failed.Add(1)
			w.o.Log("alert not sent: invalid webhook", "webhook", d.t.Name)
			return
		}
		req.Header.Set("Content-Type", ctype)
		req.Header.Set("User-Agent", "bindii-alerts")
		resp, err := w.client.Do(req)
		status := 0
		if err == nil {
			status = resp.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
		}
		cancel()
		if err == nil && status >= 200 && status < 300 {
			w.sent.Add(1)
			return
		}
		why := fmt.Sprintf("HTTP %d", status)
		if err != nil {
			why = redactURLError(err, d.t.URL)
		}
		// Client errors other than rate limiting will not succeed on retry.
		if status >= 400 && status < 500 && status != http.StatusTooManyRequests {
			attempt = w.o.Retries
		}
		if attempt == w.o.Retries {
			w.failed.Add(1)
			w.o.Log("alert delivery failed", "webhook", d.t.Name, "rule", d.n.Rule, "error", why)
			return
		}
		select {
		case <-w.stop:
			w.failed.Add(1)
			w.o.Log("alert not delivered before the shutdown", "webhook", d.t.Name, "rule", d.n.Rule, "error", why)
			return
		case <-time.After(backoff):
		}
		backoff *= 2
	}
}

// redactURLError removes the webhook URL (which may embed a secret) from
// an error message.
func redactURLError(err error, raw string) string {
	msg := err.Error()
	msg = strings.ReplaceAll(msg, raw, "[webhook url]")
	if u, perr := url.Parse(raw); perr == nil {
		msg = strings.ReplaceAll(msg, u.Redacted(), "[webhook url]")
		if u.RawQuery != "" {
			msg = strings.ReplaceAll(msg, u.RawQuery, "[redacted]")
		}
		if u.Path != "" && u.Path != "/" {
			msg = strings.ReplaceAll(msg, u.Path, "/[redacted]")
		}
	}
	return msg
}

// closeTime is how long Close waits for deliveries under way.
const closeTime = 2 * time.Second

// Close stops delivery. An attempt under way may finish, but a receiver that
// does not answer cannot hold up the shutdown for its full timeout.
func (w *Webhooks) Close() {
	select {
	case <-w.stop:
	default:
		close(w.stop)
	}
	defer time.AfterFunc(w.patience, w.end).Stop()
	w.wg.Wait()
	w.end()
}

// Payload renders n for a webhook format.
func Payload(format string, n Notification) ([]byte, string) {
	title := fmt.Sprintf("[%s] %s: %s", strings.ToUpper(n.Status), n.Rule, n.Summary)
	if n.Status == "firing" {
		title = fmt.Sprintf("[%s] %s: %s", strings.ToUpper(n.Severity), n.Rule, n.Summary)
	}
	title = Sanitise(title, 512)
	var lines []string
	if n.Instance != "" {
		lines = append(lines, "instance: "+Sanitise(n.Instance, 128))
	}
	if n.Mode != "" {
		lines = append(lines, "mode: "+n.Mode)
	}
	if len(n.TopScenarios) > 0 {
		lines = append(lines, "top scenarios: "+strings.Join(sanitiseAll(n.TopScenarios), ", "))
	}
	if len(n.TopASNs) > 0 {
		as := make([]string, 0, len(n.TopASNs))
		for _, a := range n.TopASNs {
			as = append(as, fmt.Sprintf("AS%d", a))
		}
		lines = append(lines, "top ASNs: "+strings.Join(as, ", "))
	}
	if len(n.TopJA4s) > 0 {
		lines = append(lines, "top JA4: "+strings.Join(sanitiseAll(n.TopJA4s), ", "))
	}
	if len(n.TopDecoys) > 0 {
		lines = append(lines, "top decoys: "+strings.Join(sanitiseAll(n.TopDecoys), ", "))
	}
	switch format {
	case "slack":
		text := title
		if len(lines) > 0 {
			text += "\n" + strings.Join(lines, "\n")
		}
		b, _ := json.Marshal(map[string]any{"text": slackEscape(text)})
		return b, "application/json"
	case "teams":
		// Adaptive Card TextBlocks and facts render markdown: escape it so
		// attacker-influenced text cannot add links or formatting.
		title = markdownEscape(title)
		facts := []map[string]string{}
		for _, l := range lines {
			k, v, _ := strings.Cut(l, ": ")
			facts = append(facts, map[string]string{"title": markdownEscape(k), "value": markdownEscape(v)})
		}
		card := map[string]any{
			"type": "message",
			"attachments": []any{map[string]any{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"content": map[string]any{
					"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
					"body": []any{
						map[string]any{"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": true},
						map[string]any{"type": "FactSet", "facts": facts},
					},
				},
			}},
		}
		b, _ := json.Marshal(card)
		return b, "application/json"
	}
	cp := n
	cp.Summary = Sanitise(n.Summary, 1024)
	cp.TopScenarios, cp.TopJA4s, cp.TopDecoys = sanitiseAll(n.TopScenarios), sanitiseAll(n.TopJA4s), sanitiseAll(n.TopDecoys)
	b, _ := json.Marshal(cp)
	return b, "application/json"
}

// markdownEscape backslash-escapes markdown metacharacters.
func markdownEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune("\\`*_{}[]()#+-.!|<>~", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// slackEscape escapes Slack's control characters so attacker-controlled
// text cannot create mentions or links.
func slackEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	return strings.ReplaceAll(s, ">", "&gt;")
}

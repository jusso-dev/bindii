package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Validate checks semantic rules and returns every problem found.
func Validate(c *Config) Errors {
	var errs Errors
	add := func(path, format string, args ...any) {
		errs = append(errs, FieldError{Path: path, Msg: fmt.Sprintf(format, args...)})
	}
	checkFinite(reflect.ValueOf(c).Elem(), "", add)

	if err := checkHostPort(c.Server.Listen); err != nil {
		add("server.listen", "%v", err)
	}
	if err := checkHostPort(c.Server.AdminListen); err != nil {
		add("server.admin_listen", "%v", err)
	} else if !IsLoopbackAddr(c.Server.AdminListen) {
		switch {
		case !c.Admin.AllowRemote:
			add("server.admin_listen", "non-loopback address %q requires admin.allow_remote: true and admin TLS", c.Server.AdminListen)
		case !c.Admin.TLS.Enabled():
			add("admin.tls", "admin.tls.cert_file and admin.tls.key_file are required when the admin listener is not on loopback")
		}
	}
	if c.Server.ShutdownTimeout.D() <= 0 {
		add("server.shutdown_timeout", "must be greater than zero")
	}
	if d := c.Server.ShutdownDelay.D(); d < 0 || d > 5*time.Minute {
		add("server.shutdown_delay", "must be between 0 and 5m")
	}
	if d := c.Server.IdleTimeout.D(); d < time.Second || d > time.Hour {
		add("server.idle_timeout", "must be between 1s and 1h")
	}
	for i, p := range c.Server.TrustedProxies {
		if _, err := ParsePrefixOrAddr(p); err != nil {
			add(fmt.Sprintf("server.trusted_proxies[%d]", i), "%v", err)
		}
	}
	if (c.Admin.TLS.CertFile == "") != (c.Admin.TLS.KeyFile == "") {
		add("admin.tls", "cert_file and key_file must be set together")
	}

	if err := checkUpstreamURL(c.Upstream.URL); err != nil {
		add("upstream.url", "%v", err)
	}
	if n := c.Server.MaxConnections; n != 0 && (n < 64 || n > 1_000_000) {
		add("server.max_connections", "must be 0 (automatic) or between 64 and 1000000")
	}
	if c.Upstream.Timeout.D() <= 0 {
		add("upstream.timeout", "must be greater than zero")
	}

	switch c.Mode {
	case ModeShadow, ModeCanary, ModeEnforce:
	default:
		add("mode", "must be one of shadow, canary, enforce (got %q)", c.Mode)
	}

	switch c.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		add("logging.level", "must be one of debug, info, warn, error (got %q)", c.Logging.Level)
	}
	switch c.Logging.Format {
	case "json", "text", "auto":
	default:
		add("logging.format", "must be one of json, text, auto (got %q)", c.Logging.Format)
	}
	d := c.Observability.DecisionsLog
	validateLogFile("logging", c.Logging.MaxSizeMB, c.Logging.MaxFiles, add)
	validateLogFile("observability.decisions_log", d.MaxSizeMB, d.MaxFiles, add)
	if f := c.Logging.File; f != "" && d.Enabled && filepath.Clean(f) == filepath.Clean(d.File) && (c.Logging.MaxSizeMB > 0 || d.MaxSizeMB > 0) {
		add("observability.decisions_log.file", "must be another file than logging.file if one of them has max_size_mb")
	}

	validateProxy(c, add)
	validateTLS(c, add)
	validateIdentity(c, add)
	validateScoring(c, add)
	validateScenarios(c, add)
	validateDeception(c, add)
	validateRollout(c, add)
	validateDecisionAPI(c, add)
	validateFeeds(c, add)
	validateCollab(c, add)
	validateObservability(c, add)

	if c.State.DataDir == "" {
		add("state.data_dir", "must not be empty")
	}
	if c.State.MaxMemoryMB < 32 || c.State.MaxMemoryMB > 65536 {
		add("state.max_memory_mb", "must be between 32 and 65536 (got %d)", c.State.MaxMemoryMB)
	}
	return errs
}

func checkHostPort(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return fmt.Errorf("must be host:port (got %q)", s)
	}
	if strings.ContainsAny(host, " /") {
		return fmt.Errorf("invalid host %q", host)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 0 || p > 65535 {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

func checkUpstreamURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("invalid URL %q", s)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme must be http or https (got %q)", u.Scheme)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("URL %q has no host", s)
	}
	if u.User != nil {
		return fmt.Errorf("URL must not contain credentials")
	}
	return nil
}

// IsLoopbackAddr reports whether a host:port binds only to loopback. An empty
// host binds every interface, so it is not loopback.
func IsLoopbackAddr(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return a.Unmap().IsLoopback()
}

// ParsePrefixOrAddr parses a CIDR, or a bare address as a single-host prefix.
func ParsePrefixOrAddr(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
		if p.Addr().Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 {
				return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), bits)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP or CIDR %q", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// checkFinite rejects .nan and .inf in every number. A comparison with NaN
// is always false, so range checks pass it and limits never apply.
func checkFinite(v reflect.Value, path string, add func(path, format string, args ...any)) {
	switch v.Kind() {
	case reflect.Float64:
		if f := v.Float(); math.IsNaN(f) || math.IsInf(f, 0) {
			add(path, "must be a finite number")
		}
	case reflect.Pointer:
		if !v.IsNil() {
			checkFinite(v.Elem(), path, add)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("yaml"), ",")
			if name == "" || name == "-" {
				continue
			}
			checkFinite(v.Field(i), strings.TrimPrefix(path+"."+name, "."), add)
		}
	case reflect.Slice:
		for i := range v.Len() {
			checkFinite(v.Index(i), fmt.Sprintf("%s[%d]", path, i), add)
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			checkFinite(v.MapIndex(k), fmt.Sprintf("%s.%v", path, k), add)
		}
	}
}

// DirectoryOrigin returns the origin (https://host[:port]) of a Web Bot Auth
// key directory URL.
func DirectoryOrigin(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("%q must be an https:// URL with a host and no credentials", s)
	}
	return "https://" + strings.TrimSuffix(strings.ToLower(u.Host), ":443"), nil
}

// checkHTTPSURL accepts an absolute https URL.
func checkHTTPSURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("must be an https:// URL")
	}
	return nil
}

// checkPublicKey accepts what feeds.ParsePublicKey does.
func checkPublicKey(s string) error {
	v, ok := strings.CutPrefix(strings.TrimSpace(s), "ed25519:")
	if !ok {
		return errors.New(`must be "ed25519:BASE64"`)
	}
	if b, err := base64.StdEncoding.DecodeString(v); err != nil || len(b) != ed25519.PublicKeySize {
		return errors.New("is not an Ed25519 public key (32 bytes in base64)")
	}
	return nil
}

// HostListed matches a host name exactly or against "*.suffix" entries.
func HostListed(host string, list []string) bool {
	h := strings.ToLower(host)
	for _, a := range list {
		a = strings.ToLower(a)
		if h == a || (strings.HasPrefix(a, "*.") && strings.HasSuffix(h, a[1:])) {
			return true
		}
	}
	return false
}

// WebhookAllowed checks a webhook URL and that its host is in allowed, which
// allows every host when empty.
func WebhookAllowed(raw string, allowed []string) error {
	if err := checkHTTPSURL(raw); err != nil {
		return err
	}
	if u, _ := url.Parse(raw); len(allowed) > 0 && !HostListed(u.Hostname(), allowed) {
		return fmt.Errorf("host %s is not in observability.alerts.allowed_hosts", strings.ToLower(u.Hostname()))
	}
	return nil
}

// ValidHostPattern accepts an ASCII host name (punycode for international
// names, as clients send it), or "*." and a name of at least two labels.
func ValidHostPattern(h string) bool {
	name, wild := strings.CutPrefix(h, "*.")
	labels := strings.Split(name, ".")
	if len(name) > 253 || wild && len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.Trim(strings.ToLower(l), "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return false
		}
	}
	return true
}

func validateLogFile(key string, maxSizeMB, maxFiles int, add func(path, format string, args ...any)) {
	if maxSizeMB < 0 || maxSizeMB > 1_000_000 {
		add(key+".max_size_mb", "must be between 0 (no limit) and 1000000")
	}
	if maxSizeMB > 0 && (maxFiles < 1 || maxFiles > 1000) {
		add(key+".max_files", "must be between 1 and 1000")
	}
}

func validateProxy(c *Config, add func(path, format string, args ...any)) {
	seen := map[string]int{}
	for i, r := range c.Proxy.Routes {
		p := fmt.Sprintf("proxy.routes[%d]", i)
		if err := checkRouteHost(r.Host); err != nil {
			add(p+".host", "%v", err)
		}
		if !strings.HasPrefix(r.PathPrefix, "/") {
			add(p+".path_prefix", "must start with / (got %q)", r.PathPrefix)
		}
		if err := checkUpstreamURL(r.Upstream); err != nil {
			add(p+".upstream", "%v", err)
		} else if r.H2C && !strings.HasPrefix(r.Upstream, "http://") {
			add(p+".h2c", "h2c requires an http:// upstream")
		}
		key := strings.ToLower(strings.TrimSuffix(r.Host, ".")) + " " + r.PathPrefix
		if j, dup := seen[key]; dup {
			add(p, "duplicates proxy.routes[%d] (same host and path_prefix)", j)
		} else {
			seen[key] = i
		}
	}
	if n := int64(c.Proxy.MaxRequestBodyInspect); n < 0 || n > 16<<20 {
		add("proxy.max_request_body_inspect", "must be between 0 and 16MiB")
	}
	if c.Proxy.ResponseHeaderTimeout.D() <= 0 {
		add("proxy.response_header_timeout", "must be greater than zero")
	}
	if c.Proxy.IdleConnTimeout.D() <= 0 {
		add("proxy.idle_conn_timeout", "must be greater than zero")
	}
	if c.Proxy.RedirectHTTP && !c.TLS.Enabled {
		add("proxy.redirect_http", "requires tls.enabled")
	}

	if b := c.Inspection.Budget.D(); b <= 0 || b > 10e9 {
		add("inspection.budget", "must be greater than zero and at most 10s")
	}
	switch c.Inspection.FailMode {
	case FailOpen, FailClosed:
	default:
		add("inspection.fail_mode", "must be one of open, closed (got %q)", c.Inspection.FailMode)
	}
	cb := c.Inspection.CircuitBreaker
	if cb.ErrorThreshold < 1 || cb.ErrorThreshold > 1000000 {
		add("inspection.circuit_breaker.error_threshold", "must be between 1 and 1000000")
	}
	if cb.Window.D() <= 0 {
		add("inspection.circuit_breaker.window", "must be greater than zero")
	}
	if cb.Cooldown.D() <= 0 {
		add("inspection.circuit_breaker.cooldown", "must be greater than zero")
	}
}

func checkRouteHost(h string) error {
	if h == "*" {
		return nil
	}
	name := strings.TrimPrefix(h, "*.")
	if strings.Trim(name, ".") == "" || strings.ContainsAny(name, "*/: ") {
		return fmt.Errorf("must be \"*\", a host name or \"*.domain\" (got %q)", h)
	}
	return nil
}

func validateTLS(c *Config, add func(path, format string, args ...any)) {
	t := c.TLS
	switch t.MinVersion {
	case "1.2", "1.3":
	default:
		add("tls.min_version", "must be 1.2 or 1.3 (got %q)", t.MinVersion)
	}
	for i, cert := range t.Certificates {
		if cert.CertFile == "" || cert.KeyFile == "" {
			add(fmt.Sprintf("tls.certificates[%d]", i), "cert_file and key_file are both required")
		}
	}
	if !t.Enabled {
		return
	}
	if err := checkHostPort(t.Listen); err != nil {
		add("tls.listen", "%v", err)
	} else if t.Listen == c.Server.Listen && !strings.HasSuffix(t.Listen, ":0") {
		add("tls.listen", "must differ from server.listen")
	}
	if len(t.Certificates) == 0 && !t.ACME.Enabled {
		add("tls", "enabled TLS needs tls.certificates or tls.acme.enabled")
	}
	if t.ACME.Enabled {
		if len(t.ACME.Domains) == 0 {
			add("tls.acme.domains", "at least one domain is required")
		}
		for i, d := range t.ACME.Domains {
			if d == "" || strings.ContainsAny(d, "*/: ") {
				add(fmt.Sprintf("tls.acme.domains[%d]", i), "invalid domain %q (wildcards need DNS-01, which is not supported)", d)
			}
		}
		if t.ACME.CacheDir == "" {
			add("tls.acme.cache_dir", "must not be empty")
		}
		if err := checkHostPort(t.ACME.HTTPListen); err != nil {
			add("tls.acme.http_listen", "%v", err)
		} else if t.ACME.HTTPListen == c.Server.Listen && !strings.HasSuffix(t.ACME.HTTPListen, ":0") {
			add("tls.acme.http_listen", "must differ from server.listen")
		}
	}
}

func validateIdentity(c *Config, add func(path, format string, args ...any)) {
	id := c.Identity
	if h := id.JA4Header; h != "" {
		for _, r := range h {
			if r != '-' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
				add("identity.ja4_header", "invalid header name %q", h)
				break
			}
		}
		if len(c.Server.TrustedProxies) == 0 {
			add("identity.ja4_header", "requires server.trusted_proxies (the header is only accepted from trusted proxies)")
		}
	}
	if c.Server.ProxyProtocol && len(c.Server.TrustedProxies) == 0 {
		add("server.proxy_protocol", "requires server.trusted_proxies (PROXY headers are only accepted from trusted proxies)")
	}
	if len(id.ForwardedHeaders) == 0 {
		add("identity.forwarded_headers", "must list at least one of x_forwarded_for, forwarded")
	}
	seenFH := map[string]bool{}
	for i, h := range id.ForwardedHeaders {
		if h != "x_forwarded_for" && h != "forwarded" {
			add(fmt.Sprintf("identity.forwarded_headers[%d]", i), "must be x_forwarded_for or forwarded (got %q)", h)
		} else if seenFH[h] {
			add(fmt.Sprintf("identity.forwarded_headers[%d]", i), "duplicate %q", h)
		}
		seenFH[h] = true
	}
	co := id.Correlation
	if co.SaltRotation.D() < 3600e9 {
		add("identity.correlation.salt_rotation", "must be at least 1h")
	}
	if co.CommonThreshold < 0 || co.CommonThreshold > 1000 {
		add("identity.correlation.common_threshold", "must be between 0 (disabled) and 1000")
	}
	if co.CommonWindow.D() <= 0 {
		add("identity.correlation.common_window", "must be greater than zero")
	}
	if co.MaxKeys < 1000 || co.MaxKeys > 10000000 {
		add("identity.correlation.max_keys", "must be between 1000 and 10000000")
	}
	if id.RefreshInterval.D() < 1e9 {
		add("identity.refresh_interval", "must be at least 1s")
	}
}

func validateScoring(c *Config, add func(path, format string, args ...any)) {
	sc := c.Scoring
	valid := map[string]bool{"ip": true, "ja4": true, "correlation": true, "session": true, "prefix": true, "asn": true}
	seen := map[string]bool{}
	for i, k := range sc.Keys {
		if !valid[k] {
			add(fmt.Sprintf("scoring.keys[%d]", i), "must be one of ip, ja4, correlation, session, prefix, asn (got %q)", k)
		} else if seen[k] {
			add(fmt.Sprintf("scoring.keys[%d]", i), "duplicate %q", k)
		}
		seen[k] = true
	}
	if sc.Enabled && len(sc.Keys) == 0 {
		add("scoring.keys", "at least one key is required when scoring is enabled")
	}
	if sc.Windows.Short.D() != 60e9 {
		add("scoring.windows.short", "only 60s is supported (60 one-second buckets)")
	}
	if sc.Windows.Long.D() != 1800e9 {
		add("scoring.windows.long", "only 30m is supported (30 one-minute buckets)")
	}
	if sc.MaxEntries < 1000 || sc.MaxEntries > 10000000 {
		add("scoring.max_entries", "must be between 1000 and 10000000")
	}
	if sc.QueueSize < 64 || sc.QueueSize > 1000000 {
		add("scoring.queue_size", "must be between 64 and 1000000")
	}
	t := sc.Thresholds
	if t.Challenge <= 0 || t.Challenge > t.Tarpit || t.Tarpit > t.Block || t.Block > 100 {
		add("scoring.thresholds", "must satisfy 0 < challenge <= tarpit <= block <= 100")
	}
	w := sc.Weights
	for name, v := range map[string]float64{
		"probe_mutate_retry": w.ProbeMutateRetry, "payload_mutation": w.PayloadMutation, "error_feedback": w.ErrorFeedback,
		"enumeration": w.Enumeration, "machine_cadence": w.MachineCadence, "decoy_hit": w.DecoyHit,
	} {
		if v < 0 || v > 100 {
			add("scoring.weights."+name, "must be between 0 and 100")
		}
	}
	if w.CrossIP < 0 || w.CrossIP > 1 {
		add("scoring.weights.cross_ip", "must be between 0 and 1")
	}
	if sc.SharedIP.MinSessions < 2 || sc.SharedIP.MinUserAgents < 2 {
		add("scoring.shared_ip", "min_sessions and min_user_agents must be at least 2")
	}
	if sc.SharedIP.IPOnlyCap < 0 || sc.SharedIP.IPOnlyCap >= sc.Thresholds.Block {
		add("scoring.shared_ip.ip_only_cap", "must be at least 0 and below thresholds.block (mixed-user IPs must never be blocked on IP-only evidence)")
	}
	if sc.SessionCookie != "" && strings.ContainsAny(sc.SessionCookie, " ;,=") {
		add("scoring.session_cookie", "invalid cookie name %q", sc.SessionCookie)
	}
}

func validateScenarios(c *Config, add func(path, format string, args ...any)) {
	sc := c.Scenarios
	actions := map[string]bool{"log": true, "challenge": true, "tarpit": true, "block": true}
	if !actions[sc.MaxFeedAction] {
		add("scenarios.max_feed_action", "must be one of log, challenge, tarpit, block (got %q)", sc.MaxFeedAction)
	}
	if b := sc.Budget.D(); b <= 0 || b > 100e6 {
		add("scenarios.budget", "must be greater than zero and at most 100ms")
	}
	if sc.QueueSize < 64 || sc.QueueSize > 1000000 {
		add("scenarios.queue_size", "must be between 64 and 1000000")
	}
	if sc.MaxKeys < 100 || sc.MaxKeys > 50000 {
		add("scenarios.max_keys", "must be between 100 and 50000")
	}
	for name, ov := range sc.Overrides {
		p := "scenarios.overrides." + name
		if ov.Decision != nil {
			if ov.Decision.Action != "" && !actions[ov.Decision.Action] {
				add(p+".decision.action", "must be one of log, challenge, tarpit, block (got %q)", ov.Decision.Action)
			}
			switch ov.Decision.Scope {
			case "", "ip", "correlation", "session", "prefix":
			default:
				add(p+".decision.scope", "must be one of ip, correlation, session, prefix (got %q)", ov.Decision.Scope)
			}
			switch ov.Decision.Others {
			case "", "none", "challenge", "tarpit", "block":
			default:
				add(p+".decision.others", "must be one of none, challenge, tarpit, block (got %q)", ov.Decision.Others)
			}
			if ov.Decision.Duration.D() < 0 {
				add(p+".decision.duration", "must not be negative")
			}
		}
	}
}

func validateDeception(c *Config, add func(path, format string, args ...any)) {
	d := c.Deception
	templates := map[string]bool{"dotenv": true, "git_config": true, "wp_login": true, "actuator_env": true, "mcp_fake": true, "llm_fake": true, "listing": true, "generic_404": true}
	seen := map[string]bool{}
	for i, dc := range d.Decoys {
		p := fmt.Sprintf("deception.decoys[%d]", i)
		if !strings.HasPrefix(dc.Path, "/") || len(dc.Path) > 512 {
			add(p+".path", "must start with / and be at most 512 characters")
		}
		if dc.Match != "exact" && dc.Match != "prefix" {
			add(p+".match", "must be exact or prefix (got %q)", dc.Match)
		}
		if !templates[dc.Response] {
			add(p+".response", "unknown template %q", dc.Response)
		}
		if dc.Path == "/" && dc.Match == "prefix" {
			add(p+".path", "a prefix decoy on / would shadow the whole site")
		}
		key := dc.Match + " " + strings.ToLower(dc.Path)
		if seen[key] {
			add(p, "duplicate decoy")
		}
		seen[key] = true
	}
	switch d.HitAction {
	case "log", "tarpit", "block":
	default:
		add("deception.hit_action", "must be one of log, tarpit, block (got %q)", d.HitAction)
	}
	if v := d.HitDecisionDuration.D(); v < 0 || v > 30*24*3600e9 {
		add("deception.hit_decision_duration", "must be between 0 and 30 days")
	}
	if v := d.CanaryTTL.D(); v < 3600e9 || v > 90*24*3600e9 {
		add("deception.canary_ttl", "must be between 1h and 90 days")
	}
	if d.MaxCanaries < 100 || d.MaxCanaries > 10000000 {
		add("deception.max_canaries", "must be between 100 and 10000000")
	}
	t := c.Tarpit
	if t.DripBytes < 1 || t.DripBytes > 4096 {
		add("tarpit.drip_bytes", "must be between 1 and 4096")
	}
	if v := t.DripInterval.D(); v < 100e6 || v > 60e9 {
		add("tarpit.drip_interval", "must be between 100ms and 60s")
	}
	if v := t.MaxDuration.D(); v < t.DripInterval.D() || v > 3600e9 {
		add("tarpit.max_duration", "must be at least drip_interval and at most 1h")
	}
	if t.MaxConnections < 1 || t.MaxConnections > 100000 {
		add("tarpit.max_connections", "must be between 1 and 100000")
	}
	if t.MaxConnectionsPerIP < 1 || t.MaxConnectionsPerIP > t.MaxConnections {
		add("tarpit.max_connections_per_ip", "must be between 1 and max_connections")
	}
	if t.MaxTotalBufferMB < 1 || t.MaxTotalBufferMB > 4096 {
		add("tarpit.max_total_buffer_mb", "must be between 1 and 4096")
	}
	j := c.Responses.JitterMS
	if len(j) != 2 || j[0] < 0 || j[1] < j[0] || j[1] > 10000 {
		add("responses.jitter_ms", "must be [min, max] with 0 <= min <= max <= 10000")
	}
}

func validateRollout(c *Config, add func(path, format string, args ...any)) {
	r := c.Rollout
	if r.CanaryPercent < 0 || r.CanaryPercent > 100 {
		add("rollout.canary_percent", "must be between 0 and 100")
	}
	switch r.CanaryKey {
	case "ip", "correlation", "session":
	default:
		add("rollout.canary_key", "must be one of ip, correlation, session (got %q)", r.CanaryKey)
	}
	if v := r.CanarySaltRotation.D(); v < 3600e9 {
		add("rollout.canary_salt_rotation", "must be at least 1h")
	}
	if r.MinShadowPeriod.D() < 0 {
		add("rollout.min_shadow_period", "must not be negative")
	}
	a := c.Allowlist
	for i, cidr := range a.CIDRs {
		if _, err := ParsePrefixOrAddr(cidr); err != nil {
			add(fmt.Sprintf("allowlist.cidrs[%d]", i), "%v", err)
		}
	}
	for i, u := range a.UserAgents {
		p := fmt.Sprintf("allowlist.user_agents[%d]", i)
		if u.Match == "" || len(u.Match) > 256 {
			add(p+".match", "must be 1 to 256 characters")
		}
		if len(u.CIDRs) == 0 {
			add(p+".cidrs", "a user agent can only be allowlisted together with verified source networks")
		}
		for j, cidr := range u.CIDRs {
			if _, err := ParsePrefixOrAddr(cidr); err != nil {
				add(fmt.Sprintf("%s.cidrs[%d]", p, j), "%v", err)
			}
		}
	}
	for i, p := range a.Paths {
		if !strings.HasPrefix(p, "/") {
			add(fmt.Sprintf("allowlist.paths[%d]", i), "must start with /")
		}
	}
	vb := a.VerifiedBots
	providers := map[string]bool{"google": true, "bing": true, "apple": true, "duckduckgo": true, "yandex": true, "baidu": true}
	for i, pr := range vb.Providers {
		if !providers[pr] {
			add(fmt.Sprintf("allowlist.verified_bots.providers[%d]", i), "unknown provider %q", pr)
		}
	}
	if vb.CacheTTL.D() < 60e9 {
		add("allowlist.verified_bots.cache_ttl", "must be at least 1m")
	}
	if d := vb.DNSTimeout.D(); d < 100e6 || d > 10e9 {
		add("allowlist.verified_bots.dns_timeout", "must be between 100ms and 10s")
	}
	wb := a.WebBotAuth
	origins := map[string]bool{}
	for i, u := range wb.TrustedDirectories {
		p := fmt.Sprintf("allowlist.web_bot_auth.trusted_directories[%d]", i)
		o, err := DirectoryOrigin(u)
		if err != nil {
			add(p, "%v", err)
		} else if origins[o] {
			add(p, "%s is already listed: one directory per host", o)
		}
		origins[o] = true
	}
	for i, h := range wb.Authorities {
		if !ValidHostPattern(h) {
			add(fmt.Sprintf("allowlist.web_bot_auth.authorities[%d]", i), "%q must be a host name without a port (xn-- form for international names), or *. and a domain", h)
		}
	}
	if wb.Enabled && len(wb.Authorities) == 0 {
		add("allowlist.web_bot_auth.authorities", "list the host names of this site when enabled: signatures made for other sites must be refused")
	}
	if d := wb.MaxValidity.D(); d < 60e9 || d > 7*24*3600e9 {
		add("allowlist.web_bot_auth.max_validity", "must be between 1m and 168h")
	}
	if wb.Enabled && len(wb.TrustedDirectories) == 0 {
		add("allowlist.web_bot_auth.trusted_directories", "at least one trusted directory is required when enabled")
	}
	rb := c.Rollback
	if rb.Window.D() < 10e9 {
		add("rollback.window", "must be at least 10s")
	}
	if rb.MaxBlockRate <= 0 || rb.MaxBlockRate > 1 {
		add("rollback.max_block_rate", "must be in (0, 1]")
	}
	if rb.MaxBlockRateMultiplier < 1 {
		add("rollback.max_block_rate_multiplier", "must be at least 1")
	}
	if rb.MinRequests < 1 {
		add("rollback.min_requests", "must be at least 1")
	}
	if rb.Cooldown.D() < 0 {
		add("rollback.cooldown", "must not be negative")
	}
	if rb.ScenarioShare <= 0 || rb.ScenarioShare > 1 {
		add("rollback.scenario_share", "must be in (0, 1]")
	}
}

func validateDecisionAPI(c *Config, add func(path, format string, args ...any)) {
	d := c.DecisionAPI
	if k := d.StreamKeepalive.D(); k < 1e9 || k > 300e9 {
		add("decision_api.stream_keepalive", "must be between 1s and 5m")
	}
	if d.MaxBouncers < 1 || d.MaxBouncers > 10000 {
		add("decision_api.max_bouncers", "must be between 1 and 10000")
	}
	if d.MaxDecisions < 100 || d.MaxDecisions > 10_000_000 {
		add("decision_api.max_decisions", "must be between 100 and 10000000")
	}
	if d.MaxStreams < 1 || d.MaxStreams > 100000 {
		add("decision_api.max_streams", "must be between 1 and 100000")
	}
	ch := c.Challenge
	if ch.Difficulty < 8 || ch.Difficulty > 24 {
		add("challenge.difficulty", "must be between 8 and 24 bits")
	}
	if p := ch.PassDuration.D(); p < 60e9 || p > 7*24*3600e9 {
		add("challenge.pass_duration", "must be between 1m and 168h")
	}
	if !cookieNameRE.MatchString(ch.CookieName) {
		add("challenge.cookie_name", "must be a valid cookie name")
	}
}

var cookieNameRE = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]{1,64}$`)

var (
	feedSourceNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	keyIDRE          = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

func validateFeeds(c *Config, add func(path, format string, args ...any)) {
	f := c.Feeds
	if p := f.PollInterval.D(); p < 60e9 || p > 7*24*3600e9 {
		add("feeds.poll_interval", "must be between 1m and 168h")
	}
	if f.Jitter < 0 || f.Jitter > 0.5 {
		add("feeds.jitter", "must be between 0 and 0.5")
	}
	if f.MaxBundleMB < 1 || f.MaxBundleMB > 1024 {
		add("feeds.max_bundle_mb", "must be between 1 and 1024")
	}
	if f.MaxEntries < 1 || f.MaxEntries > 10_000_000 {
		add("feeds.max_entries", "must be between 1 and 10000000")
	}
	switch f.Activation {
	case "staged", "immediate":
	default:
		add("feeds.activation", "must be staged or immediate (got %q)", f.Activation)
	}
	if f.StagingPeriod.D() < 0 {
		add("feeds.staging_period", "must not be negative")
	}
	switch f.AllowScenarioActionsAbove {
	case "", "log", "challenge", "tarpit", "block":
	default:
		add("feeds.allow_scenario_actions_above", "must be log, challenge, tarpit or block")
	}
	for k, v := range map[string]string{"feeds.indicator_action": f.IndicatorAction, "feeds.asn_action": f.ASNAction} {
		switch v {
		case "log", "challenge", "tarpit", "block":
		default:
			add(k, "must be log, challenge, tarpit or block")
		}
	}
	if f.JA4Weight < 0 || f.JA4Weight > 50 {
		add("feeds.ja4_weight", "must be between 0 and 50")
	}
	if f.ExpiredGrace.D() < 0 {
		add("feeds.expired_grace", "must not be negative")
	}
	for i, k := range f.RevokedKeys {
		if !keyIDRE.MatchString(k) {
			add(fmt.Sprintf("feeds.revoked_keys[%d]", i), "must be a 16 character key ID (as printed by bindii feeds verify), not a public key")
		}
	}
	seen := map[string]bool{}
	for i, s := range f.Sources {
		p := fmt.Sprintf("feeds.sources[%d]", i)
		if !feedSourceNameRE.MatchString(s.Name) {
			add(p+".name", "must be 1 to 64 lower-case letters, digits, '.', '_' or '-'")
		} else if seen[s.Name] {
			add(p+".name", "duplicate source %q", s.Name)
		} else if s.Name == "scenarios" || s.Name == "scenarios-staged" {
			add(p+".name", "%q is reserved: the scenarios of all feeds are kept under it", s.Name)
		}
		seen[s.Name] = true
		if (s.URL == "") == (s.Path == "") {
			add(p, "set exactly one of url and path")
		}
		// While feeds are off, a source may hold placeholders.
		if err := checkHTTPSURL(s.URL); s.URL != "" && err != nil && (f.Enabled || !strings.HasPrefix(s.URL, "https://")) {
			add(p+".url", "%v", err)
		}
		if len(s.TrustedKeys) == 0 {
			add(p+".trusted_keys", "at least one trusted key is required")
		}
		for j, k := range s.TrustedKeys {
			if err := checkPublicKey(k); err != nil && (f.Enabled || !strings.HasPrefix(k, "ed25519:")) {
				add(fmt.Sprintf("%s.trusted_keys[%d]", p, j), "%v", err)
			}
		}
		for j, sub := range s.Subscribe {
			switch sub {
			case "ipv4", "ipv6", "asns", "ja4", "correlation", "scenarios":
			default:
				add(fmt.Sprintf("%s.subscribe[%d]", p, j), "unknown content %q", sub)
			}
		}
	}
}

func validateCollab(c *Config, add func(path, format string, args ...any)) {
	k := c.Collab
	switch k.CommunityFeed.Action {
	case "log", "challenge", "tarpit", "block":
	default:
		add("collab.community_feed.action", "must be log, challenge, tarpit or block")
	}
	if k.MaxQueue < 1 || k.MaxQueue > 1_000_000 {
		add("collab.max_queue", "must be between 1 and 1000000")
	}
	if b := k.BatchInterval.D(); b < 60e9 || b > 24*3600e9 {
		add("collab.batch_interval", "must be between 1m and 24h")
	}
	if d := k.Privacy.MinReportDelay.D(); d < 0 || d > 24*3600e9 {
		add("collab.privacy.min_report_delay", "must be between 0 and 24h")
	}
	if !k.Privacy.DropQueryStrings || !k.Privacy.HashSessionKeys {
		add("collab.privacy", "query strings are never shared and session keys are always hashed; these settings cannot be turned off")
	}
	if k.MinScore < 0 || k.MinScore > 100 {
		add("collab.min_score", "must be between 0 and 100")
	}
	if !k.Enabled {
		return
	}
	if checkHTTPSURL(k.Endpoint) != nil {
		add("collab.endpoint", "must be an https:// URL when collaboration is enabled")
	}
	if k.ReceiveCommunityFeed {
		if checkHTTPSURL(k.CommunityFeed.URL) != nil {
			add("collab.community_feed.url", "must be an https:// index URL to receive the community feed")
		}
		if len(k.CommunityFeed.TrustedKeys) == 0 {
			add("collab.community_feed.trusted_keys", "at least one trusted key is required")
		}
		for i, key := range k.CommunityFeed.TrustedKeys {
			if err := checkPublicKey(key); err != nil {
				add(fmt.Sprintf("collab.community_feed.trusted_keys[%d]", i), "%v", err)
			}
		}
	}
	for _, s := range c.Feeds.Sources {
		if s.Name == CommunityFeedName {
			add("feeds.sources", "the source name %q is reserved for the community feed", CommunityFeedName)
		}
	}
}

// CommunityFeedName is the feed source name of the community feed.
const CommunityFeedName = "community"

func validateObservability(c *Config, add func(path, format string, args ...any)) {
	o := c.Observability
	if l := o.Metrics.Listen; l != "" {
		if err := checkHostPort(l); err != nil {
			add("observability.metrics.listen", "%v", err)
		} else if !IsLoopbackAddr(l) && o.Metrics.BearerTokenFile == "" {
			add("observability.metrics.bearer_token_file", "is required when observability.metrics.listen is not on loopback")
		}
	}
	t := o.Tracing
	switch t.Exporter {
	case "otlp", "otlphttp":
	default:
		add("observability.tracing.exporter", "must be otlp or otlphttp")
	}
	if t.SampleRatio < 0 || t.SampleRatio > 1 {
		add("observability.tracing.sample_ratio", "must be between 0 and 1")
	}
	if t.Enabled {
		if err := checkHostPort(t.Endpoint); err != nil {
			add("observability.tracing.endpoint", "%v", err)
		} else if t.Insecure && !IsLoopbackAddr(t.Endpoint) {
			add("observability.tracing.insecure", "plain-text export is only allowed to a loopback endpoint")
		}
	}
	d := o.DecisionsLog
	switch d.Format {
	case "json", "ecs", "cef":
	default:
		add("observability.decisions_log.format", "must be json, ecs or cef")
	}
	if d.Buffer < 1 || d.Buffer > 1_000_000 {
		add("observability.decisions_log.buffer", "must be between 1 and 1000000")
	}
	if d.Syslog.Enabled {
		switch d.Syslog.Network {
		case "tcp", "udp":
		default:
			add("observability.decisions_log.syslog.network", "must be tcp or udp")
		}
		if d.Syslog.TLS && d.Syslog.Network != "tcp" {
			add("observability.decisions_log.syslog.tls", "TLS requires network: tcp")
		}
		if err := checkHostPort(d.Syslog.Address); err != nil {
			add("observability.decisions_log.syslog.address", "%v", err)
		}
	}
	if c.Privacy.HashClientIP && c.Identity.Correlation.SecretFile == "" && c.State.DataDir == "" {
		add("privacy.hash_client_ip", "needs a deployment secret (identity.correlation.secret_file or state.data_dir)")
	}
	a := o.Alerts
	names := map[string]bool{}
	for i, w := range a.Webhooks {
		p := fmt.Sprintf("observability.alerts.webhooks[%d]", i)
		if w.Name == "" || names[w.Name] {
			add(p+".name", "must be set and unique")
		}
		names[w.Name] = true
		if (w.URL == "") == (w.URLFile == "") {
			add(p, "set exactly one of url and url_file")
		}
		if w.URL != "" {
			if err := WebhookAllowed(w.URL, a.AllowedHosts); err != nil {
				add(p+".url", "%v", err)
			}
		}
		switch w.Format {
		case "", "generic", "slack", "teams":
		default:
			add(p+".format", "must be generic, slack or teams")
		}
		switch w.MinSeverity {
		case "", "low", "medium", "high", "critical":
		default:
			add(p+".min_severity", "must be low, medium, high or critical")
		}
	}
	for _, h := range a.PrivateHosts {
		if h == "" || strings.ContainsAny(h, "/:") {
			add("observability.alerts.private_hosts", "must be host names (or *.suffix), got %q", h)
		}
	}
	if a.RepeatInterval.D() < 60e9 {
		add("observability.alerts.repeat_interval", "must be at least 1m")
	}
	cr := a.Rules.CampaignDetected
	if cr.Enabled && (cr.Window.D() < 60e9 || cr.MinDistinctClients < 1 || cr.MinDecisions < 1) {
		add("observability.alerts.rules.campaign_detected", "window must be at least 1m and the minimums at least 1")
	}
}

package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Validate checks semantic rules and returns every problem found.
func Validate(c *Config) Errors {
	var errs Errors
	add := func(path, format string, args ...any) {
		errs = append(errs, FieldError{Path: path, Msg: fmt.Sprintf(format, args...)})
	}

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
	if c.Upstream.Timeout.D() <= 0 {
		add("upstream.timeout", "must be greater than zero")
	}

	switch c.Mode {
	case ModeShadow, ModeEnforce:
	default:
		add("mode", "must be one of shadow, enforce (got %q)", c.Mode)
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

	validateProxy(c, add)
	validateTLS(c, add)
	validateIdentity(c, add)
	validateScoring(c, add)
	validateScenarios(c, add)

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
		key := strings.ToLower(r.Host) + " " + r.PathPrefix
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
	if name == "" || strings.ContainsAny(name, "*/: ") {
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
			if ov.Decision.Duration.D() < 0 {
				add(p+".decision.duration", "must not be negative")
			}
		}
	}
}

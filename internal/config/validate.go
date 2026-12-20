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

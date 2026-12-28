package config

import "fmt"

// warnings returns what is valid, and hardly ever meant: settings that switch
// protection off for everyone.
func warnings(c *Config) (out []string) {
	for _, p := range c.Server.TrustedProxies {
		if everyone(p) {
			out = append(out, fmt.Sprintf("server.trusted_proxies has %s: everyone can claim any address with X-Forwarded-For, and get round decisions or have them made about others. List the addresses of your proxies", p))
		}
	}
	for _, p := range c.Allowlist.CIDRs {
		if everyone(p) {
			out = append(out, fmt.Sprintf("allowlist.cidrs has %s: every client is allowlisted, and nothing is ever held up", p))
		}
	}
	for _, p := range c.Allowlist.Paths {
		if p == "/" {
			out = append(out, `allowlist.paths has "/": a path that ends in / covers everything below it, here the whole site, and nothing is ever held up`)
		}
	}
	if c.Mode == ModeCanary && c.Rollout.CanaryPercent == 0 {
		out = append(out, "rollout.canary_percent is 0: with mode canary nobody is held, as in shadow mode")
	}
	if !c.Scoring.Enabled && !c.Scenarios.Enabled && !c.Deception.Enabled {
		out = append(out, "scoring, scenarios and deception are all off: nothing looks for attackers, and only your own decisions and those of feeds hold anybody")
	}
	if c.Logging.MaxSizeMB > 0 && c.Logging.File == "" {
		out = append(out, "logging.max_size_mb does nothing without logging.file: whatever collects stderr has to limit it")
	}
	if d := c.Observability.DecisionsLog; d.Enabled && d.MaxSizeMB > 0 && (d.File == "" || d.File == "stderr") {
		out = append(out, "observability.decisions_log.max_size_mb does nothing without a file: whatever collects stderr has to limit it")
	}
	if m := c.Observability.Metrics; m.Enabled && m.BearerTokenFile == "" && !IsLoopbackAddr(c.Server.AdminListen) {
		out = append(out, "server.admin_listen is not loopback, and whoever can reach it can read /metrics, with the paths of the decoys, without a token: set observability.metrics.bearer_token_file")
	}
	return out
}

// everyone reports whether a network has all addresses of a family.
func everyone(s string) bool {
	p, err := ParsePrefixOrAddr(s)
	return err == nil && p.Bits() == 0
}

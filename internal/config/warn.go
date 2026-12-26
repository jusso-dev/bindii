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
	return out
}

// everyone reports whether a network has all addresses of a family.
func everyone(s string) bool {
	p, err := ParsePrefixOrAddr(s)
	return err == nil && p.Bits() == 0
}

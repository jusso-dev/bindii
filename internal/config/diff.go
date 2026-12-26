package config

import (
	"reflect"
	"sort"
)

// hotReloadable lists dotted keys whose changes take effect without a
// restart. Later features add to this list as they subscribe to reloads.
var hotReloadable = map[string]bool{
	"mode":                                         true,
	"logging.level":                                true,
	"upstream":                                     true,
	"server.trusted_proxies":                       true,
	"server.proxy_protocol":                        true,
	"proxy.routes":                                 true,
	"proxy.max_request_body_inspect":               true,
	"proxy.response_header_timeout":                true,
	"proxy.idle_conn_timeout":                      true,
	"inspection":                                   true,
	"tls.certificates":                             true,
	"tls.min_version":                              true,
	"identity.ja4_header":                          true,
	"identity.forwarded_headers":                   true,
	"identity.correlation.include_user_agent":      true,
	"identity.correlation.include_accept_language": true,
	"scoring.enabled":                              true,
	"scoring.keys":                                 true,
	"scoring.thresholds":                           true,
	"scoring.weights":                              true,
	"scoring.shared_ip":                            true,
	"scoring.session_cookie":                       true,
	"scenarios.dirs":                               true,
	"scenarios.feed_dirs":                          true,
	"scenarios.bundled":                            true,
	"scenarios.disabled":                           true,
	"scenarios.overrides":                          true,
	"scenarios.max_feed_action":                    true,
	"rollout":                                      true,
	"allowlist":                                    true,
	"rollback":                                     true,
	"challenge":                                    true,
	"deception.enabled":                            true,
	"deception.decoys":                             true,
	"deception.hit_action":                         true,
	"deception.hit_decision_duration":              true,
	"deception.shadow_serve_decoys":                true,
	"tarpit.enabled":                               true,
	"tarpit.llm_bait":                              true,
	"responses":                                    true,
	"feeds":                                        true,
	"collab.enabled":                               true, // off, and on again if it was on at the start
	"collab.share_signals":                         true, // likewise
	"collab.community_feed":                        true,
	"collab.receive_community_feed":                true,
	"collab.min_score":                             true,
	"observability.alerts":                         true,
	"observability.decisions_log.format":           true,
	"observability.tracing.sample_ratio":           true,
	"observability.tracing.propagate_upstream":     true,
	"privacy":                                      true,
}

// ChangedKeys returns the dotted paths of leaf values that differ between
// two configurations.
func ChangedKeys(a, b *Config) []string {
	var out []string
	diffValue(reflect.ValueOf(*a), reflect.ValueOf(*b), "", &out)
	sort.Strings(out)
	return out
}

// RestartRequired returns the changed keys that are not hot reloadable.
func RestartRequired(a, b *Config) []string {
	var out []string
	for _, k := range ChangedKeys(a, b) {
		if !isHot(k) {
			out = append(out, k)
		}
	}
	return out
}

func isHot(k string) bool {
	for p := k; p != ""; {
		if hotReloadable[p] {
			return true
		}
		i := lastDot(p)
		if i < 0 {
			break
		}
		p = p[:i]
	}
	return false
}

func lastDot(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '.' {
			return i
		}
	}
	return -1
}

func diffValue(a, b reflect.Value, path string, out *[]string) {
	if a.Kind() == reflect.Struct {
		t := a.Type()
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name := f.Tag.Get("yaml")
			for j := 0; j < len(name); j++ {
				if name[j] == ',' {
					name = name[:j]
					break
				}
			}
			if name == "" || name == "-" {
				continue
			}
			diffValue(a.Field(i), b.Field(i), joinPath(path, name), out)
		}
		return
	}
	if !reflect.DeepEqual(a.Interface(), b.Interface()) {
		*out = append(*out, path)
	}
}

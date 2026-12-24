package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"
)

// secretKey matches configuration keys whose values are secrets: a
// secret word as a whole underscore-separated part (so "token", "api_key"
// and "secret" match, but "cookie_name", "canary_key", "max_keys" and
// "hash_session_keys" do not).
var secretKey = regexp.MustCompile(`(?i)(^|_)(token|secret|password|passwd|credential|credentials|apikey|api_key|private_key|salt)($|_)`)

// urlUserinfo and urlQuery strip credentials carried in URLs.
var (
	urlUserinfo = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s]+@`)
	urlQuery    = regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://[^\s?#]*)\?[^\s#]*`)
)

// secretValue matches secret-looking strings anywhere in text: bearer
// tokens, Bindii keys and tokens, PEM blocks, long base64 or hex runs.
var secretValue = []*regexp.Regexp{
	regexp.MustCompile(`(?s)-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----`),
	regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`\b(bdk|bda|bdt)_[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`ed25519:[A-Za-z0-9+/=]{20,}`),
	regexp.MustCompile(`\b[A-Za-z0-9+/]{40,}={0,2}`),
	regexp.MustCompile(`\b[0-9a-fA-F]{40,}\b`),
}

// Redact removes secrets from text: URL credentials and query strings,
// then secret-looking values.
func Redact(s string) string {
	s = urlUserinfo.ReplaceAllString(s, "${1}[REDACTED]@")
	s = urlQuery.ReplaceAllString(s, "${1}?[REDACTED]")
	for _, re := range secretValue {
		s = re.ReplaceAllString(s, "[REDACTED]")
	}
	return s
}

// urlPath matches what follows the host in a URL.
var urlPath = regexp.MustCompile(`(?i)(\bhttps?://[^\s/"'<>\\]+)/[^\s"'<>\\]+`)

// redactURLs is Redact for text from the daemon, where a URL can turn up in
// any error message: only its scheme and host are kept, because the path of
// a feed or webhook can be its credential.
func redactURLs(s string) string {
	return Redact(urlPath.ReplaceAllString(s, "${1}/[REDACTED]"))
}

// redactYAML walks a YAML tree and replaces the value of every key that
// names a secret, keeping file paths (they help support) but not file
// contents, which the bundle never reads.
func redactYAML(n *yaml.Node) {
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			redactYAML(c)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if secretKey.MatchString(k.Value) && !strings.HasSuffix(k.Value, "_file") && !strings.HasSuffix(k.Value, "_files") &&
				!strings.HasSuffix(k.Value, "_rotation") && v.Kind == yaml.ScalarNode && v.Value != "" {
				v.Value, v.Tag, v.Style = "[REDACTED]", "!!str", 0
				continue
			}
			if k.Value == "trusted_keys" || k.Value == "revoked_keys" {
				continue // public keys and key ids: not secret, useful for support
			}
			if (k.Value == "webhooks" || k.Value == "sources") && v.Kind == yaml.SequenceNode {
				// The path of a webhook URL is its credential (Slack, Discord,
				// Teams), and a private feed's may be too.
				for _, item := range v.Content {
					redactURLPath(item)
				}
			}
			redactYAML(v)
		}
	case yaml.ScalarNode:
		n.Value = Redact(n.Value)
	}
}

// redactURLPath keeps only the scheme and host of an item's url.
func redactURLPath(item *yaml.Node) {
	for i := 0; i+1 < len(item.Content); i += 2 {
		if k, v := item.Content[i], item.Content[i+1]; k.Value == "url" && v.Value != "" {
			u, err := url.Parse(v.Value)
			if err != nil || u.Host == "" {
				v.Value = "[REDACTED]"
				continue
			}
			v.Value = u.Scheme + "://" + u.Host + "/[REDACTED]"
		}
	}
}

func newSupportCmd(g *globalOptions, info BuildInfo) *cobra.Command {
	cmd := &cobra.Command{Use: "support", Short: "Diagnostics for bug reports"}
	var out string
	bundle := &cobra.Command{
		Use:   "bundle",
		Short: "Collect redacted diagnostics into a .tar.gz",
		Long: `Collect version, platform, the effective configuration and, when the
daemon is reachable, its status, scenarios, feeds, rollout state and
decision counts into a .tar.gz for a bug report.

Tokens, keys, salts, passwords and secret-looking values are redacted.
Key and secret files are never read. Review the bundle before sharing it.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if out == "" {
				out = fmt.Sprintf("bindii-support-%s.tar.gz", time.Now().UTC().Format("20060102-150405"))
			}
			files := map[string][]byte{}
			files["version.txt"] = fmt.Appendf(nil, "bindii %s\ncommit %s\nbuilt %s\ngo %s\nplatform %s/%s\n",
				orUnknown(info.Version), orUnknown(info.Commit), orUnknown(info.Date), runtime.Version(), runtime.GOOS, runtime.GOARCH)
			var notes []string
			if cfg, err := loadConfigForCLI(g); err != nil {
				notes = append(notes, "configuration: "+Redact(err.Error()))
			} else {
				raw, err := yaml.Marshal(cfg)
				if err == nil {
					var doc yaml.Node
					if yaml.Unmarshal(raw, &doc) == nil {
						redactYAML(&doc)
						raw, _ = yaml.Marshal(&doc)
					}
					files["config.redacted.yaml"] = raw
				}
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Second)
			defer cancel()
			if c, err := g.adminClient(); err != nil {
				notes = append(notes, "daemon: "+redactURLs(err.Error()))
			} else {
				for name, path := range map[string]string{
					"status.json": "/admin/v1/status", "scenarios.json": "/admin/v1/scenarios", "feeds.json": "/admin/v1/feeds",
					"rollout.json": "/admin/v1/rollout", "decoys.json": "/admin/v1/decoys", "tarpit.json": "/admin/v1/tarpit",
					"allowlist.json": "/admin/v1/allowlist",
				} {
					var v any
					if err := c.do(ctx, http.MethodGet, path, nil, &v); err != nil {
						notes = append(notes, name+": "+redactURLs(err.Error()))
						continue
					}
					b, _ := json.MarshalIndent(v, "", "  ")
					files[name] = []byte(redactURLs(string(b)))
				}
			}
			if len(notes) > 0 {
				files["notes.txt"] = []byte(strings.Join(notes, "\n") + "\n")
			}
			f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator chosen output
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			if err := writeTarGz(f, files); err != nil {
				_ = f.Close()
				_ = os.Remove(out)
				return &ExitError{Code: ExitFailure, Err: err}
			}
			if err := f.Close(); err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			return g.emit(cmd, map[string]any{"bundle": out, "files": len(files), "notes": notes},
				"wrote %s (%d files); review it before sharing\n", out, len(files))
		},
	}
	bundle.Flags().StringVar(&out, "out", "", "output file (default bindii-support-<time>.tar.gz)")
	cmd.AddCommand(bundle)
	return cmd
}

func writeTarGz(w io.Writer, files map[string][]byte) error {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	now := time.Now()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		b := files[n]
		if err := tw.WriteHeader(&tar.Header{Name: "bindii-support/" + n, Mode: 0o600, Size: int64(len(b)), ModTime: now}); err != nil {
			return err
		}
		if _, err := tw.Write(b); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

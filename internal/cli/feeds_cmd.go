package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/jusso-dev/bindii/internal/admin"
	"github.com/jusso-dev/bindii/internal/bouncer"
	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/feeds"
	"github.com/jusso-dev/bindii/internal/proxy"
)

func newFeedsCmd(g *globalOptions, info BuildInfo) *cobra.Command {
	cmd := &cobra.Command{Use: "feeds", Short: "Publish, verify and manage signed threat intelligence feeds"}
	cmd.AddCommand(newFeedsKeygenCmd(g), newFeedsBuildCmd(g), newFeedsSignCmd(g), newFeedsVerifyCmd(g),
		newFeedsIndexCmd(g), newFeedsListCmd(g), newFeedsUpdateCmd(g, info), newFeedsRollbackCmd(g, info), newFeedsAllowDowngradeCmd(g, info))
	return cmd
}

func newFeedsKeygenCmd(g *globalOptions) *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate an Ed25519 publishing keypair",
		Long: `Generate an Ed25519 keypair for signing feeds. The private key is written to
--out with mode 0600 and never printed; keep it offline. The public key is
printed in the form subscribers put in feeds.sources[].trusted_keys.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if out == "" {
				return &ExitError{Code: ExitValidation, Err: errors.New("--out is required")}
			}
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator supplied path
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			_, werr := fmt.Fprintln(f, base64.StdEncoding.EncodeToString(priv.Seed()))
			if cerr := f.Close(); werr != nil || cerr != nil {
				_ = os.Remove(out)
				return &ExitError{Code: ExitFailure, Err: errors.Join(werr, cerr)}
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "private key written to %s (key id %s)\n", out, feeds.KeyID(pub))
			_ = g.emit(cmd, map[string]string{"public_key": feeds.FormatPublicKey(pub), "key_id": feeds.KeyID(pub), "private_key_file": out},
				"%s\n", feeds.FormatPublicKey(pub))
			return nil
		},
	}
	cmd.Flags().StringVar(&out, "out", "", "file for the private key (created, mode 0600)")
	return cmd
}

func readPrivateKey(path string) (ed25519.PrivateKey, error) {
	s, err := bouncer.ReadSecretFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid private key file")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// readTree reads bundle content from a directory laid out like a bundle.
// Files are opened through an os.Root, so a symlink swapped in during the
// walk cannot escape the directory.
func readTree(dir string) (map[string][]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	files := map[string][]byte{}
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", p)
		}
		rel := filepath.ToSlash(p)
		if rel == "manifest.json" || strings.HasPrefix(filepath.Base(rel), ".") {
			return nil
		}
		b, err := root.ReadFile(p)
		if err != nil {
			return err
		}
		files[rel] = b
		return nil
	})
	return files, err
}

func newFeedsBuildCmd(g *globalOptions) *cobra.Command {
	var feed, version, base, out, keyFile, minVersion, removedFile string
	var validity time.Duration
	cmd := &cobra.Command{
		Use:   "build <dir>",
		Short: "Build a feed bundle from a directory",
		Long: `Build a .bundle.tar.zst from a directory laid out like a bundle
(indicators/ipv4.txt, indicators/ipv6.txt, indicators/asns.txt,
indicators/ja4.txt, indicators/correlation.txt, scenarios/*.yaml,
decoys/*.tmpl, CHANGELOG.md). Indicator files and scenarios are validated
first. With --key the manifest is signed; without it, sign the bundle
later with "bindii feeds sign".

For a delta bundle, give --base and --removed (a JSON object of path to
removed entries, or to null for removed scenario files); the directory
holds the additions, and --full points at the complete target content so
the signed result can be listed.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			files, err := readTree(args[0])
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			m := &feeds.Manifest{Feed: feed, Version: version, CreatedAt: time.Now().UTC().Truncate(time.Second),
				MinBindiiVersion: minVersion, BaseVersion: base}
			m.ExpiresAt = m.CreatedAt.Add(validity)
			if base != "" {
				full, _ := cmd.Flags().GetString("full")
				if full == "" {
					return &ExitError{Code: ExitValidation, Err: errors.New("delta bundles need --full (the complete target content)")}
				}
				ft, err := readTree(full)
				if err != nil {
					return &ExitError{Code: ExitValidation, Err: err}
				}
				m.Result = feeds.Entries(ft)
				if removedFile != "" {
					b, err := os.ReadFile(removedFile) // #nosec G304 -- operator supplied path
					if err != nil {
						return &ExitError{Code: ExitValidation, Err: err}
					}
					if err := json.Unmarshal(b, &m.Removed); err != nil {
						return &ExitError{Code: ExitValidation, Err: fmt.Errorf("--removed: %w", err)}
					}
				}
				if err := feeds.ValidateFiles(ft); err != nil {
					return &ExitError{Code: ExitValidation, Err: err}
				}
				// The delta must reproduce --full exactly from the base, so
				// a publishing mistake never reaches subscribers.
				baseDir, _ := cmd.Flags().GetString("base-dir")
				if baseDir == "" {
					return &ExitError{Code: ExitValidation, Err: errors.New("delta bundles need --base-dir (the base version's content) to check the delta")}
				}
				bt, err := readTree(baseDir)
				if err != nil {
					return &ExitError{Code: ExitValidation, Err: err}
				}
				if err := feeds.CheckDelta(base, bt, m, files); err != nil {
					return &ExitError{Code: ExitValidation, Err: fmt.Errorf("delta does not reproduce --full: %w", err)}
				}
			} else if err := feeds.ValidateFiles(files); err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			var sign func(*feeds.Manifest) error
			if keyFile != "" {
				priv, err := readPrivateKey(keyFile)
				if err != nil {
					return &ExitError{Code: ExitValidation, Err: err}
				}
				sign = func(m *feeds.Manifest) error { return feeds.Sign(m, priv) }
			}
			raw, err := feeds.Build(m, files, sign)
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			if _, err := feeds.ParseManifest(raw); err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			if out == "" {
				out = fmt.Sprintf("%s-%s.bundle.tar.zst", feed, version)
			}
			var buf bytes.Buffer
			if err := feeds.Pack(&buf, raw, files); err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			if err := os.WriteFile(out, buf.Bytes(), 0o644); err != nil { // #nosec G306 -- bundles are public
				return &ExitError{Code: ExitFailure, Err: err}
			}
			sum := sha256.Sum256(buf.Bytes())
			_ = g.emit(cmd, map[string]any{"bundle": out, "bytes": buf.Len(), "sha256": hex.EncodeToString(sum[:]), "signed": sign != nil},
				"%s\t%d bytes\tsha256 %s\tsigned %v\n", out, buf.Len(), hex.EncodeToString(sum[:]), sign != nil)
			return nil
		},
	}
	cmd.Flags().StringVar(&feed, "feed", "", "feed name")
	cmd.Flags().StringVar(&version, "version", "", "bundle version, for example 2026.12.21.1")
	cmd.Flags().StringVar(&base, "base", "", "base version for a delta bundle")
	cmd.Flags().String("full", "", "directory with the complete target content (delta bundles)")
	cmd.Flags().String("base-dir", "", "directory with the base version's content (delta bundles)")
	cmd.Flags().StringVar(&removedFile, "removed", "", "JSON file of removed entries (delta bundles)")
	cmd.Flags().DurationVar(&validity, "validity", 31*24*time.Hour, "how long the bundle is valid")
	cmd.Flags().StringVar(&minVersion, "min-bindii-version", "", "minimum Bindii version")
	cmd.Flags().StringVar(&keyFile, "key", "", "private key file to sign with")
	cmd.Flags().StringVar(&out, "out", "", "output file (default <feed>-<version>.bundle.tar.zst)")
	_ = cmd.MarkFlagRequired("feed")
	_ = cmd.MarkFlagRequired("version")
	return cmd
}

func newFeedsSignCmd(g *globalOptions) *cobra.Command {
	var keyFile string
	cmd := &cobra.Command{
		Use:   "sign <bundle>",
		Short: "Sign (or re-sign) a bundle's manifest",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			priv, err := readPrivateKey(keyFile)
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			data, err := os.ReadFile(args[0]) // #nosec G304 -- operator supplied path
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			// Signing does not trust the existing signature, but the files
			// must still match the manifest.
			b, err := feeds.OpenUnsigned(bytes.NewReader(data), feeds.DefaultLimits())
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			if err := feeds.Sign(b.Manifest, priv); err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			raw, err := feeds.MarshalManifest(b.Manifest)
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			var buf bytes.Buffer
			if err := feeds.Pack(&buf, raw, b.Files); err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			if err := os.WriteFile(args[0], buf.Bytes(), 0o644); err != nil { // #nosec G306 -- bundles are public
				return &ExitError{Code: ExitFailure, Err: err}
			}
			_ = g.emit(cmd, map[string]string{"bundle": args[0], "key_id": b.Manifest.Signature.KeyID}, "signed %s with key %s\n", args[0], b.Manifest.Signature.KeyID)
			return nil
		},
	}
	cmd.Flags().StringVar(&keyFile, "key", "", "private key file")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}

func newFeedsVerifyCmd(g *globalOptions) *cobra.Command {
	var keys []string
	var allowBroad bool
	cmd := &cobra.Command{
		Use:   "verify <bundle>",
		Short: "Verify a bundle's signature, files and content",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var trusted []feeds.PublicKey
			for _, k := range keys {
				pk, err := feeds.ParsePublicKey(k)
				if err != nil {
					return &ExitError{Code: ExitValidation, Err: err}
				}
				trusted = append(trusted, pk)
			}
			if len(trusted) == 0 {
				return &ExitError{Code: ExitValidation, Err: errors.New("give at least one --key ed25519:BASE64")}
			}
			f, err := os.Open(args[0]) // #nosec G304 -- operator supplied path
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			defer func() { _ = f.Close() }()
			b, err := feeds.Open(f, feeds.VerifyOptions{Trusted: trusted, Limits: feeds.DefaultLimits()})
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			files := b.Files
			if !b.Manifest.IsDelta() {
				if err := feeds.ValidateFilesBroad(files, allowBroad); err != nil {
					return &ExitError{Code: ExitValidation, Err: err}
				}
			}
			m := b.Manifest
			state := "valid"
			if time.Now().After(m.ExpiresAt) {
				state = "EXPIRED"
			}
			if g.wantJSON(false) {
				_ = writeJSON(cmd.OutOrStdout(), map[string]any{"bundle": args[0], "feed": m.Feed, "version": m.Version, "files": len(m.Files),
					"key_id": m.Signature.KeyID, "expires_at": m.ExpiresAt, "state": state, "base_version": m.BaseVersion})
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: feed %s version %s, %d files, signed by %s, expires %s (%s)\n",
					safe(args[0]), safe(m.Feed), safe(m.Version), len(m.Files), safe(m.Signature.KeyID), m.ExpiresAt.Format(time.RFC3339), state)
				if m.IsDelta() {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "delta from %s\n", safe(m.BaseVersion))
				}
			}
			if state == "EXPIRED" {
				return &ExitError{Code: ExitValidation, Err: errors.New("bundle has expired")}
			}
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&keys, "key", nil, "trusted public key (repeatable)")
	cmd.Flags().BoolVar(&allowBroad, "allow-broad-cidrs", false, "accept CIDRs broader than the feed policy")
	return cmd
}

func newFeedsIndexCmd(g *globalOptions) *cobra.Command {
	var keyFile, feed, out string
	var deltas []string
	var validity time.Duration
	cmd := &cobra.Command{
		Use:   "index <full-bundle>",
		Short: "Write a signed index.json pointing at a full bundle and optional deltas",
		Long: `Write the signed index.json a source publishes next to its bundles. Bundle
URLs are written relative to the index (the bundle file names), so the
directory can be served from any HTTPS location. Deltas are given as
--delta <bundle> (their base version is read from the bundle).`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			priv, err := readPrivateKey(keyFile)
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			ref := func(path string) (feeds.Ref, *feeds.Manifest, error) {
				data, err := os.ReadFile(path) // #nosec G304 -- operator supplied path
				if err != nil {
					return feeds.Ref{}, nil, err
				}
				b, err := feeds.OpenUnsigned(bytes.NewReader(data), feeds.DefaultLimits())
				if err != nil {
					return feeds.Ref{}, nil, err
				}
				if b.Manifest.Signature == nil {
					return feeds.Ref{}, nil, fmt.Errorf("%s is not signed; Bindii would refuse it (bindii feeds sign)", path)
				}
				sum := sha256.Sum256(data)
				return feeds.Ref{URL: filepath.Base(path), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))}, b.Manifest, nil
			}
			full, m, err := ref(args[0])
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			if m.IsDelta() {
				return &ExitError{Code: ExitValidation, Err: fmt.Errorf("%s is a delta: the index needs a full bundle, and deltas go in --delta", args[0])}
			}
			if feed == "" {
				feed = m.Feed
			}
			now := time.Now().UTC().Truncate(time.Second)
			ix := &feeds.Index{Feed: feed, Latest: m.Version, Full: full, CreatedAt: now, ExpiresAt: now.Add(validity)}
			for _, d := range deltas {
				r, dm, err := ref(d)
				if err != nil {
					return &ExitError{Code: ExitValidation, Err: err}
				}
				if !dm.IsDelta() || dm.Version != m.Version {
					return &ExitError{Code: ExitValidation, Err: fmt.Errorf("%s is not a delta to %s", d, m.Version)}
				}
				ix.Deltas = append(ix.Deltas, feeds.Delta{Base: dm.BaseVersion, Ref: r})
			}
			if err := feeds.SignIndex(ix, func(c []byte) (*feeds.Signature, error) { return feeds.SignBytes(c, priv), nil }); err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			b, _ := json.MarshalIndent(ix, "", "  ")
			if out == "" {
				out = "index.json"
			}
			if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil { // #nosec G306 -- public index
				return &ExitError{Code: ExitFailure, Err: err}
			}
			_ = g.emit(cmd, map[string]any{"index": out, "feed": feed, "version": m.Version, "deltas": len(ix.Deltas)},
				"wrote %s: %s %s, %d deltas\n", out, feed, m.Version, len(ix.Deltas))
			return nil
		},
	}
	cmd.Flags().StringVar(&keyFile, "key", "", "private key file")
	cmd.Flags().StringVar(&feed, "feed", "", "feed name (default from the bundle)")
	cmd.Flags().StringArrayVar(&deltas, "delta", nil, "delta bundle (repeatable)")
	cmd.Flags().DurationVar(&validity, "validity", 7*24*time.Hour, "how long the index may be served before it must be re-signed")
	cmd.Flags().StringVar(&out, "out", "", "output file (default index.json)")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}

// feedService opens the daemon's feed state for a command that changes it.
func feedService(g *globalOptions, info BuildInfo) (*feeds.Updater, *config.Config, error) {
	cfg, err := loadConfigForCLI(g)
	if err != nil {
		return nil, nil, &ExitError{Code: ExitValidation, Err: err}
	}
	srcs, err := proxy.FeedSources(cfg)
	if err != nil {
		return nil, nil, &ExitError{Code: ExitValidation, Err: err}
	}
	if err := actAsOwner(g, cfg.State.DataDir); err != nil {
		return nil, nil, &ExitError{Code: ExitFailure, Err: err}
	}
	return proxy.CLIFeedUpdater(cfg, srcs, info.Version, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))), cfg, nil
}

func newFeedsListCmd(g *globalOptions) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List feed sources, versions and activation state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfigForCLI(g)
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			store := &feeds.Store{Root: proxy.FeedRoot(cfg)}
			type feedRow struct {
				Source string            `json:"source"`
				State  feeds.SourceState `json:"state"`
				Stored []string          `json:"stored_versions"`
			}
			var rows []feedRow
			for _, s := range cfg.Feeds.Sources {
				st, err := store.LoadState(s.Name)
				if err != nil {
					st.LastError = err.Error()
				}
				rows = append(rows, feedRow{s.Name, st, store.Versions(s.Name)})
			}
			if g.wantJSON(asJSON) {
				return writeJSON(cmd.OutOrStdout(), rows)
			}
			if len(rows) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "no feed sources; add them under feeds.sources in the configuration")
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "SOURCE\tVERSION\tPHASE\tEXPIRES\tPREVIOUS\tLAST CHECK\tLAST ERROR")
			for _, r := range rows {
				exp, check := "", "never"
				if !r.State.ExpiresAt.IsZero() {
					exp = r.State.ExpiresAt.Format(time.RFC3339)
				}
				if !r.State.LastCheck.IsZero() {
					check = r.State.LastCheck.Format(time.RFC3339)
				}
				row(tw, r.Source, orDash(r.State.Current), orDash(string(r.State.Phase)), orDash(exp),
					orDash(strings.Join(r.State.Previous, ",")), check, r.State.LastError)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func newFeedsUpdateCmd(g *globalOptions, info BuildInfo) *cobra.Command {
	var local bool
	cmd := &cobra.Command{
		Use:   "update [source]",
		Short: "Check feed sources now and install verified new versions",
		Long: `Check one source (or all) now, verify and stage any new version. When the
daemon is reachable the update runs in the daemon through the Admin API
(audited, applied at once). Otherwise, or with --local, it updates the
state directory: a running daemon picks the new version up within about
10 seconds, and a stopped one loads it at start-up.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !local {
				if c, err := g.adminClient(); !fallBackLocally(err) {
					if err != nil {
						return err
					}
					q := ""
					if len(args) == 1 {
						q = "?source=" + url.QueryEscape(args[0])
					}
					var res struct {
						Feeds []admin.FeedStatus `json:"feeds"`
					}
					err := c.do(cmd.Context(), http.MethodPost, "/admin/v1/feeds/update"+q, nil, &res)
					if err == nil || !errors.Is(err, errDaemonUnreachable) {
						if g.wantJSON(false) {
							if res.Feeds == nil {
								res.Feeds = []admin.FeedStatus{}
							}
							_ = writeJSON(cmd.OutOrStdout(), res)
							return err
						}
						for _, f := range res.Feeds {
							_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s (%s)\n", safe(f.Source), safe(orDash(f.Version)), safe(orDash(f.Phase)))
						}
						return err
					}
				}
			}
			u, cfg, err := feedService(g, info)
			if err != nil {
				return err
			}
			var names []string
			for _, s := range cfg.Feeds.Sources {
				if len(args) == 0 || args[0] == s.Name {
					names = append(names, s.Name)
				}
			}
			if len(names) == 0 {
				return &ExitError{Code: ExitValidation, Err: errors.New("no matching feed source")}
			}
			failed := 0
			type res struct {
				Source  string `json:"source"`
				Version string `json:"version,omitempty"`
				Phase   string `json:"phase,omitempty"`
				Error   string `json:"error,omitempty"`
			}
			var results []res
			for _, n := range names {
				if err := u.Update(context.Background(), n, true); err != nil {
					failed++
					results = append(results, res{Source: n, Error: err.Error()})
					if !g.wantJSON(false) {
						_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s: %s\n", safe(n), safe(err.Error()))
					}
					continue
				}
				st, _ := u.Store().LoadState(n)
				results = append(results, res{Source: n, Version: st.Current, Phase: string(st.Phase)})
				if !g.wantJSON(false) {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s (%s)\n", safe(n), safe(orDash(st.Current)), safe(orDash(string(st.Phase))))
				}
			}
			if g.wantJSON(false) {
				_ = writeJSON(cmd.OutOrStdout(), map[string]any{"feeds": results})
			}
			if failed > 0 {
				return &ExitError{Code: ExitFailure, Err: fmt.Errorf("%d source(s) failed", failed)}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&local, "local", false, "update the state directory directly instead of through the daemon")
	return cmd
}

func newFeedsRollbackCmd(g *globalOptions, info BuildInfo) *cobra.Command {
	var reason string
	cmd := &cobra.Command{
		Use:   "rollback <source>",
		Short: "Roll a feed back to its previous version",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if c, err := g.adminClient(); !fallBackLocally(err) {
				if err != nil {
					return err
				}
				var res struct {
					Version string `json:"version"`
				}
				q := url.Values{"source": {args[0]}, "reason": {reason}}.Encode()
				err := c.do(cmd.Context(), http.MethodPost, "/admin/v1/feeds/rollback?"+q, nil, &res)
				if err == nil {
					return rollbackResult(g, cmd, args[0], res.Version)
				}
				if !errors.Is(err, errDaemonUnreachable) {
					return err
				}
			}
			u, _, err := feedService(g, info)
			if err != nil {
				return err
			}
			prev, err := u.Rollback(args[0], reason)
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "a running daemon applies the change within about 10 seconds")
			return rollbackResult(g, cmd, args[0], prev)
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "operator rollback", "reason recorded with the rolled-back version")
	return cmd
}

func newFeedsAllowDowngradeCmd(g *globalOptions, info BuildInfo) *cobra.Command {
	return &cobra.Command{
		Use:   "allow-downgrade <source> <version>",
		Short: "Allow the next update to install an older version (down to <version>)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			u, _, err := feedService(g, info)
			if err != nil {
				return err
			}
			if err := u.AllowDowngrade(args[0], args[1]); err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			_ = g.emit(cmd, map[string]string{"source": args[0], "allow_downgrade_to": args[1]},
				"%s: the next update may install versions down to %s\n", args[0], args[1])
			return nil
		},
	}
}

func rollbackResult(g *globalOptions, cmd *cobra.Command, source, version string) error {
	if version == "" {
		return g.emit(cmd, map[string]any{"source": source, "version": nil, "deactivated": true},
			"%s: no previous version; the source is deactivated\n", safe(source))
	}
	return g.emit(cmd, map[string]any{"source": source, "version": version}, "%s: rolled back to %s\n", safe(source), safe(version))
}

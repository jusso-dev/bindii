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
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/jusso-dev/bindii/internal/bouncer"
	"github.com/jusso-dev/bindii/internal/feeds"
	"github.com/jusso-dev/bindii/internal/proxy"
)

func newFeedsCmd(g *globalOptions, info BuildInfo) *cobra.Command {
	cmd := &cobra.Command{Use: "feeds", Short: "Publish, verify and manage signed threat intelligence feeds"}
	cmd.AddCommand(newFeedsKeygenCmd(), newFeedsBuildCmd(), newFeedsSignCmd(), newFeedsVerifyCmd(),
		newFeedsIndexCmd(), newFeedsListCmd(g), newFeedsUpdateCmd(g, info), newFeedsRollbackCmd(g, info), newFeedsAllowDowngradeCmd(g, info))
	return cmd
}

func newFeedsKeygenCmd() *cobra.Command {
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
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), feeds.FormatPublicKey(pub))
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

func newFeedsBuildCmd() *cobra.Command {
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
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\t%d bytes\tsha256 %s\tsigned %v\n", out, buf.Len(), hex.EncodeToString(sum[:]), sign != nil)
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

func newFeedsSignCmd() *cobra.Command {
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
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "signed %s with key %s\n", args[0], b.Manifest.Signature.KeyID)
			return nil
		},
	}
	cmd.Flags().StringVar(&keyFile, "key", "", "private key file")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}

func newFeedsVerifyCmd() *cobra.Command {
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
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: feed %s version %s, %d files, signed by %s, expires %s (%s)\n",
				args[0], m.Feed, m.Version, len(m.Files), m.Signature.KeyID, m.ExpiresAt.Format(time.RFC3339), state)
			if m.IsDelta() {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "delta from %s\n", m.BaseVersion)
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

func newFeedsIndexCmd() *cobra.Command {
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
				sum := sha256.Sum256(data)
				return feeds.Ref{URL: filepath.Base(path), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))}, b.Manifest, nil
			}
			full, m, err := ref(args[0])
			if err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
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
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "wrote %s: %s %s, %d deltas\n", out, feed, m.Version, len(ix.Deltas))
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

func feedService(g *globalOptions, info BuildInfo) (*feeds.Updater, error) {
	cfg, err := loadConfigForCLI(g)
	if err != nil {
		return nil, &ExitError{Code: ExitValidation, Err: err}
	}
	srcs, err := proxy.FeedSources(cfg)
	if err != nil {
		return nil, &ExitError{Code: ExitValidation, Err: err}
	}
	return proxy.CLIFeedUpdater(cfg, srcs, info.Version, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))), nil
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
			type row struct {
				Source string            `json:"source"`
				State  feeds.SourceState `json:"state"`
				Stored []string          `json:"stored_versions"`
			}
			var rows []row
			for _, s := range cfg.Feeds.Sources {
				st, _ := store.LoadState(s.Name)
				rows = append(rows, row{s.Name, st, store.Versions(s.Name)})
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), rows)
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
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Source, orDash(r.State.Current), orDash(string(r.State.Phase)), orDash(exp),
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
	cmd := &cobra.Command{
		Use:   "update [source]",
		Short: "Check feed sources now and install verified new versions",
		Long: `Check one source (or all) now, verify and stage any new version. A
running daemon applies the new version within about 10 seconds; when no
daemon is running this prepares the state it will load at start-up.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			u, err := feedService(g, info)
			if err != nil {
				return err
			}
			cfg, _ := loadConfigForCLI(g)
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
			for _, n := range names {
				if err := u.Update(context.Background(), n, true); err != nil {
					failed++
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s: %v\n", n, err)
					continue
				}
				st, _ := u.Store().LoadState(n)
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s (%s)\n", n, orDash(st.Current), orDash(string(st.Phase)))
			}
			if failed > 0 {
				return &ExitError{Code: ExitFailure, Err: fmt.Errorf("%d source(s) failed", failed)}
			}
			return nil
		},
	}
	return cmd
}

func newFeedsRollbackCmd(g *globalOptions, info BuildInfo) *cobra.Command {
	var reason string
	cmd := &cobra.Command{
		Use:   "rollback <source>",
		Short: "Roll a feed back to its previous version",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			u, err := feedService(g, info)
			if err != nil {
				return err
			}
			prev, err := u.Rollback(args[0], reason)
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			if prev == "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: no previous version; the source is deactivated\n", args[0])
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: rolled back to %s\n", args[0], prev)
			}
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "a running daemon applies the change within about 10 seconds")
			return nil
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
			u, err := feedService(g, info)
			if err != nil {
				return err
			}
			if err := u.AllowDowngrade(args[0], args[1]); err != nil {
				return &ExitError{Code: ExitValidation, Err: err}
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: the next update may install versions down to %s\n", args[0], args[1])
			return nil
		},
	}
}

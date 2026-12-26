package feeds

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jusso-dev/bindii/internal/atomicfile"
)

// Layout under <data_dir>/feeds/<source>/:
//
//	versions/<version>/manifest.json, indicators/..., scenarios/..., decoys/...
//	current -> versions/<version>   (atomic symlink switch)
//	state.json                      (activation state)
//
// The active version's scenarios are also mirrored into
// <data_dir>/feeds/scenarios/<source>/ for the scenario loader.

// keepVersions is how many versions are retained (the active one plus
// two previous ones for rollback).
const keepVersions = 3

// Phase is the activation phase of a source's current version.
type Phase string

// Phases.
const (
	PhaseStaged  Phase = "staged"  // loaded in shadow; promoted after the staging period
	PhaseActive  Phase = "active"  // enforcing
	PhaseExpired Phase = "expired" // past its expiry grace: not enforced until a new version arrives
	// PhaseEvicted: the stored version no longer verifies (revoked key,
	// tampering). Not enforced; a fresh copy of any acceptable version
	// (even the same one, re-signed) is installed on the next poll.
	PhaseEvicted Phase = "evicted"
)

// SourceState is persisted per source.
type SourceState struct {
	Current  string   `json:"current,omitempty"`
	Previous []string `json:"previous,omitempty"` // most recent first
	// Live is the version that enforces while Current is staged; empty when
	// none did.
	Live string `json:"live"`
	// LiveExpiresAt is when Live expires; ExpiresAt is about Current.
	LiveExpiresAt time.Time `json:"live_expires_at,omitzero"`
	Phase         Phase     `json:"phase,omitempty"`
	StagedAt      time.Time `json:"staged_at,omitzero"`
	// TrialsSince is when the first of the versions was staged that have
	// replaced each other on trial, none of which has been judged.
	TrialsSince time.Time `json:"trials_since,omitzero"`
	ActivatedAt time.Time `json:"activated_at,omitzero"`
	// StagedWorst is the worst staged-content rate seen during the
	// current staging period (checked every tick), and StagedWhy explains
	// it; promotion is refused when it crossed the thresholds.
	StagedFailed string    `json:"staged_failed,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitzero"`
	// Highest is the highest version ever activated, for downgrade
	// protection (rollbacks do not lower it).
	Highest string `json:"highest,omitempty"`
	// Rejected maps versions to the reason they were rolled back or
	// rejected, so they are not activated again.
	Rejected map[string]string `json:"rejected,omitempty"`
	ETag     string            `json:"etag,omitempty"`
	LastMod  string            `json:"last_modified,omitempty"`
	// IndexExpires is the expiry of the index the validators are for.
	IndexExpires time.Time `json:"index_expires,omitzero"`
	LastCheck    time.Time `json:"last_check,omitzero"`
	LastError    string    `json:"last_error,omitempty"`
	// FailingSince is when updates started failing (zero once one
	// succeeds), for the feed_update_failed_for alert.
	FailingSince time.Time `json:"failing_since,omitzero"`
	AllowBelow   string    `json:"allow_downgrade_to,omitempty"`
}

// trialMustEnd reports whether a newer version has to wait until the one on
// trial has been judged. For one staging period newer ones may replace it: they
// may correct it. If they always could, a feed that publishes more often than
// that would never enforce anything. A trial that is over and has not led to a
// promotion does not keep anything waiting: something is wrong with it.
func (st *SourceState) trialMustEnd(period time.Duration, now time.Time) bool {
	return st.Phase == PhaseStaged && !st.TrialsSince.IsZero() && !now.Before(st.TrialsSince.Add(period)) && now.Before(st.StagedAt.Add(period))
}

// enforcing returns the version that should enforce, verified with trust, or
// nothing.
func (st *SourceState) enforcing(trust string) verified {
	v := ""
	switch st.Phase {
	case PhaseActive:
		v = st.Current
	case PhaseStaged:
		v = st.Live
	}
	if v == "" {
		return verified{}
	}
	return verified{v, trust}
}

// Store keeps verified versions on disk.
type Store struct {
	Root string // <data_dir>/feeds
}

func (s *Store) dir(source string) string { return filepath.Join(s.Root, source) }

// Lock takes the cross-process lock for a source's state (daemon and
// CLI). Hold it only around read-modify-write of state and versions,
// never across network I/O.
func (s *Store) Lock(source string) (func(), error) {
	if err := os.MkdirAll(s.dir(source), 0o700); err != nil {
		return nil, err
	}
	return lockFile(filepath.Join(s.dir(source), "state.lock"))
}

// LoadState reads a source's state.
func (s *Store) LoadState(source string) (SourceState, error) {
	var st SourceState
	b, err := os.ReadFile(filepath.Join(s.dir(source), "state.json")) // #nosec G304 -- data dir
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return SourceState{}, fmt.Errorf("state.json is damaged: %w", err)
	}
	// Before "live" was recorded, it was the last of the previous versions.
	var older struct {
		Live *string `json:"live"`
	}
	if _ = json.Unmarshal(b, &older); older.Live == nil && st.Phase == PhaseStaged && len(st.Previous) > 0 {
		st.Live = st.Previous[0]
	}
	return st, nil
}

// SaveState writes a source's state atomically.
func (s *Store) SaveState(source string, st SourceState) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(s.dir(source), "state.json"), b)
}

// Stage writes a verified bundle as versions/<version>. A bundle with the
// same version already staged is replaced.
func (s *Store) Stage(source string, b *Bundle) (string, error) {
	vdir := filepath.Join(s.dir(source), "versions", b.Manifest.Version)
	tmp := vdir + ".tmp"
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return "", err
	}
	write := func(name string, data []byte) error {
		p := filepath.Join(tmp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		return os.WriteFile(p, data, 0o600)
	}
	if err := write("manifest.json", b.Raw); err != nil {
		return "", err
	}
	for name, data := range b.Files {
		if err := write(name, data); err != nil {
			return "", err
		}
	}
	_ = os.RemoveAll(vdir)
	if err := atomicfile.Rename(tmp, vdir); err != nil {
		return "", err
	}
	return vdir, nil
}

// Switch points current at version atomically (a new symlink renamed over
// the old one). It is for people who look at the directory: the state says which
// version is current. Windows lets only some accounts make links, and some
// volumes have none; then there is no link, rather than one to another version.
func (s *Store) Switch(source, version string) {
	link := filepath.Join(s.dir(source), "current")
	tmp := link + ".tmp"
	_ = os.Remove(tmp)
	if err := os.Symlink(filepath.Join("versions", version), tmp); err == nil && os.Rename(tmp, link) == nil {
		return
	}
	// Windows does not replace a link to a directory either.
	if _ = os.Remove(link); os.Rename(tmp, link) != nil {
		_ = os.Remove(tmp)
	}
}

// Read loads a stored version's files (already verified when staged; the
// hashes are checked again so on-disk tampering is detected).
func (s *Store) Read(source, version string, o VerifyOptions) (*Bundle, error) {
	vdir := filepath.Join(s.dir(source), "versions", version)
	raw, err := os.ReadFile(filepath.Join(vdir, "manifest.json")) // #nosec G304 -- data dir
	if err != nil {
		return nil, err
	}
	m, err := ParseManifest(raw)
	if err != nil {
		return nil, err
	}
	if err := VerifySignature(m, o.Trusted, o.Revoked); err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	list := m.Files
	if m.IsDelta() {
		list = m.Result // a delta-built version stores the full result
	}
	for _, f := range list {
		b, err := os.ReadFile(filepath.Join(vdir, filepath.FromSlash(f.Path))) // #nosec G304 -- paths validated by ParseManifest
		if err != nil {
			return nil, err
		}
		if int64(len(b)) != f.Size || !hashMatches(b, f.SHA256) {
			return nil, fmt.Errorf("stored file %q of %s %s was modified", f.Path, source, version)
		}
		files[f.Path] = b
	}
	return &Bundle{Manifest: m, Files: files, Raw: raw}, nil
}

// Prune removes versions other than the ones kept.
func (s *Store) Prune(source string, keep []string) {
	k := map[string]bool{}
	for _, v := range keep {
		k[v] = true
	}
	entries, err := os.ReadDir(filepath.Join(s.dir(source), "versions"))
	if err != nil {
		return
	}
	for _, e := range entries {
		if !k[e.Name()] {
			_ = os.RemoveAll(filepath.Join(s.dir(source), "versions", e.Name()))
		}
	}
}

// MirrorScenarios copies a version's scenario files into the directory
// the scenario loader watches for this source (replacing its contents).
func (s *Store) MirrorScenarios(source string, b *Bundle) error {
	dir := filepath.Join(s.Root, "scenarios", source)
	tmp := dir + ".tmp"
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	for name, data := range b.Files {
		if !strings.HasPrefix(name, "scenarios/") {
			continue
		}
		if err := os.WriteFile(filepath.Join(tmp, filepath.Base(name)), data, 0o600); err != nil {
			return err
		}
	}
	old := dir + ".old"
	_ = os.RemoveAll(old)
	if _, err := os.Stat(dir); err == nil {
		if err := atomicfile.Rename(dir, old); err != nil {
			return err
		}
	}
	if err := atomicfile.Rename(tmp, dir); err != nil {
		return err
	}
	_ = os.RemoveAll(old)
	return nil
}

// ScenarioDir is the directory live feed scenarios are mirrored into.
func (s *Store) ScenarioDir() string { return filepath.Join(s.Root, "scenarios") }

// StagedScenarioDir holds staged versions' scenarios (loaded with
// StagedSuffix appended to their names).
func (s *Store) StagedScenarioDir() string { return filepath.Join(s.Root, "scenarios-staged") }

// StagedSuffix marks staged feed content: scenario names and the tag of
// staged indicator decisions.
const StagedSuffix = "@staged"

// Versions lists stored versions, newest first.
func (s *Store) Versions(source string) []string {
	entries, err := os.ReadDir(filepath.Join(s.dir(source), "versions"))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && versionRE.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Slice(out, func(i, j int) bool { return CompareVersions(out[i], out[j]) > 0 })
	return out
}

// ApplyDelta builds the full content of a delta's target version from
// the base version's files: indicator files get the delta's additions
// appended and its removed entries dropped; scenario and decoy files in
// the delta replace the base's, and ones listed in Removed with no entries
// are deleted. The result must match the delta manifest's signed Result
// list exactly (every file's size and hash, no extra files).
func ApplyDelta(base, delta *Bundle) (map[string][]byte, error) {
	out, err := applyWithoutResult(base, delta)
	if err != nil {
		return nil, err
	}
	return out, checkResult(out, delta.Manifest.Result)
}

func applyWithoutResult(base, delta *Bundle) (map[string][]byte, error) {
	if delta.Manifest.BaseVersion != base.Manifest.Version {
		return nil, fmt.Errorf("delta applies to %s, local version is %s", delta.Manifest.BaseVersion, base.Manifest.Version)
	}
	out := make(map[string][]byte, len(base.Files))
	for k, v := range base.Files {
		out[k] = v
	}
	for p, entries := range delta.Manifest.Removed {
		if _, isInd := indicatorFiles[p]; isInd {
			kind := indicatorFiles[p]
			canon := func(v string) string {
				if c, err := canonicalIndicator(kind, v, true); err == nil {
					return c
				}
				return v
			}
			drop := map[string]bool{}
			for _, e := range entries {
				drop[canon(strings.TrimSpace(e))] = true
			}
			var keep []string
			for _, line := range strings.Split(string(out[p]), "\n") {
				f := strings.Fields(stripComment(line))
				if len(f) > 0 && drop[canon(f[0])] {
					continue
				}
				if strings.TrimSpace(line) != "" {
					keep = append(keep, line)
				}
			}
			if len(keep) == 0 {
				delete(out, p)
			} else {
				out[p] = []byte(strings.Join(keep, "\n") + "\n")
			}
			continue
		}
		delete(out, p)
	}
	for p, b := range delta.Files {
		if _, isInd := indicatorFiles[p]; isInd {
			cur := strings.TrimRight(string(out[p]), "\n")
			if cur != "" {
				cur += "\n"
			}
			out[p] = []byte(cur + string(b))
			continue
		}
		out[p] = b
	}
	return out, nil
}

func checkResult(out map[string][]byte, result []FileEntry) error {
	want := map[string]FileEntry{}
	for _, f := range result {
		want[f.Path] = f
	}
	for p, b := range out {
		f, ok := want[p]
		if !ok {
			return fmt.Errorf("delta result has unexpected file %q", p)
		}
		if int64(len(b)) != f.Size || !hashMatches(b, f.SHA256) {
			return fmt.Errorf("delta result %q does not match the signed result", p)
		}
	}
	if len(out) != len(want) {
		return errors.New("delta result is missing files")
	}
	return nil
}

// MaterialiseDelta turns a verified delta into a full bundle for the
// target version: its manifest's signed Result becomes the file list.
// The manifest keeps the delta's signature, which covers Result.
func MaterialiseDelta(base, delta *Bundle) (*Bundle, error) {
	files, err := ApplyDelta(base, delta)
	if err != nil {
		return nil, err
	}
	return &Bundle{Manifest: delta.Manifest, Files: files, Raw: delta.Raw}, nil
}

// CheckDelta reports whether applying a delta (its manifest m and files)
// to the base content reproduces m.Result exactly. Publishing tools call
// it before signing.
func CheckDelta(baseVersion string, base map[string][]byte, m *Manifest, files map[string][]byte) error {
	tmp := *m
	_, err := ApplyDelta(&Bundle{Manifest: &Manifest{Version: baseVersion}, Files: base}, &Bundle{Manifest: &tmp, Files: files})
	return err
}

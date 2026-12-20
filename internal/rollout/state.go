package rollout

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// File names under state.data_dir.
const (
	StateFile  = "rollout.state.json"
	ResumeFile = "rollout.resume"
	ReportFile = "rollout.report.json"
)

// Persisted is the rollout state kept across restarts, so a tripped
// breaker is not silently cleared by a restart.
type Persisted struct {
	Mode    string `json:"mode"`
	Breaker State  `json:"breaker"`
	// ShadowSince and ShadowUntil bound the most recent shadow period, for
	// the min_shadow_period warning.
	ShadowSince time.Time `json:"shadow_since,omitzero"`
	ShadowUntil time.Time `json:"shadow_until,omitzero"`
	// Remembered holds addresses the gate allowlisted per request (ASN,
	// user agent from a network, verified crawler, Web Bot Auth) with
	// their expiry, so bouncer exemptions survive a restart.
	Remembered map[string]time.Time `json:"remembered,omitempty"`
	// RememberedFor fingerprints the rules Remembered was built under.
	RememberedFor string    `json:"remembered_for,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// LoadState reads the persisted state. A missing file is not an error.
func LoadState(dataDir string) (Persisted, error) {
	var p Persisted
	b, err := os.ReadFile(filepath.Join(dataDir, StateFile)) // #nosec G304 -- operator data dir
	if errors.Is(err, fs.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return Persisted{}, fmt.Errorf("%s: %w", StateFile, err)
	}
	return p, nil
}

// SaveState writes the state atomically with mode 0600.
func SaveState(dataDir string, p Persisted) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dataDir, StateFile), b)
}

func writeAtomic(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(append(b, '\n'))
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp)
		return errors.Join(werr, cerr)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// RequestResume asks the running daemon to clear forced shadow. The data
// directory's permissions are the access control: only users who can
// write the daemon's state can resume enforcement.
func RequestResume(dataDir string) error {
	b, _ := json.Marshal(map[string]any{"requested_at": time.Now().UTC()})
	return writeAtomic(filepath.Join(dataDir, ResumeFile), b)
}

// CancelResume withdraws an unconfirmed resume request, so a daemon that
// starts later does not act on it with no operator present.
func CancelResume(dataDir string) {
	_ = os.Remove(filepath.Join(dataDir, ResumeFile))
}

// TakeResume reports whether a resume was requested and consumes the
// request.
func TakeResume(dataDir string) bool {
	path := filepath.Join(dataDir, ResumeFile)
	if _, err := os.Stat(path); err != nil {
		return false
	}
	return os.Remove(path) == nil
}

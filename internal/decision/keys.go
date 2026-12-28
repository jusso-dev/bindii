package decision

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Permissions.
const (
	PermRead  = "read"  // bouncers: read decisions and the stream
	PermWrite = "write" // admin clients: also add and delete decisions
)

// KeyPrefix marks Bindii bouncer keys (helps secret scanners).
const KeyPrefix = "bdk_"

// Bouncer is a registered API key holder. The key itself is never stored,
// only its SHA-256 hash (keys are 256-bit random, so a fast hash is
// appropriate; slow password hashing protects low-entropy secrets).
type Bouncer struct {
	Name      string    `json:"name"`
	KeyPrefix string    `json:"key_prefix"` // first characters, for identification
	Perm      string    `json:"perm"`
	CreatedAt time.Time `json:"created_at"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
	LastIP    string    `json:"last_ip,omitempty"`
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Errors for key management.
var (
	ErrExists      = errors.New("a bouncer with that name already exists")
	ErrTooMany     = errors.New("maximum number of bouncers reached")
	ErrInvalidName = errors.New("bouncer names are 1 to 64 characters: letters, digits, '.', '_' and '-'")
)

// Keys manages bouncer API keys in the decision database.
type Keys struct {
	db  *sql.DB
	max int

	mu         sync.RWMutex
	cache      map[[32]byte]Bouncer // by key hash
	seen       map[string]time.Time // last-seen writes, throttled
	lastReload time.Time
}

// keyRefresh is how often the daemon re-reads keys in the background
// (last-seen bookkeeping); authentication re-reads at most once a second.
const keyRefresh = 5 * time.Second

// Run re-reads keys every few seconds until ctx ends.
func (k *Keys) Run(ctx context.Context) {
	t := time.NewTicker(keyRefresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = k.reload()
		}
	}
}

// NewKeys loads registered keys.
func NewKeys(db *sql.DB, maxBouncers int) (*Keys, error) {
	if maxBouncers <= 0 {
		maxBouncers = 100
	}
	k := &Keys{db: db, max: maxBouncers, seen: map[string]time.Time{}}
	return k, k.reload()
}

func (k *Keys) reload() error {
	rows, err := k.db.QueryContext(context.Background(), `SELECT name, key_hash, key_prefix, perm, created_at, last_seen, last_ip FROM bouncers`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	m := map[[32]byte]Bouncer{}
	for rows.Next() {
		var b Bouncer
		var h []byte
		var c, s int64
		if err := rows.Scan(&b.Name, &h, &b.KeyPrefix, &b.Perm, &c, &s, &b.LastIP); err != nil {
			return err
		}
		b.CreatedAt = time.Unix(0, c)
		if s > 0 {
			b.LastSeen = time.Unix(0, s)
		}
		var hk [32]byte
		copy(hk[:], h)
		m[hk] = b
	}
	if err := rows.Err(); err != nil {
		return err
	}
	k.mu.Lock()
	k.cache = m
	k.lastReload = time.Now()
	k.mu.Unlock()
	return nil
}

// Add registers a bouncer and returns its key, which is shown once.
func (k *Keys) Add(ctx context.Context, name, perm string) (string, error) {
	if !nameRE.MatchString(name) {
		return "", ErrInvalidName
	}
	if perm != PermRead && perm != PermWrite {
		return "", fmt.Errorf("permission must be %s or %s", PermRead, PermWrite)
	}
	var n int
	if err := k.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM bouncers`).Scan(&n); err != nil {
		return "", err
	}
	if n >= k.max {
		return "", ErrTooMany
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	key := KeyPrefix + base64.RawURLEncoding.EncodeToString(raw)
	h := sha256.Sum256([]byte(key))
	_, err := k.db.ExecContext(ctx, `INSERT INTO bouncers (name, key_hash, key_prefix, perm, created_at) VALUES (?, ?, ?, ?, ?)`,
		name, h[:], key[:len(KeyPrefix)+6], perm, time.Now().UnixNano())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return "", ErrExists
		}
		return "", err
	}
	k.mu.Lock()
	delete(k.seen, name) // that was another key
	k.mu.Unlock()
	return key, k.reload()
}

// Delete removes a bouncer.
func (k *Keys) Delete(ctx context.Context, name string) error {
	res, err := k.db.ExecContext(ctx, `DELETE FROM bouncers WHERE name = ?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return k.reload()
}

// List returns registered bouncers.
func (k *Keys) List(ctx context.Context) ([]Bouncer, error) {
	if err := k.reload(); err != nil {
		return nil, err
	}
	k.mu.RLock()
	out := make([]Bouncer, 0, len(k.cache))
	for _, b := range k.cache {
		// What could not be saved has happened all the same.
		if t := k.seen[b.Name]; t.After(b.LastSeen) && !t.Before(b.CreatedAt) {
			b.LastSeen = t
		}
		out = append(out, b)
	}
	k.mu.RUnlock()
	sortBouncers(out)
	_ = ctx
	return out, nil
}

func sortBouncers(b []Bouncer) {
	for i := 1; i < len(b); i++ {
		for j := i; j > 0 && b[j].Name < b[j-1].Name; j-- {
			b[j], b[j-1] = b[j-1], b[j]
		}
	}
}

// byName returns the bouncer registered under name, with its current
// permission (a revoked or downgraded key cannot keep using old tokens).
func (k *Keys) byName(name string) (Bouncer, bool) {
	k.mu.RLock()
	stale := time.Since(k.lastReload) > time.Second
	k.mu.RUnlock()
	if stale {
		_ = k.reload()
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	for _, b := range k.cache {
		if b.Name == name {
			return b, true
		}
	}
	return Bouncer{}, false
}

// Reload re-reads keys (after the CLI changed them).
func (k *Keys) Reload() error { return k.reload() }

// Authenticate returns the bouncer for key, in constant time with respect
// to the key's content.
func (k *Keys) Authenticate(key string) (Bouncer, bool) {
	if !strings.HasPrefix(key, KeyPrefix) || len(key) > 128 {
		return Bouncer{}, false
	}
	h := sha256.Sum256([]byte(key))
	// Keys the CLI added or revoked take effect within a second: the cache
	// is re-read, at most once a second, before it is trusted.
	k.mu.RLock()
	stale := time.Since(k.lastReload) > time.Second
	k.mu.RUnlock()
	if stale {
		_ = k.reload()
	}
	return k.find(h)
}

func (k *Keys) find(h [32]byte) (Bouncer, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	var found Bouncer
	ok := false
	for hk, b := range k.cache {
		if subtle.ConstantTimeCompare(hk[:], h[:]) == 1 {
			found, ok = b, true
		}
	}
	return found, ok
}

// SeenEvery is how old a bouncer's recorded last contact may be before a new
// one is recorded.
const SeenEvery = time.Minute

// Seen records a bouncer's last contact, at most once per SeenEvery and name.
func (k *Keys) Seen(name, ip string) {
	now := time.Now()
	k.mu.Lock()
	if t, ok := k.seen[name]; ok && now.Sub(t) < SeenEvery {
		k.mu.Unlock()
		return
	}
	k.seen[name] = now
	k.mu.Unlock()
	_, _ = k.db.ExecContext(context.Background(), `UPDATE bouncers SET last_seen = ?, last_ip = ? WHERE name = ?`, now.UnixNano(), ip, name)
}

// Audit records a mutation in the audit log.
func Audit(ctx context.Context, db *sql.DB, actor, op, detail string) error {
	if len(detail) > 2048 {
		detail = detail[:2048]
	}
	_, err := db.ExecContext(ctx, `INSERT INTO audit (at, actor, op, detail) VALUES (?, ?, ?, ?)`, time.Now().UnixNano(), actor, op, detail)
	return err
}

// AuditEntry is one audit log row.
type AuditEntry struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Op     string    `json:"op"`
	Detail string    `json:"detail"`
}

// AuditLog returns the most recent audit entries.
func AuditLog(ctx context.Context, db *sql.DB, limit int) ([]AuditEntry, error) {
	rows, err := db.QueryContext(ctx, `SELECT at, actor, op, detail FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at int64
		if err := rows.Scan(&at, &e.Actor, &e.Op, &e.Detail); err != nil {
			return nil, err
		}
		e.At = time.Unix(0, at)
		out = append(out, e)
	}
	return out, rows.Err()
}

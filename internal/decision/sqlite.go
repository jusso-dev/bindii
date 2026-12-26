package decision

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"modernc.org/sqlite" // pure Go SQLite driver
)

// DBFile is the decision database under state.data_dir.
const DBFile = "decisions.db"

const schema = `
CREATE TABLE IF NOT EXISTS decisions (
	id INTEGER PRIMARY KEY,
	scope TEXT NOT NULL,
	value TEXT NOT NULL,
	action TEXT NOT NULL,
	scenario TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	origin TEXT NOT NULL,
	shadow INTEGER NOT NULL DEFAULT 0,
	enforce_in_shadow INTEGER NOT NULL DEFAULT 0,
	exempt INTEGER NOT NULL DEFAULT 0,
	except_nets TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS decisions_expiry ON decisions(expires_at);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS bouncers (
	name TEXT PRIMARY KEY,
	key_hash BLOB NOT NULL UNIQUE,
	key_prefix TEXT NOT NULL,
	perm TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	last_seen INTEGER NOT NULL DEFAULT 0,
	last_ip TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	at INTEGER NOT NULL,
	actor TEXT NOT NULL,
	op TEXT NOT NULL,
	detail TEXT NOT NULL
);
`

// DB is the SQLite persistence layer. Decision changes are queued and
// written in batches by one goroutine, so the hot path never waits on disk.
type DB struct {
	db  *sql.DB
	log *slog.Logger

	mu      sync.Mutex
	pending map[int64]dbChange
	rows    map[int64]int64 // by ID, the rows of decisions that are not in the row of that number (see write)
	wake    chan struct{}
	done    chan struct{}
	stop    context.CancelFunc
	failed  atomic.Uint64
	failing atomic.Pointer[error] // of the last flush, until one succeeds
	last    error                 // of the final flush; read after done is closed
}

// dbChange is what a decision has become since the last flush.
type dbChange struct {
	d       Decision
	removed bool
}

// busyTimeout is how long a statement waits for another process's lock.
var busyTimeout = 5 * time.Second

// IsBusy reports whether err means that another process holds the database's
// lock, so trying again may help.
func IsBusy(err error) bool {
	var e *sqlite.Error
	return errors.As(err, &e) && e.Code()&0xff == 5 // SQLITE_BUSY and its extended codes
}

// OpenDB opens (creating if needed) the database in dataDir with mode 0600.
func OpenDB(dataDir string, log *slog.Logger) (*DB, error) {
	if log == nil {
		log = slog.Default()
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, DBFile)
	if st, err := os.Stat(path); err == nil && st.Size() == 0 {
		// SQLite takes an empty file for a new database.
		log.Warn("the decision database is an empty file: any decisions and bouncer keys it held are lost", "file", path)
	}
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600); err == nil { // #nosec G304 -- operator data dir
		_ = f.Close()
	} else {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	dsn := "file:" + path + "?_pragma=busy_timeout(" + strconv.FormatInt(busyTimeout.Milliseconds(), 10) + ")&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite serialises writers; one connection avoids lock churn
	if _, err := db.ExecContext(context.Background(), schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("decision database schema: %w", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Chmod(path+suffix, 0o600)
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &DB{db: db, log: log.With("component", "decision"), pending: map[int64]dbChange{}, rows: map[int64]int64{},
		wake: make(chan struct{}, 1), done: make(chan struct{}), stop: cancel}
	go d.writer(ctx)
	return d, nil
}

// SQL returns the underlying handle (bouncer keys and audit share it).
func (d *DB) SQL() *sql.DB { return d.db }

// cannotWrite reports whether err means that the database can be read all the
// same: the disk is full, or it may not or cannot be written to.
func cannotWrite(err error) bool {
	var e *sqlite.Error
	if !errors.As(err, &e) {
		return false
	}
	switch e.Code() & 0xff {
	case 8, 10, 13: // SQLITE_READONLY, SQLITE_IOERR, SQLITE_FULL
		return true
	}
	return false
}

// NextBoot increments and returns the boot counter. It is written
// synchronously, before any cursor of this boot is handed out. If it cannot be
// written, the decisions are worth more than the counter: the number is one at
// random then, beyond those that are counted, so that no bouncer goes on from it
// after the next start.
func (d *DB) NextBoot() (int64, error) {
	b, err := d.countBoot()
	if !cannotWrite(err) {
		return b, err
	}
	d.fails(err)
	return 1<<(maxBootBits-1) + mrand.Int64N(1<<(maxBootBits-1)), nil // #nosec G404 -- avoids collisions, not guessing
}

func (d *DB) countBoot() (int64, error) {
	ctx := context.Background()
	// The boot counter must survive power loss (a reused boot number
	// could let a stale cursor pass), so this one write is fully synced.
	if _, err := d.db.ExecContext(ctx, `PRAGMA synchronous = FULL`); err != nil {
		return 0, err
	}
	defer func() { _, _ = d.db.ExecContext(ctx, `PRAGMA synchronous = NORMAL`) }()
	// A new database starts at a random number. If it always started at 1,
	// a cursor from a lost database's first boot would look valid here.
	first := 1 + mrand.Int64N(1<<(maxBootBits-1)) // #nosec G404 -- avoids collisions, not guessing
	if _, err := d.db.ExecContext(ctx, `INSERT INTO meta (k, v) VALUES ('boot', ?) ON CONFLICT(k) DO UPDATE SET v = v + 1`, first); err != nil {
		return 0, err
	}
	var b int64
	err := d.db.QueryRowContext(ctx, `SELECT v FROM meta WHERE k = 'boot'`).Scan(&b)
	if b >= 1<<maxBootBits {
		return 0, errors.New("boot counter exhausted")
	}
	return b, err
}

// Load returns active decisions and the next decision ID, and deletes the
// rows of decisions that expired while nothing was running to sweep them.
func (d *DB) Load(now time.Time) (decs []Decision, nextID int64, err error) {
	rows, err := d.db.QueryContext(context.Background(), `SELECT id, scope, value, action, scenario, reason, origin, shadow, enforce_in_shadow, exempt, except_nets, created_at, expires_at
		FROM decisions WHERE expires_at > ? ORDER BY id`, now.UnixNano())
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var x Decision
		var scope string
		var shadow, eis, ex int
		var c, e int64
		var except string
		if err := rows.Scan(&x.ID, &scope, &x.Value, &x.Action, &x.Scenario, &x.Reason, &x.Origin, &shadow, &eis, &ex, &except, &c, &e); err != nil {
			return nil, 0, err
		}
		x.Scope = Scope(scope)
		x.Shadow, x.EnforceInShadow, x.Exempt = shadow != 0, eis != 0, ex != 0
		if except != "" {
			x.Except = strings.Split(except, ",")
		}
		x.CreatedAt, x.ExpiresAt = time.Unix(0, c), time.Unix(0, e)
		exp := x.ExpiresAt
		if Normalise(&x) != nil {
			continue
		}
		// Normalise limits the lifetime from creation, but renewing a
		// decision keeps its creation time.
		x.ExpiresAt = exp
		decs = append(decs, x)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	_ = d.db.QueryRowContext(context.Background(), `SELECT COALESCE(MAX(id), 0) + 1 FROM decisions`).Scan(&nextID)
	var storedNext int64
	if d.db.QueryRowContext(context.Background(), `SELECT v FROM meta WHERE k = 'next_id'`).Scan(&storedNext) == nil && storedNext > nextID {
		nextID = storedNext
	}
	nextID = max(nextID, 1)
	for i := range decs {
		if row := decs[i].ID; row <= 0 {
			decs[i].ID = nextID
			d.rows[nextID] = row
			nextID++
		}
	}
	_ = rows.Close() // the only connection
	if _, err := d.db.ExecContext(context.Background(), `DELETE FROM decisions WHERE expires_at <= ?`, now.UnixNano()); err != nil {
		d.log.Warn("could not delete expired decisions", "error", err.Error())
	}
	return decs, nextID, nil
}

// Upsert implements Persister.
func (d *DB) Upsert(x Decision) {
	d.mu.Lock()
	d.pending[x.ID] = dbChange{d: x}
	d.mu.Unlock()
	d.kick()
}

// Remove implements Persister.
func (d *DB) Remove(x Decision) {
	d.mu.Lock()
	d.pending[x.ID] = dbChange{d: x, removed: true}
	d.mu.Unlock()
	d.kick()
}

func (d *DB) kick() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// writer flushes pending changes at most every 200 ms.
func (d *DB) writer(ctx context.Context) {
	defer close(d.done)
	for {
		select {
		case <-ctx.Done():
			d.last = d.flush()
			return
		case <-d.wake:
		}
		_ = d.flush() // logged, and retried
		select {
		case <-ctx.Done():
			d.last = d.flush()
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Failed returns the number of failed flushes.
func (d *DB) Failed() uint64 { return d.failed.Load() }

// Failing returns why the last flush failed, or nil if it did not.
func (d *DB) Failing() error {
	if err := d.failing.Load(); err != nil {
		return *err
	}
	return nil
}

// fails notes that something could not be written, and sees to another try after a
// pause, even if nothing else changes.
func (d *DB) fails(err error) {
	d.failed.Add(1)
	d.failing.Store(&err)
	d.log.Error("persisting decisions failed; changes are kept in memory and retried", "error", err.Error())
	time.AfterFunc(retryAfter, d.kick)
}

// retryAfter is how long to wait after a failed write.
const retryAfter = 5 * time.Second

func (d *DB) flush() error {
	d.mu.Lock()
	if len(d.pending) == 0 {
		d.mu.Unlock()
		if d.Failing() == nil {
			return nil
		}
		// See whether it can be written to again.
		if _, err := d.db.ExecContext(context.Background(), `INSERT INTO meta (k, v) VALUES ('written', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, time.Now().Unix()); err != nil {
			d.fails(err)
			return nil // nothing is lost
		}
		d.failing.Store(nil)
		return nil
	}
	batch := d.pending
	d.pending = map[int64]dbChange{}
	d.mu.Unlock()
	err := d.write(batch)
	if err != nil {
		d.fails(err)
		// Requeue what has not been superseded since.
		d.mu.Lock()
		for id, x := range batch {
			if _, newer := d.pending[id]; !newer {
				d.pending[id] = x
			}
		}
		d.mu.Unlock()
		return err
	}
	d.failing.Store(nil)
	return nil
}

// write saves a batch. Another process may use the same database: a replica
// that shares the volume, or the pod that this one replaces in an upgrade.
// Both number their decisions alike, so a row is only this one's if it was
// created at the same time as the decision. Otherwise the number is taken, and
// the decision goes into a row with a negative one, which is nobody's ID.
func (d *DB) write(batch map[int64]dbChange) error {
	ctx := context.Background()
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var maxID int64
	for id, c := range batch {
		maxID = max(maxID, id)
		row, moved := d.rows[id]
		if !moved {
			row = id
		}
		if c.removed {
			if _, err := tx.ExecContext(ctx, `DELETE FROM decisions WHERE id = ? AND created_at = ?`, row, c.d.CreatedAt.UnixNano()); err != nil {
				return err
			}
			continue
		}
		ours, err := upsert(ctx, tx, row, c.d)
		if err == nil && !ours {
			if err = tx.QueryRowContext(ctx, `SELECT MIN(MIN(id), 0) - 1 FROM decisions`).Scan(&row); err == nil {
				d.rows[id] = row
				_, err = upsert(ctx, tx, row, c.d)
			}
		}
		if err != nil {
			return err
		}
	}
	if maxID > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO meta (k, v) VALUES ('next_id', ?) ON CONFLICT(k) DO UPDATE SET v = MAX(v, excluded.v)`, maxID+1); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for id, c := range batch {
		if c.removed {
			delete(d.rows, id)
		}
	}
	return nil
}

// upsert writes x to a row, unless the row holds another decision.
func upsert(ctx context.Context, tx *sql.Tx, row int64, x Decision) (ours bool, err error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO decisions (id, scope, value, action, scenario, reason, origin, shadow, enforce_in_shadow, exempt, except_nets, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET action=excluded.action, scenario=excluded.scenario, reason=excluded.reason, origin=excluded.origin,
		shadow=excluded.shadow, enforce_in_shadow=excluded.enforce_in_shadow, exempt=excluded.exempt, except_nets=excluded.except_nets, expires_at=excluded.expires_at
		WHERE created_at = excluded.created_at`,
		row, string(x.Scope), x.Value, x.Action, x.Scenario, x.Reason, x.Origin, b2i(x.Shadow), b2i(x.EnforceInShadow), b2i(x.Exempt), strings.Join(x.Except, ","),
		x.CreatedAt.UnixNano(), x.ExpiresAt.UnixNano())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Close flushes pending writes and closes the database. It returns an
// error if some could not be written.
func (d *DB) Close(ctx context.Context) error {
	d.stop()
	select {
	case <-d.done:
	case <-ctx.Done():
		return errors.Join(ctx.Err(), d.db.Close())
	}
	if d.last != nil {
		d.last = fmt.Errorf("decision changes were not saved: %w", d.last)
	}
	return errors.Join(d.last, d.db.Close())
}

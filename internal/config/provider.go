package config

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/jusso-dev/bindii/internal/logging"
)

// Provider exposes the current configuration snapshot and change
// notifications.
type Provider interface {
	Current() *Snapshot
	Subscribe() (<-chan *Snapshot, func())
}

// Static is a Provider that never changes. It is useful for tests and for
// the embedded middleware when a config struct is passed directly.
type Static struct{ snap *Snapshot }

// NewStatic wraps a snapshot.
func NewStatic(s *Snapshot) *Static { return &Static{snap: s} }

// Current implements Provider.
func (s *Static) Current() *Snapshot { return s.snap }

// Subscribe implements Provider. The channel never receives.
func (s *Static) Subscribe() (<-chan *Snapshot, func()) {
	return make(chan *Snapshot), func() {}
}

// FromConfig validates c and wraps it in a snapshot.
func FromConfig(c Config) (*Snapshot, error) {
	if errs := Validate(&c); len(errs) > 0 {
		return nil, errs
	}
	return &Snapshot{cfg: c, LoadedAt: time.Now(), Warnings: warnings(&c)}, nil
}

// Reloadable is a Provider backed by a file that can be reloaded. A reload
// only replaces the snapshot when the new configuration is valid.
type Reloadable struct {
	path  string
	env   []string
	flags map[string]string
	log   atomic.Pointer[slog.Logger]

	cur atomic.Pointer[Snapshot]

	mu   sync.Mutex
	subs map[int]chan *Snapshot
	next int

	limiter *logging.ErrorLimiter
	// reloadMu serialises reloads so concurrent triggers apply in order.
	reloadMu sync.Mutex
}

// NewReloadable loads the configuration and returns a provider for it.
func NewReloadable(path string, env []string, flags map[string]string, log *slog.Logger) (*Reloadable, error) {
	if log == nil {
		log = slog.Default()
	}
	snap, err := Load(path, env, flags)
	if err != nil {
		return nil, err
	}
	r := &Reloadable{
		path:    path,
		env:     append([]string(nil), env...),
		flags:   copyFlags(flags),
		subs:    map[int]chan *Snapshot{},
		limiter: logging.NewErrorLimiter(time.Minute),
	}
	r.log.Store(log.With("component", "config"))
	r.cur.Store(snap)
	for _, w := range snap.Warnings {
		r.logger().Warn("configuration warning", "warning", w)
	}
	return r, nil
}

func copyFlags(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// SetLogger replaces the logger used for reload messages.
func (r *Reloadable) SetLogger(l *slog.Logger) {
	if l == nil {
		return
	}
	r.log.Store(l.With("component", "config"))
}

func (r *Reloadable) logger() *slog.Logger { return r.log.Load() }

// Current implements Provider.
func (r *Reloadable) Current() *Snapshot { return r.cur.Load() }

// Subscribe implements Provider. Each subscriber gets a buffered channel of
// size one that always holds the most recent snapshot; slow subscribers
// skip intermediate versions rather than blocking reloads.
func (r *Reloadable) Subscribe() (<-chan *Snapshot, func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.next
	r.next++
	ch := make(chan *Snapshot, 1)
	r.subs[id] = ch
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			r.mu.Lock()
			delete(r.subs, id)
			r.mu.Unlock()
		})
	}
}

// Reload re-reads the file. On failure the previous snapshot stays active
// and the error is returned (and logged at a limited rate).
func (r *Reloadable) Reload() error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	snap, err := Load(r.path, r.env, r.flags)
	if err == nil && snap.empty && !r.Current().empty {
		// Most likely a save that has not finished, or failed half way (a
		// full disk). The defaults would switch enforcement off.
		err = fmt.Errorf("%s is empty", r.path)
	}
	if err != nil {
		if r.limiter.Allow("reload") {
			r.logger().Error("configuration reload failed, keeping last good configuration", "error", err.Error())
		}
		return err
	}
	for _, w := range snap.Warnings {
		r.logger().Warn("configuration warning", "warning", w)
	}
	r.cur.Store(snap)
	r.logger().Info("configuration reloaded", "source", r.path)
	r.publish(snap)
	return nil
}

// differs reports whether the file holds other settings than the current ones,
// or can no longer be loaded.
func (r *Reloadable) differs() bool {
	snap, err := Load(r.path, r.env, r.flags)
	return err != nil || len(ChangedKeys(r.Current().Config(), snap.Config())) > 0
}

func (r *Reloadable) publish(s *Snapshot) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ch := range r.subs {
		select {
		case <-ch:
		default:
		}
		ch <- s
	}
}

// DebounceInterval is how long Watch waits for file events to settle.
var DebounceInterval = 500 * time.Millisecond

// RecheckInterval is how often Watch looks into the file itself.
var RecheckInterval = 10 * time.Second

// Watch watches the configuration file and reloads after changes settle.
// It watches the parent directory so atomic renames (editors, Kubernetes
// ConfigMaps) are seen. Some changes come without an event: on a network file
// system, or in a file that is mounted into a container by itself. So it also
// looks into the file now and then. It returns when ctx is cancelled.
func Watch(ctx context.Context, r *Reloadable) error {
	if r.path == "" {
		<-ctx.Done()
		return nil
	}
	abs, err := filepath.Abs(r.path)
	if err != nil {
		return err
	}
	target := filepath.Base(abs)
	var events chan fsnotify.Event // nil, which never delivers, without a watcher
	var failures chan error
	if w, err := watchDir(filepath.Dir(abs)); err != nil {
		// A host may have no inotify instances left, for example.
		r.logger().Warn("no file events for the configuration; looking for changes now and then instead", "every", RecheckInterval.String(), "error", err.Error())
	} else {
		defer func() { _ = w.Close() }()
		events, failures = w.Events, w.Errors
	}
	seen := contentHash(abs)
	recheck := time.NewTicker(RecheckInterval)
	defer recheck.Stop()

	var timer *time.Timer
	var fire <-chan time.Time
	settle := func() {
		if timer == nil {
			timer = time.NewTimer(DebounceInterval)
		} else {
			timer.Reset(DebounceInterval)
		}
		fire = timer.C
	}
	// The file may have changed since it was loaded, which can be long ago:
	// the daemon opens its database first.
	if r.differs() {
		settle()
	}
	for {
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return nil
		case ev, ok := <-events:
			if !ok {
				return errors.New("watcher closed")
			}
			// Kubernetes swaps a ..data symlink, so any event in the
			// directory that touches the file or the data link counts.
			name := filepath.Base(ev.Name)
			if name != target && name != "..data" {
				continue
			}
			settle()
		case err, ok := <-failures:
			if !ok {
				return errors.New("watcher closed")
			}
			if r.limiter.Allow("watch") {
				r.logger().Error("configuration watcher error", "error", err.Error())
			}
			if errors.Is(err, fsnotify.ErrEventOverflow) && r.differs() {
				settle() // the change of this file may be among the lost events
			}
		case <-recheck.C:
			// Compared with what was last loaded, or refused: an invalid file
			// is reported once.
			if now := contentHash(abs); now != "" && now != seen && fire == nil {
				settle()
			}
		case <-fire:
			fire = nil
			seen = contentHash(abs)
			_ = r.Reload()
		}
	}
}

var watchDir = func(dir string) (*fsnotify.Watcher, error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("create watcher: %w", err)
	}
	if err := w.Add(dir); err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("watch %s: %w", dir, err)
	}
	return w, nil
}

// contentHash returns a hash of a file, or "" if it cannot be read.
func contentHash(path string) string {
	b, _, err := readConfigFile(path)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return string(h[:])
}

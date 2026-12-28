package feeds

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Source configures one feed.
type Source struct {
	Name      string
	URL       string // https index URL (remote sources)
	Path      string // incoming directory (offline sources)
	Trusted   []PublicKey
	Subscribe map[IndicatorKind]bool
	// Scenarios includes feed scenarios.
	Scenarios bool
	// AllowBroad permits CIDRs broader than the feed policy.
	AllowBroad bool
}

// Settings configure the updater.
type Settings struct {
	PollInterval  time.Duration
	Jitter        float64
	Limits        Limits
	Staged        bool
	StagingPeriod time.Duration
	// ExpiredGrace is how long an expired feed keeps enforcing before its
	// decisions stop (zero keeps enforcing, with warnings).
	ExpiredGrace  time.Duration
	BindiiVersion string
	Revoked       map[string]bool
}

// Activation is what the updater hands the rest of Bindii for a source.
type Activation struct {
	Source     string
	Version    string
	Shadow     bool // staged: record matches, do not enforce
	ExpiresAt  time.Time
	Indicators []Indicator
	Scenarios  map[string][]byte // file name -> YAML
	// Reset asks the sink to drop every decision the replaced version
	// made (indicators and scenario matches) before activating: a
	// rollback must not leave a poisoned version's decisions in force.
	Reset bool
}

// Sink applies activations (implemented by the proxy).
type Sink interface {
	// Activate replaces the source's indicators and scenarios.
	Activate(a Activation) error
	// Deactivate removes everything the source contributed.
	Deactivate(source string)
}

// Updater fetches, verifies and activates feeds.
type Updater struct {
	store    *Store
	sink     Sink
	log      *slog.Logger
	client   *http.Client
	now      func() time.Time
	mu       sync.Mutex
	settings Settings
	sources  map[string]Source
	// srcMu serialises every state change of one source (poll, promote,
	// rollback), so a slow poll cannot overwrite a rollback.
	srcMu sync.Map // name -> *sync.Mutex
	// live is the version each source last activated in this process,
	// so state changed on disk by the CLI is picked up.
	liveMu sync.Mutex
	live   map[string]liveState
	// unreadable holds since when a source's state could not be read.
	unreadable map[string]time.Time
	// expired holds when a source was last reported as expired.
	expired map[string]time.Time
	// stage reports whether a staged version's shadow period was clean
	// (no rollback trigger); promotion waits for it.
	stageOK func(source string, since time.Time) string
	// updated is called with the scenario names a version added or
	// changed (the rollback breaker watches spikes after updates).
	onUpdate func(source string, names []string, changed bool)
	onResult func(source, result string)
}

// NewUpdater returns an updater storing versions under root.
func NewUpdater(root string, s Settings, sources []Source, sink Sink, log *slog.Logger) *Updater {
	if log == nil {
		log = slog.Default()
	}
	u := &Updater{store: &Store{Root: root}, sink: sink, log: log.With("component", "feeds"), now: time.Now,
		client: &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if r.URL.Scheme != "https" {
				return errors.New("redirect to a non-https URL refused")
			}
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			r.Header.Del("Referer") // the address may be private
			return nil
		}}}
	u.Apply(s, sources)
	return u
}

// Apply updates settings and sources.
func (u *Updater) Apply(s Settings, sources []Source) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.settings = s
	u.sources = map[string]Source{}
	for _, src := range sources {
		u.sources[src.Name] = src
	}
}

// Remove stops a source: under its lock (so no in-flight poll or
// maintenance pass can re-activate it afterwards) it is dropped from the
// configuration and its content deactivated.
func (u *Updater) Remove(name string) {
	defer u.lock(name)()
	u.mu.Lock()
	delete(u.sources, name)
	u.mu.Unlock()
	u.sink.Deactivate(name)
	u.clearLive(name)
}

// Sources returns the configured source names.
func (u *Updater) Sources() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]string, 0, len(u.sources))
	for n := range u.sources {
		out = append(out, n)
	}
	return out
}

// configured reports whether name is still a configured source.
func (u *Updater) configured(name string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	_, ok := u.sources[name]
	return ok
}

type liveState struct {
	verified
	phase Phase
	// enforcing is what enforces: this version, or while it is staged
	// perhaps another. Its trust may be older.
	enforcing verified
}

// verified is an activated version, and trustOf the source and settings it
// was verified with.
type verified struct {
	version, trust string
}

// current returns a source and the settings that go with it, as one.
func (u *Updater) current(name string) (Source, Settings, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	src, ok := u.sources[name]
	return src, u.settings, ok
}

// trustOf identifies the keys and permissions content is verified against.
// It is recorded with the live version, and maintain verifies that version
// again when the current ones differ. What is recorded must be what was used,
// not what is current by then, or a key revoked during a verification would
// go unnoticed.
func trustOf(src Source, s Settings) string {
	revoked := s.Revoked
	ids := make([]string, 0, len(src.Trusted)+len(revoked)+len(src.Subscribe)+2)
	for _, k := range src.Trusted {
		ids = append(ids, "+"+k.ID)
	}
	for k := range revoked {
		ids = append(ids, "-"+k)
	}
	// What the source is allowed to enforce: a change re-applies the
	// live version under the new policy.
	for k, on := range src.Subscribe {
		if on {
			ids = append(ids, "s:"+string(k))
		}
	}
	ids = append(ids, fmt.Sprintf("sc:%v", src.Scenarios), fmt.Sprintf("broad:%v", src.AllowBroad))
	sort.Strings(ids)
	return strings.Join(ids, ",")
}

// lock serialises one source's state changes, in this process and with
// the CLI (a file lock). It is never held across network I/O.
func (u *Updater) lock(name string) func() {
	m, _ := u.srcMu.LoadOrStore(name, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	release, err := u.store.Lock(name)
	if err != nil {
		u.log.Warn("feed state file lock unavailable; continuing with the process lock only", "source", name, "error", err.Error())
		return mu.Unlock
	}
	return func() { release(); mu.Unlock() }
}

// loadState reads a source's state. While that fails, nothing can be decided
// about the source: which version is current, or which were rejected. So the
// first failure is logged, and ActiveSources reports it.
func (u *Updater) loadState(name string) (SourceState, error) {
	st, err := u.store.LoadState(name)
	u.liveMu.Lock()
	defer u.liveMu.Unlock()
	_, was := u.unreadable[name]
	switch {
	case err != nil && !was:
		if u.unreadable == nil {
			u.unreadable = map[string]time.Time{}
		}
		u.unreadable[name] = u.now()
		u.log.Error("feed state cannot be read, so the feed is not updated; restore the file, or delete it to install the feed afresh",
			"source", name, "file", filepath.Join(u.store.dir(name), "state.json"), "error", err.Error())
	case err == nil && was:
		delete(u.unreadable, name)
		u.log.Info("feed state can be read again", "source", name)
	}
	return st, err
}

// setLive notes that the current version of st has been activated, and what
// enforces while it is staged.
func (u *Updater) setLive(name string, st SourceState, beside verified, trust string) {
	u.liveMu.Lock()
	defer u.liveMu.Unlock()
	if u.live == nil {
		u.live = map[string]liveState{}
	}
	current := verified{st.Current, trust}
	if st.Phase == PhaseActive {
		beside = current
	}
	u.live[name] = liveState{verified: current, phase: st.Phase, enforcing: beside}
}

func (u *Updater) clearLive(name string) {
	u.liveMu.Lock()
	defer u.liveMu.Unlock()
	delete(u.live, name)
}

func (u *Updater) getLive(name string) (liveState, bool) {
	u.liveMu.Lock()
	defer u.liveMu.Unlock()
	l, ok := u.live[name]
	return l, ok
}

// OnStaged registers the staging judge: it returns a reason when the
// staged content would have crossed the rollback thresholds since the
// staging began, or "" when it is clean so far.
func (u *Updater) OnStaged(f func(source string, since time.Time) string) { u.stageOK = f }

// OnUpdate registers the update callback: names are the feed's decision
// and scenario names; changed is false for restores of an unchanged
// version.
func (u *Updater) OnUpdate(f func(source string, names []string, changed bool)) { u.onUpdate = f }

// OnResult registers a callback for every update attempt's result (ok,
// error or rejected), for metrics.
func (u *Updater) OnResult(f func(source, result string)) { u.onResult = f }

func (u *Updater) countUpdate(source, result string) {
	if u.onResult != nil {
		u.onResult(source, result)
	}
}

// Store returns the version store.
func (u *Updater) Store() *Store { return u.store }

func (u *Updater) snapshot() (Settings, []Source) {
	u.mu.Lock()
	defer u.mu.Unlock()
	srcs := make([]Source, 0, len(u.sources))
	for _, s := range u.sources {
		srcs = append(srcs, s)
	}
	sort.Slice(srcs, func(i, j int) bool { return srcs[i].Name < srcs[j].Name })
	return u.settings, srcs
}

func (u *Updater) verifyOptions(src Source, s Settings) VerifyOptions {
	return VerifyOptions{Trusted: src.Trusted, Revoked: s.Revoked, Limits: s.Limits, BindiiVersion: s.BindiiVersion}
}

// Restore activates each source's current version from disk at start-up,
// so feeds apply before the network is reachable.
func (u *Updater) Restore() {
	s, srcs := u.snapshot()
	for _, src := range srcs {
		st, err := u.loadState(src.Name)
		if err != nil || st.Current == "" {
			// Content of the last run may still be on disk, when the state
			// was damaged or deleted, but nothing says whether it expired or
			// was rolled back. If the state can be read later, maintain
			// activates the version it names.
			u.sink.Deactivate(src.Name)
			continue
		}
		b, err := u.store.Read(src.Name, st.Current, u.verifyOptions(src, s))
		if err != nil {
			// Never keep what was there: content that no longer verifies
			// (a revoked key, tampering) is removed, decisions included.
			u.log.Error("stored feed version failed verification; removing its content", "source", src.Name, "version", st.Current, "error", err.Error())
			u.sink.Deactivate(src.Name)
			why := "evicted: " + err.Error()
			func() {
				defer u.lock(src.Name)()
				if cur, lerr := u.loadState(src.Name); lerr == nil && cur.Current == st.Current {
					cur.Phase, cur.Live, cur.LastError = PhaseEvicted, "", why
					_ = u.store.SaveState(src.Name, cur)
				}
			}()
			continue
		}
		if st.Phase == PhaseExpired || st.Phase == PhaseEvicted {
			u.sink.Deactivate(src.Name)
			continue // past its grace: stays off until a new version arrives
		}
		unlock := u.lock(src.Name)
		if cur, err := u.loadState(src.Name); err != nil || cur.Current != st.Current || cur.Phase != st.Phase {
			unlock()
			continue // changed meanwhile (CLI): maintain applies it
		}
		if u.expire(src, s, &st); st.Phase == PhaseExpired || st.Current != b.Manifest.Version {
			unlock()
			u.sink.Deactivate(src.Name)
			continue // maintain activates what is left
		}
		enforcing := u.activateLive(src, s, &st, verified{}, false)
		if err := u.activateQuiet(src, s, b, st.Phase == PhaseStaged); err != nil {
			u.log.Error("restoring feed failed", "source", src.Name, "error", err.Error())
			unlock()
			continue
		}
		if st.Phase == PhaseStaged && st.StagedFailed == "" {
			// Staging evidence is held in memory: restart the staging
			// clock so the version is judged on a full period. A version
			// that already failed keeps its verdict; maintain rolls it back.
			st.StagedAt = u.now()
			_ = u.store.SaveState(src.Name, st)
		}
		u.setLive(src.Name, st, enforcing, trustOf(src, s))
		unlock()
	}
}

// expire takes what is past its grace period out of the state: the version
// that enforces, the one on trial beside it, or both.
func (u *Updater) expire(src Source, s Settings, st *SourceState) {
	past := func(t time.Time) bool {
		return s.ExpiredGrace > 0 && !t.IsZero() && u.now().After(t.Add(s.ExpiredGrace))
	}
	if st.Phase != PhaseActive && st.Phase != PhaseStaged || !past(st.ExpiresAt) && (st.Live == "" || !past(st.LiveExpiresAt)) {
		return
	}
	if st.Phase == PhaseStaged && st.Live != "" && past(st.LiveExpiresAt) {
		u.log.Error("the live feed version expired beyond its grace period; its decisions are no longer enforced", "source", src.Name, "version", st.Live, "expired_at", st.LiveExpiresAt)
		st.Live = ""
	}
	switch {
	case !past(st.ExpiresAt):
	case st.Phase == PhaseStaged && st.Live != "":
		u.log.Warn("the feed version on trial expired; the live one goes on", "source", src.Name, "version", st.Current, "live", st.Live)
		st.Previous = slices.DeleteFunc(st.Previous, func(v string) bool { return v == st.Live })
		st.Current, st.Phase, st.ExpiresAt, st.Live = st.Live, PhaseActive, st.LiveExpiresAt, ""
		u.store.Switch(src.Name, st.Current)
	default:
		st.Phase, st.Live = PhaseExpired, ""
	}
	_ = u.store.SaveState(src.Name, *st) // so that a restart keeps it off
}

// activateLive makes sure that, beside a staged version, the one that st says
// enforces is active and nothing else is, and returns it. was is what enforced
// so far, if this process has activated it (known).
//
// If the version no longer verifies, everything of the source is removed,
// and the state says that nothing enforces.
func (u *Updater) activateLive(src Source, s Settings, st *SourceState, was verified, known bool) verified {
	want := verified{st.Live, trustOf(src, s)}
	if st.Live == "" {
		want = verified{}
	}
	if st.Phase != PhaseStaged || known && was == want {
		return was
	}
	if st.Live == "" {
		u.sink.Deactivate(src.Name) // what is left of one that did
		return want
	}
	b, err := u.store.Read(src.Name, st.Live, u.verifyOptions(src, s))
	if err != nil {
		u.log.Error("the live feed version failed verification; removing its content", "source", src.Name, "version", st.Live, "error", err.Error())
		u.sink.Deactivate(src.Name)
		st.Previous = slices.DeleteFunc(st.Previous, func(v string) bool { return v == st.Live })
		st.Live = ""
		_ = u.store.SaveState(src.Name, *st)
		return verified{}
	}
	st.LiveExpiresAt = b.Manifest.ExpiresAt // older state files do not have it
	if err := u.activateFull(src, s, b, false, false, was.version != "" && was.version != st.Live); err != nil {
		u.log.Error("activating the live feed version failed", "source", src.Name, "version", st.Live, "error", err.Error())
		return was
	}
	return want
}

// Run polls every source until ctx ends: each poll is followed by a wait
// of the poll interval with jitter, or an exponential backoff after an
// error. It also promotes staged versions when their period ends.
func (u *Updater) Run(ctx context.Context) {
	backoff := map[string]time.Duration{}
	next := map[string]time.Time{}
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		s, srcs := u.snapshot()
		now := u.now()
		for _, src := range srcs {
			u.maintain(src.Name)
			if now.Before(next[src.Name]) {
				continue
			}
			err := u.Update(ctx, src.Name, false)
			wait := s.PollInterval
			if err != nil {
				b := backoff[src.Name]
				if b == 0 {
					b = time.Minute
				}
				wait = min(b, s.PollInterval)
				backoff[src.Name] = min(b*2, 6*time.Hour)
			} else {
				backoff[src.Name] = 0
			}
			j := s.Jitter
			if j > 0 {
				wait += time.Duration((rand.Float64()*2 - 1) * j * float64(wait)) // #nosec G404 -- scheduling jitter
			}
			next[src.Name] = now.Add(max(wait, 10*time.Second))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick runs one maintenance pass over every source (promotion, expiry,
// following disk changes); Run calls it every 10 seconds.
func (u *Updater) Tick() {
	_, srcs := u.snapshot()
	for _, src := range srcs {
		u.maintain(src.Name)
	}
}

// maintain promotes a staged version whose staging period has passed and
// handles expiry.
func (u *Updater) maintain(name string) {
	defer u.lock(name)()
	// Read here, not by the caller: another source's download may have taken
	// minutes since.
	src, s, ok := u.current(name)
	if !ok {
		return // removed or disabled meanwhile
	}
	st, err := u.loadState(src.Name)
	if err != nil {
		return
	}
	// First of all, so that nothing past its grace period is activated, not
	// even when the state cannot be saved.
	u.expire(src, s, &st)
	// Follow changes made on disk by the CLI (rollback, update): the live
	// activation is brought in line with the persisted state.
	if live, ok := u.getLive(src.Name); st.Current == "" || st.Phase == PhaseExpired || st.Phase == PhaseEvicted {
		if ok {
			u.sink.Deactivate(src.Name)
			u.clearLive(src.Name)
			if st.Phase == PhaseExpired {
				u.log.Error("feed expired beyond its grace period; its decisions are no longer enforced", "source", src.Name, "version", st.Current, "expired_at", st.ExpiresAt)
			} else {
				u.log.Warn("feed deactivated", "source", src.Name, "phase", st.Phase)
			}
		}
		return
	} else if !ok || live.version != st.Current || live.phase != st.Phase || live.trust != trustOf(src, s) || live.enforcing != st.enforcing(trustOf(src, s)) {
		b, err := u.store.Read(src.Name, st.Current, u.verifyOptions(src, s))
		if err != nil {
			u.log.Error("feed version on disk failed verification; removing its content", "source", src.Name, "version", st.Current, "error", err.Error())
			u.sink.Deactivate(src.Name)
			u.clearLive(src.Name)
			st.Phase, st.Live, st.LastError = PhaseEvicted, "", "evicted: "+err.Error()
			_ = u.store.SaveState(src.Name, st)
			return
		}
		enforcing := u.activateLive(src, s, &st, live.enforcing, ok)
		// A version that changed on disk (CLI update) is reported to the
		// breaker like any update; re-applying the same version is not. A
		// rollback on disk also drops what the bad version decided.
		changed := ok && live.version != st.Current
		_, rolledBack := st.Rejected[live.version]
		if err := u.activateFull(src, s, b, st.Phase == PhaseStaged, changed, changed && rolledBack); err != nil {
			u.log.Error("activating feed version set on disk failed", "source", src.Name, "error", err.Error())
			return
		}
		u.setLive(src.Name, st, enforcing, trustOf(src, s))
		u.log.Info("feed version applied from disk", "source", src.Name, "version", st.Current, "phase", st.Phase)
	}
	now := u.now()
	if st.Phase == PhaseStaged && (st.StagedAt.After(now) || st.TrialsSince.After(now)) {
		// The clock was ahead and has been corrected: the trial would last
		// until it gets there again.
		st.StagedAt, st.TrialsSince = now, now
		_ = u.store.SaveState(src.Name, st)
	}
	if st.Phase == PhaseStaged && st.StagedFailed == "" && u.stageOK != nil {
		// Judge the staged content on every tick, so a spike early in the
		// staging period is caught even after it leaves the rate window.
		if why := u.stageOK(src.Name, st.StagedAt); why != "" {
			st.StagedFailed = why
			_ = u.store.SaveState(src.Name, st)
		}
	}
	if st.Phase == PhaseStaged && (st.StagedFailed != "" || now.Sub(st.StagedAt) >= s.StagingPeriod) {
		if st.StagedFailed != "" {
			if _, err := u.rollbackLocked(src, s, "staged version tripped the rollback thresholds in shadow: "+st.StagedFailed, true); err != nil {
				u.log.Error("rolling back a failed staged feed failed", "source", src.Name, "error", err.Error())
			}
			return
		}
		b, err := u.store.Read(src.Name, st.Current, u.verifyOptions(src, s))
		if err != nil {
			u.log.Error("cannot promote staged feed", "source", src.Name, "error", err.Error())
			return
		}
		// Saved first: were it only active here, the next pass would follow
		// the disk and undo it.
		promoted := st
		promoted.Phase, promoted.Live, promoted.ActivatedAt = PhaseActive, "", now
		if err := u.store.SaveState(src.Name, promoted); err != nil {
			u.log.Error("cannot save the promotion of a staged feed; trying again", "source", src.Name, "error", err.Error())
		} else if err := u.activate(src, s, b, false); err != nil {
			u.log.Error("promoting feed failed", "source", src.Name, "error", err.Error())
			return
		} else {
			st = promoted
			u.setLive(src.Name, st, verified{}, trustOf(src, s))
			u.log.Info("feed promoted after staging", "source", src.Name, "version", st.Current)
		}
	}
	if !st.ExpiresAt.IsZero() && now.After(st.ExpiresAt) && u.remind(src.Name, now) {
		u.log.Warn("feed has expired; still enforcing until a new version arrives", "source", src.Name, "version", st.Current, "expired_at", st.ExpiresAt)
	}
}

// remind reports whether it is time to say again that a source has expired: at
// once, and then every hour.
func (u *Updater) remind(name string, now time.Time) bool {
	u.liveMu.Lock()
	defer u.liveMu.Unlock()
	if since := now.Sub(u.expired[name]); since >= 0 && since < time.Hour {
		return false
	}
	if u.expired == nil {
		u.expired = map[string]time.Time{}
	}
	u.expired[name] = now
	return true
}

// ErrNotModified means the source has nothing new.
var ErrNotModified = errors.New("not modified")

// errOnTrial means that there is a newer version, which has to wait.
var errOnTrial = errors.New("the version on trial is judged first")

func (u *Updater) mustWait(st SourceState, s Settings, version string) bool {
	return CompareVersions(version, st.Current) > 0 && st.trialMustEnd(s.StagingPeriod, u.now())
}

// Update checks one source now. force ignores the stored ETag, and installs a
// newer version even when the one on trial should run to its end. The
// network fetch runs without the state lock; state is re-read under the
// lock before anything is installed or saved, so a rollback or
// allow-downgrade made meanwhile (by the CLI or an automatic rollback) is
// never overwritten.
func (u *Updater) Update(ctx context.Context, name string, force bool) error {
	src, s, ok := u.current(name)
	if !ok {
		return fmt.Errorf("unknown feed source %q", name)
	}
	st, err := u.loadState(name)
	if err != nil {
		return err
	}
	// A 304 only says the index has not changed. Ask for it in full when
	// what it lists is needed again (the version was evicted), or when the
	// one last seen has expired: an old index served for ever is how a
	// frozen feed looks.
	if force || st.Phase == PhaseEvicted || !u.now().Before(st.IndexExpires) {
		st.ETag, st.LastMod = "", ""
	}
	// The validators of a new index response are committed only once the
	// version it names is installed (or already current): a failed bundle
	// download or rejected bundle is retried on the next poll instead of
	// being hidden behind a 304.
	var cand []*Bundle
	ix := indexInfo{etag: st.ETag, lastMod: st.LastMod, expires: st.IndexExpires}
	if src.Path != "" {
		cand, err = u.fromDir(src, s, st)
		if err == nil && !force && len(cand) > 0 && u.mustWait(st, s, cand[0].Manifest.Version) && u.policy(src, st, cand[0].Manifest) == nil {
			err = errOnTrial
		}
	} else {
		var b *Bundle
		b, ix, err = u.fromIndex(ctx, src, s, st, force)
		if b != nil {
			cand = []*Bundle{b}
		}
	}
	defer u.lock(name)()
	fetchedWith := trustOf(src, s)
	if src, s, ok = u.current(name); !ok {
		return errors.New("feed source was removed or disabled during the update")
	}
	if trustOf(src, s) != fetchedWith {
		// What was fetched was verified with keys that may have been
		// revoked since.
		return errors.New("trusted keys or permissions changed during the update; retrying later")
	}
	cur, lerr := u.loadState(name)
	if lerr != nil {
		return lerr
	}
	fetchedFor := st.Current
	cur.LastCheck = u.now()
	commit := func() error {
		cur.LastError, cur.ETag, cur.LastMod, cur.IndexExpires, cur.FailingSince = "", ix.etag, ix.lastMod, ix.expires, time.Time{}
		u.countUpdate(name, "ok")
		return u.store.SaveState(name, cur)
	}
	failing := func() {
		if cur.FailingSince.IsZero() {
			cur.FailingSince = cur.LastCheck
		}
	}
	if errors.Is(err, ErrNotModified) {
		return commit()
	}
	if errors.Is(err, errOnTrial) {
		// Nothing of the index is committed, so the next poll sees it again.
		u.log.Info("a newer feed version waits until the one on trial has been judged", "source", name, "on_trial", cur.Current)
		cur.LastError, cur.FailingSince = "", time.Time{}
		u.countUpdate(name, "ok")
		return u.store.SaveState(name, cur)
	}
	if err != nil {
		failing()
		u.countUpdate(name, "error")
		cur.LastError = err.Error()
		_ = u.store.SaveState(name, cur)
		u.log.Warn("feed update failed; keeping the current version", "source", name, "error", err.Error())
		return err
	}
	if cur.Current != fetchedFor {
		// The state changed while fetching (rollback, another update):
		// deltas no longer apply and policy must be re-checked; try again
		// on the next poll.
		return errors.New("feed state changed during the update; retrying later")
	}
	// Try candidates newest first; the first that installs wins.
	var errs []string
	for _, b := range cand {
		if err := u.install(src, s, &cur, b); err != nil {
			if errors.Is(err, ErrNotModified) {
				return commit()
			}
			errs = append(errs, b.Manifest.Version+": "+err.Error())
			u.log.Error("feed version rejected", "source", name, "version", b.Manifest.Version, "error", err.Error())
			continue
		}
		return commit()
	}
	cur.LastError = strings.Join(errs, "; ")
	failing()
	u.countUpdate(name, "rejected")
	_ = u.store.SaveState(name, cur)
	return errors.New(cur.LastError)
}

// policy checks expiry, downgrade and rejection before a version is
// installed.
func (u *Updater) policy(src Source, st SourceState, m *Manifest) error {
	now := u.now()
	if m.Feed != src.Name {
		return fmt.Errorf("bundle is for feed %q, not %q", m.Feed, src.Name)
	}
	if now.After(m.ExpiresAt) {
		return fmt.Errorf("bundle expired at %s (system time %s; check the clock if this looks wrong)", m.ExpiresAt.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if m.CreatedAt.After(now.Add(24 * time.Hour)) {
		return fmt.Errorf("bundle was created in the future (%s); check the system clock", m.CreatedAt.UTC().Format(time.RFC3339))
	}
	if why, ok := st.Rejected[m.Version]; ok {
		return fmt.Errorf("version %s was rolled back (%s)", m.Version, why)
	}
	if st.Highest != "" && CompareVersions(m.Version, st.Highest) <= 0 {
		if st.AllowBelow == "" || CompareVersions(m.Version, st.AllowBelow) < 0 {
			if m.Version == st.Current && st.Phase == PhaseEvicted {
				return nil // a fresh, verifiable copy of the evicted version
			}
			if m.Version == st.Current {
				return ErrNotModified
			}
			return fmt.Errorf("downgrade refused: %s is not newer than %s (run bindii feeds allow-downgrade)", m.Version, st.Highest)
		}
	}
	return nil
}

// install verifies the content of a signed bundle, stages it and
// activates it (in shadow when staged).
func (u *Updater) install(src Source, s Settings, st *SourceState, b *Bundle) error {
	if err := u.policy(src, *st, b.Manifest); err != nil {
		return err
	}
	if b.Manifest.IsDelta() {
		// Deltas arrive materialised (fromIndex, fromDir): the files must be
		// exactly the signed result.
		if st.Phase == PhaseEvicted {
			return errors.New("delta refused: the local base version was evicted")
		}
		if st.Current != b.Manifest.BaseVersion {
			return fmt.Errorf("delta needs base %s, local version is %q", b.Manifest.BaseVersion, st.Current)
		}
		if err := checkResult(b.Files, b.Manifest.Result); err != nil {
			return err
		}
	}
	if _, err := validateContent(src, s, b); err != nil {
		return err
	}
	if _, err := u.store.Stage(src.Name, b); err != nil {
		return fmt.Errorf("staging: %w", err)
	}
	staged := s.Staged
	if err := u.activate(src, s, b, staged); err != nil {
		return err
	}
	next := SourceState{Current: b.Manifest.Version, Phase: PhaseActive}
	if staged {
		next.Phase, next.Live = PhaseStaged, st.enforcing("").version
		switch st.Phase {
		case PhaseActive:
			next.LiveExpiresAt = st.ExpiresAt
		case PhaseStaged:
			next.LiveExpiresAt = st.LiveExpiresAt
		}
	}
	// What enforces beside it is what this process has activated. If the state
	// says otherwise, the CLI has changed it, and maintain follows.
	was, _ := u.getLive(src.Name)
	u.setLive(src.Name, next, was.enforcing, trustOf(src, s))
	u.store.Switch(src.Name, b.Manifest.Version)
	if st.Current != "" && st.Current != b.Manifest.Version && st.Phase == PhaseActive {
		// Only versions that passed staging (or were activated directly)
		// are rollback targets; a superseded staged version is dropped.
		st.Previous = append([]string{st.Current}, st.Previous...)
		if len(st.Previous) > keepVersions-1 {
			st.Previous = st.Previous[:keepVersions-1]
		}
	}
	st.Current, st.Live, st.LiveExpiresAt = b.Manifest.Version, next.Live, next.LiveExpiresAt
	st.ExpiresAt = b.Manifest.ExpiresAt
	if CompareVersions(b.Manifest.Version, st.Highest) > 0 {
		st.Highest = b.Manifest.Version
	}
	st.AllowBelow = ""
	now := u.now()
	st.StagedFailed = ""
	if staged {
		if st.Phase != PhaseStaged || st.TrialsSince.IsZero() || st.TrialsSince.After(now) {
			st.TrialsSince = now
		}
		st.Phase, st.StagedAt = PhaseStaged, now
	} else {
		st.Phase, st.ActivatedAt = PhaseActive, now
	}
	u.store.Prune(src.Name, append([]string{st.Current}, st.Previous...))
	u.log.Info("feed version installed", "source", src.Name, "version", st.Current, "phase", st.Phase, "delta", b.Manifest.IsDelta())
	return nil
}

// validateContent parses every indicator file and compiles scenarios, so
// nothing invalid is ever activated.
func validateContent(src Source, s Settings, b *Bundle) ([]Indicator, error) {
	var all []Indicator
	for p, kind := range indicatorFiles {
		data, ok := b.Files[p]
		if !ok {
			continue
		}
		ins, err := ParseIndicators(kind, data, src.AllowBroad)
		if err != nil {
			return nil, err
		}
		all = append(all, ins...)
		if len(all) > s.Limits.MaxEntries {
			return nil, fmt.Errorf("bundle has more than %d indicator entries", s.Limits.MaxEntries)
		}
	}
	for p, data := range b.Files {
		if strings.HasPrefix(p, "scenarios/") {
			if err := ValidateScenario(p, data); err != nil {
				return nil, err
			}
		}
	}
	return all, nil
}

// ValidateScenario compiles a feed scenario file (set by the proxy to the
// scenario engine's validator, so this package does not import it).
var ValidateScenario = func(string, []byte) error { return nil }

// activateQuiet activates without reporting an update to the rollback
// breaker (restores and re-applies of an unchanged version).
func (u *Updater) activateQuiet(src Source, s Settings, b *Bundle, shadow bool) error {
	return u.activateReport(src, s, b, shadow, false)
}

func (u *Updater) activate(src Source, s Settings, b *Bundle, shadow bool) error {
	return u.activateReport(src, s, b, shadow, true)
}

// activateReset activates a rollback target: the sink first drops every
// decision the version being replaced made.
func (u *Updater) activateReset(src Source, s Settings, b *Bundle) error {
	return u.activateFull(src, s, b, false, true, true)
}

func (u *Updater) activateReport(src Source, s Settings, b *Bundle, shadow, report bool) error {
	return u.activateFull(src, s, b, shadow, report, false)
}

func (u *Updater) activateFull(src Source, s Settings, b *Bundle, shadow, report, reset bool) error {
	// Callers hold the source lock; a source removed since they checked
	// is never activated again.
	if !u.configured(src.Name) {
		return errors.New("feed source was removed or disabled")
	}
	ins, err := validateContent(src, s, b)
	if err != nil {
		return err
	}
	var keep []Indicator
	for _, in := range ins {
		if src.Subscribe == nil || src.Subscribe[in.Kind] {
			keep = append(keep, in)
		}
	}
	sc := map[string][]byte{}
	var names []string
	if src.Scenarios {
		for p, data := range b.Files {
			if strings.HasPrefix(p, "scenarios/") {
				sc[filepath.Base(p)] = data
				names = append(names, ScenarioNames(p, data)...)
			}
		}
	}
	if err := u.sink.Activate(Activation{Source: src.Name, Version: b.Manifest.Version, Shadow: shadow, Reset: reset,
		ExpiresAt: b.Manifest.ExpiresAt, Indicators: keep, Scenarios: sc}); err != nil {
		return err
	}
	if u.onUpdate != nil {
		// Every activation is reported with the feed's names (so
		// indicator-only feeds are attributed too); only changes arm the
		// post-update breaker (report), not restores.
		u.onUpdate(src.Name, names, report)
	}
	return nil
}

// ScenarioNames returns the scenario names a file defines (set by the
// proxy to the scenario parser).
var ScenarioNames = func(string, []byte) []string { return nil }

// Rollback reverts a source to its previous version and remembers why,
// so the rolled-back version is not activated again.
func (u *Updater) Rollback(name, reason string) (string, error) {
	src, s, ok := u.current(name)
	if !ok {
		return "", fmt.Errorf("unknown feed source %q", name)
	}
	defer u.lock(name)()
	return u.rollbackLocked(src, s, reason, false)
}

// rollbackLocked goes back to the version before. With ofTrial set, a staged
// version failed its trial: only the version that enforced beside it may go
// on. Going back further could start enforcing, unattended, where nothing
// did.
func (u *Updater) rollbackLocked(src Source, s Settings, reason string, ofTrial bool) (string, error) {
	name := src.Name
	st, err := u.loadState(name)
	if err != nil {
		return "", err
	}
	if st.Current == "" {
		return "", errors.New("no active version to roll back")
	}
	if st.Rejected == nil {
		st.Rejected = map[string]string{}
	}
	st.Rejected[st.Current] = reason
	bad := st.Current
	var older []string
	if ofTrial {
		older = slices.DeleteFunc(st.Previous, func(v string) bool { return v == st.Live })
		st.Previous = nil
		if st.Live != "" {
			st.Previous = []string{st.Live}
		}
	}
	for len(st.Previous) > 0 {
		prev := st.Previous[0]
		st.Previous = st.Previous[1:]
		if _, bad := st.Rejected[prev]; bad {
			continue // rolled back itself, before a downgrade brought it back
		}
		b, err := u.store.Read(name, prev, u.verifyOptions(src, s))
		if err != nil {
			u.log.Warn("previous feed version unusable", "source", name, "version", prev, "error", err.Error())
			continue
		}
		if err := u.activateReset(src, s, b); err != nil {
			continue
		}
		u.store.Switch(name, prev)
		st.Current, st.Phase, st.Live, st.ActivatedAt, st.ExpiresAt = prev, PhaseActive, "", u.now(), b.Manifest.ExpiresAt
		st.Previous = append(st.Previous, older...)
		if err := u.store.SaveState(name, st); err != nil {
			return "", err
		}
		u.setLive(name, st, verified{}, trustOf(src, s))
		u.log.Error("feed rolled back", "source", name, "from", bad, "to", prev, "reason", reason)
		return prev, nil
	}
	// Nothing to fall back to: deactivate the source entirely.
	u.sink.Deactivate(name)
	u.clearLive(name)
	st.Current, st.Phase, st.Live, st.Previous = "", "", "", older
	if err := u.store.SaveState(name, st); err != nil {
		return "", err
	}
	u.log.Error("feed rolled back with no previous version; source deactivated", "source", name, "from", bad, "reason", reason)
	return "", nil
}

// AllowDowngrade lets the next update install a version at or above
// floor even if it is older than the highest seen.
func (u *Updater) AllowDowngrade(name, floor string) error {
	if !versionRE.MatchString(floor) {
		return fmt.Errorf("invalid version %q", floor)
	}
	defer u.lock(name)()
	st, err := u.loadState(name)
	if err != nil {
		return err
	}
	st.AllowBelow = floor
	return u.store.SaveState(name, st)
}

// ActiveSources returns the state of every source. One whose state cannot be
// read has only the error and when it started.
func (u *Updater) ActiveSources() map[string]SourceState {
	_, srcs := u.snapshot()
	out := map[string]SourceState{}
	for _, src := range srcs {
		st, err := u.loadState(src.Name)
		if err != nil {
			u.liveMu.Lock()
			st = SourceState{LastError: err.Error(), FailingSince: u.unreadable[src.Name]}
			u.liveMu.Unlock()
		}
		out[src.Name] = st
	}
	return out
}

// --- fetching ---

// get fetches target. With cond set it makes a conditional request with
// the given validators; it returns the response's validators.
func (u *Updater) get(ctx context.Context, target *url.URL, limit int64, cond bool, etag, lastMod string) ([]byte, string, string, error) {
	if target.Scheme != "https" {
		return nil, "", "", fmt.Errorf("%s is not https", address(target))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), http.NoBody)
	if err != nil {
		return nil, "", "", err
	}
	// Minimal headers: no version or host details beyond the user agent.
	req.Header.Set("User-Agent", "bindii-feeds")
	if cond {
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		if lastMod != "" {
			req.Header.Set("If-Modified-Since", lastMod)
		}
	}
	resp, err := u.client.Do(req)
	if err != nil {
		if ue := (*url.Error)(nil); errors.As(err, &ue) {
			err = fmt.Errorf("%s: %w", address(target), ue.Err) // without the whole URL
		}
		return nil, "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified && cond {
		return nil, etag, lastMod, ErrNotModified
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", "", fmt.Errorf("%s answered %s", address(target), resp.Status)
	}
	if resp.ContentLength > limit {
		return nil, "", "", fmt.Errorf("%s: %d bytes exceed the limit", address(target), resp.ContentLength)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, "", "", err
	}
	if int64(len(b)) > limit {
		return nil, "", "", fmt.Errorf("%s: more than %d bytes", address(target), limit)
	}
	return b, resp.Header.Get("ETag"), resp.Header.Get("Last-Modified"), nil
}

// indexInfo is what is remembered of an index: its validators and expiry.
type indexInfo struct {
	etag, lastMod string
	expires       time.Time
}

// fromIndex returns the bundle for the index's latest version and the
// index validators to commit once it is installed. A delta from the local
// version is preferred; if it cannot be fetched, opened or applied, the
// full bundle is used.
func (u *Updater) fromIndex(ctx context.Context, src Source, s Settings, st SourceState, force bool) (*Bundle, indexInfo, error) {
	base, err := url.Parse(src.URL)
	if err != nil || base.Scheme != "https" {
		return nil, indexInfo{}, fmt.Errorf("feed %s: index URL must be https", src.Name)
	}
	raw, etag, lastMod, err := u.get(ctx, base, maxManifestBytes, true, st.ETag, st.LastMod)
	info := indexInfo{etag: etag, lastMod: lastMod, expires: st.IndexExpires}
	if err != nil {
		return nil, info, err
	}
	ix, err := ParseIndex(raw, src.Trusted, s.Revoked)
	if err != nil {
		return nil, indexInfo{}, err
	}
	if ix.Feed != src.Name {
		return nil, indexInfo{}, fmt.Errorf("index is for feed %q", ix.Feed)
	}
	if u.now().After(ix.ExpiresAt) {
		return nil, indexInfo{}, fmt.Errorf("index expired at %s (replayed or stale index; check the clock if this looks wrong)", ix.ExpiresAt.UTC().Format(time.RFC3339))
	}
	info.expires = ix.ExpiresAt
	if ix.Latest == st.Current && st.Phase != PhaseEvicted {
		return nil, info, ErrNotModified
	}
	if !force && u.mustWait(st, s, ix.Latest) {
		return nil, info, errOnTrial
	}
	fetch := func(r Ref) (*Bundle, error) {
		target, err := resolveRef(base, r.URL)
		if err != nil {
			return nil, err
		}
		data, _, _, err := u.get(ctx, target, s.Limits.MaxBundle, false, "", "")
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != r.SHA256 {
			return nil, fmt.Errorf("what %s sent does not match the index hash", address(target))
		}
		return Open(bytes.NewReader(data), u.verifyOptions(src, s))
	}
	for _, d := range ix.Deltas {
		if d.Base != st.Current || st.Current == "" || st.Phase == PhaseEvicted {
			continue // an evicted base cannot anchor a delta: fetch the full bundle
		}
		b, err := fetch(d.Ref)
		if err == nil && b.Manifest.Version == ix.Latest {
			// Check the delta applies before choosing it.
			baseB, rerr := u.store.Read(src.Name, st.Current, u.verifyOptions(src, s))
			err = rerr
			if rerr == nil {
				full, aerr := MaterialiseDelta(baseB, b)
				if aerr == nil {
					return full, info, nil
				}
				err = aerr
			}
		}
		u.log.Warn("feed delta unusable; fetching the full bundle", "source", src.Name, "error", errString(err))
		break
	}
	b, err := fetch(ix.Full)
	if err != nil {
		return nil, indexInfo{}, fmt.Errorf("bundle %s: %w", ix.Latest, err)
	}
	if b.Manifest.Version != ix.Latest {
		return nil, indexInfo{}, fmt.Errorf("full bundle is version %s, index says %s", b.Manifest.Version, ix.Latest)
	}
	return b, info, nil
}

func errString(err error) string {
	if err == nil {
		return "version mismatch"
	}
	return err.Error()
}

// fromDir returns the acceptable bundles in an incoming directory
// (offline and air-gapped use), newest first, with the same verification
// as downloads; deltas are applied to the current version. Update tries
// them in order, so a newer bundle that fails policy does not block an
// older acceptable one.
func (u *Updater) fromDir(src Source, s Settings, st SourceState) ([]*Bundle, error) {
	entries, err := os.ReadDir(src.Path)
	if err != nil {
		return nil, err
	}
	var out []*Bundle
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".bundle.tar.zst") {
			continue
		}
		f, err := os.Open(filepath.Join(src.Path, e.Name())) // #nosec G304 -- operator supplied incoming directory
		if err != nil {
			continue
		}
		b, err := Open(f, u.verifyOptions(src, s))
		_ = f.Close()
		if err != nil {
			u.log.Warn("offline feed bundle rejected", "source", src.Name, "file", e.Name(), "error", err.Error())
			continue
		}
		if b.Manifest.Feed != src.Name || (b.Manifest.Version == st.Current && st.Phase != PhaseEvicted) {
			continue
		}
		refresh := st.Phase == PhaseEvicted && b.Manifest.Version == st.Current
		if st.Highest != "" && CompareVersions(b.Manifest.Version, st.Highest) <= 0 && st.AllowBelow == "" && !refresh {
			continue // older than what was already installed (policy re-checks)
		}
		if b.Manifest.IsDelta() {
			if b.Manifest.BaseVersion != st.Current || st.Current == "" {
				continue
			}
			base, err := u.store.Read(src.Name, st.Current, u.verifyOptions(src, s))
			if err != nil {
				continue
			}
			if b, err = MaterialiseDelta(base, b); err != nil {
				u.log.Warn("offline delta does not apply", "source", src.Name, "file", e.Name(), "error", err.Error())
				continue
			}
		}
		out = append(out, b)
	}
	if len(out) == 0 {
		return nil, ErrNotModified
	}
	sort.SliceStable(out, func(i, j int) bool { return CompareVersions(out[i].Manifest.Version, out[j].Manifest.Version) > 0 })
	return out, nil
}

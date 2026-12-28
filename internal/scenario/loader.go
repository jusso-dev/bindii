package scenario

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// MaxScenariosPerOrigin caps how many scenarios one origin (bundled,
// local or feed) can install, bounding total state and per-event work.
const MaxScenariosPerOrigin = 500

// ReservedNamespace is reserved for bundled and local scenarios: feeds
// cannot publish or replace scenarios under it.
const ReservedNamespace = "bindii/"

// Source is a directory of scenarios and its trust origin.
type Source struct {
	Dir    string
	Origin string // bundled | local | feed
	FS     fs.FS  // optional; used instead of Dir (for embedded scenarios)
	// NameSuffix is appended to every scenario name from this source, so
	// a staged copy runs beside the live scenario of the same name.
	NameSuffix string
}

// Override replaces parts of a scenario's decision.
type Override struct {
	Decision *DecisionDef
	Disabled bool
}

// LoaderOptions configure a Loader.
type LoaderOptions struct {
	Sources   []Source // in increasing precedence
	Disabled  []string
	Overrides map[string]Override
	// MaxFeedAction caps the action of feed scenarios (for example
	// "tarpit"); local overrides can lift it.
	MaxFeedAction string
	Log           *slog.Logger
}

// LoadReport describes one load.
type LoadReport struct {
	Loaded   []*Scenario
	Errors   Errors
	Replaced []string // names whose earlier definition was superseded
	Kept     []string // files that failed and kept their last good version
	Warnings []string // settings and scenarios that do nothing
}

// Loader loads scenarios from directories with precedence and keeps the
// last good version of a file that later fails to parse.
type Loader struct {
	mu       sync.Mutex
	opts     LoaderOptions
	lastGood map[string][]*Scenario // file -> last good scenarios
	loaded   uint64                 // the fingerprint of the files as last loaded
	log      *slog.Logger

	applying sync.Mutex // see Reload
}

// NewLoader returns a loader.
func NewLoader(o LoaderOptions) *Loader {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Loader{opts: o, lastGood: map[string][]*Scenario{}, log: o.Log.With("component", "scenario")}
}

// SetOptions replaces options (for configuration reloads).
func (l *Loader) SetOptions(o LoaderOptions) {
	l.mu.Lock()
	if o.Log == nil {
		o.Log = l.opts.Log
	}
	l.opts = o
	l.mu.Unlock()
}

var actionRank = map[string]int{"log": 0, "challenge": 1, "tarpit": 2, "block": 3}

// Load reads every source. Precedence: a later source with the same name
// and a higher version replaces an earlier one, except that a scenario
// from a lower-trust origin never replaces a local one. Local overrides
// and disables always win.
func (l *Loader) Load() LoadReport {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.loaded = fingerprint(l.opts.Sources) // before reading, so that a change meanwhile shows
	var rep LoadReport
	byName := map[string]*Scenario{}
	seenFiles := map[string]bool{}
	for _, src := range l.opts.Sources {
		files, listErrs, ok := listFiles(src)
		for _, e := range listErrs {
			rep.Errors = append(rep.Errors, FieldError{File: e.path, Msg: e.err.Error()})
		}
		// Files under a path that could not be read (the whole source when
		// !ok, or an unreadable subdirectory) keep their last good version
		// instead of being unloaded.
		var unreadable []string
		if !ok {
			unreadable = append(unreadable, sourceRoot(src))
		}
		for _, e := range listErrs {
			unreadable = append(unreadable, e.path)
		}
		listed := map[string]bool{}
		for _, f := range files {
			listed[f] = true
		}
		for id, prev := range l.lastGood {
			origin, path, _ := strings.Cut(id, ":")
			if origin != src.Origin || listed[path] || !underAny(path, unreadable) {
				continue
			}
			seenFiles[id] = true
			rep.Kept = append(rep.Kept, path)
			for _, sc := range prev {
				l.place(byName, sc, src.Origin, &rep)
			}
		}
		for _, f := range files {
			id := src.Origin + ":" + f
			seenFiles[id] = true
			data, err := readFile(src, f)
			var list []*Scenario
			var errs Errors
			if err != nil {
				errs = Errors{{File: f, Msg: err.Error()}}
			} else {
				list, errs = ParseFile(f, data)
			}
			if len(errs) > 0 {
				rep.Errors = append(rep.Errors, errs...)
				if prev, ok := l.lastGood[id]; ok {
					list = prev
					rep.Kept = append(rep.Kept, f)
				}
			} else {
				l.lastGood[id] = list
			}
			for _, s := range list {
				if src.NameSuffix != "" && !strings.HasSuffix(s.Name, src.NameSuffix) {
					s.Name += src.NameSuffix
					s.suffix = src.NameSuffix
				}
				if src.Origin == "feed" && strings.HasPrefix(s.Name, "feed/") {
					// "feed/<source>" tags feed indicator decisions; a scenario
					// with that name could pose as another source's indicators.
					rep.Errors = append(rep.Errors, FieldError{File: f, Field: "name", Msg: `the "feed/" namespace is reserved for feed indicator decisions`})
					continue
				}
				if src.Origin == "feed" && strings.HasPrefix(s.Name, ReservedNamespace) {
					rep.Errors = append(rep.Errors, FieldError{File: f, Field: "name",
						Msg: fmt.Sprintf("the %q namespace is reserved for bundled and local scenarios", ReservedNamespace)})
					continue
				}
				l.place(byName, s, src.Origin, &rep)
			}
		}
	}
	for id := range l.lastGood {
		if !seenFiles[id] {
			delete(l.lastGood, id) // file removed: drop it
		}
	}
	disabled := map[string]bool{}
	for _, n := range l.opts.Disabled {
		disabled[n] = true
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	known := map[string]bool{}
	for _, n := range names {
		s := byName[n]
		// Overrides and disables apply to staged copies too (matched by
		// the name without the source's suffix).
		base := n
		if s.suffix != "" {
			base = strings.TrimSuffix(n, s.suffix)
		}
		known[base] = true
		ov, hasOv := l.opts.Overrides[base]
		localAction := hasOv && ov.Decision != nil && ov.Decision.Action != ""
		if s.Origin == "feed" && l.opts.MaxFeedAction != "" && actionRank[s.action] > actionRank[l.opts.MaxFeedAction] && !localAction {
			s.action = l.opts.MaxFeedAction
		}
		if hasOv {
			if ov.Decision != nil {
				if ov.Decision.Action != "" {
					s.action = ov.Decision.Action
				}
				if ov.Decision.Duration > 0 {
					s.Decision.Duration = ov.Decision.Duration
				}
				if ov.Decision.Scope != "" {
					if k, ok := scopes[ov.Decision.Scope]; ok {
						s.scope = k
					}
				}
				if ov.Decision.Others != "" {
					s.Decision.Others = ov.Decision.Others
				}
			}
			if ov.Disabled {
				s.Disabled = true
			}
		}
		if disabled[base] {
			s.Disabled = true
		}
		rep.Loaded = append(rep.Loaded, s)
		if !s.Disabled {
			rep.Warnings = append(rep.Warnings, s.Warnings()...)
		}
	}
	unknown := func(setting string, names []string) {
		for _, n := range names {
			if !known[n] {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s has %q, but no scenario of that name is loaded, so it changes nothing", setting, n))
			}
		}
	}
	unknown("scenarios.disabled", l.opts.Disabled)
	unknown("scenarios.overrides", slices.Sorted(maps.Keys(l.opts.Overrides)))
	return rep
}

// Reload loads the scenarios and applies them, one Reload at a time: what is
// applied last must be what was loaded last.
func (l *Loader) Reload(apply func(LoadReport)) {
	l.applying.Lock()
	defer l.applying.Unlock()
	apply(l.Load())
}

// changed reports whether the files differ from what was last loaded.
func (l *Loader) changed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.loaded != fingerprint(l.opts.Sources)
}

// fingerprint identifies the scenario files of the sources by their names,
// sizes and times.
func fingerprint(sources []Source) uint64 {
	h := fnv.New64a()
	for _, src := range sources {
		if src.FS != nil || src.Dir == "" {
			continue
		}
		files, errs, ok := listFiles(src)
		_, _ = fmt.Fprintln(h, src.Origin, src.Dir, ok, len(errs))
		for _, f := range files {
			if st, err := os.Stat(f); err == nil {
				_, _ = fmt.Fprintln(h, f, st.Size(), st.ModTime().UnixNano())
			}
		}
	}
	return h.Sum64()
}

type pathErr struct {
	path string
	err  error
}

func sourceRoot(src Source) string {
	if src.FS != nil {
		return ""
	}
	return src.Dir
}

// place applies the precedence rules for one scenario.
func (l *Loader) place(byName map[string]*Scenario, s *Scenario, origin string, rep *LoadReport) {
	if _, exists := byName[s.Name]; !exists {
		n := 0
		for _, x := range byName {
			if x.Origin == origin {
				n++
			}
		}
		if n >= MaxScenariosPerOrigin {
			rep.Errors = append(rep.Errors, FieldError{File: s.Source, Field: "name",
				Msg: fmt.Sprintf("more than %d %s scenarios; %s not loaded", MaxScenariosPerOrigin, origin, s.Name)})
			return
		}
	}
	s = s.clone()
	s.Origin = origin
	if cur, ok := byName[s.Name]; ok {
		if cur.Origin == "local" && s.Origin != "local" {
			return // local definitions are never replaced by feeds
		}
		// A later source replaces an earlier one only with a strictly
		// higher version; local always replaces bundled.
		localOverBundled := s.Origin == "local" && cur.Origin == "bundled"
		if s.Version <= cur.Version && !localOverBundled {
			if s.Version == cur.Version && s.Origin == "local" && !sameFile(s.Source, cur.Source) {
				rep.Errors = append(rep.Errors, FieldError{File: s.Source, Field: "name",
					Msg: fmt.Sprintf("%s version %d is not loaded, because %s has it too: rename it, or raise the version of the one that counts", s.Name, s.Version, cur.Source)})
			}
			return
		}
		rep.Replaced = append(rep.Replaced, s.Name)
	}
	byName[s.Name] = s
}

// sameFile reports whether two paths, of which one may be a link, lead to
// one file.
func sameFile(a, b string) bool {
	if a == b {
		return true
	}
	x, xerr := os.Stat(a)
	y, yerr := os.Stat(b)
	return xerr == nil && yerr == nil && os.SameFile(x, y)
}

func underAny(path string, dirs []string) bool {
	for _, d := range dirs {
		if d != "" && (path == d || strings.HasPrefix(path, d+string(filepath.Separator))) {
			return true
		}
	}
	return false
}

// listFiles lists scenario files. An unreadable subdirectory is reported
// and skipped rather than aborting the listing. ok is false only when the
// source root itself cannot be read; a missing root is not an error.
func listFiles(src Source) (out []string, errs []pathErr, ok bool) {
	if src.FS != nil {
		err := fs.WalkDir(src.FS, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && isScenarioFile(p) {
				out = append(out, p)
			}
			return nil
		})
		return out, nil, err == nil
	}
	if _, err := os.Stat(src.Dir); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, pathErr{src.Dir, err})
		}
		return nil, errs, false
	}
	rootOK := true
	root, err := filepath.EvalSymlinks(src.Dir)
	if err != nil {
		return nil, append(errs, pathErr{src.Dir, err}), false
	}
	// walk lists dir, which is reached through the directories in via, by
	// their real names.
	var walk func(dir string, via []string)
	walk = func(dir string, via []string) {
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				errs = append(errs, pathErr{filepath.Clean(p), err})
				if p == dir && len(via) == 0 {
					rootOK = false
				}
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() && p != dir && strings.HasPrefix(d.Name(), "..") && src.Origin != "feed" {
				// Kubernetes mounts a ConfigMap as links into a directory named
				// after the time. The links keep their names when it changes.
				return fs.SkipDir
			}
			if d.Type()&fs.ModeSymlink != 0 {
				if src.Origin == "feed" {
					return nil // feed directories never follow symlinks
				}
				st, err := os.Stat(p)
				switch {
				case err != nil:
					if isScenarioFile(p) {
						errs = append(errs, pathErr{p, err})
					}
				case st.Mode().IsRegular() && isScenarioFile(p):
					out = append(out, p)
				case st.IsDir() && !strings.HasPrefix(d.Name(), ".."):
					// Kubernetes links a directory of the ConfigMap. Links out of
					// the source, or back to where they are, are not followed.
					real, err := filepath.EvalSymlinks(p)
					if err != nil {
						errs = append(errs, pathErr{p, err})
					} else if rel, err := filepath.Rel(root, real); err != nil || !filepath.IsLocal(rel) || rel == "." {
						errs = append(errs, pathErr{p, errors.New("the link leads out of the scenario directory, or to it, and is not followed")})
					} else if !slices.Contains(via, real) && len(via) < maxLinkDepth {
						walk(into(p, real), append(via[:len(via):len(via)], real))
					}
				}
				return nil
			}
			// Only regular files: a FIFO or device named *.yaml would block
			// the loader on open.
			if d.Type().IsRegular() && isScenarioFile(p) {
				out = append(out, p)
			}
			return nil
		})
	}
	if src.Origin == "feed" {
		walk(src.Dir, nil)
	} else {
		walk(into(src.Dir, root), nil) // the directory may be a link itself
	}
	sort.Strings(out)
	return out, errs, rootOK
}

// into returns what makes WalkDir go into the directory real, which path may be a
// link to. Files keep the names that they have by the link. Windows does not go
// there by that name.
func into(path, real string) string {
	if runtime.GOOS == "windows" {
		if st, err := os.Lstat(path); err == nil && st.Mode()&fs.ModeSymlink == 0 {
			return path // no link
		}
		return real
	}
	return path + string(filepath.Separator) + "."
}

// maxLinkDepth bounds links to directories within directories reached by one.
const maxLinkDepth = 8

func isScenarioFile(p string) bool {
	return strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")
}

func readFile(src Source, f string) ([]byte, error) {
	var r io.ReadCloser
	var err error
	if src.FS != nil {
		r, err = src.FS.Open(f)
	} else {
		r, err = openRegular(f, src.Origin == "feed")
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	data, err := io.ReadAll(io.LimitReader(r, MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("file larger than %d bytes", MaxFileBytes)
	}
	return data, nil
}

// Watch reloads when files in the source directories change, with a
// debounce, and calls apply with each report. Directories that do not exist
// yet (or are added by a configuration reload) are picked up by a periodic
// rescan, so the first scenario an operator adds after boot is seen. The
// rescan also finds changes without an event: those made before watching
// began, and those the system dropped.
func (l *Loader) Watch(ctx context.Context, debounce time.Duration, apply func(LoadReport)) error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer func() { _ = w.Close() }()
	if debounce <= 0 {
		debounce = 500 * time.Millisecond
	}
	watched := map[string]bool{}
	arm := func() bool {
		added := false
		l.mu.Lock()
		srcs := l.opts.Sources
		l.mu.Unlock()
		for _, s := range srcs {
			if s.FS != nil || s.Dir == "" {
				continue
			}
			_ = filepath.WalkDir(s.Dir, func(p string, d fs.DirEntry, err error) error {
				if err == nil && d.IsDir() && !watched[p] {
					if w.Add(p) == nil {
						watched[p] = true
						added = true
					}
				}
				return nil
			})
		}
		return added
	}
	arm()
	rescan := time.NewTicker(5 * time.Second)
	defer rescan.Stop()
	var timer *time.Timer
	var fire <-chan time.Time
	kick := func() {
		if timer == nil {
			timer = time.NewTimer(debounce)
		} else {
			timer.Reset(debounce)
		}
		fire = timer.C
	}
	if l.changed() {
		kick()
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-rescan.C:
			if arm() || l.changed() {
				kick() // a new directory appeared: load what it holds
			}
		case ev, ok := <-w.Events:
			if !ok {
				return nil
			}
			if ev.Op&(fsnotify.Remove|fsnotify.Rename) != 0 {
				delete(watched, ev.Name)
			}
			kick()
		case err := <-w.Errors:
			if err != nil {
				l.log.Warn("scenario watcher error", "error", err.Error())
			}
		case <-fire:
			fire = nil
			arm()
			l.Reload(apply)
		}
	}
}

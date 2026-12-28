package bouncer

import (
	"context"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/pkg/client"
)

// CloudTarget is a remote block list (Cloudflare list, AWS WAF IP set).
type CloudTarget interface {
	Name() string
	// Max is the number of entries the target accepts.
	Max() int
	// Accepts reports whether the target holds this prefix (for example
	// an AWS IP set holds one address family).
	Accepts(p netip.Prefix) bool
	// Sync makes the remote list equal to want (CIDR strings). It reads the
	// current remote state itself, so manual drift is repaired.
	Sync(ctx context.Context, want []string) error
}

// CloudSync batches decision changes and reconciles a cloud target. Only
// block decisions on ip and cidr scopes are pushed: L7 scopes can only be
// enforced at L7.
type CloudSync struct {
	Target     CloudTarget
	AllowBroad bool
	Actions    []string // to block for; only block if there are none
	// Interval batches changes: the target is reconciled at most this
	// often (cloud APIs are rate limited).
	Interval time.Duration
	Log      *slog.Logger
	Now      func() time.Time

	mu      sync.Mutex
	byID    map[int64]client.Decision
	loaded  bool // a snapshot has arrived, so byID says what to block
	dirty   chan struct{}
	lastErr error
}

// NewCloudSync returns a cloud sync handler.
func NewCloudSync(t CloudTarget, interval time.Duration, allowBroad bool, log *slog.Logger) *CloudSync {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &CloudSync{Target: t, AllowBroad: allowBroad, Interval: interval, Log: log, Now: time.Now,
		byID: map[int64]client.Decision{}, dirty: make(chan struct{}, 1)}
}

func (s *CloudSync) mark() {
	select {
	case s.dirty <- struct{}{}:
	default:
	}
}

// Snapshot implements client.Handler.
func (s *CloudSync) Snapshot(ds []client.Decision) {
	s.mu.Lock()
	s.byID = map[int64]client.Decision{}
	for _, d := range ds {
		s.byID[d.ID] = d
	}
	s.loaded = true
	s.mu.Unlock()
	s.mark()
}

// Apply implements client.Handler.
func (s *CloudSync) Apply(added []client.Decision, deleted []client.Deleted) {
	s.mu.Lock()
	for _, x := range deleted {
		delete(s.byID, x.ID)
	}
	for _, d := range added {
		s.byID[d.ID] = d
	}
	s.mu.Unlock()
	s.mark()
}

// Desired returns the CIDRs to block, most recent decisions first when
// the target's limit is exceeded (newer threats matter more).
func (s *CloudSync) Desired() []string {
	now := s.Now()
	s.mu.Lock()
	ds := make([]client.Decision, 0, len(s.byID))
	for _, d := range s.byID {
		ds = append(ds, d)
	}
	s.mu.Unlock()
	sort.Slice(ds, func(i, j int) bool {
		if !ds[i].CreatedAt.Equal(ds[j].CreatedAt) {
			return ds[i].CreatedAt.After(ds[j].CreatedAt)
		}
		// A feed's decisions share a time. Without a fixed order the ones
		// kept at the limit would change with every sync.
		return ds[i].ID > ds[j].ID
	})
	seen := map[netip.Prefix]bool{}
	var out []string
	for _, d := range ds {
		if !enforces(s.Actions, d) {
			continue
		}
		e, err := ElementOf(d, now, s.AllowBroad)
		if err != nil {
			continue
		}
		for _, p := range client.Subtract(e.Prefix, client.ParseExcept(d.Except)) {
			if !s.Target.Accepts(p) || seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p.String())
		}
	}
	if m := s.Target.Max(); m > 0 && len(out) > m {
		s.Log.Warn("more blocked addresses than the target accepts; keeping the most recent", "want", len(out), "limit", m)
		out = out[:m]
	}
	// Newest first: a target that has to drop entries (for example for
	// operator items in a Cloudflare list) drops the oldest.
	return out
}

// Run reconciles on changes (batched to Interval) and at least every ten
// minutes, backing off exponentially on errors (rate limits included). It
// waits for the first snapshot: until then there is nothing to compare the
// remote list with, and syncing would empty it.
func (s *CloudSync) Run(ctx context.Context) {
	backoff := s.Interval
	next := time.NewTimer(0)
	defer next.Stop()
	periodic := time.NewTicker(10 * time.Minute)
	defer periodic.Stop()
	pending := true
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.dirty:
			pending = true
			continue
		case <-periodic.C:
			pending = true
			continue
		case <-next.C:
		}
		s.mu.Lock()
		loaded := s.loaded
		s.mu.Unlock()
		if !pending || !loaded {
			next.Reset(s.Interval)
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err := s.Target.Sync(cctx, s.Desired())
		cancel()
		s.mu.Lock()
		s.lastErr = err
		s.mu.Unlock()
		if err != nil {
			s.Log.Warn("cloud sync failed; retrying with backoff", "target", s.Target.Name(), "error", err.Error(), "retry_in", backoff.String())
			next.Reset(backoff)
			backoff = min(backoff*2, 15*time.Minute)
			continue
		}
		pending = false
		backoff = s.Interval
		next.Reset(s.Interval)
	}
}

// LastError returns the most recent sync error.
func (s *CloudSync) LastError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastErr
}

// diff returns entries to add and remove.
func diff(have, want []string) (add, remove []string) {
	h := make(map[string]bool, len(have))
	for _, x := range have {
		h[x] = true
	}
	w := make(map[string]bool, len(want))
	for _, x := range want {
		w[x] = true
		if !h[x] {
			add = append(add, x)
		}
	}
	for _, x := range have {
		if !w[x] {
			remove = append(remove, x)
		}
	}
	sort.Strings(add)
	sort.Strings(remove)
	return add, remove
}

// canonical normalises an address or CIDR string to a masked prefix.
func canonical(s string) string {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()).String()
	}
	return s
}

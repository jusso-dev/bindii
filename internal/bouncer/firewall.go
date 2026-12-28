package bouncer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/bindii/pkg/client"
)

// Runner runs a firewall command with optional standard input. Tests
// replace it to record commands without privileges.
type Runner interface {
	Run(ctx context.Context, stdin string, name string, args ...string) (string, error)
}

// ExecRunner runs real commands.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed binaries, validated arguments
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Backend applies a set of blocked addresses to a firewall.
type Backend interface {
	Name() string
	// Setup creates the bouncer's own table or sets and rules, as far as they
	// are missing. What is blocked stays so.
	Setup(ctx context.Context) error
	// Update removes rm and inserts (or refreshes the timeout of) add, in
	// one transaction where the backend allows, so a wider prefix replacing
	// a narrower one leaves no unblocked gap.
	Update(ctx context.Context, rm, add []Element) error
	// Replace makes the sets hold exactly elems, atomically where the
	// backend allows (no fail-open window during a resync).
	Replace(ctx context.Context, elems []Element) error
	// Teardown removes everything the bouncer created.
	Teardown(ctx context.Context) error
}

// Element is one blocked address or network with its remaining lifetime.
type Element struct {
	Prefix  netip.Prefix // a single address is a /32 or /128
	Timeout time.Duration
}

// Single reports whether the element is one address.
func (e Element) Single() bool { return e.Prefix.Bits() == e.Prefix.Addr().BitLen() }

func (e Element) String() string {
	if e.Single() {
		return e.Prefix.Addr().String()
	}
	return e.Prefix.String()
}

// Broad CIDR limits: shorter prefixes are refused unless allowed.
const (
	MinBitsV4 = 16
	MinBitsV6 = 32
)

// maxTimeout caps element timeouts (the kernel limit is far higher; a cap
// keeps a typo in a manual decision from blocking for years).
const maxTimeout = 365 * 24 * time.Hour

// ElementOf converts a decision to an element, validating it. It returns
// false for decisions a firewall cannot or must not enforce.
func ElementOf(d client.Decision, now time.Time, allowBroad bool) (Element, error) {
	var p netip.Prefix
	switch d.Scope {
	case "ip":
		a, err := netip.ParseAddr(d.Value)
		if err != nil || a.Zone() != "" {
			return Element{}, fmt.Errorf("invalid ip %q", d.Value)
		}
		a = a.Unmap()
		p = netip.PrefixFrom(a, a.BitLen())
	case "cidr":
		var err error
		p, err = netip.ParsePrefix(d.Value)
		if err != nil {
			return Element{}, fmt.Errorf("invalid cidr %q", d.Value)
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
		}
		p = p.Masked()
		min := MinBitsV4
		if p.Addr().Is6() {
			min = MinBitsV6
		}
		if p.Bits() < min && !allowBroad {
			return Element{}, fmt.Errorf("refusing broad cidr %s (shorter than /%d); set --allow-broad-cidrs to permit", p, min)
		}
	default:
		return Element{}, fmt.Errorf("scope %q cannot be enforced at L3/L4", d.Scope)
	}
	if !p.Addr().IsValid() || p.Addr().IsUnspecified() {
		return Element{}, fmt.Errorf("refusing %s", p)
	}
	t := d.ExpiresAt.Sub(now).Truncate(time.Second)
	if t < time.Second {
		return Element{}, errors.New("expired")
	}
	return Element{Prefix: p, Timeout: min(t, maxTimeout)}, nil
}

// Firewall keeps a backend in step with the Decision API. It implements
// client.Handler.
type Firewall struct {
	Backend    Backend
	AllowBroad bool
	Actions    []string // to block for; only block if there are none
	Log        *slog.Logger
	Now        func() time.Time

	mu   sync.Mutex
	byID map[int64]held
	// applied holds the elements in the kernel: the wanted prefixes with
	// any prefix covered by a wider one removed, each with the latest
	// expiry among the decisions it stands for.
	applied map[netip.Prefix]time.Time
	// stale is set when an update failed: what is in the kernel is unknown,
	// so the next one replaces everything instead of adding to it.
	stale   bool
	timer   *time.Timer
	stopped bool
	// life ends on Stop; every update runs under it.
	life context.Context
	end  context.CancelFunc
}

// firewallRetry is how soon a failed update is tried again.
const firewallRetry = 10 * time.Second

type held struct {
	prefixes []netip.Prefix // the decision's network minus its exceptions
	expires  time.Time
}

// NewFirewall returns a firewall handler.
func NewFirewall(b Backend, allowBroad bool, log *slog.Logger) *Firewall {
	life, end := context.WithCancel(context.Background())
	return &Firewall{Backend: b, AllowBroad: allowBroad, Log: log, Now: time.Now, byID: map[int64]held{}, applied: map[netip.Prefix]time.Time{}, life: life, end: end}
}

// desired collapses the held decisions into non-overlapping elements: a
// prefix covered by a wider held prefix is dropped (the wider one blocks
// it), so interval sets never see overlapping elements. A covered prefix
// that outlives its cover reappears when the cover is removed.
func (f *Firewall) desired() map[netip.Prefix]time.Time {
	now := f.Now()
	want := map[netip.Prefix]time.Time{}
	for id, h := range f.byID {
		if !h.expires.After(now.Add(time.Second)) {
			delete(f.byID, id)
			continue
		}
		for _, p := range h.prefixes {
			if t, ok := want[p]; !ok || h.expires.After(t) {
				want[p] = h.expires
			}
		}
	}
	ps := make([]netip.Prefix, 0, len(want))
	for p := range want {
		ps = append(ps, p)
	}
	// Widest first, so covers are kept before what they cover.
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Bits() != ps[j].Bits() {
			return ps[i].Bits() < ps[j].Bits()
		}
		return ps[i].Addr().Less(ps[j].Addr())
	})
	// A prefix is covered when masking it to any kept cover length gives
	// a kept cover: one map lookup per distinct cover length, not a scan.
	kept := map[netip.Prefix]time.Time{}
	covers := map[netip.Prefix]bool{}
	var coverBits [2][]int
	for _, p := range ps {
		fam := 0
		if p.Addr().Is6() {
			fam = 1
		}
		covered := false
		for _, b := range coverBits[fam] {
			if b >= p.Bits() {
				break // sorted ascending; only shorter covers can contain p
			}
			if q, err := p.Addr().Prefix(b); err == nil && covers[q] {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		kept[p] = want[p]
		if p.Bits() < p.Addr().BitLen() {
			covers[p] = true
			if n := len(coverBits[fam]); n == 0 || coverBits[fam][n-1] != p.Bits() {
				coverBits[fam] = append(coverBits[fam], p.Bits())
			}
		}
	}
	return kept
}

func (f *Firewall) elems(m map[netip.Prefix]time.Time) []Element {
	now := f.Now()
	out := make([]Element, 0, len(m))
	for p, exp := range m {
		out = append(out, Element{Prefix: p, Timeout: min(max(exp.Sub(now).Truncate(time.Second), time.Second), maxTimeout)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Prefix.String() < out[j].Prefix.String() })
	return out
}

// reconcileLocked moves the kernel from applied to the desired state.
func (f *Firewall) reconcileLocked(ctx context.Context) {
	want := f.desired()
	if f.stale {
		f.replaceLocked(ctx, want)
		return
	}
	now := f.Now()
	var rm []Element
	addM := map[netip.Prefix]time.Time{}
	for p, exp := range f.applied {
		if _, ok := want[p]; !ok && exp.After(now) {
			rm = append(rm, Element{Prefix: p})
		}
	}
	for p, exp := range want {
		if old, ok := f.applied[p]; !ok || !exp.Equal(old) {
			// New, extended or shortened: refresh the kernel timeout.
			addM[p] = exp
		}
	}
	add := f.elems(addM)
	if len(rm) > 0 || len(add) > 0 {
		if err := f.Backend.Update(ctx, rm, add); err != nil {
			f.Log.Warn("incremental firewall update failed; reloading the sets", "error", err.Error())
			f.replaceLocked(ctx, want)
			return
		}
	}
	f.applied = want
	f.armLocked(want)
}

// setupTime is how long making sure of the rules may take. "iptables -w" waits for
// as long as somebody else holds the lock, and the sets can be loaded without it.
var setupTime = 20 * time.Second

func (f *Firewall) setup(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, setupTime)
	defer cancel()
	return f.Backend.Setup(ctx)
}

// replaceLocked reloads the sets in full, and retries soon if that fails.
func (f *Firewall) replaceLocked(ctx context.Context, want map[netip.Prefix]time.Time) bool {
	err := f.Backend.Replace(ctx, f.elems(want))
	if err != nil && f.setup(ctx) == nil {
		// Somebody had flushed the firewall, and the bouncer's table with it.
		err = f.Backend.Replace(ctx, f.elems(want))
	}
	if err != nil {
		f.Log.Error("loading blocked addresses failed; retrying", "error", err.Error(), "retry_in", firewallRetry.String())
		f.stale, f.applied = true, map[netip.Prefix]time.Time{}
		f.scheduleLocked(firewallRetry)
		return false
	}
	f.stale, f.applied = false, want
	f.armLocked(want)
	return true
}

// armLocked schedules a reconcile when the earliest applied element
// expires, so a narrower prefix hidden behind a wider one is inserted
// when the wider one runs out, without waiting for the next change.
func (f *Firewall) armLocked(applied map[netip.Prefix]time.Time) {
	var next time.Time
	for _, exp := range applied {
		if next.IsZero() || exp.Before(next) {
			next = exp
		}
	}
	if next.IsZero() {
		f.scheduleLocked(0)
		return
	}
	// Reconcile just before the earliest element expires, so a narrower
	// prefix hidden behind it is in the kernel before the cover times out.
	f.scheduleLocked(max(next.Sub(f.Now())-2*time.Second, time.Second))
}

// Stop interrupts an update under way and prevents any more. Call it before
// removing the backend's sets, which an update would create again.
func (f *Firewall) Stop() {
	f.end()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = true
	f.scheduleLocked(0)
}

// scheduleLocked replaces the timer for the next reconcile; 0 clears it.
func (f *Firewall) scheduleLocked(in time.Duration) {
	if f.timer != nil {
		f.timer.Stop()
		f.timer = nil
	}
	if in <= 0 || f.stopped {
		return
	}
	f.timer = time.AfterFunc(in, func() {
		ctx, cancel := context.WithTimeout(f.life, time.Minute)
		defer cancel()
		f.mu.Lock()
		defer f.mu.Unlock()
		if !f.stopped { // the timer may have fired just before Stop
			f.reconcileLocked(ctx)
		}
	})
}

// hold returns what a decision blocks: its network minus allowlisted
// exceptions.
func (f *Firewall) hold(d client.Decision) (held, bool) {
	e, ok := f.accept(d)
	if !ok {
		return held{}, false
	}
	parts := client.Subtract(e.Prefix, client.ParseExcept(d.Except))
	if len(parts) == 0 {
		return held{}, false
	}
	return held{prefixes: parts, expires: d.ExpiresAt}, true
}

func (f *Firewall) accept(d client.Decision) (Element, bool) {
	if !enforces(f.Actions, d) {
		return Element{}, false
	}
	e, err := ElementOf(d, f.Now(), f.AllowBroad)
	if err != nil {
		if err.Error() != "expired" {
			f.Log.Warn("decision not applied", "id", d.ID, "error", err.Error())
		}
		return Element{}, false
	}
	return e, true
}

// Snapshot implements client.Handler: flush and reload.
func (f *Firewall) Snapshot(ds []client.Decision) {
	ctx, cancel := context.WithTimeout(f.life, 2*time.Minute)
	defer cancel()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.byID = map[int64]held{}
	for _, d := range ds {
		if h, ok := f.hold(d); ok {
			f.byID[d.ID] = h
		}
	}
	want := f.desired()
	// The sets may be there without the rules that use them: loading a
	// configuration for iptables removes only those.
	if err := f.setup(ctx); err != nil {
		f.Log.Warn("could not check the firewall rules", "backend", f.Backend.Name(), "error", err.Error())
	}
	if !f.replaceLocked(ctx, want) {
		return
	}
	f.Log.Info("firewall loaded", "backend", f.Backend.Name(), "elements", len(want))
}

// Apply implements client.Handler.
func (f *Firewall) Apply(added []client.Decision, deleted []client.Deleted) {
	ctx, cancel := context.WithTimeout(f.life, time.Minute)
	defer cancel()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range deleted {
		delete(f.byID, x.ID)
	}
	for _, d := range added {
		if h, ok := f.hold(d); ok {
			f.byID[d.ID] = h
		} else {
			delete(f.byID, d.ID)
		}
	}
	f.reconcileLocked(ctx)
}

// --- nftables ---

// NftTable is the bouncer's own table. Nothing outside it is touched.
const NftTable = "bindii"

// Nft drives nftables through the nft binary.
type Nft struct {
	Run Runner
	// Hook priority for the filter chain (before most user rules).
	Priority int
}

// Name implements Backend.
func (n *Nft) Name() string { return "nftables" }

// Setup creates table inet bindii with timeout sets and drop chains. The
// script is one atomic transaction. It never deletes the table: on a
// restart the existing elements keep blocking until the first snapshot
// replaces them, so there is no fail-open gap. The chains are flushed and
// their rules re-added, so a changed definition applies.
//
// "add table/set/chain" are no-ops for objects that already exist (only
// "create" fails with EEXIST), so Setup is idempotent across restarts; the
// integration test runs it twice against a live table.
//
// The CIDR sets are interval sets without auto-merge: overlapping
// prefixes are collapsed before insertion, so each element maps to exactly
// the decisions that cover it and can be deleted precisely.
func (n *Nft) Setup(ctx context.Context) error {
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\n", NftTable)
	for _, s := range []string{"blocked_v4 { type ipv4_addr; flags timeout; }", "blocked_v6 { type ipv6_addr; flags timeout; }",
		"blocked_v4_nets { type ipv4_addr; flags interval, timeout; }", "blocked_v6_nets { type ipv6_addr; flags interval, timeout; }"} {
		fmt.Fprintf(&b, "add set inet %s %s\n", NftTable, s)
	}
	for _, hook := range []string{"input", "forward"} {
		fmt.Fprintf(&b, "add chain inet %s %s { type filter hook %s priority %d; policy accept; }\n", NftTable, hook, hook, n.Priority)
		fmt.Fprintf(&b, "flush chain inet %s %s\n", NftTable, hook)
		for _, r := range []string{"ip saddr @blocked_v4 drop", "ip saddr @blocked_v4_nets drop", "ip6 saddr @blocked_v6 drop", "ip6 saddr @blocked_v6_nets drop"} {
			fmt.Fprintf(&b, "add rule inet %s %s %s\n", NftTable, hook, r)
		}
	}
	_, err := n.Run.Run(ctx, b.String(), "nft", "-f", "-")
	return err
}

func setFor(e Element) string {
	switch {
	case e.Prefix.Addr().Is4() && e.Single():
		return "blocked_v4"
	case e.Prefix.Addr().Is4():
		return "blocked_v4_nets"
	case e.Single():
		return "blocked_v6"
	}
	return "blocked_v6_nets"
}

// batch groups elements by set, in chunks, as nft script lines.
func nftLines(verb string, elems []Element, withTimeout bool) []string {
	groups := map[string][]string{}
	for _, e := range elems {
		s := e.String()
		if withTimeout {
			s += " timeout " + strconv.FormatInt(int64(e.Timeout/time.Second), 10) + "s"
		}
		groups[setFor(e)] = append(groups[setFor(e)], s)
	}
	names := make([]string, 0, len(groups))
	for k := range groups {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []string
	for _, set := range names {
		items := groups[set]
		for i := 0; i < len(items); i += 1000 {
			j := min(i+1000, len(items))
			out = append(out, fmt.Sprintf("%s element inet %s %s { %s }", verb, NftTable, set, strings.Join(items[i:j], ", ")))
		}
	}
	return out
}

// Update implements Backend in one nft transaction. Removed elements may
// already have timed out in the kernel, so each is first (re)added with a
// one-second timeout, which makes its delete always valid. Added elements
// are added, deleted and added again with their timeout: "add element"
// (unlike "create element") is a no-op for an existing element, so the
// delete cannot fail, and the final add sets the new timeout, which a
// plain re-add would not. Removals come first, so a wider prefix can
// replace the narrower ones it covers in the same transaction.
func (n *Nft) Update(ctx context.Context, rm, add []Element) error {
	if len(rm) == 0 && len(add) == 0 {
		return nil
	}
	var b strings.Builder
	short := make([]Element, len(rm))
	for i, e := range rm {
		short[i] = Element{Prefix: e.Prefix, Timeout: time.Second}
	}
	for _, l := range nftLines("add", short, true) {
		b.WriteString(l + "\n")
	}
	for _, l := range nftLines("delete", rm, false) {
		b.WriteString(l + "\n")
	}
	for _, l := range nftLines("add", add, false) {
		b.WriteString(l + "\n")
	}
	for _, l := range nftLines("delete", add, false) {
		b.WriteString(l + "\n")
	}
	for _, l := range nftLines("add", add, true) {
		b.WriteString(l + "\n")
	}
	_, err := n.Run.Run(ctx, b.String(), "nft", "-f", "-")
	return err
}

// Replace implements Backend: flush and reload in one transaction, so the
// sets are never empty in between.
func (n *Nft) Replace(ctx context.Context, elems []Element) error {
	var b strings.Builder
	for _, s := range []string{"blocked_v4", "blocked_v6", "blocked_v4_nets", "blocked_v6_nets"} {
		fmt.Fprintf(&b, "flush set inet %s %s\n", NftTable, s)
	}
	for _, l := range nftLines("add", elems, true) {
		b.WriteString(l + "\n")
	}
	_, err := n.Run.Run(ctx, b.String(), "nft", "-f", "-")
	return err
}

// Teardown implements Backend: removes the whole table.
func (n *Nft) Teardown(ctx context.Context) error {
	_, err := n.Run.Run(ctx, "", "nft", "delete", "table", "inet", NftTable)
	if err != nil && strings.Contains(err.Error(), "No such file") {
		return nil
	}
	return err
}

// --- ipset + iptables fallback ---

// Ipset names and the iptables chain the fallback owns.
const (
	IpsetV4    = "bindii-v4"
	IpsetV6    = "bindii-v6"
	IpsetV4Net = "bindii-v4-nets"
	IpsetV6Net = "bindii-v6-nets"
	IptChain   = "BINDII"
)

// Ipset drives ipset and iptables/ip6tables. It owns its ipsets and the
// BINDII chain, plus one jump rule in INPUT and FORWARD.
type Ipset struct{ Run Runner }

// Name implements Backend.
func (i *Ipset) Name() string { return "ipset" }

func ipsetFor(e Element) string {
	switch {
	case e.Prefix.Addr().Is4() && e.Single():
		return IpsetV4
	case e.Prefix.Addr().Is4():
		return IpsetV4Net
	case e.Single():
		return IpsetV6
	}
	return IpsetV6Net
}

const (
	// ipsetMaxElem is the size limit of each set; ipset's default of 65536
	// is below the decision store's.
	ipsetMaxElem = 1 << 20
	// ipsetMaxTimeout is the longest timeout ipset accepts, in seconds
	// (about 24 days). Resyncs renew longer decisions.
	ipsetMaxTimeout = 2147483
)

type ipsetDef struct{ name, typ, family string }

var ipsets = []ipsetDef{
	{IpsetV4, "hash:ip", "inet"}, {IpsetV4Net, "hash:net", "inet"},
	{IpsetV6, "hash:ip", "inet6"}, {IpsetV6Net, "hash:net", "inet6"},
}

func (d ipsetDef) create(name string) string {
	return fmt.Sprintf("create %s %s family %s timeout 0 maxelem %d -exist", name, d.typ, d.family, ipsetMaxElem)
}

func ipsetAdd(set string, e Element) string {
	return fmt.Sprintf("add %s %s timeout %d", set, e.String(), min(int64(e.Timeout/time.Second), ipsetMaxTimeout))
}

// Setup implements Backend.
func (i *Ipset) Setup(ctx context.Context) error {
	for _, set := range ipsets {
		if _, err := i.Run.Run(ctx, set.create(set.name)+"\n", "ipset", "restore", "-exist"); err != nil {
			// -exist does not cover a set made with other parameters (by an
			// earlier version). It still blocks, so keep it: the first
			// snapshot swaps in one made with these.
			names, lerr := i.Run.Run(ctx, "", "ipset", "list", "-n")
			if lerr != nil || !slices.Contains(strings.Fields(names), set.name) {
				return err
			}
		}
	}
	for _, fam := range []struct{ bin, v, n string }{{"iptables", IpsetV4, IpsetV4Net}, {"ip6tables", IpsetV6, IpsetV6Net}} {
		// Own chain with drops for both sets. Missing rules are appended;
		// the chain is never flushed, so a restart has no fail-open gap.
		_, _ = i.Run.Run(ctx, "", fam.bin, "-w", "-N", IptChain)
		for _, set := range []string{fam.v, fam.n} {
			rule := []string{"-w", "-C", IptChain, "-m", "set", "--match-set", set, "src", "-j", "DROP"}
			if _, err := i.Run.Run(ctx, "", fam.bin, rule...); err != nil {
				rule[1] = "-A"
				if _, err := i.Run.Run(ctx, "", fam.bin, rule...); err != nil {
					return err
				}
			}
		}
		for _, hook := range []string{"INPUT", "FORWARD"} {
			if _, err := i.Run.Run(ctx, "", fam.bin, "-w", "-C", hook, "-j", IptChain); err != nil {
				if _, err := i.Run.Run(ctx, "", fam.bin, "-w", "-I", hook, "1", "-j", IptChain); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (i *Ipset) restore(ctx context.Context, lines []string) error {
	for k := 0; k < len(lines); k += 5000 {
		j := min(k+5000, len(lines))
		if _, err := i.Run.Run(ctx, strings.Join(lines[k:j], "\n")+"\n", "ipset", "restore", "-exist"); err != nil {
			return err
		}
	}
	return nil
}

// Update implements Backend: adds first (-exist replaces the timeout of
// present entries), then removals, so no address is briefly unblocked;
// hash:net sets accept overlapping entries. Removing an entry that already
// timed out is ignored with -exist.
func (i *Ipset) Update(ctx context.Context, rm, add []Element) error {
	lines := make([]string, 0, len(rm)+len(add))
	for _, e := range add {
		lines = append(lines, ipsetAdd(ipsetFor(e), e))
	}
	for _, e := range rm {
		lines = append(lines, fmt.Sprintf("del %s %s", ipsetFor(e), e.String()))
	}
	return i.restore(ctx, lines)
}

// Replace implements Backend: each set is rebuilt in a temporary set and
// swapped in atomically, then the temporary set is destroyed.
func (i *Ipset) Replace(ctx context.Context, elems []Element) error {
	for _, set := range ipsets {
		tmp := set.name + "-tmp"
		// Left over from an interrupted reload, perhaps by another version.
		_, _ = i.Run.Run(ctx, "", "ipset", "destroy", tmp)
		lines := []string{set.create(tmp), "flush " + tmp}
		for _, e := range elems {
			if ipsetFor(e) == set.name {
				lines = append(lines, ipsetAdd(tmp, e))
			}
		}
		if err := i.restore(ctx, lines); err != nil {
			return err
		}
		if _, err := i.Run.Run(ctx, "", "ipset", "swap", tmp, set.name); err != nil {
			return err
		}
		_, _ = i.Run.Run(ctx, "", "ipset", "destroy", tmp)
	}
	return nil
}

// Teardown implements Backend: removes the jump rules, the chain and the
// sets, and nothing else.
func (i *Ipset) Teardown(ctx context.Context) error {
	for _, bin := range []string{"iptables", "ip6tables"} {
		for _, hook := range []string{"INPUT", "FORWARD"} {
			for {
				if _, err := i.Run.Run(ctx, "", bin, "-w", "-D", hook, "-j", IptChain); err != nil {
					break
				}
			}
		}
		_, _ = i.Run.Run(ctx, "", bin, "-w", "-F", IptChain)
		_, _ = i.Run.Run(ctx, "", bin, "-w", "-X", IptChain)
	}
	for _, d := range ipsets {
		_, _ = i.Run.Run(ctx, "", "ipset", "destroy", d.name)
	}
	// Each step above fails when there is nothing to remove, so look at what
	// is left instead.
	names, err := i.Run.Run(ctx, "", "ipset", "list", "-n")
	if err != nil {
		return err
	}
	for _, d := range ipsets {
		if slices.Contains(strings.Fields(names), d.name) {
			return fmt.Errorf("ipset %s could not be removed (root is required)", d.name)
		}
	}
	return nil
}

// Uninstall removes what the bouncer owns in the preferred backend, or, with
// "auto", in every one this host has: the bouncer may have been run with
// another --backend than the one that would be picked now.
func Uninstall(ctx context.Context, r Runner, prefer string) (removed []string, err error) {
	var backends []Backend
	if prefer == "" || prefer == "auto" {
		for _, p := range []struct {
			b     Backend
			probe []string
		}{{&Nft{Run: r}, []string{"nft", "list", "tables"}}, {&Ipset{Run: r}, []string{"ipset", "list", "-n"}}} {
			if _, perr := r.Run(ctx, "", p.probe[0], p.probe[1:]...); perr == nil {
				backends = append(backends, p.b)
			} else if !errors.Is(perr, exec.ErrNotFound) {
				// Installed, but it cannot say what is there: not a success.
				err = errors.Join(err, fmt.Errorf("%s: %w", p.b.Name(), perr))
			}
		}
		if len(backends) == 0 && err == nil {
			return nil, errNoBackend
		}
	} else {
		b, err := DetectBackend(ctx, r, prefer)
		if err != nil {
			return nil, err
		}
		backends = []Backend{b}
	}
	for _, b := range backends {
		if terr := b.Teardown(ctx); terr != nil {
			err = errors.Join(err, fmt.Errorf("%s: %w", b.Name(), terr))
			continue
		}
		removed = append(removed, b.Name())
	}
	return removed, err
}

var errNoBackend = errors.New("neither nftables (nft) nor ipset is available")

// DetectBackend picks nftables when the nft binary works, else ipset.
func DetectBackend(ctx context.Context, r Runner, prefer string) (Backend, error) {
	switch prefer {
	case "nftables":
		return &Nft{Run: r, Priority: -10}, nil
	case "ipset":
		return &Ipset{Run: r}, nil
	case "", "auto":
	default:
		return nil, fmt.Errorf("unknown backend %q", prefer)
	}
	if _, err := r.Run(ctx, "", "nft", "list", "tables"); err == nil {
		return &Nft{Run: r, Priority: -10}, nil
	}
	if _, err := r.Run(ctx, "", "ipset", "version"); err == nil {
		return &Ipset{Run: r}, nil
	}
	return nil, errNoBackend
}

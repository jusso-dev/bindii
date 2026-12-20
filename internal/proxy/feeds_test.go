package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/bindii/internal/config"
	"github.com/jusso-dev/bindii/internal/decision"
	"github.com/jusso-dev/bindii/internal/feeds"
	"github.com/jusso-dev/bindii/internal/identity"
	"github.com/jusso-dev/bindii/internal/scenario"
	"github.com/jusso-dev/bindii/internal/scoring"
)

func feedService(t *testing.T) (*FeedService, *decision.Store) {
	t.Helper()
	cfg := testDefaults()
	store := decision.NewStore(decision.Options{})
	f, err := NewFeedService(&cfg, func() *decision.Store { return store }, nil, nil, FeedOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return f, store
}

func ind(kind feeds.IndicatorKind, v, action string) feeds.Indicator {
	return feeds.Indicator{Kind: kind, Value: v, Action: action}
}

func TestFeedIndicatorsBecomeDecisions(t *testing.T) {
	f, store := feedService(t)
	exp := time.Now().Add(48 * time.Hour)
	err := f.Activate(feeds.Activation{Source: "intel", Version: "1", ExpiresAt: exp, Indicators: []feeds.Indicator{
		ind(feeds.KindIPv4, "203.0.113.7/32", ""),
		ind(feeds.KindIPv4, "198.51.100.0/24", "tarpit"),
		ind(feeds.KindASN, "64500", ""),
		ind(feeds.KindJA4, "t13d1516h2_8daaf6152771_e5627efa2ab1", ""),
	}})
	if err != nil {
		t.Fatal(err)
	}
	all, _ := store.List(context.Background(), decision.Filter{IncludeShadow: true})
	if len(all) != 3 {
		t.Fatalf("decisions: %+v", all)
	}
	for _, d := range all {
		if d.Origin != decision.OriginFeed || d.Scenario != "feed/intel" || !d.ExpiresAt.Equal(exp) {
			t.Fatalf("decision fields: %+v", d)
		}
		if d.Scope == decision.ScopeCIDR && d.Action != "tarpit" {
			t.Fatal("indicator action ignored")
		}
		if d.Scope == decision.ScopeIP && (d.Value != "203.0.113.7" || d.Action != "block") {
			t.Fatalf("ip decision: %+v", d)
		}
		if d.Scope == decision.ScopeASN && d.Action != "challenge" {
			t.Fatalf("ASN indicators default to challenge: %+v", d)
		}
	}
	// JA4 never becomes a decision.
	for _, d := range all {
		if d.Scope == decision.ScopeJA4 {
			t.Fatal("JA4 indicator created a blocking decision")
		}
	}
	// A new version without the CIDR removes its decision.
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "2", ExpiresAt: exp, Indicators: []feeds.Indicator{ind(feeds.KindIPv4, "203.0.113.7/32", "")}})
	if all, _ := store.List(context.Background(), decision.Filter{IncludeShadow: true}); len(all) != 1 {
		t.Fatalf("stale feed decisions kept: %+v", all)
	}
	// Deactivation removes everything.
	f.Deactivate("intel")
	if store.Len() != 0 {
		t.Fatal("decisions left after deactivation")
	}
}

func TestStagedFeedIsShadow(t *testing.T) {
	f, store := feedService(t)
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "1", Shadow: true, ExpiresAt: time.Now().Add(time.Hour),
		Indicators: []feeds.Indicator{ind(feeds.KindIPv4, "203.0.113.7/32", "")}})
	d, ok := store.Lookup(identity.Client{IP: netip.MustParseAddr("203.0.113.7")}, "")
	if !ok || !d.Shadow {
		t.Fatalf("staged feed decision must be shadow: %+v", d)
	}
	// Promotion re-activates without shadow: the decision is upgraded.
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "1", ExpiresAt: time.Now().Add(time.Hour),
		Indicators: []feeds.Indicator{ind(feeds.KindIPv4, "203.0.113.7/32", "")}})
	if d, _ := store.Lookup(identity.Client{IP: netip.MustParseAddr("203.0.113.7")}, ""); d.Shadow {
		t.Fatal("promotion did not enforce")
	}
}

func TestJA4IntelIsScoreOnly(t *testing.T) {
	set := &IntelSet{JA4: map[string]string{"t13dX": "intel"}, Correlation: map[string]string{}, Weight: 30, Shadow: map[string]bool{}}
	c := identity.Client{JA4: "t13dX"}
	// Alone, or with negligible behaviour, it stays below the challenge
	// threshold.
	for _, base := range []float64{0, 0.1, 19} {
		if r := set.apply(c, scoring.Result{Score: base}, 40); r.Score >= 40 {
			t.Fatalf("JA4 with behaviour %.1f scored %.1f", base, r.Score)
		}
	}
	// With real behaviour it tips over: at most half the threshold added.
	r := set.apply(c, scoring.Result{Score: 25}, 40)
	if r.Score != 45 {
		t.Fatalf("JA4 with behaviour scored %.1f", r.Score)
	}
	// Staged sources do not score.
	set.Shadow["intel"] = true
	if r := set.apply(c, scoring.Result{Score: 25}, 40); r.Score != 25 {
		t.Fatal("staged JA4 indicators scored")
	}
}

func TestBreakerSpikeRollsBackRecentFeed(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeEnforce
	cfg.Rollback.MinRequests = 50
	cfg.Rollback.Window = config.Duration(time.Minute)
	e, g, _ := gateEngine(t, cfg, false)
	f, store := feedService(t)
	g.followStore(store)
	dec := &DeceptionService{}
	dec.store.Store(&StoreBackend{Store: store})
	e.AddStageFirst(&deceptionStage{d: dec})

	// A real offline feed with two versions: v1 benign, v2 just activated.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	in := t.TempDir()
	src := feeds.Source{Name: "intel", Path: in, Trusted: []feeds.PublicKey{{ID: feeds.KeyID(pub), Key: pub}},
		Subscribe: map[feeds.IndicatorKind]bool{feeds.KindIPv4: true}}
	f.Updater = feeds.NewUpdater(t.TempDir(), feeds.Settings{Limits: feeds.DefaultLimits()}, []feeds.Source{src}, f, nil)
	wireFeeds(g, dec, f)
	write := func(v string, ips string) {
		m := &feeds.Manifest{Feed: "intel", Version: v, CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(24 * time.Hour)}
		files := map[string][]byte{"indicators/ipv4.txt": []byte(ips)}
		raw, err := feeds.Build(m, files, func(m *feeds.Manifest) error { return feeds.Sign(m, priv) })
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		_ = feeds.Pack(&buf, raw, files)
		_ = os.WriteFile(filepath.Join(in, v+".bundle.tar.zst"), buf.Bytes(), 0o600)
	}
	write("1.0.0", "192.0.2.1\n")
	if err := f.Updater.Update(context.Background(), "intel", false); err != nil {
		t.Fatal(err)
	}
	write("1.0.1", "192.0.2.1\n203.0.113.0/24\n")
	if err := f.Updater.Update(context.Background(), "intel", false); err != nil {
		t.Fatal(err)
	}
	// The poisoned v2 blocks a whole /24: a spike, attributed to the
	// feed's decisions, trips the breaker.
	h := e.Handler(okHandler())
	for i := 0; i < 100; i++ {
		send(h, fmt.Sprintf("203.0.113.%d", i), "", "/")
	}
	last := time.Now()
	g.tick(&last)
	if !g.ForcedShadow() {
		t.Fatalf("breaker did not trip: %+v", g.Breaker.Rates())
	}
	st, _ := f.Updater.Store().LoadState("intel")
	if st.Current != "1.0.0" || st.Rejected["1.0.1"] == "" {
		t.Fatalf("feed not rolled back automatically: %+v", st)
	}
	if _, ok := store.Lookup(identity.Client{IP: netip.MustParseAddr("203.0.113.50")}, ""); ok {
		t.Fatal("poisoned feed decisions still present after rollback")
	}
}

func TestStagedFeedSpikeBlocksPromotion(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeEnforce
	cfg.Rollback.MinRequests = 50
	cfg.Rollback.Window = config.Duration(time.Minute)
	e, g, _ := gateEngine(t, cfg, false)
	f, store := feedService(t)
	g.followStore(store)
	dec := &DeceptionService{}
	b := &StoreBackend{Store: store}
	dec.store.Store(b)
	e.AddStageFirst(&deceptionStage{d: dec})

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	in := t.TempDir()
	src := feeds.Source{Name: "intel", Path: in, Trusted: []feeds.PublicKey{{ID: feeds.KeyID(pub), Key: pub}},
		Subscribe: map[feeds.IndicatorKind]bool{feeds.KindIPv4: true}}
	f.Updater = feeds.NewUpdater(t.TempDir(), feeds.Settings{Limits: feeds.DefaultLimits(), Staged: true, StagingPeriod: 0}, []feeds.Source{src}, f, nil)
	wireFeeds(g, dec, f)
	m := &feeds.Manifest{Feed: "intel", Version: "1.0.0", CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(24 * time.Hour)}
	files := map[string][]byte{"indicators/ipv4.txt": []byte("203.0.113.0/24\n")}
	raw, _ := feeds.Build(m, files, func(m *feeds.Manifest) error { return feeds.Sign(m, priv) })
	var buf bytes.Buffer
	_ = feeds.Pack(&buf, raw, files)
	_ = os.WriteFile(filepath.Join(in, "v1.bundle.tar.zst"), buf.Bytes(), 0o600)
	if err := f.Updater.Update(context.Background(), "intel", false); err != nil {
		t.Fatal(err)
	}
	// Staged: the poisoned /24 is shadow, so traffic passes.
	h := e.Handler(okHandler())
	for i := 0; i < 100; i++ {
		if code := send(h, fmt.Sprintf("203.0.113.%d", i), "", "/"); code != 200 {
			t.Fatalf("staged feed enforced: %d", code)
		}
	}
	// At promotion the staged spike is judged: not promoted, rolled back.
	f.Updater.Tick()
	st, _ := f.Updater.Store().LoadState("intel")
	if st.Phase == feeds.PhaseActive || st.Rejected["1.0.0"] == "" {
		t.Fatalf("poisoned staged feed promoted: %+v", st)
	}
	if _, ok := store.Lookup(identity.Client{IP: netip.MustParseAddr("203.0.113.9")}, ""); ok {
		t.Fatal("decisions of the rejected staged feed remain")
	}
}

func TestFeedDecisionsReconciledAfterRestart(t *testing.T) {
	f, store := feedService(t)
	exp := time.Now().Add(time.Hour)
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "1", ExpiresAt: exp, Indicators: []feeds.Indicator{
		ind(feeds.KindIPv4, "203.0.113.7/32", ""), ind(feeds.KindIPv4, "203.0.113.8/32", "")}})
	// A new process (empty memory) activates a version without .8.
	cfg := testDefaults()
	f2, err := NewFeedService(&cfg, func() *decision.Store { return store }, nil, nil, FeedOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = f2.Activate(feeds.Activation{Source: "intel", Version: "2", ExpiresAt: exp, Indicators: []feeds.Indicator{ind(feeds.KindIPv4, "203.0.113.7/32", "")}})
	if _, ok := store.Lookup(identity.Client{IP: netip.MustParseAddr("203.0.113.8")}, ""); ok {
		t.Fatal("stale feed decision survived a restart")
	}
}

func TestStagedVersionKeepsPreviousDecisions(t *testing.T) {
	f, store := feedService(t)
	exp := time.Now().Add(time.Hour)
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "1", ExpiresAt: exp, Indicators: []feeds.Indicator{ind(feeds.KindIPv4, "203.0.113.7/32", "")}})
	// A staged "remove everything" version must not disable protection.
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "2", Shadow: true, ExpiresAt: exp})
	if d, ok := store.Lookup(identity.Client{IP: netip.MustParseAddr("203.0.113.7")}, ""); !ok || d.Shadow {
		t.Fatal("staged empty version removed the enforced decision")
	}
	// Promotion applies the removal.
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "2", ExpiresAt: exp})
	if _, ok := store.Lookup(identity.Client{IP: netip.MustParseAddr("203.0.113.7")}, ""); ok {
		t.Fatal("promotion did not apply the removal")
	}
}

func TestUnrelatedSpikeKeepsRecentFeed(t *testing.T) {
	cfg := testDefaults()
	cfg.Mode = config.ModeEnforce
	cfg.Rollback.MinRequests = 50
	cfg.Rollback.Window = config.Duration(time.Minute)
	e, g, _ := gateEngine(t, cfg, false)
	f, store := feedService(t)
	g.followStore(store)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	in := t.TempDir()
	src := feeds.Source{Name: "intel", Path: in, Trusted: []feeds.PublicKey{{ID: feeds.KeyID(pub), Key: pub}},
		Subscribe: map[feeds.IndicatorKind]bool{feeds.KindIPv4: true}}
	f.Updater = feeds.NewUpdater(t.TempDir(), feeds.Settings{Limits: feeds.DefaultLimits()}, []feeds.Source{src}, f, nil)
	wireFeeds(g, &DeceptionService{}, f)
	m := &feeds.Manifest{Feed: "intel", Version: "1.0.0", CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(24 * time.Hour)}
	files := map[string][]byte{"indicators/ipv4.txt": []byte("192.0.2.1\n")}
	raw, _ := feeds.Build(m, files, func(m *feeds.Manifest) error { return feeds.Sign(m, priv) })
	var buf bytes.Buffer
	_ = feeds.Pack(&buf, raw, files)
	_ = os.WriteFile(filepath.Join(in, "v1.bundle.tar.zst"), buf.Bytes(), 0o600)
	_ = f.Updater.Update(context.Background(), "intel", false)
	// A spike from something else (the test stage's scenario).
	h := e.Handler(okHandler())
	for i := 0; i < 100; i++ {
		send(h, fmt.Sprintf("203.0.113.%d", i), "block", "/")
	}
	last := time.Now()
	g.tick(&last)
	if !g.ForcedShadow() {
		t.Fatal("breaker did not trip")
	}
	if st, _ := f.Updater.Store().LoadState("intel"); st.Current != "1.0.0" {
		t.Fatalf("feed rolled back for a spike it did not cause: %+v", st)
	}
}

const feedScenario = `name: community/probe
type: trigger
version: %d
filter: evt.Path == "/wp-login.php"
groupby: evt.Client.IP
decision: {action: tarpit, duration: 1h}
`

func TestRollbackRemovesScenarioDecisions(t *testing.T) {
	f, store := feedService(t)
	exp := time.Now().Add(time.Hour)
	sc := map[string][]byte{"probe.yaml": []byte(fmt.Sprintf(feedScenario, 1))}
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "1", ExpiresAt: exp, Scenarios: sc})
	// The scenario made a decision.
	now := time.Now()
	_, _ = store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113.20", Action: "tarpit",
		Scenario: "community/probe", Reason: FeedReasonPrefix + "intel", Origin: decision.OriginFeed, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	// Another source's decision under the same scenario name survives.
	_, _ = store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113.21", Action: "tarpit",
		Scenario: "community/probe", Reason: FeedReasonPrefix + "other", Origin: decision.OriginFeed, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	// Rollback to a version without the scenario.
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "0", ExpiresAt: exp, Reset: true})
	if _, ok := store.Lookup(identity.Client{IP: netip.MustParseAddr("203.0.113.20")}, ""); ok {
		t.Fatal("decision made by a rolled-back feed scenario survived")
	}
	if _, ok := store.Lookup(identity.Client{IP: netip.MustParseAddr("203.0.113.21")}, ""); !ok {
		t.Fatal("another source's decision with the same scenario name was deleted")
	}
}

func TestStagedScenarioRunsBesideLive(t *testing.T) {
	cfg := testDefaults()
	cfg.Feeds.Enabled = true
	f, _ := feedService(t)
	f.Updater = feeds.NewUpdater(FeedRoot(&cfg), feeds.Settings{Limits: feeds.DefaultLimits()}, nil, f, nil)
	exp := time.Now().Add(time.Hour)
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "1", ExpiresAt: exp,
		Scenarios: map[string][]byte{"probe.yaml": []byte(fmt.Sprintf(feedScenario, 1))}})
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "2", Shadow: true, ExpiresAt: exp,
		Scenarios: map[string][]byte{"probe.yaml": []byte(fmt.Sprintf(feedScenario, 1))}})
	l := scenario.NewLoader(LoaderOptionsFromConfig(&cfg, nil))
	rep := l.Load()
	names := map[string]bool{}
	for _, sc := range rep.Loaded {
		names[sc.Name] = true
	}
	if !names["community/probe"] || !names["community/probe@staged"] {
		t.Fatalf("staged copy must run beside the live one (same name and version): %v errs %v", names, rep.Errors)
	}
	if !f.ScenarioShadow(filepath.Join(f.Updater.Store().StagedScenarioDir(), "intel", "probe.yaml")) {
		t.Fatal("staged scenario matches not marked shadow")
	}
	if !f.ScenarioStaged("community/probe@staged") || f.ScenarioStaged("community/probe") {
		t.Fatal("staged attribution")
	}
}

func TestStartSweepsUnownedFeedContent(t *testing.T) {
	cfg := testDefaults()
	store := decision.NewStore(decision.Options{})
	now := time.Now()
	_, _ = store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113.30", Action: "block",
		Scenario: "feed/gone", Origin: decision.OriginFeed, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	f, err := NewFeedService(&cfg, func() *decision.Store { return store }, nil, nil, FeedOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(f.Updater.Store().ScenarioDir(), "gone"), 0o700)
	f.Start(false)
	if store.Len() != 0 {
		t.Fatal("feed decisions kept with feeds disabled")
	}
	if _, err := os.Stat(filepath.Join(f.Updater.Store().ScenarioDir(), "gone")); err == nil {
		t.Fatal("stale scenario mirror kept")
	}
}

func TestStagedCopyFollowsOperatorDisable(t *testing.T) {
	cfg := testDefaults()
	cfg.Feeds.Enabled = true
	cfg.Scenarios.Disabled = []string{"community/probe"}
	f, _ := feedService(t)
	f.Updater = feeds.NewUpdater(FeedRoot(&cfg), feeds.Settings{Limits: feeds.DefaultLimits()}, nil, f, nil)
	exp := time.Now().Add(time.Hour)
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "2", Shadow: true, ExpiresAt: exp,
		Scenarios: map[string][]byte{"probe.yaml": []byte(fmt.Sprintf(feedScenario, 1))}})
	rep := scenario.NewLoader(LoaderOptionsFromConfig(&cfg, nil)).Load()
	for _, sc := range rep.Loaded {
		if sc.Name == "community/probe@staged" && !sc.Disabled {
			t.Fatal("operator disable not applied to the staged copy")
		}
	}
}

func TestSweepRemovesScenarioDecisionsOfRemovedSource(t *testing.T) {
	cfg := testDefaults()
	cfg.Feeds.Enabled = true
	store := decision.NewStore(decision.Options{})
	now := time.Now()
	_, _ = store.Add(context.Background(), decision.Decision{Scope: decision.ScopeIP, Value: "203.0.113.31", Action: "tarpit",
		Scenario: "community/probe", Reason: FeedReasonPrefix + "gone", Origin: decision.OriginFeed, CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	f, err := NewFeedService(&cfg, func() *decision.Store { return store }, nil, nil, FeedOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.sweep(true)
	if store.Len() != 0 {
		t.Fatal("scenario decision of a removed source survived the sweep")
	}
}

func TestRealStagedMatchIsShadowWithSource(t *testing.T) {
	// A staged scenario loaded through the real loader carries a Source
	// that ScenarioShadow and SourceOfFile recognise.
	cfg := testDefaults()
	cfg.Feeds.Enabled = true
	f, _ := feedService(t)
	f.Updater = feeds.NewUpdater(FeedRoot(&cfg), feeds.Settings{Limits: feeds.DefaultLimits()}, nil, f, nil)
	_ = f.Activate(feeds.Activation{Source: "intel", Version: "2", Shadow: true, ExpiresAt: time.Now().Add(time.Hour),
		Scenarios: map[string][]byte{"probe.yaml": []byte(fmt.Sprintf(feedScenario, 1))}})
	rep := scenario.NewLoader(LoaderOptionsFromConfig(&cfg, nil)).Load()
	for _, sc := range rep.Loaded {
		if sc.Name != "community/probe@staged" {
			continue
		}
		if !f.ScenarioShadow(sc.Source) || f.SourceOfFile(sc.Source) != "intel" {
			t.Fatalf("loader source %q not recognised", sc.Source)
		}
		return
	}
	t.Fatal("staged scenario not loaded")
}

// The community feed (collab) contributes address decisions only, with
// origin collab and the non-blocking community action.
func TestCommunityFeedIsAddressOnlyAndNonBlocking(t *testing.T) {
	f, store := feedService(t)
	exp := time.Now().Add(48 * time.Hour)
	err := f.Activate(feeds.Activation{Source: config.CommunityFeedName, Version: "1", ExpiresAt: exp,
		Scenarios: map[string][]byte{"x.yaml": []byte(feedScenario)},
		Indicators: []feeds.Indicator{
			ind(feeds.KindIPv4, "203.0.113.7/32", ""),
			ind(feeds.KindIPv6, "2001:db8::/48", "block"),
			ind(feeds.KindASN, "64500", ""),
		}})
	if err != nil {
		t.Fatal(err)
	}
	all, _ := store.List(context.Background(), decision.Filter{IncludeShadow: true})
	if len(all) != 2 {
		t.Fatalf("community decisions: %+v", all)
	}
	for _, d := range all {
		if d.Origin != decision.OriginCollab || d.Action != "challenge" || d.Scope == decision.ScopeASN {
			t.Fatalf("community decision: %+v", d)
		}
	}
	if _, err := os.Stat(filepath.Join(f.Updater.Store().ScenarioDir(), config.CommunityFeedName, "x.yaml")); err == nil {
		t.Fatal("community feed installed a scenario")
	}
}

package admin

import (
	"context"
	"time"

	"github.com/jusso-dev/bindii/internal/decision"
)

// Status is the overview returned by GET /admin/v1/status.
type Status struct {
	Version   string            `json:"version"`
	Commit    string            `json:"commit,omitempty"`
	StartedAt time.Time         `json:"started_at"`
	Uptime    string            `json:"uptime"`
	Mode      string            `json:"mode"`
	Health    map[string]string `json:"health"` // component -> ok | degraded: reason
	// Inspection is set while the circuit breaker is open: InspectionBypassed
	// or InspectionRefused.
	Inspection string `json:"inspection,omitempty"`
	Requests   uint64 `json:"requests"`
	// Window counts the last 24 hours (or since start).
	Window    WindowCounts   `json:"window"`
	Decisions DecisionCounts `json:"decisions"`
	Feeds     []FeedStatus   `json:"feeds"`
	Tarpit    TarpitStatus   `json:"tarpit"`
	Rollback  RollbackStatus `json:"rollback"`
	// CanaryReuse is how often someone came back with the secret of a decoy.
	CanaryReuse uint64 `json:"canary_reuse,omitempty"`
}

// What happens to requests while they cannot be inspected.
const (
	InspectionBypassed = "bypassed" // they pass (fail_mode: open)
	InspectionRefused  = "refused"  // they get a 503 (fail_mode: closed)
)

// WindowCounts are rolling counters.
type WindowCounts struct {
	Since       time.Time         `json:"since"`
	Requests    uint64            `json:"requests"`
	WouldAction map[string]uint64 `json:"would_action"` // action -> count, detections not enforced
	Enforced    map[string]uint64 `json:"enforced"`     // action -> count
}

// DecisionCounts summarise active decisions.
type DecisionCounts struct {
	Active   int            `json:"active"`
	ByOrigin map[string]int `json:"by_origin"`
	ByAction map[string]int `json:"by_action"`
}

// FeedStatus is one feed source.
type FeedStatus struct {
	Source      string    `json:"source"`
	Version     string    `json:"version,omitempty"`
	Phase       string    `json:"phase,omitempty"`
	Verified    bool      `json:"verified"`
	ActivatedAt time.Time `json:"activated_at,omitzero"`
	LastCheck   time.Time `json:"last_check,omitzero"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
}

// TarpitStatus summarises the tarpit.
type TarpitStatus struct {
	Active          int64          `json:"active"`
	Served          uint64         `json:"served"`
	Fallbacks       uint64         `json:"fallbacks"`
	EarlyDisconnect uint64         `json:"early_disconnect"`
	HeldSeconds     float64        `json:"held_seconds"`
	TopClients      []CountedEntry `json:"top_clients"`
}

// RollbackStatus is the rollout and breaker state.
type RollbackStatus struct {
	Mode          string    `json:"mode"`
	CanaryPercent int       `json:"canary_percent,omitempty"`
	CanaryKey     string    `json:"canary_key,omitempty"`
	ForcedShadow  bool      `json:"forced_shadow"`
	TrippedAt     time.Time `json:"tripped_at,omitzero"`
	Reason        string    `json:"reason,omitempty"`
}

// CountedEntry is a key and a count.
type CountedEntry struct {
	Key   string `json:"key"`
	Count uint64 `json:"count"`
}

// ScenarioInfo is one loaded scenario.
type ScenarioInfo struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Origin   string `json:"origin"`
	Source   string `json:"source"`
	Action   string `json:"action"`
	Disabled bool   `json:"disabled,omitempty"`
	Matches  uint64 `json:"matches"`
}

// ScenarioReport lists loaded scenarios and load errors.
type ScenarioReport struct {
	Scenarios []ScenarioInfo `json:"scenarios"`
	Errors    []string       `json:"errors,omitempty"`
	Warnings  []string       `json:"warnings,omitempty"` // settings for scenarios that do not exist
	Events    uint64         `json:"events"`
	Matches   uint64         `json:"matches"`
}

// DecoyInfo is one decoy and its hits.
type DecoyInfo struct {
	Path     string `json:"path"`
	Match    string `json:"match"`
	Response string `json:"response"`
	Canary   bool   `json:"canary,omitempty"`
	Disabled string `json:"disabled,omitempty"` // reason
	Hits     uint64 `json:"hits"`
}

// DecoyReport lists decoys.
type DecoyReport struct {
	Decoys      []DecoyInfo `json:"decoys"`
	CanaryReuse uint64      `json:"canary_reuse"`
	Canaries    int         `json:"canaries_issued"`
}

// Top lists top clients, scenarios and paths.
type Top struct {
	Since     time.Time      `json:"since"`
	Clients   []CountedEntry `json:"clients"`
	ASNs      []CountedEntry `json:"asns"`
	Scenarios []CountedEntry `json:"scenarios"`
	Paths     []CountedEntry `json:"paths"`
}

// Inspect describes everything Bindii knows about one IP address or
// correlation key.
type Inspect struct {
	Key         string              `json:"key"`
	Kind        string              `json:"kind"` // ip | correlation
	Decisions   []decision.Decision `json:"decisions"`
	Effective   *decision.Decision  `json:"effective,omitempty"` // what L7 would apply now
	Removed     []decision.Removed  `json:"recently_removed,omitempty"`
	Allowlisted string              `json:"allowlisted,omitempty"`
	ASN         uint32              `json:"asn,omitempty"`
	// Behaviour is the scoring summary for the key (requests, errors,
	// distinct paths and so on over the short and long windows).
	Behaviour map[string]float64 `json:"behaviour,omitempty"`
	Recent    []Event            `json:"recent_events,omitempty"`
}

// Event is a recent decision or detection, for the dashboard stream.
type Event struct {
	// Seq increases for every event; clients use it to drop events they
	// already have after reconnecting.
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"` // detection | decision | decoy | removed
	Client   string    `json:"client,omitempty"`
	Action   string    `json:"action,omitempty"`
	Outcome  string    `json:"outcome,omitempty"`
	Scenario string    `json:"scenario,omitempty"`
	Path     string    `json:"path,omitempty"`
	Reason   string    `json:"reason,omitempty"`
}

// AllowCheck is the result of checking an address against the allowlist.
type AllowCheck struct {
	IP          string `json:"ip"`
	ASN         uint32 `json:"asn,omitempty"`
	Allowlisted bool   `json:"allowlisted"`
	Reason      string `json:"reason,omitempty"`
}

// AllowList summarises the configured allowlist.
type AllowList struct {
	CIDRs        []string `json:"cidrs"`
	CIDRFiles    []string `json:"cidr_files"`
	ASNs         []uint32 `json:"asns"`
	ASNFiles     []string `json:"asn_files"`
	Paths        []string `json:"paths"`
	UserAgents   []string `json:"user_agents"`
	VerifiedBots bool     `json:"verified_bots"`
	WebBotAuth   bool     `json:"web_bot_auth"`
	Remembered   int      `json:"remembered_addresses"`
}

// Backend is what the Admin API needs from the running daemon. The proxy
// package implements it; tests use a fake.
type Backend interface {
	Status(ctx context.Context) Status
	Decisions() *decision.Store
	// Passed reports whether someone at the address of a decision has passed
	// the challenge, and may still use the pass.
	Passed(d decision.Decision) bool
	Scenarios() ScenarioReport
	ReloadScenarios() (ScenarioReport, error)
	Feeds() []FeedStatus
	UpdateFeeds(ctx context.Context, source string) ([]FeedStatus, error)
	RollbackFeed(source, reason string) (string, error)
	Tarpit() TarpitStatus
	Decoys() DecoyReport
	Rollout() RollbackStatus
	ResumeRollout() bool
	Top(since time.Duration) Top
	Inspect(key string) (Inspect, error)
	AllowList() AllowList
	AllowCheck(ip string) (AllowCheck, error)
	// Subscribe streams recent events with Seq greater than after (0: the
	// last few), then live events.
	Subscribe(after uint64) (<-chan Event, func())
}

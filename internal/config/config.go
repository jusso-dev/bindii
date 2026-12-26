// Package config loads, merges, validates and hot reloads the Bindii
// configuration.
//
// Precedence, lowest to highest: built-in defaults, the YAML file,
// BINDII_ environment variables, then CLI flags. Unknown keys are errors at
// every layer.
package config

import "runtime"

// Config is the full Bindii configuration. Later features extend it.
type Config struct {
	Server     Server     `yaml:"server"`
	Admin      Admin      `yaml:"admin"`
	Upstream   Upstream   `yaml:"upstream"`
	Mode       string     `yaml:"mode"`
	Logging    Logging    `yaml:"logging"`
	State      State      `yaml:"state"`
	Proxy      Proxy      `yaml:"proxy"`
	Inspection Inspection `yaml:"inspection"`
	TLS        TLS        `yaml:"tls"`
	Identity   Identity   `yaml:"identity"`
	Scoring    Scoring    `yaml:"scoring"`
	Scenarios  Scenarios  `yaml:"scenarios"`
	Deception  Deception  `yaml:"deception"`
	Tarpit     Tarpit     `yaml:"tarpit"`
	Responses  Responses  `yaml:"responses"`
	Rollout    Rollout    `yaml:"rollout"`
	Allowlist  Allowlist  `yaml:"allowlist"`
	Rollback   Rollback   `yaml:"rollback"`
	// DecisionAPI configures the decision store and the local Decision API.
	DecisionAPI DecisionAPI `yaml:"decision_api"`
	Challenge   Challenge   `yaml:"challenge"`
	Feeds       Feeds       `yaml:"feeds"`
	Collab      Collab      `yaml:"collab"`
	// Observability configures metrics, tracing, SIEM decision logs and
	// alerting.
	Observability Observability `yaml:"observability"`
	Privacy       Privacy       `yaml:"privacy"`
}

// Privacy controls personal data in Bindii's own output.
type Privacy struct {
	// HashClientIP replaces client addresses in decision logs, traces and
	// alerts with a keyed hash (stable per deployment, not reversible).
	HashClientIP bool `yaml:"hash_client_ip"`
}

// Observability groups the observability settings.
type Observability struct {
	Metrics      MetricsConfig `yaml:"metrics"`
	Tracing      Tracing       `yaml:"tracing"`
	DecisionsLog DecisionsLog  `yaml:"decisions_log"`
	Alerts       Alerts        `yaml:"alerts"`
}

// MetricsConfig configures Prometheus metrics.
type MetricsConfig struct {
	Enabled bool `yaml:"enabled"`
	// Listen serves /metrics on a dedicated listener as well as the admin
	// listener ("" for the admin listener only). A non-loopback address
	// requires BearerTokenFile.
	Listen          string `yaml:"listen"`
	BearerTokenFile string `yaml:"bearer_token_file"`
}

// Tracing configures OpenTelemetry tracing.
type Tracing struct {
	Enabled bool `yaml:"enabled"`
	// Exporter is otlp (gRPC, default port 4317) or otlphttp (port 4318).
	Exporter string `yaml:"exporter"`
	Endpoint string `yaml:"endpoint"`
	// Insecure sends spans without TLS; only allowed to a loopback
	// endpoint.
	Insecure bool `yaml:"insecure"`
	// CAFile adds a trusted CA for a collector with a private certificate.
	CAFile string `yaml:"ca_file"`
	// SampleRatio of requests without a decision; requests that produce
	// a decision are always sampled.
	SampleRatio float64 `yaml:"sample_ratio"`
	// PropagateUpstream sends W3C traceparent to the upstream.
	PropagateUpstream bool `yaml:"propagate_upstream"`
}

// DecisionsLog configures the SIEM decision and detection log.
type DecisionsLog struct {
	Enabled bool   `yaml:"enabled"`
	Format  string `yaml:"format"` // json | ecs | cef
	// File is the log file ("" or "stderr" for standard error). It is
	// reopened on SIGHUP for log rotation.
	File string `yaml:"file"`
	// MaxSizeMB is the size at which Bindii begins a new file (0: never), and
	// MaxFiles how many full ones it keeps, as file.1, file.2 and so on.
	MaxSizeMB int `yaml:"max_size_mb"`
	MaxFiles  int `yaml:"max_files"`
	// Buffer is how many records may wait for the writer; when it is full
	// records are dropped and counted rather than slowing requests.
	Buffer int          `yaml:"buffer"`
	Syslog SyslogConfig `yaml:"syslog"`
}

// SyslogConfig sends decision records to a syslog collector (RFC 5424
// with octet-counted framing over TCP).
type SyslogConfig struct {
	Enabled bool   `yaml:"enabled"`
	Network string `yaml:"network"` // tcp | udp
	Address string `yaml:"address"`
	TLS     bool   `yaml:"tls"`
	CAFile  string `yaml:"ca_file"`
}

// Alerts configures alert webhooks and rules.
type Alerts struct {
	Webhooks []Webhook  `yaml:"webhooks"`
	Rules    AlertRules `yaml:"rules"`
	// AllowedHosts restricts webhook destinations (host names, exactly or
	// as "*.suffix"). Empty allows any public host.
	AllowedHosts []string `yaml:"allowed_hosts"`
	// PrivateHosts are webhook hosts allowed to resolve to private
	// addresses (on-premises receivers). Every other host must resolve
	// to a public address.
	PrivateHosts []string `yaml:"private_hosts"`
	// RepeatInterval suppresses repeats of an alert that is still firing.
	RepeatInterval Duration `yaml:"repeat_interval"`
}

// Webhook is one alert destination.
type Webhook struct {
	Name string `yaml:"name"`
	// URL, or URLFile (mode 0600) holding it: webhook URLs often embed
	// secrets.
	URL         string `yaml:"url"`
	URLFile     string `yaml:"url_file"`
	Format      string `yaml:"format"`       // generic | slack | teams
	MinSeverity string `yaml:"min_severity"` // low | medium | high | critical
}

// AlertRules enables and tunes the built-in alert rules.
type AlertRules struct {
	CampaignDetected    CampaignRule `yaml:"campaign_detected"`
	RollbackTriggered   bool         `yaml:"rollback_triggered"`
	FeedUpdateFailedFor Duration     `yaml:"feed_update_failed_for"`
	BouncerMissingFor   Duration     `yaml:"bouncer_missing_for"`
	CircuitBreakerOpen  bool         `yaml:"circuit_breaker_open"`
}

// CampaignRule fires when many distinct clients trigger scenarios.
type CampaignRule struct {
	Enabled            bool     `yaml:"enabled"`
	Window             Duration `yaml:"window"`
	MinDistinctClients int      `yaml:"min_distinct_clients"`
	MinDecisions       int      `yaml:"min_decisions"`
}

// Collab configures opt-in collaborative signal sharing.
type Collab struct {
	// Enabled must be set explicitly: collaboration is off by default.
	Enabled              bool          `yaml:"enabled"`
	Endpoint             string        `yaml:"endpoint"` // https base URL of the community service
	ShareSignals         bool          `yaml:"share_signals"`
	ReceiveCommunityFeed bool          `yaml:"receive_community_feed"`
	Privacy              CollabPrivacy `yaml:"privacy"`
	NodeKeyFile          string        `yaml:"node_key_file"`
	BatchInterval        Duration      `yaml:"batch_interval"`
	MaxQueue             int           `yaml:"max_queue"`
	// MinScore is the behaviour score at or above which a request is
	// shared as score_threshold evidence. Decoy and canary evidence, and
	// scenario matches with an action other than log, are always shared.
	MinScore float64 `yaml:"min_score"`
	// CommunityFeed is the signed feed (issue #9 format) the community
	// service publishes.
	CommunityFeed CommunityFeed `yaml:"community_feed"`
}

// CollabPrivacy controls what leaves the node.
type CollabPrivacy struct {
	HashSessionKeys  bool     `yaml:"hash_session_keys"`
	TruncatePaths    bool     `yaml:"truncate_paths"`
	DropQueryStrings bool     `yaml:"drop_query_strings"`
	MinReportDelay   Duration `yaml:"min_report_delay"`
}

// CommunityFeed is the community blocklist subscription.
type CommunityFeed struct {
	URL         string   `yaml:"url"`
	TrustedKeys []string `yaml:"trusted_keys"`
	// Action for community decisions; non-blocking by default until the
	// operator trusts the feed.
	Action string `yaml:"action"`
}

// Feeds configures signed threat intelligence and scenario feeds.
type Feeds struct {
	Enabled      bool         `yaml:"enabled"`
	PollInterval Duration     `yaml:"poll_interval"`
	Jitter       float64      `yaml:"jitter"`
	Sources      []FeedSource `yaml:"sources"`
	MaxBundleMB  int          `yaml:"max_bundle_mb"`
	MaxEntries   int          `yaml:"max_entries"`
	// Activation is staged (shadow first, then promoted) or immediate.
	Activation    string   `yaml:"activation"`
	StagingPeriod Duration `yaml:"staging_period"`
	// AllowScenarioActionsAbove caps feed scenario actions at this action
	// unless overridden locally. scenarios.max_feed_action is the same
	// setting: if both are changed from the default, the stricter counts.
	AllowScenarioActionsAbove string `yaml:"allow_scenario_actions_above"`
	// RevokedKeys lists key IDs that are no longer trusted.
	RevokedKeys []string `yaml:"revoked_keys"`
	// ExpiredGrace stops enforcing an expired feed after this long (zero
	// keeps enforcing it, with warnings, until a new version arrives).
	ExpiredGrace Duration `yaml:"expired_grace"`
	// IndicatorAction is the default action for IP, CIDR and ASN
	// indicators; JA4 and correlation indicators only add score.
	IndicatorAction string `yaml:"indicator_action"`
	// ASNAction is the default action for ASN indicators (a whole network,
	// so it defaults to challenge rather than block).
	ASNAction string `yaml:"asn_action"`
	// JA4Weight is the score added for a JA4 indicator match.
	JA4Weight float64 `yaml:"ja4_weight"`
}

// FeedSource is one feed.
type FeedSource struct {
	Name        string   `yaml:"name"`
	URL         string   `yaml:"url"`  // https index URL
	Path        string   `yaml:"path"` // offline incoming directory
	TrustedKeys []string `yaml:"trusted_keys"`
	// Subscribe selects content: ipv4, ipv6, asns, ja4, correlation,
	// scenarios. Empty subscribes to everything.
	Subscribe []string `yaml:"subscribe"`
	// AllowBroadCIDRs accepts CIDRs broader than /16 (IPv4) or /48 (IPv6).
	AllowBroadCIDRs bool `yaml:"allow_broad_cidrs"`
}

// DecisionAPI configures the local Decision API for bouncers. It is served
// on server.admin_listen.
type DecisionAPI struct {
	Enabled         bool     `yaml:"enabled"`
	StreamKeepalive Duration `yaml:"stream_keepalive"`
	MaxBouncers     int      `yaml:"max_bouncers"`
	// MaxDecisions caps active decisions; feed decisions with the
	// shortest remaining expiry are evicted first, manual ones never.
	MaxDecisions int `yaml:"max_decisions"`
	MaxStreams   int `yaml:"max_streams"`
}

// Challenge configures the challenge page for challenge actions.
type Challenge struct {
	// Difficulty is the proof-of-work difficulty in leading zero bits.
	Difficulty int `yaml:"difficulty"`
	// PassDuration is how long a solved challenge exempts a client from
	// challenge actions (blocks and tarpits still apply).
	PassDuration Duration `yaml:"pass_duration"`
	// CookieName is the pass cookie.
	CookieName string `yaml:"cookie_name"`
}

// Rollout configures canary enforcement.
type Rollout struct {
	CanaryPercent      int      `yaml:"canary_percent"` // used when mode: canary
	CanaryKey          string   `yaml:"canary_key"`     // ip | correlation | session
	CanarySaltRotation Duration `yaml:"canary_salt_rotation"`
	MinShadowPeriod    Duration `yaml:"min_shadow_period"`
}

// Allowlist exempts verified good clients from enforcement. Detections are
// still recorded.
type Allowlist struct {
	CIDRs        []string     `yaml:"cidrs"`
	CIDRFiles    []string     `yaml:"cidr_files"`
	ASNs         []uint32     `yaml:"asns"`
	ASNFiles     []string     `yaml:"asn_files"`
	UserAgents   []UAAllow    `yaml:"user_agents"`
	Paths        []string     `yaml:"paths"`
	VerifiedBots VerifiedBots `yaml:"verified_bots"`
	WebBotAuth   WebBotAuth   `yaml:"web_bot_auth"`
}

// UAAllow allowlists a user agent only from specific networks: a user
// agent alone is trivially spoofed.
type UAAllow struct {
	Match string   `yaml:"match"` // exact, or prefix when ending in "*"
	CIDRs []string `yaml:"cidrs"`
}

// VerifiedBots configures forward-confirmed reverse DNS for crawlers.
type VerifiedBots struct {
	Enabled    bool     `yaml:"enabled"`
	Providers  []string `yaml:"providers"`
	CacheTTL   Duration `yaml:"cache_ttl"`
	DNSTimeout Duration `yaml:"dns_timeout"`
}

// WebBotAuth configures HTTP Message Signatures for bots.
type WebBotAuth struct {
	Enabled            bool     `yaml:"enabled"`
	TrustedDirectories []string `yaml:"trusted_directories"` // HTTPS JWKS directory URLs
	// Authorities are the host names this site is served under. A bot signs
	// the host it is visiting, so a signature for any other host was made
	// for another site.
	Authorities  []string `yaml:"authorities"`
	CacheTTL     Duration `yaml:"cache_ttl"`
	MaxClockSkew Duration `yaml:"max_clock_skew"`
	// MaxValidity caps expires minus created (the drafts recommend 24h).
	MaxValidity Duration `yaml:"max_validity"`
}

// Rollback trips to forced shadow on abnormal enforcement rates.
type Rollback struct {
	Enabled                bool     `yaml:"enabled"`
	Window                 Duration `yaml:"window"`
	MaxBlockRate           float64  `yaml:"max_block_rate"`
	MaxBlockRateMultiplier float64  `yaml:"max_block_rate_multiplier"`
	MinRequests            int      `yaml:"min_requests"`
	Cooldown               Duration `yaml:"cooldown"`
	AutoResume             bool     `yaml:"auto_resume"`
	// ScenarioShare trips when one scenario or feed accounts for more than
	// this share of enforced actions in the window (with min_requests).
	ScenarioShare float64 `yaml:"scenario_share"`
}

// Deception configures decoy routes.
type Deception struct {
	Enabled                 bool        `yaml:"enabled"`
	Decoys                  []DecoyConf `yaml:"decoys"`
	ExcludeIfUpstreamServes bool        `yaml:"exclude_if_upstream_serves"`
	HitAction               string      `yaml:"hit_action"` // log | tarpit | block
	HitDecisionDuration     Duration    `yaml:"hit_decision_duration"`
	// ShadowServeDecoys keeps serving decoy content in shadow mode (it does
	// not block anyone). When false, shadow mode passes decoy requests to
	// the upstream (or the wrapped handler) as usual.
	ShadowServeDecoys bool     `yaml:"shadow_serve_decoys"`
	CanaryTTL         Duration `yaml:"canary_ttl"`
	MaxCanaries       int      `yaml:"max_canaries"`
}

// DecoyConf is one decoy route.
type DecoyConf struct {
	Path     string   `yaml:"path"`
	Match    string   `yaml:"match"` // exact | prefix
	Response string   `yaml:"response"`
	Canary   bool     `yaml:"canary"`
	Methods  []string `yaml:"methods"`
}

// Tarpit configures the slow-drip tarpit.
type Tarpit struct {
	Enabled             bool     `yaml:"enabled"`
	DripBytes           int      `yaml:"drip_bytes"`
	DripInterval        Duration `yaml:"drip_interval"`
	MaxDuration         Duration `yaml:"max_duration"`
	MaxConnections      int      `yaml:"max_connections"`
	MaxConnectionsPerIP int      `yaml:"max_connections_per_ip"`
	MaxTotalBufferMB    int      `yaml:"max_total_buffer_mb"`
	LLMBait             bool     `yaml:"llm_bait"`
}

// Responses configures responses to inspection actions.
type Responses struct {
	// GenericErrors makes every inspection-generated response for flagged
	// clients identical (status, body, headers) whatever the reason.
	GenericErrors bool `yaml:"generic_errors"`
	// JitterMS adds a random delay in [min, max] ms to inspection actions.
	JitterMS []int `yaml:"jitter_ms"`
}

// Scenarios configures the declarative scenario engine.
type Scenarios struct {
	Enabled bool `yaml:"enabled"`
	// Bundled loads the starter ruleset embedded in the binary.
	Bundled   bool                        `yaml:"bundled"`
	Dirs      []string                    `yaml:"dirs"`      // local directories, increasing precedence
	FeedDirs  []string                    `yaml:"feed_dirs"` // directories managed by feeds (issue #9)
	Disabled  []string                    `yaml:"disabled"`
	Overrides map[string]ScenarioOverride `yaml:"overrides"`
	// MaxFeedAction caps feed scenario actions unless overridden locally.
	MaxFeedAction string   `yaml:"max_feed_action"`
	Budget        Duration `yaml:"budget"` // per-event evaluation budget
	QueueSize     int      `yaml:"queue_size"`
	MaxKeys       int      `yaml:"max_keys"` // group keys per scenario
}

// ScenarioOverride adjusts one scenario.
type ScenarioOverride struct {
	Decision *ScenarioDecision `yaml:"decision"`
	Disabled bool              `yaml:"disabled"`
}

// ScenarioDecision overrides a scenario decision.
type ScenarioDecision struct {
	Action   string   `yaml:"action"`
	Duration Duration `yaml:"duration"`
	Scope    string   `yaml:"scope"`
	Others   string   `yaml:"others"` // for scope correlation: none | challenge | tarpit | block
}

// Scoring configures the behavioural scoring engine.
type Scoring struct {
	Enabled       bool           `yaml:"enabled"`
	SessionCookie string         `yaml:"session_cookie"` // empty means hash the Authorization header
	Keys          []string       `yaml:"keys"`           // ip | ja4 | correlation | session | prefix | asn
	Windows       ScoringWindows `yaml:"windows"`
	MaxEntries    int            `yaml:"max_entries"`
	QueueSize     int            `yaml:"queue_size"`
	Thresholds    ScoreThresh    `yaml:"thresholds"`
	Weights       ScoreWeights   `yaml:"weights"`
	SharedIP      SharedIP       `yaml:"shared_ip"`
}

// ScoringWindows are the fixed short and long windows. They are reported
// for documentation; the store uses 60 one-second and 30 one-minute buckets.
type ScoringWindows struct {
	Short Duration `yaml:"short"`
	Long  Duration `yaml:"long"`
}

// ScoreThresh maps scores to actions.
type ScoreThresh struct {
	Challenge float64 `yaml:"challenge"`
	Tarpit    float64 `yaml:"tarpit"`
	Block     float64 `yaml:"block"`
}

// ScoreWeights are detector weights in points.
type ScoreWeights struct {
	ProbeMutateRetry float64 `yaml:"probe_mutate_retry"`
	PayloadMutation  float64 `yaml:"payload_mutation"`
	ErrorFeedback    float64 `yaml:"error_feedback"`
	Enumeration      float64 `yaml:"enumeration"`
	MachineCadence   float64 `yaml:"machine_cadence"`
	DecoyHit         float64 `yaml:"decoy_hit"`
	CrossIP          float64 `yaml:"cross_ip"` // share 0..1 of the correlation key's score
}

// SharedIP configures the shared NAT safeguard.
type SharedIP struct {
	MinSessions   int     `yaml:"min_sessions"`
	MinUserAgents int     `yaml:"min_user_agents"`
	IPOnlyCap     float64 `yaml:"ip_only_cap"`
}

// Identity configures client identity resolution and enrichment.
type Identity struct {
	GeoIP              GeoIP  `yaml:"geoip"`
	DatacenterASNsFile string `yaml:"datacenter_asns_file"`
	TorExitsFile       string `yaml:"tor_exits_file"`
	PrefixesFile       string `yaml:"prefixes_file"` // "CIDR ASN" per line
	JA4Header          string `yaml:"ja4_header"`
	// ForwardedHeaders lists, in priority order, the forwarding headers
	// trusted proxies set: x_forwarded_for and/or forwarded.
	ForwardedHeaders []string    `yaml:"forwarded_headers"`
	Correlation      Correlation `yaml:"correlation"`
	DebugCapture     bool        `yaml:"debug_capture"`
	RefreshInterval  Duration    `yaml:"refresh_interval"` // enrichment file change checks
}

// GeoIP names optional MMDB databases.
type GeoIP struct {
	ASNDB     string `yaml:"asn_db"`
	CountryDB string `yaml:"country_db"`
}

// Correlation configures the cross-IP correlation key.
type Correlation struct {
	IncludeUserAgent      bool     `yaml:"include_user_agent"`
	IncludeAcceptLanguage bool     `yaml:"include_accept_language"`
	SaltRotation          Duration `yaml:"salt_rotation"`
	// SecretFile holds the per-deployment secret the daily salt is derived
	// from. Replicas that share it produce the same correlation keys. When
	// empty, Bindii creates "<state.data_dir>/correlation.secret" (0600).
	SecretFile      string   `yaml:"secret_file"`
	CommonThreshold int      `yaml:"common_threshold"` // distinct IPs
	CommonWindow    Duration `yaml:"common_window"`
	MaxKeys         int      `yaml:"max_keys"`
}

// Proxy configures the standalone reverse proxy.
type Proxy struct {
	// Routes map host and path prefix to upstreams. When empty, every
	// request goes to upstream.url.
	Routes                []Route  `yaml:"routes"`
	MaxRequestBodyInspect ByteSize `yaml:"max_request_body_inspect"`
	ResponseHeaderTimeout Duration `yaml:"response_header_timeout"`
	IdleConnTimeout       Duration `yaml:"idle_conn_timeout"`
	// H2C accepts HTTP/2 over cleartext on server.listen.
	H2C bool `yaml:"h2c"`
	// RedirectHTTP sends plain HTTP requests on server.listen to HTTPS when
	// TLS is enabled.
	RedirectHTTP bool `yaml:"redirect_http"`
}

// Route maps requests to an upstream.
type Route struct {
	Host         string `yaml:"host"`        // exact host, "*.example.com" or "*"
	PathPrefix   string `yaml:"path_prefix"` // must start with "/"
	Upstream     string `yaml:"upstream"`
	PreserveHost bool   `yaml:"preserve_host"`
	// H2C speaks HTTP/2 over cleartext to an http:// upstream.
	H2C bool `yaml:"h2c"`
}

// Inspection configures the shared request pipeline.
type Inspection struct {
	Budget         Duration       `yaml:"budget"`
	FailMode       string         `yaml:"fail_mode"`
	CircuitBreaker CircuitBreaker `yaml:"circuit_breaker"`
}

// CircuitBreaker trips inspection off after repeated internal errors.
type CircuitBreaker struct {
	ErrorThreshold int      `yaml:"error_threshold"`
	Window         Duration `yaml:"window"`
	Cooldown       Duration `yaml:"cooldown"`
}

// Fail modes.
const (
	FailOpen   = "open"
	FailClosed = "closed"
)

// TLS configures TLS termination for the proxy.
type TLS struct {
	Enabled      bool          `yaml:"enabled"`
	Listen       string        `yaml:"listen"`
	Certificates []Certificate `yaml:"certificates"`
	ACME         ACME          `yaml:"acme"`
	MinVersion   string        `yaml:"min_version"`
}

// Certificate is a PEM certificate and key pair on disk.
type Certificate struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// ACME configures automatic certificates with the HTTP-01 challenge.
type ACME struct {
	Enabled    bool     `yaml:"enabled"`
	Email      string   `yaml:"email"`
	Domains    []string `yaml:"domains"`
	CacheDir   string   `yaml:"cache_dir"`
	Staging    bool     `yaml:"staging"`
	HTTPListen string   `yaml:"http_listen"` // challenge and redirect listener
}

// Server holds listener settings.
type Server struct {
	Listen          string   `yaml:"listen"`
	AdminListen     string   `yaml:"admin_listen"`
	ShutdownTimeout Duration `yaml:"shutdown_timeout"`
	// ShutdownDelay is how long Bindii goes on after SIGTERM before it drains.
	ShutdownDelay Duration `yaml:"shutdown_delay"`
	// IdleTimeout is how long a connection may be without a request.
	IdleTimeout Duration `yaml:"idle_timeout"`
	// MaxConnections is how many connections to keep open before those that wait
	// for a request are closed (0: as many as memory and descriptors allow).
	MaxConnections int      `yaml:"max_connections"`
	TrustedProxies []string `yaml:"trusted_proxies"`
	// ProxyProtocol accepts PROXY protocol v1/v2 headers on the proxy
	// listeners, only from trusted_proxies.
	ProxyProtocol bool `yaml:"proxy_protocol"`
}

// DefaultAdminSocket is where the daemon listens for the CLI by default
// (no socket on Windows).
const DefaultAdminSocket = "/run/bindii/admin.sock"

func defaultAdminSocket() string {
	if runtime.GOOS == "windows" {
		return ""
	}
	return DefaultAdminSocket
}

// Admin holds admin listener exposure settings.
type Admin struct {
	// AllowRemote must be true, with TLS configured, before the admin
	// listener may bind to a non-loopback address.
	AllowRemote bool     `yaml:"allow_remote"`
	TLS         AdminTLS `yaml:"tls"`
	// Socket is the Admin API Unix socket the CLI uses by default
	// ("" disables it). Access is controlled by its permissions (0660)
	// and SocketGroup.
	Socket      string `yaml:"socket"`
	SocketGroup string `yaml:"socket_group"`
	// TokenFile holds the bearer token required for the Admin API over
	// TCP (created with mode 0600 when missing). The socket needs none.
	TokenFile string `yaml:"token_file"`
	// AuditFile is the append-only audit log of mutating admin calls
	// (mode 0600). Empty means <state.data_dir>/admin-audit.log.
	AuditFile string `yaml:"audit_file"`
	// UI serves the read-only status dashboard at /ui/ on the admin
	// listener.
	UI bool `yaml:"ui"`
}

// AdminTLS configures TLS for the admin listener.
type AdminTLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// Enabled reports whether a certificate and key are both configured.
func (t AdminTLS) Enabled() bool { return t.CertFile != "" && t.KeyFile != "" }

// Upstream is the default upstream application.
type Upstream struct {
	URL     string   `yaml:"url"`
	Timeout Duration `yaml:"timeout"`
	// PreserveHost sends the client's Host header to all upstreams, instead
	// of their own addresses. A route can ask for it itself.
	PreserveHost bool `yaml:"preserve_host"`
}

// Logging configures the process logger.
type Logging struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
	File   string `yaml:"file"`
	// See DecisionsLog.
	MaxSizeMB int `yaml:"max_size_mb"`
	MaxFiles  int `yaml:"max_files"`
}

// State configures local state storage.
type State struct {
	DataDir     string `yaml:"data_dir"`
	MaxMemoryMB int    `yaml:"max_memory_mb"`
}

// Mode values.
const (
	ModeShadow  = "shadow"
	ModeCanary  = "canary"
	ModeEnforce = "enforce"
)

// Defaults returns the built-in default configuration.
func Defaults() Config {
	return Config{
		Server: Server{
			Listen:          ":8080",
			AdminListen:     "127.0.0.1:9876",
			ShutdownTimeout: Duration(15e9),
			IdleTimeout:     Duration(120e9),
			TrustedProxies:  []string{},
		},
		Admin: Admin{Socket: defaultAdminSocket(), UI: true},
		Observability: Observability{
			Metrics:      MetricsConfig{Enabled: true},
			Tracing:      Tracing{Exporter: "otlp", Endpoint: "127.0.0.1:4317", SampleRatio: 0.01},
			DecisionsLog: DecisionsLog{Format: "json", File: "stderr", MaxFiles: 10, Buffer: 10000, Syslog: SyslogConfig{Network: "tcp"}},
			Alerts: Alerts{Webhooks: []Webhook{}, AllowedHosts: []string{}, PrivateHosts: []string{}, RepeatInterval: Duration(15 * 60e9),
				Rules: AlertRules{
					CampaignDetected:    CampaignRule{Enabled: true, Window: Duration(10 * 60e9), MinDistinctClients: 20, MinDecisions: 50},
					RollbackTriggered:   true,
					FeedUpdateFailedFor: Duration(6 * 3600e9),
					BouncerMissingFor:   Duration(5 * 60e9),
					CircuitBreakerOpen:  true,
				}},
		},
		Upstream: Upstream{
			URL:     "http://127.0.0.1:3000",
			Timeout: Duration(30e9),
		},
		Mode: ModeShadow,
		Logging: Logging{
			Level:    "info",
			Format:   "auto",
			MaxFiles: 10,
		},
		State: State{
			DataDir:     "/var/lib/bindii",
			MaxMemoryMB: 256,
		},
		Proxy: Proxy{
			Routes:                []Route{},
			MaxRequestBodyInspect: 64 << 10,
			ResponseHeaderTimeout: Duration(30e9),
			IdleConnTimeout:       Duration(90e9),
		},
		Inspection: Inspection{
			Budget:   Duration(1e6),
			FailMode: FailOpen,
			CircuitBreaker: CircuitBreaker{
				ErrorThreshold: 20,
				Window:         Duration(30e9),
				Cooldown:       Duration(60e9),
			},
		},
		TLS: TLS{
			Listen:       ":443",
			Certificates: []Certificate{},
			ACME: ACME{
				Domains:    []string{},
				CacheDir:   "/var/lib/bindii/acme",
				HTTPListen: ":80",
			},
			MinVersion: "1.2",
		},
		Identity: Identity{
			GeoIP: GeoIP{
				ASNDB:     "/var/lib/bindii/geo/asn.mmdb",
				CountryDB: "/var/lib/bindii/geo/country.mmdb",
			},
			DatacenterASNsFile: "/etc/bindii/lists/datacenter-asns.txt",
			TorExitsFile:       "/var/lib/bindii/lists/tor-exit-nodes.txt",
			ForwardedHeaders:   []string{"x_forwarded_for"},
			Correlation: Correlation{
				IncludeUserAgent:      true,
				IncludeAcceptLanguage: true,
				SaltRotation:          Duration(24 * 3600e9),
				CommonThreshold:       50,
				CommonWindow:          Duration(600e9),
				MaxKeys:               100000,
			},
			RefreshInterval: Duration(60e9),
		},
		Scoring: Scoring{
			Enabled:    true,
			Keys:       []string{"ip", "correlation", "session", "prefix"},
			Windows:    ScoringWindows{Short: Duration(60e9), Long: Duration(1800e9)},
			MaxEntries: 200000,
			QueueSize:  8192,
			Thresholds: ScoreThresh{Challenge: 40, Tarpit: 60, Block: 80},
			Weights: ScoreWeights{
				ProbeMutateRetry: 25, PayloadMutation: 20, ErrorFeedback: 20,
				Enumeration: 20, MachineCadence: 15, DecoyHit: 60, CrossIP: 0.5,
			},
			SharedIP: SharedIP{MinSessions: 5, MinUserAgents: 5, IPOnlyCap: 79},
		},
		Scenarios: Scenarios{
			Enabled:       true,
			Bundled:       true,
			Dirs:          []string{"/etc/bindii/scenarios"},
			FeedDirs:      []string{"/var/lib/bindii/feeds/scenarios"},
			Disabled:      []string{},
			Overrides:     map[string]ScenarioOverride{},
			MaxFeedAction: "tarpit",
			Budget:        Duration(200e3),
			QueueSize:     8192,
			MaxKeys:       10000,
		},
		Deception: Deception{
			Enabled: true,
			Decoys: []DecoyConf{
				{Path: "/.env", Match: "exact", Response: "dotenv", Canary: true},
				{Path: "/.git/config", Match: "exact", Response: "git_config", Canary: true},
				{Path: "/wp-login.php", Match: "exact", Response: "wp_login"},
				{Path: "/actuator/env", Match: "exact", Response: "actuator_env", Canary: true},
				{Path: "/mcp", Match: "prefix", Response: "mcp_fake", Canary: true},
				{Path: "/v1/chat/completions", Match: "exact", Response: "llm_fake", Methods: []string{"POST"}, Canary: true},
				{Path: "/admin-backup/", Match: "prefix", Response: "listing"},
			},
			ExcludeIfUpstreamServes: true,
			HitAction:               "tarpit",
			HitDecisionDuration:     Duration(24 * 3600e9),
			ShadowServeDecoys:       true,
			CanaryTTL:               Duration(7 * 24 * 3600e9),
			MaxCanaries:             100000,
		},
		Tarpit: Tarpit{
			Enabled:             true,
			DripBytes:           8,
			DripInterval:        Duration(5e9),
			MaxDuration:         Duration(600e9),
			MaxConnections:      500,
			MaxConnectionsPerIP: 5,
			MaxTotalBufferMB:    16,
			LLMBait:             true,
		},
		Responses: Responses{GenericErrors: false, JitterMS: []int{0, 0}},
		Rollout: Rollout{
			CanaryPercent: 5, CanaryKey: "correlation",
			CanarySaltRotation: Duration(24 * 3600e9), MinShadowPeriod: Duration(72 * 3600e9),
		},
		Allowlist: Allowlist{
			CIDRs: []string{}, CIDRFiles: []string{}, ASNs: []uint32{}, ASNFiles: []string{}, UserAgents: []UAAllow{},
			Paths: []string{"/healthz", "/readyz"},
			VerifiedBots: VerifiedBots{
				Enabled: true, Providers: []string{"google", "bing", "apple", "duckduckgo"},
				CacheTTL: Duration(24 * 3600e9), DNSTimeout: Duration(1e9),
			},
			WebBotAuth: WebBotAuth{TrustedDirectories: []string{}, Authorities: []string{}, CacheTTL: Duration(3600e9), MaxClockSkew: Duration(60e9), MaxValidity: Duration(24 * 3600e9)},
		},
		Feeds: Feeds{
			Enabled: false, PollInterval: Duration(15 * 60e9), Jitter: 0.2, Sources: []FeedSource{},
			MaxBundleMB: 50, MaxEntries: 1000000, Activation: "staged", StagingPeriod: Duration(3600e9),
			AllowScenarioActionsAbove: "tarpit", RevokedKeys: []string{}, IndicatorAction: "block", ASNAction: "challenge", JA4Weight: 15,
		},
		Collab: Collab{
			Enabled: false, Endpoint: "", ShareSignals: true, ReceiveCommunityFeed: true,
			Privacy:     CollabPrivacy{HashSessionKeys: true, TruncatePaths: true, DropQueryStrings: true, MinReportDelay: Duration(5 * 60e9)},
			NodeKeyFile: "", BatchInterval: Duration(5 * 60e9), MaxQueue: 10000, MinScore: 80,
			CommunityFeed: CommunityFeed{TrustedKeys: []string{}, Action: "challenge"},
		},
		DecisionAPI: DecisionAPI{Enabled: true, StreamKeepalive: Duration(15e9), MaxBouncers: 100, MaxDecisions: 200000, MaxStreams: 200},
		Challenge:   Challenge{Difficulty: 16, PassDuration: Duration(3600e9), CookieName: "__bindii_pass"},
		Rollback: Rollback{
			Enabled: true, Window: Duration(600e9), MaxBlockRate: 0.05, MaxBlockRateMultiplier: 5,
			MinRequests: 1000, Cooldown: Duration(3600e9), AutoResume: false, ScenarioShare: 0.8,
		},
	}
}

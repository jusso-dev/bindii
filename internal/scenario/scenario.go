package scenario

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/jusso-dev/bindii/internal/scoring"
)

// Scenario types.
const (
	TypeTrigger  = "trigger"
	TypeLeaky    = "leaky"
	TypeCounter  = "counter"
	TypeSequence = "sequence"
)

// Limits on untrusted scenario definitions.
const (
	MaxFileBytes = 256 << 10
	MaxCapacity  = 10000
	MaxThreshold = 100000
	// MaxHitsPerGroup caps distinct values kept per group. Counters
	// without distinct use a fixed ring of time buckets whatever the
	// threshold, so only distinct thresholds and min_distinct are capped.
	MaxHitsPerGroup = 256
	MaxSteps        = 16
	MaxStepCount    = 10000
	MaxWindow       = 24 * time.Hour
	MaxDuration     = 30 * 24 * time.Hour
	MaxLabels       = 16
	MaxKeysPerScen  = 50000
	minLeak         = 100 * time.Millisecond
	maxNameLen      = 128
	maxLabelValLen  = 128
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$`)

// Duration decodes Go duration strings.
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(strings.TrimSpace(n.Value))
	if err != nil || n.Kind != yaml.ScalarNode {
		return fmt.Errorf("invalid duration %q", n.Value)
	}
	*d = Duration(v)
	return nil
}

// Def is a scenario as written in YAML.
type Def struct {
	Name         string            `yaml:"name"`
	Description  string            `yaml:"description"`
	Type         string            `yaml:"type"`
	Version      int               `yaml:"version"`
	Filter       string            `yaml:"filter"`
	GroupBy      string            `yaml:"groupby"`
	Distinct     string            `yaml:"distinct"`
	ClearedBy    string            `yaml:"cleared_by"`
	Burst        Duration          `yaml:"burst"`
	Spread       string            `yaml:"spread"`
	Capacity     int               `yaml:"capacity"`
	Leak         Duration          `yaml:"leak"`
	Window       Duration          `yaml:"window"`
	Threshold    int               `yaml:"threshold"`
	MinDistinct  int               `yaml:"min_distinct"`
	MinSpread    int               `yaml:"min_spread"`
	Steps        []StepDef         `yaml:"steps"`
	Labels       map[string]string `yaml:"labels"`
	Decision     DecisionDef       `yaml:"decision"`
	ReentryGuard Duration          `yaml:"reentry_guard"`
}

// StepDef is one step of a sequence scenario.
type StepDef struct {
	Name   string   `yaml:"name"`
	Filter string   `yaml:"filter"`
	Count  int      `yaml:"count"`
	Window Duration `yaml:"window"`
	MaxGap Duration `yaml:"max_gap"`
}

// DecisionDef is the decision a scenario produces.
type DecisionDef struct {
	Action   string   `yaml:"action"`
	Duration Duration `yaml:"duration"`
	Scope    string   `yaml:"scope"`
	// Others is the action for the addresses that have the correlation key
	// but took no part in what the scenario matched, which are decided on by
	// address then. Without it all get the same.
	Others string `yaml:"others"`
}

// othersNone leaves the other addresses alone.
const othersNone = "none"

// Decision scopes.
var scopes = map[string]scoring.KeyKind{
	"ip": scoring.KeyIP, "correlation": scoring.KeyCorrelation, "session": scoring.KeySession, "prefix": scoring.KeyPrefix,
}

// groupFields maps groupby / distinct expressions to extractors. Only plain
// field references are allowed for grouping, so group keys are bounded.
var groupFields = map[string]func(*Evt) string{
	"evt.Client.IP":             func(e *Evt) string { return e.Client.IP },
	"evt.Client.CorrelationKey": func(e *Evt) string { return e.Client.CorrelationKey },
	"evt.Client.JA4":            func(e *Evt) string { return e.Client.JA4 },
	"evt.Client.Prefix":         func(e *Evt) string { return e.Client.Prefix },
	"evt.Client.ASN":            func(e *Evt) string { return itoa(e.Client.ASN) },
	"evt.Client.UserAgent":      func(e *Evt) string { return trunc(e.Client.UserAgent, 256) },
	"evt.SessionKey":            func(e *Evt) string { return e.SessionKey },
	"evt.Path":                  func(e *Evt) string { return e.Path },
	"evt.Method":                func(e *Evt) string { return e.Method },
	"evt.Host":                  func(e *Evt) string { return e.Host },
	"evt.Status":                func(e *Evt) string { return itoa(e.Status) },
	"evt.PayloadSig":            func(e *Evt) string { return itoa(e.PayloadSig) },
	"evt.ContentType":           func(e *Evt) string { return e.ContentType },
	"evt.Encoding":              func(e *Evt) string { return e.Encoding },
	"evt.Evasion":               func(e *Evt) string { return e.Evasion },
	"evt.MatchedRule":           func(e *Evt) string { return e.MatchedRule },
	"evt.IDValue":               func(e *Evt) string { return itoa(e.IDValue) },
	"evt.Guess":                 func(e *Evt) string { return itoa(e.Guess) },
	"evt.Object":                func(e *Evt) string { return itoa(e.Object) },
	"evt.Key":                   func(e *Evt) string { return itoa(e.Key) },
}

// payloadField is the one that stands for a payload.
const payloadField = "evt.PayloadSig"

func itoa(i int) string { return fmt.Sprint(i) }

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Step is a compiled sequence step.
type Step struct {
	Name   string
	Filter *Filter
	Count  int
	Window time.Duration
	MaxGap time.Duration
	exact  bool // see markExact
}

// Scenario is a compiled scenario.
type Scenario struct {
	Def
	filter   *Filter
	groupBy  func(*Evt) string
	distinct func(*Evt) string
	cleared  *Filter // see Def.ClearedBy
	spread   func(*Evt) string
	steps    []Step
	action   string
	scope    scoring.KeyKind
	Source   string // file it was loaded from
	Origin   string // bundled | local | feed
	Disabled bool
	suffix   string // name suffix added by the source (staged feeds)
}

// FieldError is a scenario validation error with location.
type FieldError struct {
	File  string
	Line  int
	Field string
	Msg   string
}

func (e FieldError) Error() string {
	var b strings.Builder
	if e.File != "" {
		b.WriteString(e.File)
		b.WriteByte(':')
	}
	if e.Line > 0 {
		fmt.Fprintf(&b, "%d:", e.Line)
	}
	if b.Len() > 0 {
		b.WriteByte(' ')
	}
	if e.Field != "" {
		b.WriteString(e.Field)
		b.WriteString(": ")
	}
	b.WriteString(e.Msg)
	return b.String()
}

// Errors collects FieldErrors.
type Errors []FieldError

func (es Errors) Error() string {
	parts := make([]string, len(es))
	for i, e := range es {
		parts[i] = e.Error()
	}
	return strings.Join(parts, "; ")
}

// ParseFile parses one scenario file, which may hold several YAML
// documents. Each document is validated independently; valid scenarios
// are returned alongside the errors for invalid ones.
func ParseFile(name string, data []byte) ([]*Scenario, Errors) {
	if len(data) > MaxFileBytes {
		return nil, Errors{{File: name, Msg: fmt.Sprintf("file larger than %d bytes", MaxFileBytes)}}
	}
	var out []*Scenario
	var errs Errors
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			errs = append(errs, FieldError{File: name, Msg: strings.TrimPrefix(err.Error(), "yaml: ")})
			break
		}
		if len(doc.Content) == 0 || (doc.Content[0].Kind == yaml.ScalarNode && doc.Content[0].Tag == "!!null") {
			continue
		}
		s, ferrs := compileNode(name, doc.Content[0])
		if len(ferrs) == 0 && slices.ContainsFunc(out, func(x *Scenario) bool { return x.Name == s.Name }) {
			ferrs = Errors{{File: name, Line: lineOf(doc.Content[0], "name"), Field: "name", Msg: s.Name + " is in this file already, so this one is not loaded: rename it"}}
		}
		errs = append(errs, ferrs...)
		if len(ferrs) == 0 {
			out = append(out, s)
		}
	}
	return out, errs
}

func lineOf(n *yaml.Node, key string) int {
	if n.Kind != yaml.MappingNode {
		return n.Line
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i].Line
		}
	}
	return n.Line
}

func compileNode(file string, n *yaml.Node) (*Scenario, Errors) {
	var def Def
	var errs Errors
	add := func(field, format string, a ...any) {
		key := field
		if i := strings.IndexAny(key, ".["); i > 0 {
			key = key[:i]
		}
		errs = append(errs, FieldError{File: file, Line: lineOf(n, key), Field: field, Msg: fmt.Sprintf(format, a...)})
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	_ = enc.Encode(n)
	dec := yaml.NewDecoder(&buf)
	dec.KnownFields(true)
	if err := dec.Decode(&def); err != nil {
		msg := strings.TrimPrefix(err.Error(), "yaml: unmarshal errors:\n")
		errs = append(errs, FieldError{File: file, Line: n.Line, Msg: strings.TrimSpace(msg)})
		return nil, errs
	}
	s := &Scenario{Def: def, Source: file}

	if !nameRe.MatchString(def.Name) || len(def.Name) > maxNameLen {
		add("name", "must look like \"namespace/name\" using a-z, 0-9, '.', '_' and '-' (got %q)", def.Name)
	}
	if def.Version < 1 {
		add("version", "must be at least 1")
	}
	var err error
	if s.filter, err = CompileFilter(def.Filter); err != nil {
		add("filter", "%v", err)
	}
	switch def.Type {
	case TypeTrigger, TypeLeaky, TypeCounter:
		if len(def.Steps) > 0 {
			add("steps", "only allowed for type sequence")
		}
		if strings.TrimSpace(def.Filter) == "" {
			add("filter", "is required for type %s (an empty filter would match every request)", def.Type)
		}
	case TypeSequence:
		if len(def.Steps) < 2 || len(def.Steps) > MaxSteps {
			add("steps", "sequence needs 2 to %d steps", MaxSteps)
		}
	default:
		add("type", "must be one of trigger, leaky, counter, sequence (got %q)", def.Type)
	}
	if def.Type != TypeTrigger {
		if def.GroupBy == "" {
			def.GroupBy = "evt.Client.IP"
			s.GroupBy = def.GroupBy
		}
	}
	if def.GroupBy != "" {
		if s.groupBy = groupField(def.GroupBy); s.groupBy == nil {
			add("groupby", "must be one of the event fields %s", fieldList())
		}
	} else {
		s.groupBy = groupField("evt.Client.IP")
	}
	if def.Distinct != "" {
		if s.distinct = groupFields[def.Distinct]; s.distinct == nil {
			add("distinct", "must be one of the event fields %s", fieldList())
		}
		if def.Type == TypeTrigger || def.Type == TypeSequence {
			add("distinct", "not supported for type %s", def.Type)
		}
	}
	switch def.Type {
	case TypeLeaky:
		if def.Capacity < 1 || def.Capacity > MaxCapacity {
			add("capacity", "must be between 1 and %d", MaxCapacity)
		}
		if d := time.Duration(def.Leak); d < minLeak || d > MaxWindow {
			add("leak", "must be between %s and %s", minLeak, MaxWindow)
		}
	case TypeCounter:
		if def.Threshold < 1 || def.Threshold > MaxThreshold {
			add("threshold", "must be between 1 and %d", MaxThreshold)
		}
		if d := time.Duration(def.Window); d <= 0 || d > MaxWindow {
			add("window", "must be greater than zero and at most %s", MaxWindow)
		}
	case TypeSequence:
		if d := time.Duration(def.Window); d < 0 || d > MaxWindow {
			add("window", "must be at most %s", MaxWindow)
		}
	}
	if def.MinDistinct < 0 || def.MinDistinct > MaxHitsPerGroup {
		add("min_distinct", "must be between 0 and %d", MaxHitsPerGroup)
	}
	if def.Type == TypeCounter && def.Distinct != "" && def.Threshold > MaxHitsPerGroup {
		add("threshold", "a distinct counter threshold must be at most %d", MaxHitsPerGroup)
	}
	if def.MinDistinct > 0 && s.distinct == nil {
		add("min_distinct", "requires distinct")
	}
	if d := time.Duration(def.Burst); d != 0 {
		if d < 0 || d > maxBurst {
			add("burst", "must be at most %s", maxBurst)
		}
		if def.Type != TypeCounter && def.Type != TypeLeaky || def.Distinct == "" {
			add("burst", "requires type counter or leaky, and distinct")
		}
		if def.Spread != "" {
			add("burst", "cannot be used with spread")
		}
	}
	if strings.TrimSpace(def.ClearedBy) != "" {
		if s.cleared, err = CompileFilter(def.ClearedBy); err != nil {
			add("cleared_by", "%v", err)
		}
		if def.Type != TypeCounter || def.Distinct == "" {
			add("cleared_by", "requires type counter and distinct")
		}
		if def.Spread != "" || def.Decision.Others != "" {
			add("cleared_by", "cannot be used with spread or decision.others, which keep count of who took part")
		}
	}
	if def.Spread != "" {
		if s.spread = groupFields[def.Spread]; s.spread == nil {
			add("spread", "must be one of the event fields %s", fieldList())
		}
		if def.Type != TypeCounter || def.Distinct == "" {
			add("spread", "requires type counter and distinct")
		}
		if def.MinSpread < 2 || def.MinSpread > def.Threshold {
			add("min_spread", "must be between 2 and the threshold")
		}
	} else if def.MinSpread != 0 {
		add("min_spread", "requires spread")
	}
	for i, st := range def.Steps {
		f := fmt.Sprintf("steps[%d]", i)
		cf, err := CompileFilter(st.Filter)
		if err != nil {
			add(f+".filter", "%v", err)
		}
		if st.Filter == "" {
			add(f+".filter", "is required")
		}
		count := st.Count
		if count == 0 {
			count = 1
		}
		if count < 1 || count > MaxStepCount {
			add(f+".count", "must be between 1 and %d", MaxStepCount)
		}
		if d := time.Duration(st.Window); d < 0 || d > MaxWindow {
			add(f+".window", "must be at most %s", MaxWindow)
		}
		if d := time.Duration(st.MaxGap); d < 0 || d > MaxWindow {
			add(f+".max_gap", "must be at most %s", MaxWindow)
		}
		s.steps = append(s.steps, Step{Name: st.Name, Filter: cf, Count: count, Window: time.Duration(st.Window), MaxGap: time.Duration(st.MaxGap)})
	}
	usesHistory := s.filter != nil && s.filter.UsesHistory || s.cleared != nil && s.cleared.UsesHistory
	markExact(s.steps)
	for _, st := range s.steps {
		usesHistory = usesHistory || (st.Filter != nil && st.Filter.UsesHistory)
	}
	if usesHistory {
		if !historyGroupable(def.GroupBy) {
			add("filter", "evt.PayloadChanged, evt.PayloadSimilar, evt.OftenRejected, evt.OftenAccepted and evt.OftenCreates need groupby on evt.Client.IP, evt.Client.CorrelationKey, evt.SessionKey, evt.Client.Prefix or evt.Client.JA4")
		}
	}
	if len(def.Labels) > MaxLabels {
		add("labels", "at most %d labels", MaxLabels)
	}
	for k, v := range def.Labels {
		if len(k) > 64 || len(v) > maxLabelValLen {
			add("labels", "label %q too long", trunc(k, 64))
		}
	}
	switch def.Decision.Action {
	case "log", "challenge", "tarpit", "block":
		s.action = def.Decision.Action
	default:
		add("decision.action", "must be one of log, challenge, tarpit, block (got %q)", def.Decision.Action)
	}
	if d := time.Duration(def.Decision.Duration); d < 0 || d > MaxDuration {
		add("decision.duration", "must be at most %s", MaxDuration)
	}
	scope := def.Decision.Scope
	if scope == "" {
		scope = "ip"
	}
	var ok bool
	if s.scope, ok = scopes[scope]; !ok {
		add("decision.scope", "must be one of ip, correlation, session, prefix (got %q)", scope)
	}
	switch def.Decision.Others {
	case "":
	case othersNone, "challenge", "tarpit", "block":
		if s.scope != scoring.KeyCorrelation {
			add("decision.others", "requires scope correlation")
		} else if def.GroupBy != "evt.Client.CorrelationKey" {
			add("decision.others", "requires groupby evt.Client.CorrelationKey: the addresses of another group need not have the same key")
		}
		if actionRank[def.Decision.Others] > actionRank[def.Decision.Action] {
			add("decision.others", "must not be stronger than the action")
		}
	default:
		add("decision.others", "must be one of none, challenge, tarpit, block (got %q)", def.Decision.Others)
	}
	if d := time.Duration(def.ReentryGuard); d < 0 || d > MaxDuration {
		add("reentry_guard", "must be at most %s", MaxDuration)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return s, nil
}

// groupField returns the extractor of a groupby field. An address stands for
// a client there, and an IPv6 host may use another of its /64 each time.
func groupField(name string) func(*Evt) string {
	if name == "evt.Client.IP" {
		return func(e *Evt) string { return e.host }
	}
	return groupFields[name]
}

// perHost reports whether the scenario counts by address and decides on it.
func (s *Scenario) perHost() bool {
	return s.scope == scoring.KeyIP && (s.GroupBy == "" || s.GroupBy == "evt.Client.IP")
}

func historyGroupable(groupBy string) bool {
	if groupBy == "" {
		return true // defaults to evt.Client.IP
	}
	for _, k := range groupKinds {
		if k == groupBy {
			return true
		}
	}
	return false
}

func fieldList() string {
	names := make([]string, 0, len(groupFields))
	for k := range groupFields {
		names = append(names, k)
	}
	sortStrings(names)
	return strings.Join(names, ", ")
}

// Warnings says what is valid in the scenario and does nothing. That is no error,
// because a feed or a directory with such a file has worked so far, but whoever
// wrote it thinks that it protects them.
func (s *Scenario) Warnings() (out []string) {
	if s.action != "log" && s.Decision.Duration == 0 {
		out = append(out, fmt.Sprintf("%s: matches are only logged and nobody gets the %s, because decision.duration is missing", s.Name, s.action))
	}
	guesses := s.filter != nil && s.filter.usesGuesses || s.cleared != nil && s.cleared.usesGuesses
	for _, st := range s.steps {
		guesses = guesses || st.Filter != nil && st.Filter.usesGuesses
	}
	if guesses && !historyGroupable(s.GroupBy) {
		out = append(out, s.Name+": evt.PasswordRetried and evt.Sprayed are never true with this groupby; use "+strings.Join(groupKinds, ", "))
	}
	return out
}

// Action returns the decision action name.
func (s *Scenario) Action() string { return s.action }

// Others returns the action for addresses that have the correlation key but
// took no part, or "" if the decision is the same for all. An override may
// have changed the scope or the action.
func (s *Scenario) Others() string {
	switch o := s.Decision.Others; {
	case o == "" || s.scope != scoring.KeyCorrelation:
		return ""
	case actionRank[o] > actionRank[s.action]:
		return s.action
	default:
		return o
	}
}

// Scope returns the decision scope.
func (s *Scenario) Scope() scoring.KeyKind { return s.scope }

// clone returns a shallow copy that can be modified by overrides.
func (s *Scenario) clone() *Scenario {
	c := *s
	return &c
}

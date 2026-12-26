package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// EnvPrefix is the prefix for environment overrides. Nesting uses "__", so
// BINDII_SERVER__LISTEN maps to server.listen.
const EnvPrefix = "BINDII_"

// ReservedEnv lists BINDII_ variables that are not configuration keys and
// are therefore skipped by the environment overlay.
var ReservedEnv = map[string]bool{
	"BINDII_CONFIG":       true, // path to the configuration file, read by the CLI
	"BINDII_ADMIN_TOKEN":  true, // read by the CLI
	"BINDII_API_URL":      true, // read by the bouncers, as are the next two
	"BINDII_API_KEY":      true,
	"BINDII_API_KEY_FILE": true,
	"BINDII_ADMIN_KEY":    true, // names used in the documentation and
	"BINDII_IMAGE":        true, // the Compose file
}

// serviceLink matches what Kubernetes sets in every pod for a Service named
// bindii.
var serviceLink = regexp.MustCompile(`^BINDII_(SERVICE_HOST|SERVICE_PORT(_.*)?|PORT_[0-9]+_(TCP|UDP|SCTP)(_.*)?)=|^BINDII_PORT=[a-z]+://`)

// SettingsOnly drops the variables from env that cannot be meant as settings
// for sure: those without a "__", apart from top-level settings. The daemon
// refuses them, because BINDII_SERVER_LISTEN is a likely mistake; commands
// that only talk to it need not.
func SettingsOnly(env []string) []string {
	top := map[string]bool{}
	for f := range reflect.TypeFor[Config]().Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		top[strings.ToUpper(name)] = true
	}
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		rest, ours := strings.CutPrefix(name, EnvPrefix)
		return ours && !strings.Contains(rest, "__") && !top[strings.ToUpper(rest)]
	})
}

// maxConfigBytes bounds the size of a configuration file.
const maxConfigBytes = 4 << 20

// FieldError is a single configuration problem tied to a YAML path.
type FieldError struct {
	Path string // dotted YAML path, for example server.listen
	Line int    // source line when known, else 0
	Msg  string
}

func (e FieldError) Error() string {
	loc := e.Path
	if loc == "" {
		loc = "(root)"
	}
	if e.Line > 0 {
		return fmt.Sprintf("%s (line %d): %s", loc, e.Line, e.Msg)
	}
	return fmt.Sprintf("%s: %s", loc, e.Msg)
}

// Errors collects every problem found while loading. It is returned as a
// single error so callers can still print each entry.
type Errors []FieldError

func (es Errors) Error() string {
	parts := make([]string, len(es))
	for i, e := range es {
		parts[i] = e.Error()
	}
	return strings.Join(parts, "; ")
}

// Snapshot is a parsed and validated configuration. Snapshots are shared
// between goroutines and must be treated as read-only.
type Snapshot struct {
	cfg      Config
	Source   string    // file path, empty when no file was used
	LoadedAt time.Time // when the snapshot was built
	Warnings []string  // non-fatal findings, for example group-writable files
	empty    bool      // the file holds no settings
}

// Config returns the configuration. Callers must not modify it.
func (s *Snapshot) Config() *Config { return &s.cfg }

// Load builds a snapshot from defaults, the optional YAML file at path,
// environment entries in os.Environ form, and flag overrides keyed by dotted
// YAML path. All problems are reported together.
func Load(path string, env []string, flags map[string]string) (*Snapshot, error) {
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	snap := &Snapshot{Source: path, LoadedAt: time.Now()}
	var errs Errors

	if path != "" {
		data, warn, err := readConfigFile(path)
		if err != nil {
			return nil, err
		}
		snap.Warnings = append(snap.Warnings, warn...)
		if doc, err := parseDocument(data); err != nil {
			return nil, Errors{{Msg: err.Error()}}
		} else if doc != nil {
			root = doc
		} else {
			snap.empty = true
		}
	}

	for _, kv := range envOverrides(env) {
		if err := setPath(root, kv.path, kv.value); err != nil {
			errs = append(errs, FieldError{Path: kv.path, Msg: fmt.Sprintf("environment %s: %v", kv.source, err)})
		}
	}
	keys := make([]string, 0, len(flags))
	for k := range flags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := setPath(root, k, flags[k]); err != nil {
			errs = append(errs, FieldError{Path: k, Msg: fmt.Sprintf("flag: %v", err)})
		}
	}

	// Schema errors prune the offending keys so the remaining values can
	// still be decoded and validated; every problem is reported at once.
	errs = append(errs, checkSchema(root, reflect.TypeOf(Config{}), "")...)

	cfg := Defaults()
	if err := decodeStrict(root, &cfg); err != nil {
		errs = append(errs, FieldError{Msg: err.Error()})
		return nil, errs
	}
	reported := map[string]bool{}
	for _, e := range errs {
		reported[e.Path] = true
	}
	for _, e := range Validate(&cfg) {
		if !reported[e.Path] {
			errs = append(errs, e)
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	snap.cfg = cfg
	snap.Warnings = append(snap.Warnings, warnings(&cfg)...)
	return snap, nil
}

func parseDocument(data []byte) (*yaml.Node, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, fmt.Errorf("parse YAML: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("configuration must contain a single YAML document")
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("configuration must contain a single YAML document, and what follows it cannot be read: %w", err)
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	n := doc.Content[0]
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return nil, nil
	}
	if n.Kind != yaml.MappingNode {
		return nil, errors.New("configuration root must be a mapping")
	}
	budget := maxAliasNodes
	resolved, err := resolveAliases(n, 0, &budget)
	if err != nil {
		return nil, err
	}
	return resolved, nil
}

// maxAliasNodes bounds the nodes produced by alias expansion, which guards
// against "billion laughs" style documents.
const maxAliasNodes = 100000

// resolveAliases returns a copy of n with every alias replaced by a deep copy
// of its target, and anchors and comments cleared, so later stages (schema check, env and
// flag overlay, strict decode) only ever see plain nodes.
func resolveAliases(n *yaml.Node, depth int, budget *int) (*yaml.Node, error) {
	if depth > 64 {
		return nil, errors.New("YAML nesting too deep")
	}
	*budget--
	if *budget < 0 {
		return nil, errors.New("YAML alias expansion too large")
	}
	if n.Kind == yaml.AliasNode {
		if n.Alias == nil {
			return nil, fmt.Errorf("line %d: unresolvable YAML alias", n.Line)
		}
		return resolveAliases(n.Alias, depth+1, budget)
	}
	c := *n
	c.Anchor = ""
	// The tree is written out and read again, and a comment after "scoring:"
	// can end up where the section's settings would be.
	c.HeadComment, c.LineComment, c.FootComment = "", "", ""
	if len(n.Content) > 0 {
		c.Content = make([]*yaml.Node, len(n.Content))
		for i, child := range n.Content {
			r, err := resolveAliases(child, depth+1, budget)
			if err != nil {
				return nil, err
			}
			c.Content[i] = r
		}
	}
	return &c, nil
}

func decodeStrict(n *yaml.Node, out any) error {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	if err := enc.Encode(n); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	dec := yaml.NewDecoder(&buf)
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

type override struct {
	path, value, source string
}

// envOverrides extracts BINDII_ entries and maps them to dotted paths.
func envOverrides(env []string) []override {
	var out []override
	for _, kv := range env {
		name, value, ok := strings.Cut(kv, "=")
		// An empty variable counts as not set: that is what Compose and
		// shell scripts pass on for one that is not.
		if !ok || value == "" || !strings.HasPrefix(name, EnvPrefix) || ReservedEnv[name] || serviceLink.MatchString(kv) {
			continue
		}
		rest := strings.TrimPrefix(name, EnvPrefix)
		if rest == "" {
			continue
		}
		segs := strings.Split(strings.ToLower(rest), "__")
		out = append(out, override{path: strings.Join(segs, "."), value: value, source: name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

// setPath sets a dotted path in a mapping node, creating intermediate
// mappings. Values that start with "[" or "{" are parsed as YAML flow
// collections so list values can be overridden. Two quotes, or nothing, are
// the empty string.
func setPath(root *yaml.Node, path, value string) error {
	segs := strings.Split(path, ".")
	for _, s := range segs {
		if s == "" {
			return fmt.Errorf("invalid key path %q", path)
		}
	}
	val, err := overrideNode(value)
	if err != nil {
		return err
	}
	cur := root
	for i, seg := range segs {
		if isNull(cur) {
			makeEmpty(cur)
		}
		if cur.Kind != yaml.MappingNode {
			return fmt.Errorf("%s is not a mapping", strings.Join(segs[:i], "."))
		}
		var child *yaml.Node
		for j := 0; j+1 < len(cur.Content); j += 2 {
			if cur.Content[j].Value == seg {
				child = cur.Content[j+1]
				if i == len(segs)-1 {
					cur.Content[j+1] = val
					return nil
				}
				break
			}
		}
		if i == len(segs)-1 {
			cur.Content = append(cur.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: seg}, val)
			return nil
		}
		if child == nil {
			child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			cur.Content = append(cur.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: seg}, child)
		}
		cur = child
	}
	return nil
}

func overrideNode(value string) (*yaml.Node, error) {
	t := strings.TrimSpace(value)
	if (strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]")) || (strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}")) {
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(t), &doc); err != nil || len(doc.Content) == 0 {
			return nil, fmt.Errorf("invalid YAML flow value %q", value)
		}
		return doc.Content[0], nil
	}
	if t == "" || t == "''" || t == `""` {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str"}, nil
	}
	// Leave the tag empty so the decoder resolves bools and numbers, while
	// string fields still accept any scalar.
	return &yaml.Node{Kind: yaml.ScalarNode, Value: value}, nil
}

var (
	unmarshalerType = reflect.TypeOf((*yaml.Unmarshaler)(nil)).Elem()
)

// isNull reports a key without a value.
func isNull(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.Tag == "!!null" }

// makeEmpty turns a missing value into a mapping without entries.
func makeEmpty(n *yaml.Node) { n.Kind, n.Tag, n.Value = yaml.MappingNode, "!!map", "" }

// checkSchema walks the node tree against the Go type and reports unknown
// keys and type mismatches with their YAML paths. Offending mapping entries
// are removed from the tree so the rest can be decoded.
func checkSchema(n *yaml.Node, t reflect.Type, path string) Errors {
	var errs Errors
	if reflect.PointerTo(t).Implements(unmarshalerType) {
		v := reflect.New(t)
		if err := n.Decode(v.Interface()); err != nil {
			errs = append(errs, FieldError{Path: path, Line: n.Line, Msg: cleanYAMLError(err)})
		}
		return errs
	}
	switch t.Kind() {
	case reflect.Struct:
		if isNull(n) {
			makeEmpty(n) // "scoring:" with every setting commented out
		}
		if n.Kind != yaml.MappingNode {
			return Errors{{Path: path, Line: n.Line, Msg: "expected a mapping"}}
		}
		fields := yamlFields(t)
		seen := map[string]bool{}
		kept := n.Content[:0:0]
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			p := joinPath(path, k.Value)
			if seen[k.Value] {
				errs = append(errs, FieldError{Path: p, Line: k.Line, Msg: "duplicate key"})
				continue
			}
			seen[k.Value] = true
			ft, ok := fields[k.Value]
			if !ok {
				msg := "unknown key"
				if k.Value == "<<" {
					msg = "YAML merge keys are not supported; repeat the values instead"
				} else if near := suggestKey(k.Value, fields); near != "" {
					msg += " (did you mean " + near + "?)"
				}
				errs = append(errs, FieldError{Path: p, Line: k.Line, Msg: msg})
				continue
			}
			child := checkSchema(v, ft, p)
			errs = append(errs, child...)
			if len(child) > 0 && (ft.Kind() != reflect.Struct || v.Kind != yaml.MappingNode) {
				continue
			}
			kept = append(kept, k, v)
		}
		n.Content = kept
	case reflect.Slice:
		if isNull(n) {
			return nil
		}
		if n.Kind != yaml.SequenceNode {
			return Errors{{Path: path, Line: n.Line, Msg: "expected a list"}}
		}
		for i, item := range n.Content {
			if isNull(item) && t.Elem().Kind() == reflect.Struct {
				errs = append(errs, FieldError{Path: path + "[" + strconv.Itoa(i) + "]", Line: item.Line, Msg: "expected a mapping"})
				continue
			}
			errs = append(errs, checkSchema(item, t.Elem(), path+"["+strconv.Itoa(i)+"]")...)
		}
	case reflect.Map:
		if isNull(n) {
			return nil
		}
		if n.Kind != yaml.MappingNode {
			return Errors{{Path: path, Line: n.Line, Msg: "expected a mapping"}}
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			errs = append(errs, checkSchema(n.Content[i+1], t.Elem(), joinPath(path, n.Content[i].Value))...)
		}
	case reflect.Pointer:
		if isNull(n) {
			return nil
		}
		return checkSchema(n, t.Elem(), path)
	default:
		if n.Kind != yaml.ScalarNode {
			return Errors{{Path: path, Line: n.Line, Msg: "expected a single value"}}
		}
		v := reflect.New(t)
		if err := n.Decode(v.Interface()); err != nil {
			errs = append(errs, FieldError{Path: path, Line: n.Line, Msg: fmt.Sprintf("cannot use %q as %s", n.Value, kindName(t))})
		}
	}
	return errs
}

func yamlFields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		out[name] = f.Type
	}
	return out
}

func joinPath(base, key string) string {
	if base == "" {
		return key
	}
	return base + "." + key
}

func kindName(t reflect.Type) string {
	switch t.Kind() {
	case reflect.Bool:
		return "a boolean"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "an integer"
	case reflect.Float32, reflect.Float64:
		return "a number"
	case reflect.String:
		return "a string"
	default:
		return t.String()
	}
}

func cleanYAMLError(err error) string {
	s := err.Error()
	s = strings.TrimPrefix(s, "yaml: unmarshal errors:\n")
	return strings.TrimSpace(s)
}

// readConfigFile reads the file and applies permission checks: world-writable
// files are rejected and group-writable files produce a warning.
func readConfigFile(path string) ([]byte, []string, error) {
	f, err := os.Open(path) // #nosec G304 -- operator supplied config path
	if err != nil {
		return nil, nil, fmt.Errorf("open config: %w", err)
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("stat config: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("config %s is not a regular file", path)
	}
	warnings, err := checkPermissions(path, st.Mode())
	if err != nil {
		return nil, nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read config: %w", err)
	}
	if len(data) > maxConfigBytes {
		return nil, nil, fmt.Errorf("config %s exceeds %d bytes", path, maxConfigBytes)
	}
	return data, warnings, nil
}

package config

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// keys returns every setting by its path, with its default as YAML. Those that
// have others below them are there with an empty one.
func keys(v reflect.Value, path string, out map[string]string) {
	if v.Kind() != reflect.Struct {
		b, _ := yaml.Marshal(v.Interface())
		out[path] = strings.Trim(strings.TrimSpace(string(b)), `"'`)
		return
	}
	if path != "" {
		out[path] = ""
		path += "."
	}
	for i := range v.NumField() {
		if n, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("yaml"), ","); n != "" && n != "-" {
			keys(v.Field(i), path+n, out)
		}
	}
}

// The documentation has every setting, no others, and the right defaults, and
// its examples load.
func TestSettingsAreDocumented(t *testing.T) {
	code := map[string]string{}
	keys(reflect.ValueOf(Defaults()), "", code)
	below := map[string]bool{} // settings whose own ones are not in the defaults: lists and maps
	for k, v := range code {
		if v == "[]" || v == "{}" || strings.Contains(v, "\n") {
			below[k] = true
		}
	}
	top := map[string]bool{}
	for k := range code {
		if !strings.Contains(k, ".") {
			top[k] = true
		}
	}
	files, _ := filepath.Glob("../../docs/*.md")
	files = append(files, "../../README.md", "../../deploy/compose/README.md") // the chart has values of its own
	row := regexp.MustCompile("(?m)^\\| `([a-z0-9_.]+)` \\| `([^`]*)` \\|")
	mention := regexp.MustCompile("`([a-z0-9_]+(?:\\.[a-z0-9_]+)+)(?::[^`]*)?`")
	block := regexp.MustCompile("(?s)```yaml\n(.*?)```")
	all, examples := "", 0
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- the documentation
		if err != nil {
			t.Fatal(err)
		}
		text, name := string(b), filepath.Base(f)
		all += text
		for _, m := range row.FindAllStringSubmatch(text, -1) {
			v, ok := code[m[1]]
			a, aerr := time.ParseDuration(v)
			b, berr := time.ParseDuration(m[2])
			if ok && v != m[2] && (aerr != nil || berr != nil || a != b) {
				t.Errorf("%s: %s is %q by default, and not %q", name, m[1], v, m[2])
			}
		}
		for _, m := range mention.FindAllStringSubmatch(text, -1) {
			first, _, _ := strings.Cut(m[1], ".")
			if _, ok := code[m[1]]; ok || !top[first] {
				continue
			}
			parent, known := m[1], false
			for !known && strings.Contains(parent, ".") {
				parent = parent[:strings.LastIndex(parent, ".")]
				known = below[parent]
			}
			if !known && !regexp.MustCompile(`\.(yaml|yml|token|log|db|key|sock|go|md|txt|json|crt|damaged)$`).MatchString(m[1]) {
				t.Errorf("%s: there is no setting %s", name, m[1])
			}
		}
		for i, m := range block.FindAllStringSubmatch(text, -1) {
			var doc map[string]any
			if err := yaml.Unmarshal([]byte(m[1]), &doc); err != nil {
				t.Errorf("%s: YAML example %d: %v", name, i, err)
				continue
			}
			ours := len(doc) > 0
			for k := range doc {
				ours = ours && top[k]
			}
			if !ours { // a scenario, or for another program
				continue
			}
			p := filepath.Join(t.TempDir(), "c.yaml")
			if err := os.WriteFile(p, []byte(m[1]), 0o600); err != nil {
				t.Fatal(err)
			}
			// Keys are shown as "ed25519:..." in some.
			_, err := Load(p, nil, nil)
			if short := strings.Contains(m[1], "ed25519:"); short && err != nil && strings.Contains(err.Error(), "is not an Ed25519 public key") {
				err = nil
			}
			if err != nil {
				t.Errorf("%s: example %d: %v", name, i, err)
			}
			examples++
		}
	}
	for k, v := range code {
		if last := k[strings.LastIndex(k, ".")+1:]; v != "" && !strings.Contains(all, last) {
			t.Errorf("%s is not documented", k)
		}
	}
	if examples < 10 {
		t.Errorf("only %d examples were found", examples)
	}
}

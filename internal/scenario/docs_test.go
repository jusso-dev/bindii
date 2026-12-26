package scenario

import (
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jusso-dev/bindii/scenarios"
)

// Whoever writes a scenario goes by the table of fields. A field that is not
// in it is not known to exist, and one that is only in it does not compile.
func TestFieldsAreDocumented(t *testing.T) {
	b, err := os.ReadFile("../../docs/scenarios.md")
	if err != nil {
		t.Fatal(err)
	}
	types := map[reflect.Kind]string{reflect.Int: "int", reflect.Int64: "int", reflect.String: "string", reflect.Bool: "bool", reflect.Float64: "float", reflect.Slice: "[]string"}
	code := map[string]string{}
	fields := func(prefix string, v any) {
		for i := range reflect.TypeOf(v).NumField() {
			if f := reflect.TypeOf(v).Field(i); f.IsExported() && f.Type != reflect.TypeOf(Client{}) {
				code[prefix+f.Name] = types[f.Type.Kind()]
			}
		}
	}
	fields("evt.", Evt{})
	fields("evt.Client.", Client{})
	docs := map[string]string{}
	name := regexp.MustCompile("`(evt)?((?:\\.\\w+)+)`")
	for _, line := range strings.Split(string(b), "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 4 || !strings.HasPrefix(cells[1], " `evt.") {
			continue
		}
		for _, m := range name.FindAllStringSubmatch(cells[1], -1) {
			n := "evt" + m[2]
			if m[1] == "" {
				n = "evt.Client" + m[2]
			}
			docs[n] = strings.TrimSpace(cells[2])
		}
	}
	if !reflect.DeepEqual(code, docs) {
		for n, k := range code {
			if docs[n] != k {
				t.Errorf("%s is %q, and %q in docs/scenarios.md", n, k, docs[n])
			}
		}
		for n := range docs {
			if code[n] == "" {
				t.Errorf("%s is in docs/scenarios.md only", n)
			}
		}
	}
	// Elsewhere in the text, too.
	for _, m := range regexp.MustCompile(`\bevt\.[A-Z]\w*(?:\.[A-Z]\w*)?`).FindAllString(string(b), -1) {
		if code[m] == "" && m != "evt.Client" {
			t.Errorf("%s does not exist", m)
		}
	}
	// And every scenario that Bindii comes with.
	files, err := scenarios.Bundled.ReadDir("bindii")
	if err != nil {
		t.Fatal(err)
	}
	var listed, bundled []string
	for _, m := range regexp.MustCompile("(?m)^\\| `([a-z-]+)` \\| (?:trigger|leaky|counter|sequence)").FindAllStringSubmatch(string(b), -1) {
		listed = append(listed, m[1])
	}
	for _, f := range files {
		bundled = append(bundled, strings.TrimSuffix(f.Name(), ".yaml"))
	}
	slices.Sort(listed)
	if slices.Sort(bundled); !slices.Equal(listed, bundled) {
		t.Errorf("documented %v, bundled %v", listed, bundled)
	}
}

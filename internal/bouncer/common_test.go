package bouncer

import (
	"flag"
	"io"
	"slices"
	"strings"
	"testing"
)

// A bouncer that misunderstands its arguments must not start: it would let
// everyone through, or do the opposite of what it was told.
func TestArguments(t *testing.T) {
	for args, want := range map[string]string{
		"":                                      "block false",
		"--fail-closed --actions block":         "block true",
		"--fail-closed=false":                   "block false",
		"--fail-closed false":                   "", // means true, and stops there
		"--actions block, tarpit --fail-closed": "",
		"--unknown":                             "",
	} {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		actions, closed := fs.String("actions", "block", ""), fs.Bool("fail-closed", false, "")
		got := ""
		if err := Parse(fs, strings.Fields(args)); err == nil {
			got = *actions + " " + map[bool]string{true: "true", false: "false"}[*closed]
		}
		if got != want {
			t.Errorf("%q: %q, want %q", args, got, want)
		}
	}
	for list, want := range map[string][]string{
		"block": {"block"}, " block , tarpit,": {"block", "tarpit"}, "challenge": {"challenge"},
		"blok": nil, "block,ban": nil, "Block": nil, "log": nil, "": nil, ",": nil,
	} {
		got, err := ParseActions(list)
		if !slices.Equal(got, want) || (err == nil) != (want != nil) {
			t.Errorf("%q: %q, %v, want %q", list, got, err, want)
		}
	}
}

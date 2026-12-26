package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// Commands in the documentation, the dashboard and the messages exist, with
// their flags. Many are for the middle of an incident.
func TestCommandsInTheDocumentationExist(t *testing.T) {
	root := NewRoot(BuildInfo{Version: "test"})
	files, _ := filepath.Glob("../../docs/*.md")
	more, _ := filepath.Glob("../../*.md")
	files = append(append(files, more...), "../../deploy/compose/README.md", "../../deploy/helm/bindii/README.md", "../../deploy/helm/bindii/templates/NOTES.txt",
		"../admin/ui/app.js", "../proxy/observability.go", "../proxy/admin.go", "admin_cmds.go")
	// In code spans, in quotes, and in lines of shell blocks.
	command := regexp.MustCompile("(?m)(?:`|\"|^(?:\\$ )?(?:sudo (?:-u \\w+ )?)?(?:\\./)?)bindii ((?:[a-z][a-z-]*|--?[a-z]|<)[^`\"\n#]*)")
	word := regexp.MustCompile(`^[a-z][a-z-]*$`)
	found := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- files of this repository
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range command.FindAllStringSubmatch(string(b), -1) {
			line, _, _ := strings.Cut(m[1], "|") // another program, or alternatives
			cmd := root
			for _, arg := range strings.Fields(line) {
				flag, isLong := strings.CutPrefix(arg, "--")
				if isLong {
					flag, _, _ = strings.Cut(strings.TrimRight(flag, ".,;:)]"), "=")
					if flag != "" && cmd.Flags().Lookup(flag) == nil && cmd.InheritedFlags().Lookup(flag) == nil && root.PersistentFlags().Lookup(flag) == nil {
						t.Errorf("%s: %q: %s has no flag --%s", filepath.Base(f), "bindii "+line, cmd.CommandPath(), flag)
					}
					continue
				}
				if !cmd.HasSubCommands() || !word.MatchString(arg) {
					continue
				}
				var next *cobra.Command
				for _, c := range cmd.Commands() {
					if c.Name() == arg {
						next = c
					}
				}
				if next == nil {
					if cmd != root || strings.HasPrefix(line, arg+" -") {
						t.Errorf("%s: %q: %s has no command %s", filepath.Base(f), "bindii "+line, cmd.CommandPath(), arg)
					}
					break // prose
				}
				cmd = next
				found[cmd.CommandPath()] = true
			}
		}
	}
	if len(found) < 30 {
		t.Errorf("only %d commands were found", len(found))
	}
}

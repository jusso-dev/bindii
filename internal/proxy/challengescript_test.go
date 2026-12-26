package proxy

import (
	"encoding/json"
	"os/exec"
	"strconv"
	"testing"

	"github.com/jusso-dev/bindii/internal/config"
)

// The challenge page's script, run with stand-ins for the browser. It prints
// the counter that it submits, or what it tells the visitor instead.
const solveInNode = `
const input = JSON.parse(process.argv[1]);
let said = "";
const form = { nonce: { value: input.nonce }, counter: { value: "" }, getAttribute: () => String(input.difficulty),
  submit() { console.log(form.counter.value); } };
globalThis.document = { getElementById: (id) => id === "f" ? form : { set textContent(t) { said = t; } } };
globalThis.window = globalThis;
if (!input.subtle) Object.defineProperty(globalThis, "crypto", { value: input.crypto ? {} : undefined, configurable: true });
(0, eval)(input.script);
process.on("exit", () => { if (said) console.log(said); });
`

// Browsers have crypto.subtle only on pages that come over HTTPS. Visitors of
// a site without it have to be able to pass the challenge as well.
func TestChallengeScriptSolves(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("needs node")
	}
	cfg := config.Defaults()
	ch := NewChallenger([]byte("0123456789abcdef0123456789abcdef"), &cfg)
	owner := clientFor("203.0.113.62")
	for name, in := range map[string]map[string]any{
		"over HTTPS":             {"subtle": true},
		"over HTTP":              {"subtle": false, "crypto": true},
		"browser without crypto": {"subtle": false, "crypto": false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, difficulty := range []int{8, 12, 16} {
				in := map[string]any{"subtle": in["subtle"], "crypto": in["crypto"], "script": challengeScript, "nonce": ch.nonce(owner, difficulty), "difficulty": difficulty}
				arg, _ := json.Marshal(in)
				out, err := exec.Command(node, "-e", solveInNode, string(arg)).CombinedOutput() // #nosec G204 -- fixed script
				counter := string(out)
				if n := len(counter); n > 0 && counter[n-1] == '\n' {
					counter = counter[:n-1]
				}
				if _, nerr := strconv.Atoi(counter); err != nil || nerr != nil || !ch.verify(owner, in["nonce"].(string), counter) {
					t.Errorf("difficulty %d: %v, %.200q", difficulty, err, out)
				}
			}
		})
	}
}

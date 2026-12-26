package admin

import (
	"os/exec"
	"strings"
	"testing"
)

// The dashboard's script, run with stand-ins for the browser.
const dashboardStream = `
const vm = require("vm"), fs = require("fs");
const opened = [], timers = [];
class EventSource {
  constructor(url) { this.url = url; this.readyState = 0; this.on = {}; opened.push(this); }
  addEventListener(kind, f) { this.on[kind] = f; }
  send(kind, id) { this.on[kind]({ data: JSON.stringify({ seq: id, kind }), lastEventId: String(id) }); }
  fail(state) { this.readyState = state; this.onerror(); }
}
EventSource.CLOSED = 2;
const node = () => ({ replaceChildren() {}, append() {}, set textContent(_) {} });
const ctx = vm.createContext({ EventSource, setTimeout: (f) => timers.push(f), setInterval() {}, console,
  document: { getElementById: node, createElement: node, addEventListener() {} } });
vm.runInContext(fs.readFileSync(process.argv[1], "utf8"), ctx);
const after = (es) => new URL(es.url, "http://x/ui/").searchParams.get("after");
const check = (what, got, want) => { if (got !== want) { console.log(what + ": got " + got + ", want " + want); process.exitCode = 1; } };

vm.runInContext("stream()", ctx);
check("streams opened", opened.length, 1);
check("first stream resumes after", after(opened[0]), null);
opened[0].send("detection", 41);
opened[0].send("decision", 42);
opened[0].fail(0); // the connection was lost: the browser reconnects
check("timers while the browser reconnects", timers.length, 0);
opened[0].fail(2); // answered with a 502: the browser gives up
check("timers after it gave up", timers.length, 1);
timers.shift()();
check("streams opened", opened.length, 2);
check("second stream resumes after", after(opened[1]), "42");
opened[1].fail(2); // still down
timers.shift()();
check("streams opened", opened.length, 3);
check("third stream resumes after", after(opened[2]), "42");
`

func TestDashboardReopensItsEventStream(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("needs node")
	}
	out, err := exec.Command(node, "-e", dashboardStream, "ui/app.js").CombinedOutput() // #nosec G204 -- fixed script
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Errorf("%v\n%s", err, out)
	}
}

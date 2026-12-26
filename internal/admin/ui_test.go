package admin

import (
	"os/exec"
	"strings"
	"testing"
)

// The dashboard's script with stand-ins for the browser. What a test runs is
// added to it.
const dashboard = `
const vm = require("vm"), fs = require("fs");
// As much of a document as the page needs.
const node = (tag) => ({ tag, kids: [], attrs: {}, hidden: false, textContent: "",
  append(...k) { this.kids.push(...k); }, replaceChildren(...k) { this.kids = k; }, addEventListener(what, f) { this[what] = f; },
  getAttribute(n) { return this.attrs[n] ?? null; }, setAttribute(n, v) { this.attrs[n] = v; },
  querySelector() { return this.kids.find((k) => k.className === "more") ?? null; },
  get text() { return this.textContent + this.kids.map((k) => typeof k === "string" ? k : k.text).join(this.tag === "tr" ? "; " : ""); } });
const page = {}, $ = (id) => page[id] ??= node("div");
const opened = [], timers = [];
class EventSource {
  constructor(url) { this.url = url; this.readyState = 0; this.on = {}; opened.push(this); }
  addEventListener(kind, f) { this.on[kind] = f; }
  send(kind, id) { this.on[kind]({ data: JSON.stringify({ seq: id, kind }), lastEventId: String(id) }); }
  fail(state) { this.readyState = state; this.onerror(); }
}
EventSource.CLOSED = 2;
const ctx = vm.createContext({ EventSource, setTimeout: (f) => timers.push(f), setInterval() {}, console,
  document: { getElementById: $, createElement: node, addEventListener() {} } });
vm.runInContext(fs.readFileSync(process.argv[1], "utf8"), ctx);
const after = (es) => new URL(es.url, "http://x/ui/").searchParams.get("after");
const run = (code) => vm.runInContext(code, ctx);
const check = (what, got, want) => { if (got !== want) { console.log(what + ": got " + got + ", want " + want); process.exitCode = 1; } };

`

const dashboardStream = `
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

const dashboardTexts = `
const now = new Date("2026-12-26T17:00:00+11:00").getTime(), hour = 3600e3, iso = (t) => new Date(t).toISOString();
const status = (o) => ({ mode: "enforce", started_at: iso(now - 90 * hour), window: { since: iso(now - 24 * hour), requests: 1394, enforced: {}, would_action: {} }, rollback: {}, health: {}, ...o });
const say = (what, o, lead, below) => { ctx.st = status(o); ctx.now = now; const [a, b] = run("summary(st, now)"); check(what, a, lead); check(what + ", below", b, below); };
const w = (requests, enforced, would_action) => ({ window: { since: iso(now - 24 * hour), requests, enforced, would_action } });
say("enforcing", w(1394, { tarpit: 34, challenge: 3, log: 9 }, {}), "Enforcing: 37 of 1,394 requests stopped in the last 24 hours", "34 sent to the tarpit, 3 challenged");
say("enforcing, some exempt", w(1, { block: 1 }, { block: 2 }), "Enforcing: 1 of 1 request stopped in the last 24 hours", "1 blocked. 2 more would have been stopped");
say("shadow", { mode: "shadow", ...w(12, {}, { tarpit: 2, log: 5 }) }, "Shadow mode: 2 of 12 requests would have been stopped in the last 24 hours", "2 sent to the tarpit");
say("canary", { mode: "canary", rollback: { canary_percent: 5 }, ...w(12, {}, { tarpit: 2 }) }, "Canary with 5% of clients: 0 of 12 requests stopped in the last 24 hours", "2 would have been stopped");
say("just started", { mode: "shadow", started_at: iso(now - hour), ...w(0, {}, {}) }, "Shadow mode: no requests yet", "");
say("quiet", w(0, null, null), "Enforcing: no requests in the last 24 hours", "");
say("rolled back", { rollback: { forced_shadow: true }, ...w(394, { block: 37 }, { block: 12 }) }, "Enforcement is off", "37 of 394 requests stopped in the last 24 hours. 12 more would have been stopped");
check("started an hour ago", run("st = " + JSON.stringify(status({ started_at: iso(now - hour) })) + "; summary(st, now)[0]").replace(/[0-9]{2}:[0-9]{2}$/, "T"), "Enforcing: 0 of 1,394 requests stopped since T");

ctx.st = status({ rollback: { forced_shadow: true, reason: "block rate 12%" }, health: { proxy: "ok", feeds: "degraded: 1 source(s) failing", decisions: "degraded: disk is full" } });
check("notices", run('notices(st, { canary_reuse: 2 }, [{ source: "a", last_error: "refused" }, { source: "b" }]).map((n) => n.map((p) => p.code ? "<" + p.code + ">" : p).join("")).join(" | ")'),
  "Bindii stopped enforcing: block rate 12%. To enforce again, run <bindii rollout resume> | The feed a cannot be updated: refused | Decisions: disk is full | Someone used a secret that a decoy had given away, 2 times");
check("nothing wrong", run('notices({ health: { proxy: "ok" } }, {}, []).length'), 0);

ctx.list = [
  { scope: "ip", value: "192.0.2.1", action: "tarpit", scenario: "bindii/decoy-hit", origin: "scenario", expires_at: iso(now + 2 * hour) },
  { scope: "ip", value: "192.0.2.1", action: "tarpit", scenario: "bindii/decoy-hit", origin: "decoy", expires_at: iso(now + 24 * hour) },
  { scope: "client", value: "192.0.2.2|k1", action: "challenge", scenario: "s", origin: "scenario", expires_at: iso(now + 60e3), shadow: true },
  { scope: "asn", value: "64500", action: "block", origin: "manual", scenario: "manual", expires_at: iso(now + 90e3) },
  { scope: "cidr", value: "192.0.2.0/24", action: "block", origin: "manual", scenario: "manual", reason: "<b>noise</b>", expires_at: iso(now - 1) },
];
run('table("decisions", decisionRows(list, "enforce", now))');
check("decisions", $("decisions").kids.map((tr) => tr.text).join(" | "),
  "192.0.2.1; Tarpit; bindii/decoy-hit; in 1 day | 192.0.2.2 with fingerprint k1; Challenge, shadow only; s; in 1 minute | AS64500; Block; Added by hand; in 2 minutes | 192.0.2.0/24; Block; <b>noise</b>; in 0 seconds");

run('for (let i = 0; i < 25; i++) { addDetection(recent, { client: "192.0.2." + (i % 12), action: "tarpit", outcome: i % 12 ? "enforced" : "allowlisted", scenario: "s", path: "/p" }); } showRecent()');
check("a client has one row", $("recent").kids.length, 10);
check("first detection", $("recent").kids[0].text, "192.0.2.0; Tarpit, allowlisted; s; ; 3; ".replace("; ;", "; /p;"));
const more = $("s-recent").kids[0];
check("button", more.textContent, "Show all 12");
more.click();
check("all rows", $("recent").kids.length + " " + more.textContent, "12 Show fewer");
run('table("decoys", [])');
check("an empty table is hidden", $("s-decoys").hidden, true);
`

func TestDashboardTexts(t *testing.T) { runDashboard(t, dashboardTexts) }

func TestDashboardReopensItsEventStream(t *testing.T) { runDashboard(t, dashboardStream) }

func runDashboard(t *testing.T, script string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("needs node")
	}
	out, err := exec.Command(node, "-e", dashboard+script, "ui/app.js").CombinedOutput() // #nosec G204 -- fixed script
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Errorf("%v\n%s", err, out)
	}
}

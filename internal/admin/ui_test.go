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
  querySelector() { return $("t-" + this.id.slice(2)).next ?? null; }, after(k) { this.next = k; }, contains: (n) => n === selection.anchorNode,
  get text() { return this.textContent + this.kids.map((k) => typeof k === "string" ? k : k.text).join(this.tag === "tr" ? "; " : ""); } });
const page = {}, $ = (id) => page[id] ??= Object.assign(node("div"), { id });
const selection = { isCollapsed: true, anchorNode: {} }, events = {};
const opened = [], timers = [], draws = [];
class EventSource {
  constructor(url) { this.url = url; this.readyState = 0; this.on = {}; opened.push(this); }
  addEventListener(kind, f) { this.on[kind] = f; }
  send(kind, id) { this.on[kind]({ data: JSON.stringify({ seq: id, kind }), lastEventId: String(id) }); }
  fail(state) { this.readyState = state; this.onerror(); }
  close() { this.closed = true; }
}
EventSource.CLOSED = 2;
const ctx = vm.createContext({ EventSource, setTimeout: (f, ms) => (ms === 5000 ? timers : draws).push(f), setInterval() {}, console, AbortSignal: { timeout() {} },
  document: { getElementById: $, createElement: node, addEventListener(what, f) { events[what] = f; }, getSelection: () => selection, hidden: false } });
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

ctx.fetch = () => new Promise(() => {}); // Bindii does not answer
events.DOMContentLoaded();
const front = opened.at(-1), before = opened.length;
ctx.document.hidden = true;
events.visibilitychange();
check("a tab in the background gives its connection back", front.closed, true);
front.fail(2);
timers.splice(0).forEach((f) => f());
check("and does not open another", opened.length, before);
ctx.document.hidden = false;
events.visibilitychange();
check("until it is looked at", opened.length, before + 1);
check("and goes on where it was", after(opened.at(-1)), "42");
`

const dashboardTexts = `
const now = new Date("2026-12-26T17:00:00+11:00").getTime(), hour = 3600e3, iso = (t) => new Date(t).toISOString();
const status = (o) => ({ mode: "enforce", started_at: iso(now - 90 * hour), window: { since: iso(now - 24 * hour), requests: 1394, enforced: {}, would_action: {} }, rollback: {}, health: {}, ...o });
const say = (what, o, lead, below) => { ctx.st = status(o); ctx.now = now; const [a, b] = run("summary(st, now)"); check(what, a, lead); check(what + ", below", b, below); };
const w = (requests, enforced, would_action) => ({ window: { since: iso(now - 24 * hour), requests, enforced, would_action } });
say("enforcing", w(1394, { tarpit: 34, challenge: 3, log: 9, decoy: 2 }, {}), "Enforcing: 39 of 1,394 requests stopped in the last 24 hours", "34 sent to the tarpit, 3 challenged, 2 answered by decoys");
say("enforcing, some exempt", w(1, { block: 1 }, { block: 2 }), "Enforcing: 1 of 1 request stopped in the last 24 hours", "1 blocked. 2 more would have been stopped");
say("shadow", { mode: "shadow", ...w(12, {}, { tarpit: 2, log: 5 }) }, "Shadow mode: 2 of 12 requests would have been stopped in the last 24 hours", "2 sent to the tarpit");
say("shadow, with a decision that is always enforced", { mode: "shadow", ...w(12, { block: 9, decoy: 4 }, { tarpit: 2 }) }, "Shadow mode: 2 of 12 requests would have been stopped in the last 24 hours", "2 sent to the tarpit. 4 answered by decoys. 9 stopped by decisions that are always enforced");
say("inspection fails open", { inspection: "bypassed", ...w(12, { block: 9 }, {}) }, "Requests pass without inspection", "9 of 12 requests stopped in the last 24 hours");
say("inspection fails closed", { inspection: "refused", ...w(12, {}, {}) }, "Bindii refuses all requests", "0 of 12 requests stopped in the last 24 hours");
say("canary", { mode: "canary", rollback: { canary_percent: 5 }, ...w(12, {}, { tarpit: 2 }) }, "Canary with 5% of clients: 0 of 12 requests stopped in the last 24 hours", "2 would have been stopped");
say("just started", { mode: "shadow", started_at: iso(now - hour), ...w(0, {}, {}) }, "Shadow mode: no requests yet", "");
say("quiet", w(0, null, null), "Enforcing: no requests in the last 24 hours", "");
say("rolled back", { rollback: { forced_shadow: true }, ...w(394, { block: 37 }, { block: 12 }) }, "Enforcement is off", "37 of 394 requests stopped in the last 24 hours. 12 more would have been stopped");
check("started an hour ago", run("st = " + JSON.stringify(status({ started_at: iso(now - hour) })) + "; summary(st, now)[0]").replace(/[0-9]{2}:[0-9]{2}$/, "T"), "Enforcing: 0 of 1,394 requests stopped since T");
check("started yesterday", run("st = " + JSON.stringify(status({ started_at: iso(now - 20 * hour) })) + "; summary(st, now)[0]").replace(/[0-9]{2}:[0-9]{2}$/, "T"), "Enforcing: 0 of 1,394 requests stopped since 25 Dec, T");

ctx.st = status({ rollback: { forced_shadow: true, reason: "block rate 12%" }, inspection: "bypassed", canary_reuse: 2, health: { proxy: "degraded: x", feeds: "degraded: 1 source(s) failing", scenarios: "degraded: a.yaml:1: type", decisions: "degraded: disk is full" } });
check("notices", run('notices(st, [{ source: "a", last_error: "refused" }, { source: "b" }], { errors: ["a.yaml:1: type"], warnings: ["no such scenario"] }).map((n) => n.map((p) => p.code ? "<" + p.code + ">" : p).join("")).join(" | ")'),
  "Bindii stopped enforcing: block rate 12%. To enforce again, run <bindii rollout resume> | Inspection failed too often and is suspended. Bindii tries it again after a while; the log has the errors | Scenarios: a.yaml:1: type | Decisions: disk is full | The feed a cannot be updated: refused | no such scenario | Someone used a secret that a decoy had given away, 2 times");
check("nothing wrong", run('notices({ health: { proxy: "ok" } }, [], {}).length'), 0);

ctx.list = [
  { scope: "ip", value: "192.0.2.1", action: "tarpit", scenario: "bindii/decoy-hit", origin: "scenario", expires_at: iso(now + 2 * hour) },
  { scope: "ip", value: "192.0.2.1", action: "tarpit", scenario: "bindii/decoy-hit", origin: "decoy", expires_at: iso(now + 24 * hour) },
  { scope: "client", value: "192.0.2.2|k1", action: "challenge", scenario: "s", origin: "scenario", expires_at: iso(now + 60e3), shadow: true },
  { scope: "asn", value: "64500", action: "block", origin: "manual", scenario: "manual", expires_at: iso(now + 90e3) },
  { scope: "cidr", value: "192.0.2.0/24", action: "block", origin: "manual", scenario: "manual", reason: "<b>noise</b>", expires_at: iso(now - 1) },
];
ctx.list.forEach((d, i) => { d.id = i; });
ctx.list.push({ id: 9, scope: "ip", value: "192.0.2.9", action: "challenge", scenario: "bindii/behaviour-score", reason: "payload_mutation", origin: "scoring", exempt: true, expires_at: iso(now + 3599e3) });
run('table("decisions", decisionRows(list, [2], "enforce", now))');
const cells = (id) => $(id).kids.map((tr) => tr.kids.map((td) => td.kids.length && td.kids[0].tag === "details" ? td.kids[0].kids[0].text : td.text).join("; ")).join(" | ");
check("decisions", cells("decisions"),
  "192.0.2.1; Tarpit; bindii/decoy-hit; in 1 day | 192.0.2.2 with fingerprint k1; Challenge, passed, shadow only; s; in 1 minute | AS64500; Block; Added by hand; in 2 minutes | " +
  "192.0.2.0/24; Block; <b>noise</b>; in 0 seconds | 192.0.2.9; Challenge, allowlisted; Behaviour: payload mutation; in 1 hour");
const details = $("decisions").kids[1].kids[0].kids[0];
check("command", details.kids[1].text, "bindii decisions delete --scope client --value '192.0.2.2|k1'");

for (const [value, name] of [["192.0.2.3|embedded", "192.0.2.3, from other sites only"], ["2001:db8:1:2::/64|pictures", "2001:db8:1:2::/64, pictures only"], ["192.0.2.3|constructor", "192.0.2.3 with fingerprint constructor"]]) {
  ctx.d = { scope: "client", value };
  check(value, run("clientName(d)"), name);
}

// What is open, selected or the same stays as it is when the page refreshes.
const first = $("decisions").kids[0];
run('table("decisions", decisionRows(list, [2], "enforce", now))');
check("rows that did not change", $("decisions").kids[0] === first, true);
details.open = true;
details.toggle();
run('table("decisions", decisionRows(list, [], "enforce", now))');
check("still open", $("decisions").kids[1].kids[0].kids[0].open, true);
selection.isCollapsed = false;
run('table("decisions", decisionRows(list, [], "enforce", now + 86400e3))');
check("a selection is kept", $("decisions").kids[1].kids[1].text, "Challenge, shadow only");
selection.isCollapsed = true;

run('for (let i = 0; i < 25; i++) { addDetection(recent, { client: "192.0.2." + (i % 12), action: "tarpit", outcome: i % 12 ? "enforced" : "allowlisted", scenario: "s", path: "/p" }); showRecent(); }');
check("drawn once", draws.length, 1);
draws.shift()();
check("a client has one row", $("recent").kids.length, 10);
check("first detection", cells("recent").split(" | ")[0], "192.0.2.0; Tarpit, allowlisted; s; /p; ");
const more = $("t-recent").next;
check("button", more.textContent, "Show all 12");
more.click();
check("all rows", $("recent").kids.length + " " + more.textContent, "12 Show fewer");
run('table("clients", Array(500).fill([{ text: "x" }]), 643)');
check("not all are there", $("t-clients").next.textContent, "Show the latest 500 of 643");
run('table("clients", [])');
check("an empty table is hidden", $("s-clients").hidden, true);
run('table("scenarios", scenarioRows([{ key: "a", count: 1200 }, { key: "manual", count: 2 }], [{ name: "a" }, { name: "b", disabled: true }, { name: "c" }]))');
check("scenarios", cells("scenarios"), "a; 1,200 | Added by hand; 2 | b; off");

ctx.fetch = () => Promise.reject(new Error("refused"));
run("refresh()").then(() => {
  check("Bindii is down", $("lead").textContent + "; " + $("breakdown").textContent, "Cannot reach Bindii; Trying again");
  let gone = "";
  ctx.location = { assign(u) { gone = u; } };
  ctx.fetch = () => Promise.resolve({ status: 401 });
  run("refresh()");
  setImmediate(() => check("the session has ended", gone, "login?ended"));
});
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

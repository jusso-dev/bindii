// Bindii's read-only dashboard. Every value from the server is rendered with
// textContent (never as markup), so attacker-controlled paths, user agents
// and scenario names cannot inject anything.
"use strict";

const API = "../admin/v1/";
const REFRESH_MS = 10000;
const MAX_RECENT = 50;
const MAX_DECISIONS = 500;
const DAY = 86400;

// How many rows a table shows before "Show all".
const FIRST = { decisions: 8, recent: 10, clients: 6, scenarios: 6 };

const ACTIONS = { block: "Block", tarpit: "Tarpit", challenge: "Challenge", log: "Log only", decoy: "Decoy" };
const STOPPED = { block: "blocked", tarpit: "sent to the tarpit", challenge: "challenged", decoy: "answered by decoys" };
const COMPONENTS = { decisions: "Decisions", scenarios: "Scenarios", scoring: "Scoring", collab: "Signal sharing" };
// Why a detection was not enforced, where the page does not say so already.
const EXEMPT = { canary_excluded: "outside the canary share", allowlisted: "allowlisted", gate_error: "not enforced", canary_reuse: "used a secret from a decoy" };

const $ = (id) => document.getElementById(id);

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function num(n) { return Number(n || 0).toLocaleString("en-AU"); }

// clock is the time of day, with the day unless it is today.
function clock(t, seconds, now = Date.now()) {
  const d = new Date(t);
  if (!t || isNaN(d)) return "";
  const time = d.toLocaleTimeString("en-AU", { hour12: false, hour: "2-digit", minute: "2-digit", second: seconds ? "2-digit" : undefined });
  return d.toDateString() === new Date(now).toDateString() ? time : d.toLocaleDateString("en-AU", { day: "numeric", month: "short" }) + ", " + time;
}

// span is a length of time in its largest unit.
function span(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  for (const [unit, name] of [[DAY, "day"], [3600, "hour"], [60, "minute"]]) {
    const n = Math.round(s / unit);
    if (s >= unit * 0.99) return n + " " + name + (n === 1 ? "" : "s");
  }
  return s + (s === 1 ? " second" : " seconds");
}

// --- what the page says, from what the API answers ---

const total = (m) => Object.keys(STOPPED).reduce((n, a) => n + ((m || {})[a] || 0), 0);

function breakdown(m) {
  return Object.keys(STOPPED).filter((a) => (m || {})[a]).map((a) => num(m[a]) + " " + STOPPED[a]).join(", ");
}

// summary returns the sentence at the top, and the line below it.
function summary(st, now) {
  const w = st.window, rb = st.rollback || {};
  const did = total(w.enforced), would = total(w.would_action);
  const from = Math.max(new Date(w.since), new Date(st.started_at));
  const period = now - from < (DAY - 600) * 1000 ? "since " + clock(from, false, now) : "in the last 24 hours";
  const requests = num(w.requests) + (w.requests === 1 ? " request" : " requests");
  if (st.inspection) {
    return [st.inspection === "refused" ? "Bindii refuses all requests" : "Requests pass without inspection", num(did) + " of " + requests + " stopped " + period];
  }
  if (rb.forced_shadow) {
    return ["Enforcement is off", num(did) + " of " + requests + " stopped " + period + (would ? ". " + num(would) + " more would have been stopped" : "")];
  }
  const mode = { shadow: "Shadow mode", canary: "Canary with " + (rb.canary_percent || 0) + "% of clients" }[st.mode] || "Enforcing";
  if (!w.requests) return [mode + ": no requests " + (period.startsWith("since") ? "yet" : period), ""];
  if (st.mode === "shadow") {
    const decoys = (w.enforced || {}).decoy || 0, always = did - decoys; // decoys are served in shadow mode, too
    return [mode + ": " + num(would) + " of " + requests + " would have been stopped " + period,
      [breakdown(w.would_action), breakdown({ decoy: decoys }), always ? num(always) + " stopped by decisions that are always enforced" : ""].filter(Boolean).join(". ")];
  }
  const rest = would ? num(would) + (did ? " more" : "") + " would have been stopped" : "";
  return [mode + ": " + num(did) + " of " + requests + " stopped " + period, [breakdown(w.enforced), rest].filter(Boolean).join(". ")];
}

// notices returns what needs someone's attention, as text and commands.
function notices(st, feeds, sc) {
  const out = [], rb = st.rollback || {};
  if (rb.forced_shadow) {
    out.push(["Bindii stopped enforcing" + (rb.tripped_at ? " at " + clock(rb.tripped_at) : "") + ": " + (rb.reason || "too many requests were stopped") + ". To enforce again, run ", { code: "bindii rollout resume" }]);
  }
  if (st.inspection) out.push(["Inspection failed too often and is suspended. Bindii tries it again after a while; the log has the errors"]);
  for (const [k, v] of Object.entries(st.health || {})) {
    if (v !== "ok" && COMPONENTS[k]) out.push([COMPONENTS[k] + ": " + String(v).replace(/^degraded: /, "")]);
  }
  for (const f of feeds) {
    if (f.last_error) out.push(["The feed " + f.source + " cannot be updated: " + f.last_error]);
  }
  for (const w of sc.warnings || []) out.push([w]);
  if (st.canary_reuse) {
    out.push(["Someone used a secret that a decoy had given away" + (st.canary_reuse > 1 ? ", " + num(st.canary_reuse) + " times" : "")]);
  }
  return out;
}

function clientName(d) {
  switch (d.scope) {
    case "asn": return "AS" + d.value;
    case "correlation": return "Fingerprint " + d.value;
    case "ja4": return "JA4 " + d.value;
    case "session": return "Session " + d.value;
    case "client": {
      const [ip, key] = String(d.value).split("|");
      const part = { embedded: ", what pages of other sites have it send", pictures: ", pictures only" }[key];
      return ip + (part || " with fingerprint " + key);
    }
  }
  return d.value;
}

// why is the reason for a decision or a detection.
function why(scenario, reason, manual) {
  if (manual) return reason || "Added by hand";
  if (scenario === "bindii/behaviour-score" && reason) return "Behaviour: " + String(reason).replaceAll("_", " ");
  return scenario || reason || "";
}

// decisionRows has one row for each client and action, also if both a decoy
// and a scenario asked for it. The one that lasts longest counts.
function decisionRows(list, passed, mode, now) {
  const rows = new Map();
  for (const d of list) {
    const key = [d.scope, d.value, d.action, d.shadow].join("\n"), old = rows.get(key);
    if (!old || new Date(d.expires_at) > new Date(old.expires_at)) rows.set(key, d);
  }
  return [...rows.values()].map((d) => {
    const notes = [ACTIONS[d.action] || d.action];
    if (d.exempt) notes.push("allowlisted");
    if (passed.includes(d.id)) notes.push("passed");
    if (d.shadow && mode !== "shadow") notes.push("shadow only");
    if (d.enforce_in_shadow && mode === "shadow") notes.push("enforced");
    return [
      { text: clientName(d), cls: "client", command: "bindii decisions delete --scope " + d.scope + " --value '" + d.value + "'" },
      { text: notes.join(", "), cls: "action" },
      { text: why(d.scenario, d.reason, d.origin === "manual"), cls: "reason" },
      { text: "in " + span(new Date(d.expires_at) - now), cls: "when" },
    ];
  });
}

// addDetection puts a detection first, in place of the same one before.
function addDetection(rows, ev) {
  const key = [ev.client, ev.action, ev.outcome, ev.scenario, ev.path].join("\n");
  const i = rows.findIndex((r) => r.key === key);
  if (i >= 0) rows.splice(i, 1);
  rows.unshift({ key, ev });
  rows.length = Math.min(rows.length, MAX_RECENT);
}

function detectionRows(rows) {
  return rows.map(({ ev }) => [
    { text: ev.client || "", cls: "client" },
    { text: (ACTIONS[ev.action] || ev.action || "") + (EXEMPT[ev.outcome] ? ", " + EXEMPT[ev.outcome] : ""), cls: "action" },
    { text: why(ev.scenario, ev.reason, ev.scenario === "manual"), cls: "reason" },
    { text: ev.path || "", cls: "path", code: true },
    { text: clock(ev.time, true), cls: "when" },
  ]);
}

// scenarioRows has what was detected, and what cannot be because it is off.
function scenarioRows(counts, scenarios) {
  const off = scenarios.filter((s) => s.disabled);
  return [...counts.map((c) => [{ text: c.key === "manual" ? "Added by hand" : c.key }, { text: num(c.count), cls: "num" }]),
    ...off.filter((s) => !counts.some((c) => c.key === s.name)).map((s) => [{ text: s.name }, { text: "off", cls: "num" }])];
}

// --- the page ---

const shownAll = {}, tables = {}, drawn = {};
const opened = new Set(); // commands that are shown

// table shows the first rows of a table, or all of them, and nothing at all of
// one that has none. of is how many there are, if these are not all.
function table(id, rows, of) {
  tables[id] = [rows, of];
  const section = $("s-" + id), body = $(id);
  section.hidden = $("t-" + id).hidden = rows.length === 0;
  const visible = rows.slice(0, shownAll[id] ? rows.length : FIRST[id]);
  const now = JSON.stringify(visible), sel = document.getSelection();
  // What has not changed stays, and so does what someone has selected.
  if (now !== drawn[id] && !(sel && !sel.isCollapsed && body.contains(sel.anchorNode))) {
    drawn[id] = now;
    body.replaceChildren(...visible.map((cells) => row(cells, body.getAttribute("role"))));
  }
  let more = section.querySelector("button.more");
  if (!more) {
    more = el("button", null, "more");
    more.type = "button";
    more.addEventListener("click", () => { shownAll[id] = !shownAll[id]; table(id, ...tables[id]); });
    $("t-" + id).after(more);
  }
  more.hidden = rows.length <= FIRST[id];
  more.textContent = shownAll[id] ? "Show fewer" : of > rows.length ? "Show the latest " + num(rows.length) + " of " + num(of) : "Show all " + num(rows.length);
}

function row(cells, role) {
  const tr = el("tr");
  if (role) tr.setAttribute("role", "row");
  tr.append(...cells.map((c) => {
    const td = el("td", c.command || c.code ? null : c.text, c.cls);
    if (role) td.setAttribute("role", "cell");
    if (c.code && c.text) td.append(el("code", c.text));
    if (c.command) td.append(withCommand(c.text, c.command));
    return td;
  }));
  return tr;
}

// withCommand is text that opens to show a command.
function withCommand(text, command) {
  const d = el("details");
  d.append(el("summary", text), el("code", command));
  d.open = opened.has(command);
  d.addEventListener("toggle", () => { if (d.open) opened.add(command); else opened.delete(command); });
  return d;
}

async function get(path) {
  const r = await fetch(API + path, { credentials: "same-origin", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(REFRESH_MS) });
  if (r.status === 401) {
    location.assign("login?ended");
    return new Promise(() => {});
  }
  if (!r.ok) throw new Error("status " + r.status);
  return r.json();
}

let last = 0; // when Bindii last answered
let down = false;
const recent = [];

// Decisions of feeds can be many thousands, and hide the ones that Bindii made.
const OWN = "&origin=scoring,scenario,decoy,manual,collab";

async function refresh() {
  let st, dec, top, sc, fd;
  try {
    [st, dec, top, sc, fd] = await Promise.all([
      get("status"), get("decisions?limit=" + MAX_DECISIONS + OWN), get("top?since=24h"), get("scenarios"), get("feeds"),
    ]);
  } catch (_) {
    $("lead").textContent = "Cannot reach Bindii";
    $("breakdown").textContent = last ? "Last answer at " + clock(last, true) + ". Trying again" : "Trying again";
    $("notices").hidden = $("empty").hidden = down = true;
    $("conn").textContent = "";
    return;
  }
  const now = last = Date.now();
  down = false;
  const [lead, below] = summary(st, now);
  $("lead").textContent = lead;
  $("breakdown").textContent = below;
  const wrong = notices(st, fd.feeds || [], sc);
  $("notices").hidden = wrong.length === 0;
  $("notices").replaceChildren(...wrong.map((parts) => {
    const li = el("li");
    li.append(...parts.map((p) => typeof p === "string" ? p : el("code", p.code)));
    return li;
  }));
  const fromFeeds = (st.decisions.by_origin || {}).feed || 0;
  table("decisions", decisionRows(dec.decisions || [], dec.passed || [], (st.rollback || {}).forced_shadow ? "shadow" : st.mode, now),
    dec.more ? st.decisions.active - fromFeeds : 0);
  $("feeds").textContent = fromFeeds ? num(fromFeeds) + (tables.decisions[0].length ? " more" : "") + " from feeds" : "";
  if (fromFeeds) $("s-decisions").hidden = false;
  table("clients", (top.clients || []).map((c) => [{ text: c.key }, { text: num(c.count), cls: "num" }]));
  table("scenarios", scenarioRows(top.scenarios || [], sc.scenarios || []));
  $("about").textContent = "Version " + st.version + ", started " + clock(st.started_at);
  showEmpty();
}

function showEmpty() {
  $("empty").hidden = !last || !["decisions", "recent", "clients"].every((id) => $("s-" + id).hidden);
}

let drawing = false;

// showRecent draws the detections at most once a second.
function showRecent() {
  if (drawing) return;
  drawing = true;
  setTimeout(() => {
    drawing = false;
    table("recent", detectionRows(recent));
    showEmpty();
  }, last && recent.length > 1 ? 1000 : 50);
}

// The browser reconnects by itself when the connection is lost, but gives up
// for good on an answer other than 200, such as a 502 from a proxy while
// Bindii restarts. Then the page has to, from the last event it has seen.
// The server replays only newer events, so nothing is duplicated or lost
// (including across a daemon restart: ids are seeded from the clock).
const RETRY_MS = 5000;
let source = null, seen = "";

function stream() {
  const es = source = new EventSource(API + "events/stream" + (seen ? "?after=" + encodeURIComponent(seen) : ""), { withCredentials: true });
  // A decoy hit is a detection as well, and decisions have a table.
  for (const kind of ["detection", "decision", "decoy", "removed"]) {
    es.addEventListener(kind, (m) => {
      seen = m.lastEventId || seen;
      if (kind !== "detection") return;
      try { addDetection(recent, JSON.parse(m.data)); } catch (_) { return; /* ignore malformed */ }
      showRecent();
    });
  }
  es.onopen = () => { $("conn").textContent = ""; };
  es.onerror = () => {
    if (!down) $("conn").textContent = "Live updates have stopped. Trying again";
    if (es.readyState === EventSource.CLOSED) setTimeout(() => { if (es === source) stream(); }, RETRY_MS);
  };
}

document.addEventListener("DOMContentLoaded", () => {
  refresh();
  stream();
  setInterval(() => { if (!document.hidden) refresh(); }, REFRESH_MS);
  // A browser has six connections for all tabs with this page, and a stream
  // holds one. In the background nobody looks at it.
  document.addEventListener("visibilitychange", () => {
    if (source) source.close();
    source = null;
    if (!document.hidden) { refresh(); stream(); }
  });
});

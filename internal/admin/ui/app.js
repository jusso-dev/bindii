// Bindii's read-only dashboard. Every value from the server is rendered with
// textContent (never as markup), so attacker-controlled paths, user agents
// and scenario names cannot inject anything.
"use strict";

const API = "../admin/v1/";
const REFRESH_MS = 10000;
const MAX_RECENT = 50; // rows
const MAX_DECISIONS = 500;
const DAY = 86400;

// How many rows a table shows before "Show all".
const FIRST = { decisions: 8, recent: 10, clients: 6, scenarios: 6, decoys: 6, feeds: 6 };

const ACTIONS = { block: "Block", tarpit: "Tarpit", challenge: "Challenge", log: "Log only" };
const STOPPED = { block: "blocked", tarpit: "sent to the tarpit", challenge: "challenged" };
const COMPONENTS = { proxy: "Inspection", decisions: "Decisions", scenarios: "Scenarios", scoring: "Scoring", collab: "Signal sharing" };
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
function clock(t, seconds) {
  const d = new Date(t);
  if (!t || isNaN(d)) return "";
  const time = d.toLocaleTimeString("en-AU", { hour12: false, hour: "2-digit", minute: "2-digit", second: seconds ? "2-digit" : undefined });
  return d.toDateString() === new Date().toDateString() ? time : d.toLocaleDateString("en-AU", { day: "numeric", month: "short" }) + ", " + time;
}

// span is a length of time in its largest unit.
function span(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  for (const [unit, name] of [[DAY, "day"], [3600, "hour"], [60, "minute"]]) {
    if (s >= unit) { const n = Math.round(s / unit); return n + " " + name + (n === 1 ? "" : "s"); }
  }
  return s + " seconds";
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
  const period = now - from < (DAY - 600) * 1000 ? "since " + clock(from) : "in the last 24 hours";
  const requests = num(w.requests) + (w.requests === 1 ? " request" : " requests");
  if (rb.forced_shadow) {
    return ["Enforcement is off", num(did) + " of " + requests + " stopped " + period + (would ? ". " + num(would) + " more would have been stopped" : "")];
  }
  const mode = { shadow: "Shadow mode", canary: "Canary with " + (rb.canary_percent || 0) + "% of clients" }[st.mode] || "Enforcing";
  if (!w.requests) return [mode + ": no requests " + (period.startsWith("since") ? "yet" : period), ""];
  if (st.mode === "shadow") return [mode + ": " + num(would) + " of " + requests + " would have been stopped " + period, breakdown(w.would_action)];
  const rest = would ? num(would) + (did ? " more" : "") + " would have been stopped" : "";
  return [mode + ": " + num(did) + " of " + requests + " stopped " + period, [breakdown(w.enforced), rest].filter(Boolean).join(". ")];
}

// notices returns what needs someone's attention, as text and commands.
function notices(st, dcy, feeds) {
  const out = [], rb = st.rollback || {};
  if (rb.forced_shadow) {
    out.push(["Bindii stopped enforcing" + (rb.tripped_at ? " at " + clock(rb.tripped_at) : "") + ": " + (rb.reason || "too many requests were stopped") + ". To enforce again, run ", { code: "bindii rollout resume" }]);
  }
  for (const f of feeds) {
    if (f.last_error) out.push(["The feed " + f.source + " cannot be updated: " + f.last_error]);
  }
  for (const [k, v] of Object.entries(st.health || {})) {
    if (v !== "ok" && k !== "feeds") out.push([(COMPONENTS[k] || k) + ": " + String(v).replace(/^degraded: /, "")]);
  }
  if (dcy.canary_reuse) {
    out.push(["Someone used a secret that a decoy had given away" + (dcy.canary_reuse > 1 ? ", " + num(dcy.canary_reuse) + " times" : "")]);
  }
  return out;
}

function clientName(d) {
  switch (d.scope) {
    case "asn": return "AS" + d.value;
    case "correlation": return "Fingerprint " + d.value;
    case "ja4": return "JA4 " + d.value;
    case "session": return "Session " + d.value;
    case "client": { const [ip, key] = String(d.value).split("|"); return ip + " with fingerprint " + key; }
  }
  return d.value;
}

// decisionRows has one row for each client and action, also if both a decoy
// and a scenario asked for it. The one that lasts longest counts.
function decisionRows(list, mode, now) {
  const rows = new Map();
  for (const d of list) {
    const key = [d.scope, d.value, d.action, d.shadow].join("\n"), old = rows.get(key);
    if (!old || new Date(d.expires_at) > new Date(old.expires_at)) rows.set(key, d);
  }
  return [...rows.values()].map((d) => {
    const exempt = d.exempt ? "Allow" : ACTIONS[d.action] || d.action;
    const other = d.shadow && mode !== "shadow" ? ", shadow only" : d.enforce_in_shadow && mode === "shadow" ? ", enforced" : "";
    return [
      { text: clientName(d), cls: "client", title: "bindii decisions delete --scope " + d.scope + " --value '" + d.value + "'" },
      { text: exempt + other, cls: "action" },
      { text: d.origin === "manual" ? d.reason || "Added by hand" : d.scenario || d.reason || d.origin, cls: "reason" },
      { text: "in " + span(new Date(d.expires_at) - now), cls: "when", title: clock(d.expires_at) },
    ];
  });
}

// addDetection puts a detection first, together with what the same client was
// detected for before.
function addDetection(rows, ev) {
  const key = [ev.client, ev.action, ev.outcome, ev.scenario, ev.path].join("\n");
  const i = rows.findIndex((r) => r.key === key);
  const n = i < 0 ? 0 : rows.splice(i, 1)[0].n;
  rows.unshift({ key, n: n + 1, ev });
  rows.length = Math.min(rows.length, MAX_RECENT);
}

function detectionRows(rows) {
  return rows.map(({ n, ev }) => [
    { text: ev.client || "", cls: "client" },
    { text: (ACTIONS[ev.action] || ev.action || "") + (EXEMPT[ev.outcome] ? ", " + EXEMPT[ev.outcome] : ""), cls: "action" },
    { text: ev.scenario || "", cls: "reason" },
    { text: ev.path || "", cls: "path", code: true },
    { text: num(n), cls: "num count" },
    { text: clock(ev.time, true), cls: "when" },
  ]);
}

// --- the page ---

const shownAll = {}, tables = {};

// table shows the first rows of a table, or all of them, and nothing at all of
// one that has none.
function table(id, rows) {
  tables[id] = rows;
  const section = $("s-" + id), body = $(id);
  section.hidden = rows.length === 0;
  body.replaceChildren(...rows.slice(0, shownAll[id] ? rows.length : FIRST[id]).map((cells) => {
    const tr = el("tr");
    if (body.getAttribute("role")) tr.setAttribute("role", "row");
    tr.append(...cells.map((c) => {
      const td = el("td", c.code || c.text === "" ? null : c.text, c.cls);
      if (c.code && c.text !== "") td.append(el("code", c.text));
      if (c.title) td.title = c.title;
      if (body.getAttribute("role")) td.setAttribute("role", "cell");
      return td;
    }));
    return tr;
  }));
  let more = section.querySelector("button.more");
  if (!more) {
    more = el("button", null, "more");
    more.type = "button";
    more.addEventListener("click", () => { shownAll[id] = !shownAll[id]; table(id, tables[id]); });
    section.append(more);
  }
  more.hidden = rows.length <= FIRST[id];
  more.textContent = shownAll[id] ? "Show fewer" : "Show all " + num(rows.length);
}

async function get(path) {
  const r = await fetch(API + path, { credentials: "same-origin", headers: { Accept: "application/json" } });
  if (r.status === 401) { // the session has ended
    location.assign("login");
    return new Promise(() => {});
  }
  if (!r.ok) throw new Error("status " + r.status);
  return r.json();
}

let last = null; // the latest status, and when it came
const recent = [];
const trouble = {}; // what is wrong with the connection

function connection(what, message) {
  trouble[what] = message;
  $("conn").textContent = trouble.api || trouble.stream || "";
}

function showEmpty() {
  $("empty").hidden = !last || ["decisions", "recent", "clients", "scenarios", "decoys"].some((id) => tables[id] && tables[id].length > 0);
}

function showRecent() {
  table("recent", detectionRows(recent));
  showEmpty();
}

async function refresh() {
  try {
    const [st, dec, top, sc, dcy, fd] = await Promise.all([
      get("status"), get("decisions?limit=" + MAX_DECISIONS), get("top?since=24h"), get("scenarios"), get("decoys"), get("feeds"),
    ]);
    const now = Date.now();
    last = now;
    const [lead, below] = summary(st, now);
    $("lead").textContent = lead;
    $("breakdown").textContent = below;
    const wrong = notices(st, dcy, fd.feeds || []);
    $("notices").hidden = wrong.length === 0;
    $("notices").replaceChildren(...wrong.map((parts) => {
      const li = el("li");
      li.append(...parts.map((p) => typeof p === "string" ? p : el("code", p.code)));
      return li;
    }));
    table("decisions", decisionRows(dec.decisions || [], (st.rollback || {}).forced_shadow ? "shadow" : st.mode, now));
    table("clients", (top.clients || []).map((c) => [{ text: c.key }, { text: num(c.count), cls: "num" }]));
    table("scenarios", (sc.scenarios || []).filter((s) => s.matches > 0 || s.disabled).sort((a, b) => b.matches - a.matches)
      .map((s) => [{ text: s.name }, { text: s.disabled ? "off" : num(s.matches), cls: "num" }]));
    table("decoys", (dcy.decoys || []).filter((d) => d.hits > 0).sort((a, b) => b.hits - a.hits)
      .map((d) => [{ text: d.path, code: true }, { text: num(d.hits), cls: "num" }]));
    table("feeds", (fd.feeds || []).map((f) => [{ text: f.source }, { text: f.version || "none yet" },
      { text: f.last_check ? span(now - new Date(f.last_check)) + " ago" : "not yet", title: clock(f.last_check) }]));
    $("about").textContent = "Version " + st.version + ", started " + clock(st.started_at);
    showEmpty();
    connection("api", "");
  } catch (e) {
    connection("api", "Cannot reach Bindii (" + e.message + "). " + (last ? "This is how it was at " + clock(last, true) + "." : "Trying again."));
  }
}

// The browser reconnects by itself when the connection is lost, but gives up
// for good on an answer other than 200, such as a 502 from a proxy while
// Bindii restarts. Then the page has to, from the last event it has seen.
// The server replays only newer events, so nothing is duplicated or lost
// (including across a daemon restart: ids are seeded from the clock).
const RETRY_MS = 5000;

function stream(after) {
  const es = new EventSource(API + "events/stream" + (after ? "?after=" + encodeURIComponent(after) : ""), { withCredentials: true });
  // A decoy hit is a detection as well, and decisions have a table.
  for (const kind of ["detection", "decision", "decoy", "removed"]) {
    es.addEventListener(kind, (m) => {
      after = m.lastEventId || after;
      if (kind !== "detection") return;
      try { addDetection(recent, JSON.parse(m.data)); } catch (_) { return; /* ignore malformed */ }
      showRecent();
    });
  }
  es.onopen = () => connection("stream", "");
  es.onerror = () => {
    connection("stream", "Live updates have stopped. Trying again.");
    if (es.readyState === EventSource.CLOSED) setTimeout(() => stream(after), RETRY_MS);
  };
}

document.addEventListener("DOMContentLoaded", () => {
  refresh();
  setInterval(refresh, REFRESH_MS);
  stream();
});

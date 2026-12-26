// Bindii read-only status dashboard. Every value from the server is
// rendered with textContent (never as markup), so attacker-controlled
// paths, user agents and scenario names cannot inject anything.
"use strict";

const API = "../admin/v1/";
const MAX_RECENT = 50;

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function fmtNum(n) { return typeof n === "number" ? n.toLocaleString("en-AU") : (n || "0"); }
function fmtTime(t) {
  if (!t) return "";
  const d = new Date(t);
  return isNaN(d) ? "" : d.toLocaleString("en-AU", { hour12: false });
}

function setGrid(id, pairs) {
  const dl = document.getElementById(id);
  dl.replaceChildren();
  for (const [k, v, cls] of pairs) {
    const div = el("div");
    div.append(el("dt", k), el("dd", v, cls));
    dl.append(div);
  }
}

function setRows(id, rows) {
  const tb = document.getElementById(id);
  tb.replaceChildren();
  for (const cells of rows) {
    const tr = el("tr");
    for (const c of cells) tr.append(el("td", c));
    tb.append(tr);
  }
}

async function get(path) {
  const r = await fetch(API + path, { credentials: "same-origin", headers: { Accept: "application/json" } });
  if (!r.ok) throw new Error(path + ": " + r.status);
  return r.json();
}

// rate averages over the part of the 24 hour window the daemon has been
// up for, not a fixed day.
function rate(st) {
  const up = Math.max(1, Math.min(86400, (Date.now() - new Date(st.started_at).getTime()) / 1000));
  return (st.window.requests / up).toFixed(2);
}

function countsText(m) {
  const parts = Object.entries(m || {}).sort((a, b) => b[1] - a[1]).map(([k, v]) => k + " " + fmtNum(v));
  return parts.length ? parts.join(", ") : "none";
}

async function refresh() {
  try {
    const [st, dec, top, sc, dcy, fd] = await Promise.all([
      get("status"), get("decisions?limit=25"), get("top?since=24h"), get("scenarios"), get("decoys"), get("feeds"),
    ]);
    document.getElementById("headline").textContent =
      "Bindii " + st.version + "  uptime " + st.uptime + "  mode " + st.mode;
    const rb = st.rollback || {};
    const health = Object.entries(st.health || {}).filter(([, v]) => v !== "ok");
    setGrid("overview", [
      ["Requests (24h)", fmtNum(st.window.requests)],
      ["Request rate", rate(st) + " per second (24h average)"],
      ["Would act (not enforced)", countsText(st.window.would_action)],
      ["Enforced", countsText(st.window.enforced)],
      ["Rollback", rb.forced_shadow ? "ACTIVE: " + (rb.reason || "") : "inactive", rb.forced_shadow ? "warn" : "ok"],
      ["Health", health.length ? health.map(([k, v]) => k + ": " + v).join("; ") : "all components ok", health.length ? "warn" : "ok"],
      ["Tarpit connections", fmtNum(st.tarpit.active)],
    ]);
    setGrid("decision-counts", [
      ["Active", fmtNum(st.decisions.active)],
      ["By origin", countsText(st.decisions.by_origin)],
      ["By action", countsText(st.decisions.by_action)],
    ]);
    setRows("decisions", (dec.decisions || []).map((d) =>
      [d.id, d.scope, d.value, d.action + (d.shadow ? " (shadow)" : ""), d.origin, d.scenario || "", fmtTime(d.expires_at)]));
    setRows("top-clients", (top.clients || []).map((c) => [c.key, fmtNum(c.count)]));
    setRows("scenarios", (sc.scenarios || []).filter((s) => s.matches > 0 || s.disabled)
      .sort((a, b) => b.matches - a.matches).slice(0, 30)
      .map((s) => [s.name + (s.disabled ? " (disabled)" : ""), s.origin, s.action, fmtNum(s.matches)]));
    const tp = st.tarpit || {};
    setGrid("tarpit", [
      ["Active", fmtNum(tp.active)], ["Served", fmtNum(tp.served)],
      ["Gave up early", fmtNum(tp.early_disconnect)], ["Canary reuse", fmtNum(dcy.canary_reuse)],
    ]);
    setRows("decoys", (dcy.decoys || []).map((d) => [d.path, d.response, fmtNum(d.hits), d.disabled ? "disabled: " + d.disabled : "active"]));
    setRows("feeds", (fd.feeds || []).map((f) =>
      [f.source, f.version || "", f.phase || "", f.verified ? "yes" : "no", fmtTime(f.last_check), f.last_error || ""]));
    document.getElementById("conn").textContent = "updated " + fmtTime(new Date().toISOString());
  } catch (e) {
    document.getElementById("conn").textContent = "cannot reach the Admin API (" + e.message + ")";
  }
}

const recent = [];
// EventSource resends the last event id when it reconnects, and the
// server replays only newer events, so nothing is duplicated or lost
// (including across a daemon restart: ids are seeded from the clock).
function addRecent(ev) {
  recent.unshift(ev);
  recent.length = Math.min(recent.length, MAX_RECENT);
  setRows("recent", recent.map((e) => [fmtTime(e.time), e.kind, e.client || "", e.action || "", e.outcome || "", e.scenario || "", e.path || ""]));
}

// The browser reconnects by itself when the connection is lost, but gives up
// for good on an answer other than 200, such as a 502 from a proxy while
// Bindii restarts. Then the page has to, from the last event it has seen.
const RETRY_MS = 5000;

function stream(last) {
  const es = new EventSource(API + "events/stream" + (last ? "?after=" + encodeURIComponent(last) : ""), { withCredentials: true });
  for (const kind of ["detection", "decision", "decoy", "removed"]) {
    es.addEventListener(kind, (m) => {
      last = m.lastEventId || last;
      try { addRecent(JSON.parse(m.data)); } catch (_) { /* ignore malformed */ }
    });
  }
  es.onerror = () => {
    document.getElementById("conn").textContent = "live updates paused; retrying";
    if (es.readyState === EventSource.CLOSED) setTimeout(() => stream(last), RETRY_MS);
  };
}

document.addEventListener("DOMContentLoaded", () => {
  refresh();
  setInterval(refresh, 10000);
  stream();
});

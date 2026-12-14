/* ──────────────────────────────────────────────────────────────
   Shared top-bar + sidebar + poll helpers for Week 6 pages.
   Usage:  put <div id="app-chrome"></div> at top of body and
           call SOC.mount({active: "events"}).
   ────────────────────────────────────────────────────────────── */
(function(global){
  "use strict";

  const NAV = [
    {href:"/soc", label:"Monitoring overview", key:"soc"},
    {href:"/triage", label:"Triage", key:"triage"},
    {href:"/alerts", label:"Alerts", key:"alerts"},
    {href:"/events", label:"Event explorer", key:"events"},
    {href:"/devices", label:"Sources & collection", key:"devices"},
    {href:"/training", label:"Model training", key:"training"},
  ];

  function esc(s){
    if (s === null || s === undefined) return "";
    return String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  }

  function renderChrome(active){
    return `
<a class="soc-skip" href="#soc-main">Skip to content</a>
<header class="topbar">
  <button type="button" class="soc-menu" aria-expanded="false" aria-controls="soc-sidebar">Menu</button>
  <a class="logo" href="/soc"><span class="mark" aria-hidden="true">◎</span> DNS Operations</a>
  <div class="right">
    <span class="pill" id="soc-health-pill" role="status"><span class="statusdot connecting" id="soc-status-dot" aria-hidden="true"></span><span id="soc-mode-label">Connecting</span></span>
    <span class="soc-actor" id="soc-actor-label"></span>
  </div>
</header>
<div class="wrap">
  <aside class="sidebar" id="soc-sidebar">
    <nav class="nav" aria-label="SOC navigation">
      ${NAV.map(n=>{
        const current = n.key === active ? ' class="active" aria-current="page"' : "";
        return `<a href="${n.href}" data-nav="${n.key}"${current}>${esc(n.label)}</a>`;
      }).join("")}
    </nav>
  </aside>
<main class="main" id="soc-main" tabindex="-1"></main>
</div>`;
  }

  function fmtDate(iso){
    const d = iso ? new Date(iso) : new Date();
    if (isNaN(d.getTime())) return "—";
    const p = n => String(n).padStart(2,"0");
    return `${p(d.getMonth()+1)}/${p(d.getDate())}/${d.getFullYear()} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }

  function relTime(epochSec){
    if (!epochSec) return "—";
    const diff = Date.now()/1000 - epochSec;
    if (diff < 60) return Math.floor(diff) + "s ago";
    if (diff < 3600) return Math.floor(diff/60) + "m ago";
    if (diff < 86400) return Math.floor(diff/3600) + "h ago";
    return Math.floor(diff/86400) + "d ago";
  }

  // server.py rejects POSTs without these (CSRF defence; the custom header forces a CORS preflight)
  const POST_HEADERS = {"Content-Type":"application/json", "X-SOC-Request":"1"};

  async function apiGET(url){
    const r = await fetch(url, {cache:"no-store"});
    if (!r.ok) throw new Error("HTTP "+r.status);
    return r.json();
  }
  async function apiPOST(url, body){
    const r = await fetch(url, {method:"POST", cache:"no-store",
      headers:POST_HEADERS, body:JSON.stringify(body||{})});
    const data = await r.json().catch(()=>({}));
    if (!r.ok) throw Object.assign(new Error(data.error||("HTTP "+r.status)), {code:r.status, data});
    return data;
  }

  // Conditional GET of /api/state: resolves to null when the server answers 304 (nothing changed).
  async function fetchState(etagRef, qs){
    const headers = etagRef && etagRef.etag ? {"If-None-Match": etagRef.etag} : {};
    const r = await fetch("/api/state" + (qs ? "?" + qs : ""), {cache:"no-store", headers});
    if (r.status === 304) return null;
    if (!r.ok) throw new Error("HTTP "+r.status);
    const state = await r.json();
    if (etagRef) etagRef.etag = r.headers.get("ETag");
    return state;
  }

  // GET /api/state polling helper; onUpdate(state) gets called when state.version changes.
  // Pauses while the tab is hidden and catches up as soon as it is visible again.
  // queryFn (optional) returns a query string, e.g. the time range, added to every request.
  function pollState(onUpdate, interval, onStatus = ()=>{}, queryFn = null){
    let version = -1, alive = true, failed = 0, busy = false, queued = false, lastSuccess = null;
    const etagRef = {etag:null};
    async function tick(force){
      if (!alive || (!force && document.hidden)) return;
      if (busy){
        queued ||= force;
        return;
      }
      busy = true;
      try {
        if (force || failed >= 2) etagRef.etag = null;
        const s = await fetchState(etagRef, queryFn ? queryFn() : "");
        if (!alive) return;
        failed = 0;
        if (s === null){
          if (!lastSuccess) throw new Error("State cache unavailable after 304");
          lastSuccess = new Date();
          onStatus({lastSuccess, error:null});
          return;
        }
        updateChromeFromState(s);
        if (force || s.version !== version){
          await onUpdate(s);
          version = s.version;
        }
        lastSuccess = new Date();
        onStatus({lastSuccess, error:null});
      } catch(e){
        failed++;
        onStatus({lastSuccess, error:e});
        if (failed >= 2) markDisconnected();
      } finally {
        busy = false;
        if (queued){
          queued = false;
          tick(true);
        }
      }
    }
    const onVis = ()=>{ if (!document.hidden) tick(false); };
    document.addEventListener("visibilitychange", onVis);
    tick(true);
    const t = setInterval(()=>tick(false), interval || 3000);
    return {stop: ()=>{ alive=false; clearInterval(t); document.removeEventListener("visibilitychange", onVis); },
            forceTick: ()=>tick(true)};
  }

  // Generic conditional-GET poller (ETag / 304, paused while hidden). urlFn() is re-read every tick.
  function pollJSON(urlFn, onUpdate, interval, onStatus = ()=>{}){
    let alive = true, busy = false, queued = false, etag = null, lastUrl = null;
    const currentUrl = () => typeof urlFn === "function" ? urlFn() : urlFn;
    async function tick(force){
      if (!alive || (!force && document.hidden)) return;
      if (busy){
        queued ||= force;
        return;
      }
      busy = true;
      const url = currentUrl();
      try {
        if (url !== lastUrl){ etag = null; lastUrl = url; }
        const r = await fetch(url, {cache:"no-store", headers: (!force && etag) ? {"If-None-Match": etag} : {}});
        if (r.status !== 304){
          if (!r.ok) throw new Error("HTTP " + r.status);
          const data = await r.json();
          if (!alive || url !== currentUrl()) return;
          onUpdate(data);
          etag = r.headers.get("ETag");
        }
        if (alive && url === currentUrl()) onStatus(null);
      } catch(e){
        if (alive && url === currentUrl()) onStatus(e);
      } finally {
        busy = false;
        if (queued){
          queued = false;
          tick(true);
        }
      }
    }
    const onVis = ()=>{ if (!document.hidden) tick(false); };
    document.addEventListener("visibilitychange", onVis);
    tick(true);
    const t = setInterval(()=>tick(false), interval || 5000);
    return {stop: ()=>{ alive=false; clearInterval(t); document.removeEventListener("visibilitychange", onVis); },
            refresh: ()=>tick(true)};
  }

  // Analyst list (cached) + current actor helpers
  let analystsPromise = null;
  let authenticatedActor = null;
  function analysts(){
    if (!analystsPromise) analystsPromise = apiGET("/api/analysts").then(r=>{
      const records = r.records || [];
      if (r.authenticated && records.length === 1) authenticatedActor = records[0].id;
      if (r.scope) applyCustomerScope(r.scope);
      return records;
    }).catch(()=>[]);
    return analystsPromise;
  }
  function actor(){ if (authenticatedActor) return authenticatedActor; try { return localStorage.getItem("soc_actor") || "analyst-1"; } catch(e){ return "analyst-1"; } }
  function setActor(a){
    if (authenticatedActor) return;
    try { localStorage.setItem("soc_actor", a); } catch(e){}
    updateActorLabel();
  }
  function updateActorLabel(){
    const label = document.getElementById("soc-actor-label");
    if (!label) return;
    label.textContent = actor();
    analysts().then(list=>{
      const selected = list.find(a=>a.id===actor());
      if (selected){
        // Customers show just their name (it already ends in "(customer)"); no "· Customer · Tier 3"
        // suffix. Analysts keep their tier. The stored role still carries the tier, which the
        // backend uses for permissions.
        const isCustomer = /^Customer\b/.test(selected.role || "");
        label.textContent = isCustomer ? selected.name : selected.name + " · " + selected.role;
      }
    });
  }
  // A DNSGuard website customer: a read-only view of their own domain's monitoring.
  function applyCustomerScope(scope){
    // Model training stays available to customers; only the per-domain scope is applied.
    const label = document.getElementById("soc-actor-label");
    if (label && !document.getElementById("soc-scope-pill")){
      const pill = document.createElement("span");
      pill.className = "pill";
      pill.id = "soc-scope-pill";
      pill.title = "You see only the alerts and events of your own domain (read-only).";
      pill.textContent = (scope.domains && scope.domains.length)
        ? "Your domain: " + scope.domains.join(", ")
        : "No domain yet: add one on the DNSGuard website";
      label.parentNode.insertBefore(pill, label);
    }
  }
  function tierOf(role){ const m = /\d/.exec(String(role||"")); return m ? Number(m[0]) : 0; }

  // Keyed DOM patch: renderFn(item) returns the HTML of ONE element. Only rows whose HTML changed
  // are replaced, so scroll position, hover, focus and text selection survive a poll.
  function patchList(container, items, keyFn, renderFn, emptyHtml){
    if (!items.length){
      if (container.dataset.empty !== "1"){ container.innerHTML = emptyHtml || ""; container.dataset.empty = "1"; }
      return;
    }
    if (container.dataset.empty === "1"){ container.innerHTML = ""; delete container.dataset.empty; }
    const existing = new Map();
    for (const el of Array.from(container.children)){
      if (el.dataset && el.dataset.key !== undefined) existing.set(el.dataset.key, el);
      else el.remove();
    }
    const tpl = document.createElement("template");
    let cursor = container.firstElementChild;
    for (const item of items){
      const key = String(keyFn(item));
      const htmlStr = renderFn(item);
      let el = existing.get(key);
      if (!el || el._socHtml !== htmlStr){
        tpl.innerHTML = htmlStr.trim();
        const fresh = tpl.content.firstElementChild;
        fresh.dataset.key = key;
        fresh._socHtml = htmlStr;
        if (el){
          const wasCursor = el === cursor;
          el.replaceWith(fresh);
          if (wasCursor) cursor = fresh;
        }
        el = fresh;
      }
      existing.delete(key);
      if (el !== cursor) container.insertBefore(el, cursor);
      else cursor = cursor.nextElementSibling;
    }
    for (const el of existing.values()) el.remove();
  }

  function updateChromeFromState(s){
    const mode = document.getElementById("soc-mode-label");
    const dot = document.getElementById("soc-status-dot");
    const pill = document.getElementById("soc-health-pill");
    if (mode) {
      const status = s.pipeline?.status;
      const detail = status === "running" ? "Processing" : status === "error" ? "Pipeline error" : s.health?.band;
      const label = (s.mode === "demo" ? "Demo" : "Live") + (detail ? " · " + detail : "");
      if (mode.textContent !== label) mode.textContent = label;
    }
    if (dot) {
      const st = s.pipeline && s.pipeline.status;
      dot.className = "statusdot" + (st==="running" ? " running" : st==="error" ? " error" : "");
    }
    if (pill) {
      pill.classList.remove("warn","err");
      if (s.pipeline?.status === "error" || s.health?.band === "Critical") pill.classList.add("err");
      else if (s.health?.band === "Warning") pill.classList.add("warn");
      pill.title = (s.health?.reasons||[]).join("; ");
    }
  }
  function markDisconnected(){
    const dot = document.getElementById("soc-status-dot");
    const pill = document.getElementById("soc-health-pill");
    const mode = document.getElementById("soc-mode-label");
    if (mode) mode.textContent = "Disconnected";
    if (dot) dot.className = "statusdot error";
    if (pill) { pill.classList.add("err"); pill.title = "Dashboard server not reachable"; }
  }

  function mount(opts){
    const host = document.getElementById("app-chrome");
    if (!host) throw new Error("app-chrome container missing");
    const page = host.querySelector("main");
    document.body.classList.add("soc-shell");
    host.outerHTML = renderChrome(opts?.active);
    const main = document.getElementById("soc-main");
    if (page) main.append(...page.childNodes);
    updateActorLabel();
    const menu = document.querySelector(".soc-menu");
    const sidebar = document.getElementById("soc-sidebar");
    function setMenu(open){
      menu.setAttribute("aria-expanded", String(open));
      sidebar.classList.toggle("is-open", open);
    }
    menu.addEventListener("click", () => setMenu(menu.getAttribute("aria-expanded") === "false"));
    document.addEventListener("keydown", e => {
      if (e.key === "Escape" && sidebar.classList.contains("is-open") && menu.getClientRects().length){
        setMenu(false);
        menu.focus();
      }
    });
    return main;
  }

  /* ── time range (shared by Alerts and Event explorer) ─────────────────────────────
     Modelled on the Wazuh / OpenSearch Dashboards picker: a quick menu of relative ranges,
     "Show dates" to see the resolved bounds, and a custom absolute range. The choice is kept
     in localStorage so both pages use the same range. Relative ranges are stored as
     "last N units" and resolved to epoch seconds at request time, so they keep sliding. */
  const TR_KEY = "soc.timeRange";
  const TR_UNITS = {m:["minute",60], h:["hour",3600], d:["day",86400], w:["week",604800]};
  const TR_COMMON = [
    {mode:"today"}, {mode:"yesterday"}, {mode:"week"},
    {mode:"rel", n:15, unit:"m"}, {mode:"rel", n:30, unit:"m"}, {mode:"rel", n:1, unit:"h"},
    {mode:"rel", n:3, unit:"h"}, {mode:"rel", n:12, unit:"h"}, {mode:"rel", n:24, unit:"h"},
    {mode:"rel", n:7, unit:"d"}, {mode:"rel", n:30, unit:"d"}, {mode:"rel", n:90, unit:"d"},
    {mode:"all"},
  ];
  const TR_DEFAULT = {mode:"rel", n:24, unit:"h"};
  function trValid(r){
    if (!r || typeof r !== "object") return false;
    if (["today","yesterday","week","all"].includes(r.mode)) return true;
    if (r.mode === "rel") return Number.isInteger(r.n) && r.n > 0 && r.n <= 100000 && !!TR_UNITS[r.unit];
    if (r.mode === "abs") return Number.isFinite(r.from) && Number.isFinite(r.to) && r.from < r.to;
    return false;
  }
  function trGet(){
    try { const r = JSON.parse(localStorage.getItem(TR_KEY)); if (trValid(r)) return r; } catch(e){}
    return TR_DEFAULT;
  }
  function trSet(r){
    if (!trValid(r)) return;
    try { localStorage.setItem(TR_KEY, JSON.stringify(r)); } catch(e){}
  }
  // → {from, to} in epoch seconds (either may be null = unbounded). from inclusive, to exclusive.
  function trResolve(r = trGet()){
    const now = Date.now() / 1000;
    const day0 = new Date(); day0.setHours(0,0,0,0);
    const d0 = day0.getTime() / 1000;
    switch (r.mode){
      case "all": return {from:null, to:null};
      case "today": return {from:d0, to:d0 + 86400};
      case "yesterday": return {from:d0 - 86400, to:d0};
      case "week": { const w = new Date(day0); w.setDate(w.getDate() - ((w.getDay() + 6) % 7));   // Monday
                     return {from:w.getTime() / 1000, to:d0 + 86400}; }
      case "abs": return {from:r.from, to:r.to};
      default: return {from:now - r.n * TR_UNITS[r.unit][1], to:now};
    }
  }
  function trLabel(r = trGet()){
    switch (r.mode){
      case "all": return "All time";
      case "today": return "Today";
      case "yesterday": return "Yesterday";
      case "week": return "This week";
      case "abs": return fmtStamp(r.from) + " → " + fmtStamp(r.to);
      default: return `Last ${r.n} ${TR_UNITS[r.unit][0]}${r.n === 1 ? "" : "s"}`;
    }
  }
  function trQuery(){
    const {from, to} = trResolve();
    const q = [];
    // Whole seconds keep the query string (and the /api/state ETag) stable within a second.
    if (from != null) q.push("from=" + Math.floor(from));
    if (to != null) q.push("to=" + Math.ceil(to));
    return q.join("&");
  }
  const MONTHS = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
  // "Dec 6, 2026 @ 07:51:53" from epoch seconds or an ISO string; "—" when missing/invalid.
  function fmtStamp(v){
    if (v == null || v === "") return "—";
    const d = typeof v === "number" ? new Date(v * 1000) : new Date(String(v).replace(" ", "T"));
    if (isNaN(d.getTime())) return "—";
    const p = n => String(n).padStart(2,"0");
    return `${MONTHS[d.getMonth()]} ${d.getDate()}, ${d.getFullYear()} @ ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }
  function toLocalInput(sec){   // epoch seconds → value for <input type="datetime-local">
    const d = new Date(sec * 1000), p = n => String(n).padStart(2,"0");
    return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
  }

  // Mounts the picker into `host`. onChange() runs after the range changes or Refresh is pressed.
  function timePicker(host, onChange = ()=>{}){
    let showDates = false;
    host.classList.add("tp");
    host.innerHTML = `
      <button type="button" class="tp-quick" aria-haspopup="dialog" aria-expanded="false" aria-label="Choose time range">
        <svg class="tp-ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="3.5" y="5" width="17" height="15.5" rx="3"/><path d="M3.5 10h17M8 3v4M16 3v4"/><circle cx="8.5" cy="14.5" r="1.1"/></svg>
        <svg class="tp-chev" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 10l5 5 5-5"/></svg></button>
      <button type="button" class="tp-label" title="Choose time range">
        <span class="tp-dot" aria-hidden="true"></span><span class="tp-text"></span></button>
      <button type="button" class="tp-dates"></button>
      <button type="button" class="tp-refresh"><svg class="tp-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 12a8 8 0 1 1-2.35-5.65M20 4v5h-5"/></svg> Refresh</button>
      <div class="tp-pop" role="dialog" aria-label="Time range" hidden>
        <div class="tp-h">Quick select</div>
        <div class="tp-row">
          <span>Last</span>
          <input type="number" class="tp-n" min="1" max="100000" step="1" aria-label="Amount">
          <select class="tp-unit" aria-label="Unit">
            ${Object.entries(TR_UNITS).map(([k,[name]])=>`<option value="${k}">${name}s</option>`).join("")}
          </select>
          <button type="button" class="tp-apply-rel">Apply</button>
        </div>
        <div class="tp-h">Commonly used</div>
        <div class="tp-common">
          ${TR_COMMON.map((r,i)=>`<button type="button" data-i="${i}">${esc(trLabel(r))}</button>`).join("")}
        </div>
        <div class="tp-h">Custom range</div>
        <div class="tp-row">
          <input type="datetime-local" class="tp-from" aria-label="Start">
          <span>&rarr;</span>
          <input type="datetime-local" class="tp-to" aria-label="End">
          <button type="button" class="tp-apply-abs">Apply</button>
        </div>
        <div class="tp-err" role="alert" hidden></div>
      </div>`;
    const $ = sel => host.querySelector(sel);
    const pop = $(".tp-pop"), quick = $(".tp-quick"), err = $(".tp-err");
    const headings = pop.querySelectorAll(".tp-h");
    const customHeading = headings[2], customRow = customHeading.nextElementSibling;
    pop.prepend(customHeading, customRow);
    customHeading.textContent = "Choose dates";
    headings[0].textContent = "Last";
    headings[1].textContent = "Presets";
    const allTimeOption = pop.querySelector('.tp-common button[data-i="12"]');
    allTimeOption.parentElement.prepend(allTimeOption);
    function paint(){
      const r = trGet(), b = trResolve(r);
      const dates = r.mode === "all" ? "All time"
        : fmtStamp(b.from) + " → " + (r.mode === "rel" ? "now" : fmtStamp(b.to));
      $(".tp-text").textContent = showDates ? dates : trLabel(r);
      $(".tp-label").title = dates;
      host.dataset.mode = r.mode;   // drives the status dot colour (live / bounded / unbounded)
      const key = JSON.stringify(r);
      host.querySelectorAll(".tp-common button[data-i]").forEach(b=>{
        const on = JSON.stringify(TR_COMMON[Number(b.dataset.i)]) === key;
        b.classList.toggle("on", on); b.setAttribute("aria-pressed", String(on));
      });
      $(".tp-dates").textContent = showDates ? "Hide dates" : "Show dates";
      $(".tp-dates").hidden = r.mode === "abs" || r.mode === "all";
    }
    function open(v){
      pop.hidden = !v;
      quick.setAttribute("aria-expanded", String(v));
      if (!v) return;
      const bounds = host.getBoundingClientRect();
      const spaceBelow = window.innerHeight - bounds.bottom;
      pop.classList.toggle("tp-pop-up", spaceBelow < pop.getBoundingClientRect().height + 8 && bounds.top > spaceBelow);
      const r = trGet(), b = trResolve(r), now = Date.now() / 1000;
      $(".tp-n").value = r.mode === "rel" ? r.n : 24;
      $(".tp-unit").value = r.mode === "rel" ? r.unit : "h";
      $(".tp-from").value = toLocalInput(b.from != null ? b.from : now - 86400);
      $(".tp-to").value = toLocalInput(b.to != null ? b.to : now);
      err.hidden = true;
    }
    function choose(r){
      trSet(r); open(false); paint(); onChange();
    }
    function fail(msg){ err.textContent = msg; err.hidden = false; }
    quick.addEventListener("click", ()=>open(pop.hidden));
    $(".tp-label").addEventListener("click", ()=>open(pop.hidden));
    $(".tp-dates").addEventListener("click", ()=>{ showDates = !showDates; paint(); });
    $(".tp-refresh").addEventListener("click", ()=>{ paint(); onChange(); });
    $(".tp-common").addEventListener("click", e=>{
      const b = e.target.closest("button[data-i]");
      if (b) choose(TR_COMMON[Number(b.dataset.i)]);
    });
    $(".tp-apply-rel").addEventListener("click", ()=>{
      const r = {mode:"rel", n:Number($(".tp-n").value), unit:$(".tp-unit").value};
      trValid(r) ? choose(r) : fail("Enter a whole number greater than 0.");
    });
    $(".tp-apply-abs").addEventListener("click", ()=>{
      const from = new Date($(".tp-from").value).getTime() / 1000, to = new Date($(".tp-to").value).getTime() / 1000;
      if (!Number.isFinite(from) || !Number.isFinite(to)) return fail("Enter both a start and an end.");
      if (from >= to) return fail("The start must be before the end.");
      choose({mode:"abs", from, to});
    });
    const onDoc = e => { if (!pop.hidden && !host.contains(e.target)) open(false); };
    const onKey = e => { if (e.key === "Escape" && !pop.hidden){ open(false); quick.focus(); } };
    document.addEventListener("click", onDoc);
    document.addEventListener("keydown", onKey);
    paint();
    return {paint, destroy(){ document.removeEventListener("click", onDoc); document.removeEventListener("keydown", onKey); host.innerHTML = ""; }};
  }

  global.SOC = {mount, pollState, pollJSON, fetchState, patchList, apiGET, apiPOST, fmtDate, relTime, esc, NAV,
                POST_HEADERS, analysts, actor, setActor, tierOf, updateChromeFromState, markDisconnected,
                timePicker, fmtStamp,
                timeRange:{get:trGet, set:trSet, resolve:trResolve, label:trLabel, query:trQuery}};
})(window);

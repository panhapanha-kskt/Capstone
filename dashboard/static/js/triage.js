/* Tier 1 triage workbench (/triage). Vanilla JS; all handlers via addEventListener (CSP: no inline handlers). */
(function(){
  "use strict";
  const esc = SOC.esc;
  const $ = id => document.getElementById(id);
  const LS = {
    get(k, d){ try { const v = localStorage.getItem(k); return v === null ? d : v; } catch(e){ return d; } },
    set(k, v){ try { localStorage.setItem(k, v); } catch(e){} },
  };
  const CLASS_LABELS = {
    true_positive: "True positive: malicious activity confirmed (normally escalate instead)",
    benign_positive: "Benign positive: real activity, but expected or authorised",
    fp_model_logic: "False positive: the detection / model logic is wrong",
    fp_bad_data: "False positive: bad, duplicated or incomplete input data",
    duplicate: "Duplicate of another case",
    undetermined: "Undetermined: not enough information",
  };
  const FP_CLASSES = ["fp_model_logic", "fp_bad_data"];
  // Auto-triage is rule-based (dashboard/autotriage.py). One outcome per case: label, CSS class, glyph.
  const OUTCOMES = {
    closed: {label: "Auto-closed", glyph: "✓"},
    route: {label: "Escalation recommended", glyph: "↑"},
    review: {label: "Needs analyst", glyph: "○"},
  };
  const VIEWS = ["open", "mine", "routed", "auto_closed", "PendingApproval", "Open", "Acknowledged", "Investigating", "Escalated", "Closed", ""];

  const st = {
    group: LS.get("tri_group", "source"), status: LS.get("tri_status", "open"), severity: LS.get("tri_sev", ""), q: "",
    mine: LS.get("tri_mine", "") === "1",
    offset: 0, limit: 50, selected: null, queue: null, view: null, skew: 0, analysts: [], tier: 0,
  };
  const deepLink = new URLSearchParams(location.search);
  const linkedCase = deepLink.get("case");
  if (/^c-[0-9a-f]{12}$/.test(linkedCase || "")){
    st.selected = linkedCase;
    st.group = ["source", "entity"].includes(deepLink.get("group")) ? deepLink.get("group") : "source";
    st.status = ""; st.severity = ""; st.mine = false;
  }

  const main = SOC.mount({active: "triage"});
  document.body.classList.add("soc-workbench", "soc-triage");
  const emptyCaseHtml = `<div class="case-empty" role="status">
    <span class="lbl">Case workspace</span>
    <h2>Select a case</h2>
    <p>Pick a row in the queue to review the evidence, complete the checklist and record a decision.</p>
    <div class="case-empty-steps"><span>01 review signals</span><span>02 validate evidence</span><span>03 decide or escalate</span></div>
  </div>`;
  main.innerHTML = `
    <div class="page-head tri-head">
      <h1>Triage <span class="crumb">/ case queue</span></h1>
      <div class="me-line" id="me" aria-label="My shift"></div>
      <span class="right">
        <button class="btn" id="btn-approvals" hidden>Approvals <b id="n-approvals">0</b></button>
      </span>
    </div>
    <section class="tri-panel kpis" id="kpis" aria-label="Auto-triage summary, last 24 hours"></section>
    <div class="tri-top">
      <section class="tri-panel" aria-label="Cases by detection">
        <div class="p-head"><h2>Cases by detection</h2><span class="tag" id="bars-tag">current view</span></div>
        <div class="bars" id="bars"></div>
      </section>
      <section class="tri-panel" aria-label="Outcome mix">
        <div class="p-head"><h2>Outcome mix</h2><span class="tag">rule-based</span></div>
        <div class="mix-body" id="mix"></div>
      </section>
    </div>
    <div class="tri-grid" id="tri-grid">
      <section class="tri-col tri-panel" aria-label="Case queue">
        <div class="p-head qhead">
          <h2>Case queue</h2>
          <span class="tag queue-status" id="queue-status" role="status" aria-live="polite"><span id="queue-message">loading</span></span>
          <button class="btn" type="button" id="queue-retry" hidden>Retry</button>
          <span class="tag">sorted by priority</span>
          <span class="qcounts" id="counts">—</span>
          <div class="qfilters">
            <select id="f-view" aria-label="Queue view">
              <option value="open">Open cases</option><option value="mine">My cases</option>
              <option value="routed">Escalation recommended</option><option value="auto_closed">Auto-closed</option>
              <option value="PendingApproval">Pending approval</option>
              <option value="Open">Open (untouched)</option><option value="Acknowledged">Acknowledged</option>
              <option value="Investigating">Investigating</option><option value="Escalated">Escalated</option>
              <option value="Closed">Closed</option><option value="">All cases</option>
            </select>
            <select id="f-group" aria-label="Group alerts by">
              <option value="source">Group: host + detection type</option>
              <option value="entity">Group: host + domain</option>
            </select>
            <select id="f-sev" aria-label="Severity"><option value="">All severities</option>
              <option value="Critical">Critical</option><option value="High">High</option>
              <option value="Medium">Medium</option><option value="Low">Low</option></select>
            <input id="f-q" type="search" placeholder="Search host, domain, rule" aria-label="Search">
          </div>
        </div>
        <div class="qwrap" id="qwrap" tabindex="0">
          <table class="qtable" role="grid" aria-label="Cases">
            <thead><tr><th class="c-time" scope="col">First seen</th><th class="c-case" scope="col">Case</th><th class="c-sev" scope="col">Severity</th>
              <th class="c-out" scope="col">Auto-triage outcome</th><th class="c-ml" scope="col">ML score</th><th class="c-st" scope="col">Status / owner</th></tr></thead>
            <tbody id="qlist"><tr><td colspan="6" class="empty-cell">Loading…</td></tr></tbody>
          </table>
        </div>
        <div class="pager"><button id="p-prev" aria-label="Previous page">‹</button><span id="p-info">—</span><button id="p-next" aria-label="Next page">›</button></div>
      </section>
      <section class="tri-col tri-panel case-col" aria-label="Case">
        <button class="btn case-close" type="button" id="case-close" aria-label="Close case panel" title="Close case panel (Esc)">✕</button>
        <div class="case" id="case">${emptyCaseHtml}</div>
      </section>
    </div>

    <dialog id="dlg-close" aria-labelledby="dlg-close-h">
      <div class="dh" id="dlg-close-h">Close case</div>
      <div class="db">
        <label>Classification (becomes the training label for the next model retraining)
          <select id="c-class"></select></label>
        <div class="banner" id="c-fp-note" hidden>High/Critical false-positive closures need a <b>Tier 2 approval</b> (four-eyes). Your request will be queued.</div>
        <div id="c-manual"></div>
        <label>Comment: why? (required, at least 10 characters)
          <textarea id="c-comment" placeholder="e.g. Internal update service; names are product SKUs, not encoded data. Checked with the asset owner."></textarea></label>
        <div class="err" id="c-err"></div>
      </div>
      <div class="df"><button class="btn" data-close>Cancel</button><button class="btn primary" id="c-submit">Close case</button></div>
    </dialog>

    <dialog id="dlg-esc" aria-labelledby="dlg-esc-h">
      <div class="dh" id="dlg-esc-h">Escalate to Tier 2</div>
      <div class="db">
        <div class="nag info">Every field is required. Tier 2 should not have to redo your triage.</div>
        <div id="e-manual"></div>
        <label>Summary <textarea id="e-summary"></textarea></label>
        <label>Evidence (observed facts) <textarea id="e-evidence"></textarea></label>
        <label>Checks done and results <textarea id="e-checks"></textarea></label>
        <label>Hypothesis <textarea id="e-hyp" placeholder="e.g. dns2tcp-style tunnel from this host to the apex domain"></textarea></label>
        <label>Recommended action <textarea id="e-rec" placeholder="e.g. Tier 2: confirm the process on the host, then request a block of the apex domain"></textarea></label>
        <div class="err" id="e-err"></div>
      </div>
      <div class="df"><button class="btn" data-close>Cancel</button><button class="btn primary" id="e-submit">Escalate</button></div>
    </dialog>

    <dialog id="dlg-declare" aria-labelledby="dlg-declare-h">
      <div class="dh" id="dlg-declare-h">Declare a security incident</div>
      <div class="db">
        <div class="nag info">Use this when the evidence meets your incident criteria. The incident will link to this investigation and keep a snapshot of its evidence and history.</div>
        <label>Incident title <input id="d-title" maxlength="240" placeholder="e.g. Suspected DNS tunneling from host"></label>
        <label>Severity <select id="d-severity"><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select></label>
        <label>Why this is an incident <textarea id="d-reason" placeholder="State the observed activity, affected asset, and why it needs incident response."></textarea></label>
        <div class="err" id="d-err" role="alert"></div>
      </div>
      <div class="df"><button class="btn" data-close>Cancel</button><button class="btn primary" id="d-submit">Declare incident</button></div>
    </dialog>

    <dialog id="dlg-release" aria-labelledby="dlg-release-h">
      <div class="dh" id="dlg-release-h">Release case back to the queue</div>
      <div class="db"><label>Next step for whoever picks it up <textarea id="r-next"></textarea></label></div>
      <div class="df"><button class="btn" data-close>Cancel</button><button class="btn primary" id="r-submit">Release</button></div>
    </dialog>

    <dialog id="dlg-approvals" aria-labelledby="dlg-appr-h">
      <div class="dh" id="dlg-appr-h">Close requests waiting for approval (four-eyes)</div>
      <div class="db" id="a-body">Loading…</div>
      <div class="df"><button class="btn" data-close>Close</button></div>
    </dialog>

    <dialog id="dlg-help" aria-labelledby="dlg-help-h">
      <div class="dh" id="dlg-help-h">Keyboard shortcuts</div>
      <div class="db"><table class="mini">
        <tr><td><span class="kbd">j</span> / <span class="kbd">k</span></td><td>next / previous case</td></tr>
        <tr><td><span class="kbd">c</span></td><td>claim the selected case</td></tr>
        <tr><td><span class="kbd">x</span></td><td>close (with classification)</td></tr>
        <tr><td><span class="kbd">e</span></td><td>escalate to Tier 2</td></tr>
        <tr><td><span class="kbd">r</span></td><td>refresh</td></tr>
        <tr><td><span class="kbd">/</span></td><td>search</td></tr>
        <tr><td><span class="kbd">?</span></td><td>this help</td></tr>
        <tr><td><span class="kbd">Esc</span></td><td>close a dialog or the case panel</td></tr>
      </table><div class="nag">Shortcuts are ignored while you are typing in a field.</div></div>
      <div class="df"><button class="btn" data-close>Close</button></div>
    </dialog>`;

  /* ── helpers ─────────────────────────────── */
  function toast(msg, bad){
    const t = $("toast");
    t.textContent = msg;
    t.className = bad ? "bad" : "";
    t.style.display = "block";
    clearTimeout(toast._t);
    toast._t = setTimeout(()=>{ t.style.display = "none"; }, 5000);
  }
  const actor = ()=>SOC.actor();
  const nowSrv = ()=>Date.now()/1000 + st.skew;
  function dur(s){
    s = Math.abs(s);
    if (s < 60) return Math.round(s) + "s";
    if (s < 3600) return Math.round(s/60) + "m";
    if (s < 86400) return (s/3600).toFixed(1) + "h";
    return (s/86400).toFixed(1) + "d";
  }
  function slaHtml(c, kind){
    const done = ["Closed","Escalated","PendingApproval"].includes(c.status);
    const due = kind === "ack" ? c.ack_due : c.triage_due;
    const stopped = done || (kind === "ack" && c.claimed_at);
    const label = kind === "ack" ? "Ack" : "Triage";
    if (stopped){
      const met = kind === "ack" ? c.ack_met : !c.triage_breached;
      return `<span class="sla stop" title="${label} SLA clock stopped">${label}: ${met ? "met" : "missed"}</span>`;
    }
    return `<span class="sla" data-due="${due}" data-start="${c.sla_start}" data-label="${label}"></span>`;
  }
  function tickSla(){
    const now = nowSrv();
    for (const el of document.querySelectorAll(".sla[data-due]")){
      const due = Number(el.dataset.due), start = Number(el.dataset.start);
      const left = due - now, total = Math.max(due - start, 1);
      el.textContent = `${el.dataset.label}: ${left >= 0 ? dur(left) + " left" : "breached " + dur(left) + " ago"}`;
      el.className = "sla " + (left < 0 ? "bad" : left / total < 0.25 ? "warn" : "ok");
    }
  }
  setInterval(tickSla, 1000);
  function chipStatus(s){ return `<span class="st">${esc(s === "PendingApproval" ? "Pending approval" : s)}</span>`; }
  function chipSev(s){ return `<span class="sev sev-${esc(s)}">${esc(s)}</span>`; }
  // Which auto-triage outcome a case has. "rule" is the rule id only (AT-CLOSE-1, AT-ROUTE-1, AT-REVIEW).
  function outcomeOf(c){
    const a = c.auto || {};
    const rule = a.rule ? String(a.rule).split(":")[0].trim() : "";
    if (c.auto_closed) return {kind: "closed", rule};
    if (a.overridden_by) return {kind: "review", rule: rule ? rule + " overridden" : "overridden"};
    if (a.action === "route") return {kind: "route", rule};
    if (a.action === "auto_close" && c.status === "Closed") return {kind: "closed", rule};
    return {kind: "review", rule: a.action === "review" ? rule : ""};
  }
  function chipOutcome(kind){
    const o = OUTCOMES[kind];
    return `<span class="out ${kind}">${esc(o.label)}</span>`;
  }
  function shortDate(iso){
    const d = iso ? new Date(iso) : null;
    if (!d || isNaN(d.getTime())) return "—";
    const p = n=>String(n).padStart(2, "0");
    return `${p(d.getMonth() + 1)}/${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
  }
  const fmtInt = n => Number.isFinite(Number(n)) ? Number(n).toLocaleString("en-US") : "—";
  // In-flight guard (audit fix F3): the same request can't be sent again while it is still running,
  // so a double-click or a repeated key press does not write twice.
  const inFlight = new Set();
  let pendingButtons = [];
  async function post(url, body){
    if (inFlight.has(url)) throw Object.assign(new Error("Already working on it…"), {inFlight: true});
    inFlight.add(url);
    document.body.classList.add("busy");
    if (inFlight.size === 1){
      pendingButtons = [...document.querySelectorAll(".acts .btn, dialog .btn:not([data-close])")]
        .filter(button=>!button.disabled);
      pendingButtons.forEach(button=>button.disabled = true);
    }
    try {
      return await SOC.apiPOST(url, Object.assign({actor: actor()}, body || {}));
    } finally {
      inFlight.delete(url);
      if (!inFlight.size){
        document.body.classList.remove("busy");
        pendingButtons.forEach(button=>button.disabled = false);
        pendingButtons = [];
      }
    }
  }
  function fail(e){
    if (e && e.inFlight) return;          // a dropped double-click is not an error
    const d = e && e.data;
    let msg = (e && e.message) || "Action failed";
    if (d && d.missing) msg += ": " + d.missing.map(m=>m.label).join("; ");
    toast(msg, true);
  }

  /* ── actor selector + my shift ───────────── */
  SOC.analysts().then(list=>{
    st.analysts = list;
    if (!list.some(a=>a.id === actor()) && list.length) SOC.setActor(list[0].id);
    applyTier();
  });
  function applyTier(){
    const me = st.analysts.find(a=>a.id === actor());
    st.tier = me ? SOC.tierOf(me.role) : 0;
    $("btn-approvals").hidden = st.tier < 2;

  }
  async function loadMe(){
    try {
      const m = await SOC.apiGET("/api/triage/me?hours=8&actor=" + encodeURIComponent(actor()));
      const mtta = m.mtta_seconds && m.mtta_seconds.median != null ? dur(m.mtta_seconds.median) : "—";
      $("me").innerHTML = `<span class="lbl">My shift · 8 h</span>` + [
        ["open", m.open_owned], ["claimed", m.claimed], ["closed", m.closed],
        ["close requests", m.close_requested], ["escalated", m.escalated], ["MTTA median", mtta],
        ...(m.tier >= 2 ? [["approved / rejected", `${m.approved} / ${m.rejected}`]] : []),
      ].map(([k,v])=>`<span><b>${esc(v)}</b> ${esc(k)}</span>`).join("");
    } catch(e){ /* optional strip */ }
  }

  /* ── KPI strip + outcome mix (GET /api/metrics, auto_triage block) ── */
  function renderAuto(m){
    const at = m && m.auto_triage, f = at && at.funnel;
    if (!f) throw new Error("no auto-triage metrics");
    const hours = Number(m.window_hours) || 24;
    const tile = (label, value, sub, cls, title) => `<div class="kpi"${title ? ` title="${esc(title)}"` : ""}>
      <span class="lbl">${esc(label)}</span><span class="val ${cls || ""}">${esc(value)}</span><span class="sub">${sub}</span></div>`;
    $("kpis").innerHTML = [
      tile("Alerts ingested", fmtInt(f.alerts_ingested), `last ${esc(hours)} h`),
      tile("Cases", fmtInt(f.cases), "host + domain groups", "", "Auto-triage works on host + domain cases, so this can differ from the queue total in the other grouping."),
      tile("Auto-closed", fmtInt(f.auto_closed_cases), `${esc(fmtInt(f.auto_closed_alerts))} alerts closed, reversible`, "closed"),
      tile("Escalation recommended", fmtInt(f.routed_cases), "an analyst still decides", "route"),
      tile("Needs analyst", fmtInt(f.needs_review_cases), "left in the queue"),
      tile("Analyst hours saved", "~" + Number(at.analyst_hours_saved || 0).toLocaleString("en-US", {maximumFractionDigits: 1}) + " h",
        `<span class="est">estimate</span> · ${esc(at.minutes_saved_per_case)} min per case`, "", at.note),
    ].join("") + (at.enabled ? "" : `<div class="kpis-note">Auto-triage is switched off; these numbers are from earlier runs.</div>`);

    // donut: circumference 100 (r = 15.9155), 1.2 units of gap between segments
    const parts = [["closed", f.auto_closed_cases], ["route", f.routed_cases], ["review", f.needs_review_cases]]
      .map(([kind, n])=>({kind, n: Math.max(0, Number(n) || 0)}));
    const total = parts.reduce((a, x)=>a + x.n, 0);
    const pct = n => total ? (100 * n / total).toFixed(1) + "%" : "—";
    const shown = parts.filter(x=>x.n > 0), gap = shown.length > 1 ? 1.2 : 0;
    let at0 = 0;
    const arcs = shown.map(x=>{
      const len = 100 * x.n / total;
      const arc = `<circle cx="21" cy="21" r="15.9155" fill="none" stroke="var(--out-${x.kind})" stroke-width="5.6"
        stroke-dasharray="${Math.max(len - gap, .4).toFixed(2)} ${(100 - Math.max(len - gap, .4)).toFixed(2)}" stroke-dashoffset="${(25 - at0).toFixed(2)}">
        <title>${esc(OUTCOMES[x.kind].label)}: ${esc(x.n)} cases (${esc(pct(x.n))})</title></circle>`;
      at0 += len;
      return arc;
    }).join("");
    const summary = parts.map(x=>`${OUTCOMES[x.kind].label} ${x.n} (${pct(x.n)})`).join(", ");
    $("mix").innerHTML = `<svg viewBox="0 0 42 42" role="img" aria-label="${esc("Outcome mix of " + total + " cases: " + summary)}">
        <circle cx="21" cy="21" r="15.9155" fill="none" stroke="var(--line)" stroke-width="5.6"></circle>${arcs}
        <text class="n" x="21" y="22" text-anchor="middle">${esc(fmtInt(total))}</text><text class="c" x="21" y="26.6" text-anchor="middle">CASES</text></svg>
      <div class="mix-legend">${parts.map(x=>`<div><span class="sw ${x.kind}" aria-hidden="true"></span><span class="k">${esc(OUTCOMES[x.kind].label)}</span>
        <span class="n">${esc(fmtInt(x.n))}</span><span class="p">${esc(pct(x.n))}</span></div>`).join("")}</div>`;
  }
  let barsHtml = "";
  function renderBars(q){
    const by = new Map();
    for (const c of q.cases){
      const kind = outcomeOf(c).kind;
      for (const r of (Array.isArray(c.rules) && c.rules.length ? c.rules : ["(no rule)"])){
        const e = by.get(r) || {closed: 0, review: 0, route: 0};
        e[kind]++; by.set(r, e);
      }
    }
    const items = [...by].map(([name, e])=>({name: String(name), ...e, total: e.closed + e.review + e.route}))
      .sort((a, b)=>b.total - a.total || a.name.localeCompare(b.name)).slice(0, 12);
    const tag = `current view · ${q.cases.length} of ${q.total} cases`;
    if ($("bars-tag").textContent !== tag) $("bars-tag").textContent = tag;
    let html;
    if (!items.length) html = `<div class="bars-empty">No cases in this view.</div>`;
    else {
      const max = Math.max(...items.map(i=>i.total));
      const step = [1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 5000].find(x=>max / x <= 4) || Math.ceil(max / 4);
      const top = Math.ceil(max / step) * step;
      const ticks = []; for (let t = 0; t <= top; t += step) ticks.push(t);
      const seg = (i, kind) => i[kind] ? `<span class="seg ${kind}" style="flex-grow:${i[kind]}"></span>` : "";
      const tip = i => `${i.name}: ${i.total} cases (${i.closed} auto-closed, ${i.route} escalation recommended, ${i.review} needs analyst)`;
      html = `<div class="bars-plot" role="img" aria-label="${esc("Cases by detection rule and auto-triage outcome. " + items.map(tip).join(". "))}">
          ${ticks.map(t=>`<span class="grid" style="bottom:${(100 * t / top).toFixed(2)}%"><i>${esc(t)}</i></span>`).join("")}
          <div class="bars-cols">${items.map(i=>`<div class="bar-col" title="${esc(tip(i))}">
            <div class="bar-stack" style="height:${(100 * i.total / top).toFixed(2)}%">${seg(i, "route")}${seg(i, "review")}${seg(i, "closed")}</div>
            <span class="bar-x">${esc(i.name)}</span></div>`).join("")}</div>
        </div>
        <div class="bars-legend"><span><span class="sw closed"></span>auto-closed</span><span><span class="sw review"></span>needs analyst</span>
          <span><span class="sw route"></span>escalation recommended</span><span class="note">a case counts under each of its rules</span></div>`;
    }
    if (html !== barsHtml){ barsHtml = html; $("bars").innerHTML = html; }
  }
  SOC.pollJSON("/api/metrics?hours=24", renderAuto, 15000, error=>{
    if (error && !$("kpis").children.length){
      $("kpis").innerHTML = `<div class="kpis-note">Auto-triage summary is not available (${esc(error.message)}).</div>`;
      $("mix").textContent = "—";
    }
  });

  /* ── queue ───────────────────────────────── */
  function queueUrl(){
    const p = new URLSearchParams({group: st.group, actor: actor(), offset: st.offset, limit: st.limit});
    if (st.status) p.set("status", st.status);
    if (st.severity) p.set("severity", st.severity);
    if (st.q) p.set("q", st.q);
    if (st.mine) p.set("mine", "1");
    return "/api/triage/queue?" + p.toString();
  }
  function setOption(sel, value, text){
    const o = Array.from(sel.options).find(x=>x.value === value);
    if (o && o.textContent !== text) o.textContent = text;
  }
  // The counts that used to be a second row of filter chips now sit in the option labels; the totals are plain text.
  function renderCounts(q){
    const c = q.counts, view = $("f-view"), sev = $("f-sev");
    setOption(view, "mine", `My cases (${c.mine})`);
    setOption(view, "routed", `Escalation recommended (${c.routed || 0})`);
    setOption(view, "auto_closed", `Auto-closed (${c.auto_closed || 0})`);
    setOption(view, "PendingApproval", `Pending approval (${c.pending_approval})`);
    for (const s of ["Critical", "High", "Medium", "Low"]) setOption(sev, s, `${s} (${c.by_severity[s] || 0})`);
    const text = `${c.total} cases · ${c.alerts} alerts · ${c.unassigned} unassigned · ${c.sla_breached} past SLA`;
    if ($("counts").textContent !== text) $("counts").textContent = text;
    $("n-approvals").textContent = c.pending_approval;
  }
  function rowHtml(c){
    const shared = c.source_flags && c.source_flags.shared;
    const out = outcomeOf(c);
    const sla = c.triage_breached ? "Triage SLA breached" : (c.ack_breached && !c.owner) ? "Acknowledge SLA breached" : "";
    const ml = typeof c.ml_max === "number" ? c.ml_max.toFixed(2) : "—";
    return `<tr class="qrow ${c.key === st.selected ? "sel" : ""}" aria-selected="${c.key === st.selected}" data-case="${esc(c.key)}" tabindex="-1">
      <td class="c-time mono" title="${esc(SOC.fmtDate(c.first_seen_at))}">${esc(shortDate(c.first_seen_at))}</td>
      <td class="c-case"><span class="t" title="${esc(c.label)}">${esc(c.label)}</span>
        <span class="l2">${shared ? '<span class="warnip" title="Shared source IP">⚠ shared </span>' : ""}${esc(c.client)} · ${esc(c.members)} alert${c.members === 1 ? "" : "s"}</span></td>
      <td class="c-sev">${chipSev(c.priority)}</td>
      <td class="c-out">${chipOutcome(out.kind)}<span class="l2">${esc(out.rule)}</span></td>
      <td class="c-ml mono" title="Highest combined ML score of the alerts in this case">${esc(ml)}</td>
      <td class="c-st"><span class="stx">${esc(c.status === "PendingApproval" ? "Pending approval" : c.status)}</span><span class="l2">${esc(c.owner || "unassigned")}</span>${sla ? `<span class="slamark" title="${esc(sla)}" aria-label="${esc(sla)}">! SLA</span>` : ""}</td>
    </tr>`;
  }
  function renderQueue(q){
    if (!q || !Array.isArray(q.cases) || !Number.isSafeInteger(q.total) || q.total < 0 ||
        !q.cases.every(c=>c && typeof c.key === "string" && typeof c.label === "string"))
      throw new Error("Triage API returned an invalid queue");
    if (q.total > 0 && st.offset >= q.total){
      // cases left the queue (closed/escalated) and this page is now past the end: go to the last page
      st.offset = Math.floor((q.total - 1) / st.limit) * st.limit;
      setTimeout(refreshAll, 0);
      return;
    }
    st.queue = q;
    st.skew = q.now - Date.now()/1000;
    renderCounts(q);
    renderBars(q);
    SOC.patchList($("qlist"), q.cases, c=>c.key, rowHtml,
      `<tr><td colspan="6" class="empty-cell">No cases match. ${st.status === "open" && !st.mine ? "Nothing open — good shift." : ""}</td></tr>`);
    const page = Math.floor(st.offset / st.limit) + 1, pages = Math.max(Math.ceil(q.total / st.limit), 1);
    $("p-info").textContent = `Page ${page} of ${pages} · ${q.total} matching`;
    $("p-prev").disabled = st.offset <= 0;
    $("p-next").disabled = st.offset + st.limit >= q.total;
    tickSla();
    if (st.selected) loadCase(st.selected, true);
    loadMe();
  }
  let queueUpdated = null;
  const poller = SOC.pollJSON(queueUrl, renderQueue, 5000, error=>{
    const retry = $("queue-retry");
    $("queue-status").classList.toggle("bad", !!error);
    if (!error && document.activeElement === retry) $("qwrap").focus();
    retry.hidden = !error;
    if (error){
      const message = st.queue && queueUpdated ? "stale since " + queueUpdated.toLocaleTimeString() : "offline";
      $("queue-status").title = st.queue ? "Showing saved results." : "Could not load the queue.";
      if ($("queue-message").textContent !== message) $("queue-message").textContent = message;
      if (!st.queue) $("qlist").textContent = "";
    } else {
      queueUpdated = new Date();
      if ($("queue-message").textContent !== "live") $("queue-message").textContent = "live";
      $("queue-status").title = "Updated " + queueUpdated.toLocaleTimeString() + " · refreshes every 5 s";
    }
  });
  $("queue-retry").addEventListener("click", ()=>poller.refresh());
  function refreshAll(){ poller.refresh(); }

  if (!VIEWS.includes(st.status)) st.status = "open";
  $("f-group").value = st.group;
  $("f-view").value = st.mine ? "mine" : st.status;
  $("f-sev").value = st.severity;
  $("f-group").addEventListener("change", e=>{ st.group = e.target.value; LS.set("tri_group", st.group); st.offset = 0; st.selected = null; showEmpty(); refreshAll(); });
  $("f-view").addEventListener("change", e=>{
    st.mine = e.target.value === "mine";
    st.status = st.mine ? "open" : e.target.value;
    LS.set("tri_status", st.status); LS.set("tri_mine", st.mine ? "1" : "");
    st.offset = 0; refreshAll();
  });
  $("f-sev").addEventListener("change", e=>{ st.severity = e.target.value; LS.set("tri_sev", st.severity); st.offset = 0; refreshAll(); });
  let qTimer = null;
  $("f-q").addEventListener("input", e=>{ clearTimeout(qTimer); qTimer = setTimeout(()=>{ st.q = e.target.value.trim(); st.offset = 0; refreshAll(); }, 250); });
  $("p-prev").addEventListener("click", ()=>{ st.offset = Math.max(0, st.offset - st.limit); refreshAll(); });
  $("p-next").addEventListener("click", ()=>{ st.offset += st.limit; refreshAll(); });
  $("qlist").addEventListener("click", e=>{
    const r = e.target.closest("[data-case]"); if (r) select(r.dataset.case);
  });
  function setSplit(on){
    const grid = $("tri-grid");
    if (grid.classList.contains("split") === on) return;
    grid.classList.toggle("split", on);
    if (on) grid.scrollIntoView({block: "start"});
  }
  function closeCase(){
    st.selected = null;
    for (const el of $("qlist").querySelectorAll(".qrow.sel")){ el.classList.remove("sel"); el.setAttribute("aria-selected", "false"); }
    showEmpty();
    $("qwrap").focus({preventScroll: true});
  }
  $("case-close").addEventListener("click", closeCase);
  if (st.selected) setSplit(true);
  function select(key){
    setSplit(true);
    if (st.selected !== key){
      st.view = null; st.changed = null;
      $("case").innerHTML = '<div class="empty" role="status">Loading case…</div>';
    }
    st.selected = key;
    for (const el of $("qlist").querySelectorAll(".qrow")){
      const on = el.dataset.case === key;
      el.classList.toggle("sel", on);
      el.setAttribute("aria-selected", on);
      if (on){ el.focus({preventScroll:true}); el.scrollIntoView({block:"nearest"}); }
    }
    loadCase(key, false);
  }
  function move(delta){
    const rows = Array.from($("qlist").querySelectorAll(".qrow"));
    if (!rows.length) return;
    let i = rows.findIndex(r=>r.dataset.case === st.selected);
    i = i < 0 ? 0 : Math.max(0, Math.min(rows.length - 1, i + delta));
    select(rows[i].dataset.case);
  }

  /* ── case pane ───────────────────────────── */
  function showEmpty(){ setSplit(false); $("case").innerHTML = emptyCaseHtml; st.view = null; caseSig = ""; st.changed = null; }
  // History entries another analyst added to the open case since it was last shown (newest last).
  const histSig = h=>`${h.timestamp}|${h.action}|${h.actor}`;
  function othersChanges(prev, next){
    if (!prev || prev.case.key !== next.case.key) return [];
    const seen = new Set((prev.history || []).map(histSig));
    return (next.history || []).filter(h=>!seen.has(histSig(h)) && h.actor && h.actor !== actor());
  }
  let caseReq = 0;
  // The queue poll reloads the open case every 5 s. Re-render only when the case actually changed,
  // and keep keyboard focus and the last lookup result when it does (audit 2026-11-26, T1).
  let caseSig = "";
  function focusToken(){
    const a = document.activeElement;
    if (!a || !$("case").contains(a)) return null;
    for (const attr of ["data-act", "data-check", "data-goto", "data-enrich", "data-enrich-ip"])
      if (a.hasAttribute(attr)) return `[${attr}="${CSS.escape(a.getAttribute(attr))}"]`;
    return null;
  }
  async function loadCase(key, quiet){
    if (key !== st.selected) return;
    const my = ++caseReq;
    try {
      const v = await SOC.apiGET(`/api/triage/case/${encodeURIComponent(key)}?limit=50&actor=${encodeURIComponent(actor())}`);
      if (my !== caseReq || key !== st.selected) return;
      const sig = JSON.stringify(v);
      if (quiet && st.view && sig === caseSig){ st.view = v; return; }
      const scroll = $("case").scrollTop, focus = quiet ? focusToken() : null;
      const enrich = quiet && $("enrich-out") ? $("enrich-out").textContent : "";
      const theirs = quiet ? othersChanges(st.view, v) : [];
      if (!quiet) st.changed = null;
      else if (theirs.length){
        const last = theirs.reduce((a, b)=>String(a.timestamp) >= String(b.timestamp) ? a : b);
        st.changed = {count: theirs.length + (st.changed ? st.changed.count : 0), actor: last.actor, action: last.action, at: last.timestamp};
        toast(`${last.actor} updated this case: ${last.action}.`);
      }
      st.view = v; caseSig = sig;
      renderCase(v);
      if (quiet){
        $("case").scrollTop = scroll;
        if (enrich && $("enrich-out")) $("enrich-out").textContent = enrich;
        const el = focus && $("case").querySelector(focus);
        if (el) el.focus({preventScroll: true});
      }
    } catch(e){
      if (my !== caseReq || key !== st.selected) return;
      if (!quiet) $("case").innerHTML = `<div class="nag bad">Could not load the case: ${esc(e.message)}</div>`;
    }
  }
  function can(a){ return st.view && st.view.allowed_actions.includes(a); }
  function icon(item){
    if (item.kind === "manual") return item.checked ? ['yes', "✓"] : ['na', "○"];
    const r = item.auto && item.auto.result;
    if (r === null || r === undefined) return ['na', "–"];
    if (item.kind === "benign") return r ? ['ben', "✓"] : ['na', "✗"];
    if (item.kind === "caution") return r ? ['yes', "!"] : ['no', "✗"];
    return r ? ['yes', "✓"] : ['no', "✗"];
  }
  // The escalate handler stores next_step as "Tier 2: " + the recommended action, and the auto-triage
  // draft already starts with "Tier 2:", so the stored text can read "Tier 2: Tier 2: ...". Show it once.
  function cleanNextStep(text){
    return String(text || "").replace(/^(?:\s*Tier 2:\s*){2,}/i, "Tier 2: ").trim();
  }
  // One recommendation block: the auto-triage record (rule, reason, trail) when there is one, otherwise the
  // checklist suggestion. Both come from fixed rules, not from a model.
  function recommendation(v){
    const c = v.case, sg = v.suggestion, at = v.auto_triage && v.auto_triage.action ? v.auto_triage : null;
    let kind, title;
    if (at && at.overridden_by){ kind = "review"; title = `Auto-triage decision overridden by ${at.overridden_by}`; }
    else if (at && at.action === "auto_close"){ kind = "closed"; title = ""; }
    else if (at && at.action === "route"){ kind = "route"; title = ""; }
    else if (sg.action === "escalate"){ kind = "route"; title = "Suggested by the checklist"; }
    else if (sg.action === "close"){ kind = "review"; title = "Checklist suggests closing"; }
    else { kind = "review"; title = ""; }
    // the single action the decision rail makes prominent
    const done = ["Closed", "Escalated", "PendingApproval"].includes(c.status);
    let act = null;
    if (!done && !(at && at.overridden_by)){
      if ((kind === "route" || sg.action === "escalate") && can("escalate")) act = "escalate";
      else if (sg.action === "close" && can("close")) act = "close";
    }
    if (!act && !done && !c.owner && can("claim")) act = "claim";
    return {kind, title, at, act};
  }
  function recommendationHtml(v, rec){
    const c = v.case, sg = v.suggestion, at = rec.at;
    const ids = [...(sg.tunnel_indicators || []), ...(sg.benign_indicators || [])];
    const signals = ids.map(id=>v.checklist.find(item=>item.id === id)).filter(Boolean).map(item=>item.label);
    if (typeof c.ml_max === "number") signals.push(`ML score max ${c.ml_max.toFixed(2)}`);
    const steps = at && Array.isArray(at.steps) ? at.steps : [];
    const next = cleanNextStep(c.next_step);
    const [ruleId, ...ruleRest] = String(at && at.rule || "").split(":");
    const foot = at && at.action === "auto_close" ? "No analyst verdict is recorded for an automatic close, so it is never used as a training label."
      : at && at.action === "route" ? "Nothing was escalated automatically; an analyst decides."
      : "This is a suggestion from the checks and ML data below; only an analyst can decide the outcome.";
    return `<section class="reco" aria-label="Recommendation">
      <div class="reco-head">${chipOutcome(rec.kind)}${rec.title ? `<strong>${esc(rec.title)}</strong>` : ""}
        <span class="lbl">${at ? "Auto-triage · " + esc(SOC.fmtDate(at.at)) : "Checklist suggestion"}</span></div>
      <dl>
        <dt class="lbl">Rule</dt><dd>${at ? `<span class="rule-id">${esc(ruleId.trim())}</span>${ruleRest.length ? " · " + esc(ruleRest.join(":").trim()) : ""}`
          : "No auto-triage record for this case in this grouping."}</dd>
        <dt class="lbl">Reason</dt><dd>${esc(at && at.reason ? at.reason : sg.text)}</dd>
        <dt class="lbl">Evidence</dt><dd><div class="signals">${signals.length ? signals.map(x=>`<span class="pill2">${esc(x)}</span>`).join("") : "No decisive signal yet"}</div></dd>
        ${next && next !== "Auto-triage: escalation recommended" ? `<dt class="lbl">Next step</dt><dd>${esc(next)}</dd>` : ""}
      </dl>
      <div class="reco-foot">${esc(foot)}
        ${can("reopen") ? `<div><button class="btn" data-act="reopen" title="Undo the automatic close and return the case to the queue">Reopen case</button></div>` : ""}</div>
      ${steps.length ? `<details><summary>Investigation trail (${esc(steps.length)} steps)</summary>
        <ol class="trail">${steps.map(x=>`<li><b>${esc(x.step)}</b> <span class="q">· ${esc(x.query)}</span><div class="r">${esc(x.result)}</div></li>`).join("")}</ol></details>` : ""}
    </section>`;
  }
  function renderCase(v){
    const c = v.case, ev = v.evidence, ml = v.ml;
    const kv = (k, val) => `<span class="k">${esc(k)}</span><span class="v">${val}</span>`;
    const fmtObj = o => Object.entries(o || {}).map(([k,n])=>`<span class="pill2">${esc(k)} ${esc(n)}</span>`).join("") || "—";
    const maxTl = Math.max(1, ...ev.timeline.map(t=>t.count));
    const score = x => x ? `${esc(x.max)} max · ${esc(x.mean)} mean (n=${esc(x.n)})` : "—";
    const pend = v.close_request && v.close_request.status === "pending" ? v.close_request : null;
    const missing = v.checklist.filter(item=>item.kind === "manual" && item.required && !item.checked);
    const rec = recommendation(v);
    const ACTS = {claim: "Claim", close: "Close", escalate: "Escalate"};
    const btn = (act, label, title, key) => `<button class="btn ${rec.act === act ? "primary" : ""}" data-act="${act}" title="${esc(title)}" ${can(act) ? "" : "disabled"}>${label}${key ? `<span class="kbd">${key}</span>` : ""}</button>`;
    $("case").innerHTML = `
      <header class="case-overview">
        <span class="lbl">Case ${esc(c.key)}</span>
        <h2>${esc(c.label)}</h2>
        <div class="case-facts">${chipSev(c.priority)} ${chipStatus(c.status)}
          <span class="pill2">${esc(c.client)}</span><span class="pill2">${esc(c.members)} alerts (${esc(c.open_members)} open)</span>
          <span class="pill2">owner ${esc(c.owner || "unassigned")}</span>
          ${slaHtml(c, "ack")} ${slaHtml(c, "triage")}
        </div>
      </header>
      ${st.changed ? `<div class="banner changed" role="status"><b>Case changed while you had it open.</b>
        ${esc(st.changed.actor)}: ${esc(st.changed.action)} at ${esc(SOC.fmtDate(st.changed.at))}${st.changed.count > 1 ? ` (+${esc(st.changed.count - 1)} more)` : ""}.
        Re-check the status and owner before you act. <div class="banner-acts"><button class="btn" data-act="ackchange">Got it</button></div></div>` : ""}
      <div class="case-layout">
        <div class="case-main">
          <div class="case-brief">
            <p>${esc(c.members)} ${c.members === 1 ? "alert" : "alerts"} for ${esc(c.client)}. DNS evidence contains ${esc(ev.total_queries)} queries across ${esc(ev.distinct_names)} distinct names. Review the signals and confirm the affected endpoint before deciding.</p>
            ${c.incident_id ? `<span class="incident-context-link">Linked incident ${esc(c.incident_id)}</span>` : ""}
            <div class="brief-facts"><span>Priority <b>${esc(c.priority)}</b> from the highest member alert</span>
              <span>First seen <b>${esc(SOC.fmtDate(c.first_seen_at))}</b></span>
              <span>Asset impact <b>not recorded</b></span></div>
          </div>
          ${v.source.warning ? `<div class="banner"><span class="warnip">⚠ Shared source.</span> ${esc(v.source.warning)}</div>` : ""}
          ${pend ? `<div class="banner"><b>Close requested</b> by ${esc(pend.requested_by)} as <b>${esc(CLASS_LABELS[pend.classification] || pend.classification)}</b>: “${esc(pend.comment)}”
            ${can("approve") ? `<div class="banner-acts"><button class="btn primary" data-act="approve">Approve and close</button><button class="btn" data-act="reject">Reject</button></div>`
              : `<div class="wait">Waiting for a Tier 2 analyst other than the requester.</div>`}</div>` : ""}
          ${recommendationHtml(v, rec)}
      <h3 class="case-section" id="case-evidence">Evidence <span class="aside">· ${esc(ev.source)}</span></h3>
      <div class="kvtable">
        ${kv("Queries", `${esc(ev.total_queries)} total · ${esc(ev.distinct_names)} distinct names`)}
        ${kv("Busiest 5 min", `${esc(ev.max_5min_queries)} queries · ${esc(ev.max_5min_distinct)} distinct`)}
        ${kv("Query types", fmtObj(ev.query_types))}
        ${kv("Responses", fmtObj(ev.response_codes) + (ev.nxdomain_ratio != null ? ` NXDOMAIN ratio ${esc(ev.nxdomain_ratio)}` : ""))}
        ${kv("Name length", `longest label ${esc(ev.longest_label)} · max ${esc(ev.max_query_length ?? "—")} · mean ${esc(ev.mean_query_length ?? "—")}`)}
        ${kv("Encodings", fmtObj(ev.encodings) + (ev.hex_labels ? ` <span class="pill2">hex ${esc(ev.hex_labels)}</span>` : ""))}
        ${kv("Randomness", `high-entropy ${esc(ev.high_entropy)} · random subdomain ${esc(ev.random_subdomain)}`)}
        ${kv("Seen", `${esc(ev.first_seen || "—")} → ${esc(ev.last_seen || "—")}`)}
        ${kv("Rules", fmtObj(ev.rule_counts))}
        ${kv("ATT&CK", (ev.techniques || []).map(t=>`<span class="pill2">${esc(t)}</span>`).join("") || "—")}
        ${ev.zscores.max ? kv("Strongest Z-score", `${esc(ev.zscores.max.feature)} z=${esc(ev.zscores.max.z)} (value ${esc(ev.zscores.max.value)}, baseline ${esc(ev.zscores.max.baseline_mean)}) · ${esc(ev.zscores.count)} Z-score alerts`) : ""}
      </div>
      ${ev.timeline.length > 1 ? `<div class="cap">Queries per minute</div>
        <div class="tl" role="img" aria-label="Queries per minute">${ev.timeline.map(t=>`<span style="height:${Math.max(4, 100*t.count/maxTl).toFixed(0)}%" title="${esc(t.minute)}: ${esc(t.count)}"></span>`).join("")}</div>` : ""}
      <div class="cap">Longest names</div>
      <div class="samples">${ev.samples.map(x=>`<div>${esc(x)}</div>`).join("") || "—"}</div>

      <h3 class="case-section" id="case-checklist">DNS-tunnel checklist <span class="aside">· ${esc(c.checklist_done)}/${esc(c.checklist_total)} done · ✓ indicator present, ✗ absent, – no data</span></h3>
      <div id="checklist">${v.checklist.map(item=>{
        const [cls, sym] = icon(item);
        const detail = item.kind === "manual"
          ? (item.checked ? `ticked by ${esc(item.by)} ${esc(SOC.fmtDate(item.at))}${item.note ? " · " + esc(item.note) : ""}` : "manual check")
          : esc((item.auto && item.auto.detail) || "");
        const box = item.kind === "manual"
          ? `<label><input type="checkbox" data-check="${esc(item.id)}" ${item.checked ? "checked" : ""} ${can("checklist") ? "" : "disabled"}> ${esc(item.label)}</label>${item.required ? '<span class="req">required</span>' : ""}`
          : esc(item.label) + (item.kind === "benign" ? '<span class="kind">benign sign</span>' : item.kind === "caution" ? '<span class="kind">caution</span>' : "");
        return `<div class="chk"><span class="ic ${cls}" aria-hidden="true">${sym}</span><span>${box}</span><span class="d">${detail}</span></div>`;
      }).join("")}</div>

      <h3>ML: why it fired ${ml.demo ? '<span class="aside">· synthetic demo scores</span>' : ""}</h3>
      <div class="kvtable">
        ${kv("Path A (Random Forest)", score(ml.score_a) + (ml.thresholds.path_a != null ? ` · threshold ${esc(ml.thresholds.path_a)}` : ""))}
        ${kv("Path B (anomaly)", score(ml.score_b))}
        ${kv("Fusion", score(ml.combined) + (ml.thresholds.fusion != null ? ` · threshold ${esc(Number(ml.thresholds.fusion).toFixed(3))}` : ""))}
        ${kv("Confidence", fmtObj(ml.confidence))}
        ${kv("Signatures", fmtObj(ml.signatures))}
      </div>
      ${ml.top_deviations.length ? `<div class="cap"></div><table class="mini"><thead><tr><th>Feature</th><th>This case (mean)</th><th>Client baseline</th><th>z</th></tr></thead><tbody>
        ${ml.top_deviations.map(d=>`<tr><td>${esc(d.feature)}</td><td class="num">${esc(d.case_mean)}</td><td class="num">${esc(d.client_mean)}</td><td class="num">${esc(d.z)}</td></tr>`).join("")}</tbody></table>` : ""}
      <div class="cap">${esc(ml.deviation_note)}</div>

      <h3>Pivots</h3>
      <div class="pivots">
      <div><b>Other cases for ${esc(c.client)}</b>: ${v.pivots.host_cases.map(h=>`<button type="button" class="pill2 link" data-goto="${esc(h.key)}">${esc(h.label)} (${esc(h.members)})</button>`).join("") || "none"}</div>
      <div><b>Top domains in this case</b>: ${v.pivots.top_domains.map(d=>`<span class="pill2">${esc(d.apex)} (${esc(d.alerts)})</span>`).join("") || "—"}</div>
      ${v.pivots.domain_hosts ? `<div><b>Hosts querying ${esc(c.group)}</b>: ${v.pivots.domain_hosts.map(h=>`<span class="pill2">${esc(h.client)} (${esc(h.queries)})</span>`).join("")}</div>` : ""}
      ${v.top_apex ? `<div><button type="button" class="link" data-enrich="${esc(v.top_apex)}">Look up ${esc(v.top_apex)}</button> · <button type="button" class="link" data-enrich-ip="${esc(c.client)}">Look up ${esc(c.client)}</button> <span id="enrich-out"></span></div>` : ""}
      </div>

      <h3>Alerts in this case <span class="aside">· showing ${esc(v.members.length)} of ${esc(v.members_total)}</span></h3>
      <table class="mini"><thead><tr><th>Severity</th><th>Rule</th><th>Domain</th><th>Status</th><th>Verdict</th><th>ML score</th></tr></thead><tbody>
        ${v.members.map(m=>`<tr title="${esc(m.description)}"><td>${chipSev(m.severity)}</td><td>${esc(m.rule)}</td><td class="samples">${esc(m.domain)}</td>
          <td>${esc(m.status)}</td><td>${esc(m.verdict || "—")}</td><td class="num">${m.ml_combined_score != null ? esc(m.ml_combined_score.toFixed(3)) : "—"}</td></tr>`).join("")}
      </tbody></table>

      ${v.escalations.length ? `<h3>Escalations</h3>${v.escalations.map(e=>`<div class="nag"><b>${esc(SOC.fmtDate(e.ts))} by ${esc(e.actor)}</b>
        <div><b>Summary:</b> ${esc(e.summary)}</div><div><b>Hypothesis:</b> ${esc(e.hypothesis)}</div><div><b>Recommended:</b> ${esc(e.recommended_action)}</div></div>`).join("")}` : ""}
      <h3>History</h3>
      ${v.history.length ? v.history.map(h=>`<div class="hist">
        <span class="num">${esc(SOC.fmtDate(h.timestamp))}</span> · <b>${esc(h.action)}</b> by ${esc(h.actor)}${h.note ? " · " + esc(String(h.note).slice(0, 160)) : ""}</div>`).join("") : '<div class="nag">No case actions yet.</div>'}
      <div class="foot-note">${esc(v.guardrail_note)}</div>
        </div>
        <aside class="decision-rail" aria-label="Case decisions">
          <span class="lbl">Analyst decision</span>
          <div class="rail-owner">${c.owner ? `Owned by ${esc(c.owner)}` : "Unassigned"} · ${esc(c.status === "PendingApproval" ? "Pending approval" : c.status)}</div>
          <div class="rail-progress"><span class="lbl">Required checks</span>
            ${missing.length ? missing.map(item=>`<span>○ ${esc(item.label)}</span>`).join("") : '<span>✓ All required manual checks recorded</span>'}
          </div>
          <div class="rail-reco">${rec.act ? `Recommended: <b>${ACTS[rec.act]}</b>` : "No recommended action for this case right now."}</div>
          <div class="acts">
            ${btn("claim", "Claim", "Assign this case to yourself", "c")}
            ${btn("release", "Release", "Return this open case to the queue", "")}
            ${btn("close", "Close…", "Record a classification and reason", "x")}
            ${btn("escalate", "Escalate…", "Send evidence and next steps to Tier 2", "e")}
            ${c.incident_id ? `<button class="btn wide" disabled title="An incident is already linked to this case">Incident ${esc(c.incident_id)} declared</button>`
              : `<button class="btn wide" data-act="declare" title="Create a linked incident from this investigation" ${can("declare") ? "" : "disabled"}>Declare incident</button>`}
            ${v.members.some(m=>m.verdict) ? `<button class="btn wide" data-act="clearverdict" title="Withdraw the verdicts on the alerts shown below; they leave the training export">Clear verdicts</button>` : ""}
          </div>
          <a class="rail-jump" href="#case-checklist">Review required checks ↓</a>
          <p class="rail-help">Claim starts your investigation. Release returns unfinished work. Close with a reason, escalate to Tier 2, or declare an incident when the evidence meets incident criteria.</p>
        </aside>
      </div>`;
    tickSla();
  }

  $("case").addEventListener("click", async e=>{
    const a = e.target.closest("[data-act]");
    if (a && !a.disabled) return doAction(a.dataset.act);
    const g = e.target.closest("[data-goto]");
    if (g) return select(g.dataset.goto);
    const en = e.target.closest("[data-enrich],[data-enrich-ip]");
    if (en){
      const kind = en.dataset.enrich ? "domain" : "ip";
      const val = en.dataset.enrich || en.dataset.enrichIp;
      try {
        const r = await SOC.apiGET(`/api/enrich/${kind}/${encodeURIComponent(val)}`);
        const off = r.offline || {};
        const parts = kind === "domain"
          ? [off.internal ? "internal zone" : "public name", off.tranco ? `Tranco #${off.tranco.rank}` : (off.tranco_available ? "not in Tranco" : "Tranco not installed")]
          : [(off.flags || []).join(", ") || "public IP"];
        const on = r.online || {};
        parts.push(on.status === "ok" ? on.detail : `${on.provider}: ${on.status}`);
        $("enrich-out").textContent = "· " + parts.join(" · ");
      } catch(err){ $("enrich-out").textContent = "· lookup failed"; }
    }
  });
  $("case").addEventListener("change", async e=>{
    const cb = e.target.closest("[data-check]");
    if (!cb || !st.view) return;
    const key = st.view.case.key;
    try {
      await post(`/api/triage/case/${key}/checklist`, {item_id: cb.dataset.check, checked: cb.checked});
      if (key === st.selected) loadCase(key, true);
    } catch(err){ cb.checked = !cb.checked; fail(err); }
  });

  /* ── actions + dialogs ───────────────────── */
  for (const b of document.querySelectorAll("dialog [data-close]")){
    b.addEventListener("click", ()=>b.closest("dialog").close());
  }
  async function doAction(act){
    const v = st.view; if (!v) return;
    const key = v.case.key;
    if (act === "claim"){
      const takeover = v.case.owner && v.case.owner !== actor();
      if (takeover && !window.confirm(`${v.case.owner} owns this case. Take it over? They lose ownership and the takeover is recorded in the audit log.`)) return;
      try {
        await post(`/api/triage/case/${key}/claim`, v.case.owner && v.case.owner !== actor() ? {force: true} : {});
        toast("Claimed. Investigation started; review the evidence and checklist next.");
        refreshAll(); loadCase(key, true);
      } catch(e){ fail(e); }
    } else if (act === "reopen"){
      if (!window.confirm("Reopen this case? The alerts auto-triage closed go back to the queue and it will not close them again.")) return;
      try {
        await post(`/api/triage/case/${key}/reopen`, {});
        toast("Reopened. The case is back in the queue.");
        refreshAll(); loadCase(key, true);
      } catch(e){ fail(e); }
    } else if (act === "ackchange"){
      st.changed = null; renderCase(v); $("qwrap").focus();
    } else if (act === "declare"){
      $("d-title").value = `${v.case.label} on ${v.case.client}`;
      $("d-severity").value = v.case.priority;
      $("d-reason").value = ""; $("d-err").textContent = "";
      $("dlg-declare").showModal();
      $("d-reason").focus();
    } else if (act === "release"){
      $("r-next").value = v.case.next_step || "";
      $("dlg-release").showModal();
    } else if (act === "close"){
      // The classification is the training label for the next retraining, so the analyst must choose it;
      // a pre-selected default would leak the suggestion into the labels (audit 2026-11-26, T4).
      const hint = v.suggestion.action === "close" ? " (checks and ML suggest closing)" : "";
      $("c-class").innerHTML = `<option value="" disabled selected>Choose a classification…${esc(hint)}</option>` +
        v.close_classes.map(k=>`<option value="${esc(k)}">${esc(CLASS_LABELS[k] || k)}</option>`).join("");
      $("c-comment").value = ""; $("c-err").textContent = "";
      updateFpNote();
      prepareManualChecks("c-manual", v);
      $("dlg-close").showModal();
      $("c-class").focus();
    } else if (act === "escalate"){
      prepareManualChecks("e-manual", v);
      const ev = v.evidence;
      $("e-summary").value = `${v.case.label} on ${v.case.client}: ${v.case.members} alerts, priority ${v.case.priority}.`;
      $("e-evidence").value = [`${ev.total_queries} queries / ${ev.distinct_names} distinct names; busiest 5 min ${ev.max_5min_queries}`,
        `query types ${Object.entries(ev.query_types).map(([k,n])=>k+" "+n).join(", ")}`,
        `longest label ${ev.longest_label}; encodings ${Object.entries(ev.encodings).map(([k,n])=>k+" "+n).join(", ") || "none"}`,
        `ML fusion max ${v.ml.combined ? v.ml.combined.max : "n/a"}; techniques ${(ev.techniques||[]).join(", ") || "none"}`,
        `samples: ${ev.samples.slice(0,3).join(", ")}`].join("\n");
      $("e-checks").value = v.checklist.filter(i=>i.kind !== "manual" || i.checked).map(i=>{
        const r = i.kind === "manual" ? "done" : (i.auto.result === true ? "YES" : i.auto.result === false ? "no" : "n/a");
        return `${i.label}: ${r}${i.auto && i.auto.detail ? " (" + i.auto.detail + ")" : ""}`;
      }).join("\n");
      // auto-triage prepares a draft when it recommends escalation; the analyst edits and confirms it
      const draft = v.auto_triage && v.auto_triage.action === "route" && v.auto_triage.draft || {};
      $("e-hyp").value = draft.hypothesis || ""; $("e-rec").value = draft.recommended_action || "";
      $("e-err").textContent = "";
      $("dlg-esc").showModal();
      $("e-hyp").focus();
    } else if (act === "clearverdict"){
      const fps = v.members.filter(m=>m.verdict).map(m=>m.fp);
      if (!fps.length) return;
      if (!window.confirm(`Clear the verdict on ${fps.length} alert(s)? They will be removed from the training export.`)) return;
      try {
        const r = await post("/api/alerts/bulk", {fps, action: "clearverdict", payload: {}});
        toast(`Cleared ${r.succeeded} verdict(s)` + (r.failed ? `, ${r.failed} refused (see the alert for why)` : "") + ".", r.failed > 0);
        refreshAll(); loadCase(key, true);
      } catch(e){ fail(e); }
    } else if (act === "approve" || act === "reject"){
      const rid = v.close_request && v.close_request.id;
      if (!rid) return;
      try {
        await post(`/api/triage/requests/${rid}/${act}`, {});
        toast(act === "approve" ? "Approved: case closed." : "Rejected: the case stays open.");
        refreshAll(); loadCase(key, true);
      } catch(e){ fail(e); }
    }
  }
  function requiredManual(v){
    return v.checklist.filter(item=>item.kind === "manual" && item.required);
  }
  function prepareManualChecks(target, v){
    $(target).innerHTML = `<fieldset class="manual-confirm"><legend>Required verification</legend>
      <p>Confirm the checks you actually performed. Text in the decision form does not mark the case checklist.</p>
      ${requiredManual(v).map(item=>`<div class="manual-row">
        <label><input type="checkbox" data-manual="${esc(item.id)}" ${item.checked ? "checked" : ""}> ${esc(item.label)}</label>
        ${item.checked ? `<small>Recorded by ${esc(item.by || "an analyst")}</small>` : `<input type="text" data-manual-note="${esc(item.id)}" placeholder="Result or reference (optional)" maxlength="500">`}
      </div>`).join("")}</fieldset>`;
  }
  function unconfirmedManual(target){
    return [...$(target).querySelectorAll("[data-manual]")].filter(box=>!box.checked);
  }
  async function saveManualChecks(target, v){
    for (const item of requiredManual(v)){
      if (item.checked) continue;
      const note = $(target).querySelector(`[data-manual-note="${CSS.escape(item.id)}"]`);
      await post(`/api/triage/case/${v.case.key}/checklist`,
        {item_id: item.id, checked: true, note: note ? note.value.trim() : ""});
    }
  }
  function updateFpNote(){
    const v = st.view;
    $("c-fp-note").hidden = !(v && v.allowed_actions.includes("fp_needs_approval") && FP_CLASSES.includes($("c-class").value));
  }
  $("c-class").addEventListener("change", updateFpNote);
  $("c-submit").addEventListener("click", async ()=>{
    const v = st.view; if (!v) return;
    const comment = $("c-comment").value.trim();
    if (!$("c-class").value){ $("c-err").textContent = "Choose a classification."; $("c-class").focus(); return; }
    if (comment.length < 10){ $("c-err").textContent = "Write at least 10 characters explaining why."; return; }
    const unchecked = unconfirmedManual("c-manual");
    if (unchecked.length){ $("c-err").textContent = "Confirm both required checks before closing."; unchecked[0].focus(); return; }
    try {
      await saveManualChecks("c-manual", v);
      const r = await post(`/api/triage/case/${v.case.key}/close`, {classification: $("c-class").value, comment});
      $("dlg-close").close();
      toast(r.pending_approval ? "Close request sent to Tier 2 for approval." : `Closed ${r.members.ok} alerts.`);
      refreshAll(); loadCase(v.case.key, true);
    } catch(e){ $("c-err").textContent = e.message + (e.data && e.data.missing ? ": " + e.data.missing.map(m=>m.label).join("; ") : ""); }
  });
  $("e-submit").addEventListener("click", async ()=>{
    const v = st.view; if (!v) return;
    const body = {summary: $("e-summary").value, evidence: $("e-evidence").value, checks_done: $("e-checks").value,
                  hypothesis: $("e-hyp").value, recommended_action: $("e-rec").value};
    const empty = Object.entries(body).filter(([,x])=>x.trim().length < 3).map(([k])=>k);
    if (empty.length){ $("e-err").textContent = "Fill in: " + empty.join(", "); return; }
    const unchecked = unconfirmedManual("e-manual");
    if (unchecked.length){ $("e-err").textContent = "Confirm both required checks before escalating."; unchecked[0].focus(); return; }
    try {
      await saveManualChecks("e-manual", v);
      await post(`/api/triage/case/${v.case.key}/escalate`, body);
      $("dlg-esc").close();
      toast("Escalated to Tier 2. The case is back in the queue for Tier 2.");
      refreshAll(); loadCase(v.case.key, true);
    } catch(e){ $("e-err").textContent = e.message + (e.data && e.data.missing ? ": " + e.data.missing.map(m=>m.label).join("; ") : ""); }
  });
  $("d-submit").addEventListener("click", async ()=>{
    const v = st.view; if (!v) return;
    const title = $("d-title").value.trim(), reason = $("d-reason").value.trim();
    if (title.length < 3){ $("d-err").textContent = "Give the incident a specific title."; $("d-title").focus(); return; }
    if (reason.length < 10){ $("d-err").textContent = "Explain why this activity meets incident criteria (at least 10 characters)."; $("d-reason").focus(); return; }
    try {
      const r = await post(`/api/triage/case/${v.case.key}/declare`, {title, severity: $("d-severity").value, reason});
      $("dlg-declare").close();
      toast(`Incident ${r.record.id} declared and linked to this case.`);
      refreshAll(); loadCase(v.case.key, true);
    } catch(e){ $("d-err").textContent = e.message; }
  });
  $("r-submit").addEventListener("click", async ()=>{
    const v = st.view; if (!v) return;
    try {
      await post(`/api/triage/case/${v.case.key}/release`, {next_step: $("r-next").value});
      $("dlg-release").close(); toast("Released."); refreshAll(); loadCase(v.case.key, true);
    } catch(e){ fail(e); }
  });

  /* approvals */
  $("btn-approvals").addEventListener("click", async ()=>{
    $("a-body").textContent = "Loading…";
    $("dlg-approvals").showModal();
    try {
      const r = await SOC.apiGET("/api/triage/requests?status=pending");
      $("a-body").innerHTML = r.records.length ? r.records.map(x=>`<div class="nag">
          <b>${esc(x.label)}</b> (${esc(x.client)}, ${esc(x.priority)}, ${esc(x.member_fps.length)} alerts)<br>
          ${esc(CLASS_LABELS[x.classification] || x.classification)} · requested by ${esc(x.requested_by)} ${esc(SOC.fmtDate(x.requested_at))}<br>“${esc(x.comment)}”
          <div class="nag-acts">
            <button class="btn" data-open="${esc(x.case_key)}">Open case</button>
            ${x.requested_by === actor() ? '<span>Your own request: another Tier 2 analyst must decide.</span>'
              : `<button class="btn primary" data-dec="approve" data-rid="${esc(x.id)}">Approve</button><button class="btn" data-dec="reject" data-rid="${esc(x.id)}">Reject</button>`}
          </div></div>`).join("") : "<div>No pending requests.</div>";
    } catch(e){ $("a-body").innerHTML = `<div class="nag bad">${esc(e.message)}</div>`; }
  });
  $("a-body").addEventListener("click", async e=>{
    const o = e.target.closest("[data-open]");
    if (o){ $("dlg-approvals").close(); return select(o.dataset.open); }
    const d = e.target.closest("[data-dec]");
    if (!d) return;
    try {
      await post(`/api/triage/requests/${d.dataset.rid}/${d.dataset.dec}`, {});
      toast(d.dataset.dec === "approve" ? "Approved." : "Rejected.");
      $("btn-approvals").click(); refreshAll();
    } catch(err){ fail(err); }
  });

  /* ── keyboard ────────────────────────────── */
  document.addEventListener("keydown", e=>{
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const t = e.target;
    if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
    if (document.querySelector("dialog[open]")) return;
    const k = e.key;
    if (k === "j" || k === "ArrowDown"){ e.preventDefault(); move(1); }
    else if (k === "k" || k === "ArrowUp"){ e.preventDefault(); move(-1); }
    else if (k === "c" && can("claim")) doAction("claim");
    else if (k === "x" && can("close")) doAction("close");
    else if (k === "e" && can("escalate")) doAction("escalate");
    else if (k === "r") refreshAll();
    else if (k === "/"){ e.preventDefault(); $("f-q").focus(); }
    else if (k === "?") $("dlg-help").showModal();
    else if (k === "Escape" && st.selected) closeCase();
  });

  // keep the top-bar pipeline pill live (cheap: /api/state answers 304 when nothing changed)
  SOC.pollState(()=>{}, 10000);
})();

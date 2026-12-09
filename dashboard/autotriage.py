"""Rule-based auto-triage: decide what to do with one triage case, and record how the decision was reached.

Pure logic, stdlib only, no I/O. dashboard/server.py gathers the inputs (the automatic checklist, the ML
panel and the suggestion from dashboard/evidence.py) and applies the result.

Three outcomes:
  auto_close  clear noise: closed without an analyst, reversible, never becomes a training label
  route       several tunnel indicators agree: escalation is recommended and a draft is prepared;
              an analyst still presses the button
  review      everything else: left in the queue untouched

Auto-close is conservative on purpose. Every condition below must hold; one failing condition means review.
"""

AUTO_ACTOR = "auto-triage"           # never a row in analysts.json, so a client cannot act as it
DEFAULT_POLICY = {
    "enabled": True,
    "max_ml": 0.5,                   # combined ML score must stay below this for an auto-close
    "minutes_saved_per_case": 10,    # estimate used for the "analyst hours saved" tile
    "max_cases_per_pass": 500,       # evidence is built for at most this many new cases per pipeline run
}
RULE_CLOSE = "AT-CLOSE-1: benign indicators only, trusted domain, low ML score"
RULE_ROUTE = "AT-ROUTE-1: tunnel indicators agree"
RULE_REVIEW = "AT-REVIEW: needs an analyst"
NO_AUTO_CLOSE_SEVERITIES = ("High", "Critical")   # these already need two-person approval to close as FP


def _yn(result):
    return "YES" if result is True else "no" if result is False else "n/a"


def decide(facts, checklist_auto, ml, suggestion, policy=None, checklist_labels=None):
    """Return {"action", "rule", "reason", "steps", "blockers", "draft"}.

    facts: {"client", "label", "members", "priority", "evidence_source", "total_queries",
            "untouched": bool, "touch_detail": str, "trusted": bool, "trust_detail": str}
    checklist_auto / ml / suggestion: as returned by evidence.auto_checklist / ml_panel / suggestion.
    checklist_labels: {item_id: label} for readable steps (evidence.CHECKLIST)."""
    policy = {**DEFAULT_POLICY, **(policy or {})}
    labels = checklist_labels or {}
    steps = []

    def step(name, query, result):
        steps.append({"n": len(steps) + 1, "step": name, "query": query, "result": str(result)})

    step("Correlate alerts", "group alerts by client and domain",
         f"{facts.get('members', 0)} alert(s) for {facts.get('client')} / {facts.get('label')}")
    step("Pull DNS evidence", "per-query feature rows for this client and domain",
         f"{facts.get('evidence_source') or 'no evidence source'}; {facts.get('total_queries') or 0} queries")
    for item_id, res in (checklist_auto or {}).items():
        res = res or {}
        detail = res.get("detail")
        step("Check: " + labels.get(item_id, item_id), "automatic checklist item " + item_id,
             _yn(res.get("result")) + (f" ({detail})" if detail else ""))

    combined = (ml or {}).get("combined") or None
    ml_max = combined.get("max") if combined else None
    cap = float(policy["max_ml"])
    step("Read ML scores", "combined score of the alerts in this case",
         f"max {ml_max} (auto-close cap {cap})" if ml_max is not None else "no ML scores")
    step("Check domain trust", "Tranco top list and internal zones", facts.get("trust_detail") or "unknown")
    step("Check analyst activity", "claims, notes, verdicts, checklist ticks, close requests",
         facts.get("touch_detail") or ("none" if facts.get("untouched") else "touched"))

    sug = (suggestion or {}).get("action")
    tunnel = list((suggestion or {}).get("tunnel_indicators") or [])
    benign = list((suggestion or {}).get("benign_indicators") or [])
    shared = ((checklist_auto or {}).get("src_shared") or {}).get("result") is True
    priority = facts.get("priority")

    if sug == "escalate":
        hits = [labels.get(k, k) for k in tunnel]
        reason = f"{len(tunnel)} tunnel indicator(s) agree: " + "; ".join(hits) + ". Escalation recommended."
        step("Decide", RULE_ROUTE, "escalation recommended; waiting for an analyst to confirm")
        details = [f"{labels.get(k, k)}: {((checklist_auto or {}).get(k) or {}).get('detail') or 'yes'}" for k in tunnel]
        draft = {
            "summary": f"{facts.get('members', 0)} alert(s) from {facts.get('client')} for {facts.get('label')}: "
                       f"{len(tunnel)} tunnel indicator(s) agree.",
            "evidence": "\n".join("- " + d for d in details)
                        + (f"\n- ML combined score max {ml_max}" if ml_max is not None else ""),
            "checks_done": "\n".join(f"- {s['step'][7:]}: {s['result']}" for s in steps if s["step"].startswith("Check: ")),
            "hypothesis": "Possible DNS tunnelling or command-and-control over DNS from this host.",
            "recommended_action": "Tier 2: confirm the process on the host that makes these queries, "
                                  "then decide on blocking the domain.",
        }
        return {"action": "route", "rule": RULE_ROUTE, "reason": reason, "steps": steps, "blockers": [],
                "draft": draft}

    blockers = []
    if sug != "close":
        blockers.append("checks do not point to benign traffic only" if not tunnel
                        else f"{len(tunnel)} tunnel indicator(s) present")
    if not benign:
        blockers.append("no benign indicator")
    if tunnel and sug == "close":
        blockers.append("tunnel indicator present")
    if priority in NO_AUTO_CLOSE_SEVERITIES:
        blockers.append(f"priority is {priority}")
    if ml_max is None:
        blockers.append("no ML score")
    elif ml_max >= cap:
        blockers.append(f"ML score {ml_max} is not below {cap}")
    if not facts.get("trusted"):
        blockers.append("domain is neither in the Tranco list nor an internal zone")
    if shared:
        blockers.append("source is a shared IP")
    if not facts.get("untouched"):
        blockers.append("an analyst already worked on this case")

    if not blockers:
        hits = [labels.get(k, k) for k in benign]
        reason = ("Closed automatically as low-risk noise: only benign indicators (" + "; ".join(hits) + "), "
                  f"{facts.get('trust_detail')}, ML score max {ml_max} below {cap}, priority {priority}. "
                  "No analyst verdict was recorded; reopen the case if this is wrong.")
        step("Decide", RULE_CLOSE, "closed automatically (reversible)")
        return {"action": "auto_close", "rule": RULE_CLOSE, "reason": reason, "steps": steps, "blockers": [],
                "draft": None}

    step("Decide", RULE_REVIEW, "left for an analyst: " + "; ".join(blockers))
    return {"action": "review", "rule": RULE_REVIEW, "reason": "Left for an analyst: " + "; ".join(blockers) + ".",
            "steps": steps, "blockers": blockers, "draft": None}

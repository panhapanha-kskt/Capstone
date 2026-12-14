"""Operational priority for DNS alerts, separate from model confidence.

The thresholds here are local policy boundaries documented in
docs/SEVERITY_POLICY.md. They are not calibrated probabilities.
"""

import json
from collections import Counter
from pathlib import Path


LEVELS = ("Low", "Medium", "High", "Critical")
# Analyst/IR impact confirmations (managed by scripts/confirm_impact.py).
CONFIRMED_IMPACTS = Path(__file__).resolve().parents[3] / "data" / "confirmed_impacts.json"
RANK = {level: index for index, level in enumerate(LEVELS)}
TUNNEL_CAMPAIGN_MIN_NAMES = 20


def verified_impact(evidence):
    """Require an explicit trusted confirmation and material impact evidence."""
    record = evidence.get("verified_impact")
    return (isinstance(record, dict)
            and record.get("source") in {"analyst", "incident_response"}
            and record.get("status") == "confirmed"
            and record.get("kind") in {"exfiltration", "service_impairment", "integrity_loss"}
            and bool(str(record.get("evidence", "")).strip()))


def confirmed_domains(path=CONFIRMED_IMPACTS):
    """Domains covered by a valid impact confirmation (empty when none or unreadable)."""
    try:
        records = json.loads(Path(path).read_text(encoding="utf-8")).get("records") or []
    except (OSError, ValueError, AttributeError):
        return ()
    return tuple(str(r["domain"]).lower().rstrip(".") for r in records
                 if isinstance(r, dict) and r.get("domain")
                 and verified_impact({"verified_impact": r}))


def under_confirmed(domain, domains):
    """True when `domain` is a confirmed domain or one of its subdomains."""
    d = str(domain or "").lower().rstrip(".")
    return bool(d) and any(d == c or d.endswith("." + c) for c in domains)


def classify_alert(kind, evidence=None):
    """Classify an alert from behavioral evidence; never use ML tier as impact."""
    e = evidence if evidence is not None else {}
    if verified_impact(e):
        return "Critical"
    if kind == "nxdomain":
        count = int(e.get("nxdomain_count") or 0)
        distinct = int(e.get("unique_domains") or 0)
        threshold = int(e.get("threshold") or 200)
        if count > 2 * threshold and distinct >= threshold:
            return "High"
        return "Medium"
    if kind == "multi_client":
        count = int(e.get("unique_clients") or 0)
        return "High" if count >= 10 else "Medium" if count >= 5 else "Low"
    if kind == "tunneling":
        return "High" if int(e.get("campaign_unique_names") or 0) >= TUNNEL_CAMPAIGN_MIN_NAMES else "Medium"
    if kind == "zscore":
        return "Medium" if abs(float(e.get("zscore") or 0)) > 3 else "Low"
    if kind == "deep_subdomain":
        return "Low"
    if kind in {"ml_label", "ml_score"}:
        return "Medium"
    raise ValueError(f"Unknown severity rule: {kind}")


def with_reputation(severity, reputation):
    """A confirmed malicious reputation corroborates an existing detection."""
    if "malicious" in str(reputation).lower() and RANK.get(severity, 0) < RANK["High"]:
        return "High"
    return severity


def overflow_severity(levels):
    """Summaries represent the strongest omitted member, not the count."""
    return max(levels, key=lambda level: RANK.get(level, -1), default="Low")


def final_counts(alerts):
    """Compute all published counts after enrichment and external changes."""
    return {
        "by_severity": dict(Counter(a.get("severity") for a in alerts)),
        "by_rule": dict(Counter(a.get("rule_name") for a in alerts)),
    }

# Week 9: DNS alert severity review and fix

**Date:** 2026-12-09  
**Status:** Severity policy implemented; focused tests and a representative detector replay passed.

## Question and outcome

The Capstone dashboard appeared to show only High severity when traffic came
from `attacks/attack.c`. The investigation found a counting defect, a bounded
dashboard feed, and an incorrect mapping from ML confidence to alert severity.
The [current alert output](../../data/processed/week4_unified_alerts.json)
contains 504 alert records: **301 Low, 201 Medium, 2 High, and 0 Critical**.
Its `alerts_by_severity` values now equal the counts of its records.

The absence of Critical is deliberate: the captured DNS data does not prove
material exfiltration, service impairment, or integrity loss. The policy
classifier supports Critical when a trusted analyst or incident-response
record confirms one of those impacts with evidence. The current live
extraction path has no trusted impact feed, so it does not emit Critical
automatically. It does not create a Critical alert simply to populate a
dashboard category.

## Trace and root causes

| Stage | Finding | Effect |
| --- | --- | --- |
| [Traffic generator](../../attacks/attack.c) | `--all-attacks` sets all flags, but the domain-selection `if / else if` chain tests NXDOMAIN first. | That run follows the NXDOMAIN branch; it does not interleave all traffic modes. Traffic generation was not changed in this fix. |
| [Feature extraction](../../src/dns_detect/features/extractor.py) | Attack signatures are heuristics derived from DNS log fields. For example, every `ANY` query can be flagged as amplification; the cache-poisoning flag uses burst timing and transaction IDs, not proof of a forged answer. | A signature supplies a lead, not confirmed operational impact. |
| [ML fusion](../../src/dns_detect/fusion/bridge.py) | `assign_tiers` sets `ml_confidence=HIGH` for every fused alarm. | ML confidence cannot be used directly as High alert severity. |
| [Detection engine](../../src/dns_detect/detection/engine.py) | The ML rule previously mapped `HIGH` confidence to High severity. Z-score alerts bypassed the `create_alert` counters. Overflow summaries were unconditionally High. | Alert labels and the exported severity summary were misleading. |
| [Dashboard](../../dashboard/server.py) | `/api/state` presents at most 150 recent alerts. In the original snapshot, its newest 150 were all High ML alerts. | The visible feed concealed the Medium records in the full output. |

The original 2026-12-09 snapshot had **3,415 records: 203 High and 3,212
Medium**, while `alerts_by_severity` listed only `High: 203`. A separate,
concurrent Z-score cap change reduced the later record count to 300 statistical
alerts plus one overflow summary. For that reason, the before and after record
totals are **not** a controlled comparison of the severity policy alone.

## Research findings

### AI/ML research agent

The deployed [V1 fusion artifact](../../models/fusion_lr.json) uses a logistic
fusion threshold near 0.50446. The
[tier artifact](../../models/fusion_lr_tiers.json) records benign quantiles
fitted on the same validation rows. The
[evaluation artifact](../../models/evaluation_metrics.json) reports 9 false
alarms among 1,168 benign test rows (0.77%) against a 0.1% target, and its
positive test rows cover the `dnsexfiltrator` family. These results do not
establish a calibrated live probability or performance for every DNS family.
The agent recommended keeping raw model scores and confidence as diagnostic
evidence and assigning severity through a separate, explainable policy.
[Scikit-learn's calibration guidance](https://scikit-learn.org/stable/modules/calibration.html)
supports evaluating probability calibration on held-out data.

### Detection-rule research agent

Existing rules use >200 NXDOMAIN responses per 15 minutes, errors for one
domain from at least two clients, query length >100 with entropy >4 for
tunneling, subdomain depth >5, and Z-score >2. The agent found that volume,
lexical anomalies, and heuristic signatures alone do not prove impact. It
recommended higher severity when distinct behavioral evidence supports a
finding, and Critical only for verified material impact. This follows
[NIST incident prioritization guidance](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf),
which considers scope, likely impact, and urgency; the
[Microsoft Sentinel alert schema](https://learn.microsoft.com/en-us/azure/sentinel/security-alert-schema)
also distinguishes severity from confidence. The
[MITRE DNS technique](https://attack.mitre.org/techniques/T1071/004/)
describes DNS communication patterns relevant to investigation.

## Implemented severity policy

The canonical policy is in [severity.py](../../src/dns_detect/detection/severity.py)
and explained in the [policy document](../SEVERITY_POLICY.md). Its current
rule mapping is:

| Alert source | Low | Medium | High |
| --- | --- | --- | --- |
| NXDOMAIN burst | — | More than 200 responses in 15 minutes | More than 400 responses and at least 200 distinct domains |
| Same-domain errors across clients | 2–4 clients | 5–9 clients | At least 10 clients |
| Long, high-entropy DNS names | — | Individual qualifying query | At least 20 distinct qualifying names from one client to one parent in 15 minutes |
| Deep subdomain | Qualifying structural lead | — | — |
| Z-score anomaly | Greater than 2 through 3 | Greater than 3 | — |
| Fused ML alarm or high-score rule | — | Alarm without independent corroboration | Confirmed malicious reputation paired with a detection |
| Overflow summary | Strongest severity among omitted members | Strongest severity among omitted members | Strongest severity among omitted members |

**Critical:** The classifier requires a `verified_impact` record with a
trusted source, confirmed status, material impact kind, and written evidence.
The current DNS-only pipeline has no source for that record. Analysts can
declare a Critical incident in the dashboard when they verify impact; that
incident severity is distinct from the detector's alert severity.

The boundaries are local policy choices that need further validation against
benign lab traffic and analyst verdicts. ML confidence remains in alert
details; a high score by itself does not increase alert severity. The
detector now computes summary counts from the final alerts after enrichment
and again at export, so the published totals match the exported list.

## Dashboard changes

The overview endpoint remains a recent 150-alert feed. The
[paged alert endpoint](../../dashboard/server.py) now filters and pages the
complete alert list, and the [alert page](../../dashboard/alerts.html) offers
**Load all alerts**. Dashboard totals are calculated from all alert records,
including Critical. The Event Explorer remains available for paged evidence
inspection.

## Verification

- Focused severity, pagination, and alert-cap tests: **13 passed, 3 skipped**.
- Focused dashboard HTTP tests covering state, time range, related alerts,
  and the new severity/paging checks: **10 passed** when local test-server
  binding was permitted.
- JavaScript syntax check for the alert page: passed.
- Representative detector replay of the 16,088-row
  `week3_features_with_ml.json` snapshot: 504 alerts, with exported counts
  matching the alert records. No DNS traffic was sent for this replay.
- Latest checked generated output (2026-12-09 14:11:49 local project time):
  Low 301, Medium 201, High 2, Critical 0.

The full dashboard test module was not a clean run in the restricted sandbox:
local socket creation was blocked, and one unrelated training-page assertion
also failed. The focused socket tests passed when run with the required local
test-server permission. This report does not claim a passing full suite or a
live browser walkthrough.

## Remaining limits

1. The deployed V1 fusion score and confidence tiers need held-out calibration
   and evaluation across more attack families before they can support stronger
   model-performance claims.
2. The severity thresholds are provisional lab policy. Review false positives
   and analyst verdicts before using them in production response decisions.
3. The alert page loads the complete set into the browser on request. Very
   large future captures may need server-side table paging and filtering.
4. `attack.c --all-attacks` still takes the NXDOMAIN branch first. Changing
   traffic generation was outside this severity fix.

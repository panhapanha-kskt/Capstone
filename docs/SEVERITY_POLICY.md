# Alert severity policy and root cause review

## Root causes verified before implementation

The traffic generator chooses one domain mode through an `if / else if` chain.
`--all-attacks` sets every flag, but NXDOMAIN mode wins the first branch. This
change does not alter traffic generation.

The feature extractor produces heuristic signatures from DNS log fields. For
example, any `ANY` query is marked as amplification, and its cache-poisoning
flag comes from query timing and transaction IDs rather than a forged answer.
These signatures are useful leads, not confirmed impact. The fusion bridge
assigns `ml_confidence=HIGH` to every fused alarm. The deployed V1 logistic
fusion uses a threshold near 0.50446; its tier artifact says the benign
quantiles were fitted in-sample. The model test artifact reports 9 false
alarms among 1,168 benign rows (0.77%, above its 0.1% target) and tests only
the dnsexfiltrator attack family. Its score is not an operational severity or
a validated live probability.

The detection engine mapped `ml_confidence=HIGH` directly to `High` alert
severity. Z-score alerts bypassed the `create_alert` counters, so the
2026-12-09 output had 3,212 Medium alerts but `alerts_by_severity` only listed
203 High alerts. The dashboard showed at most 150 recent alerts, which in that
snapshot were all High ML alerts. The live engine had no Critical decision.

## Policy

Severity describes investigation urgency and potential impact. Model
confidence stays in `details.ml_confidence` as diagnostic evidence. Score
thresholds select candidate alerts; score alone never raises severity.

| Level | Evidence required | Existing rules |
| --- | --- | --- |
| Low | One weak structural or statistical lead, or errors for the same name from 2–4 clients. | Deep subdomain; Z-score just above threshold; multi-client 2–4. |
| Medium | A fused ML alarm without independent corroboration, a sustained NXDOMAIN threshold breach, a long and high-entropy query, a stronger Z-score, or 5–9 clients with the same error. | ML label/score; NXDOMAIN >200 per 15 minutes; tunneling candidate; Z-score >3; multi-client 5–9. |
| High | Strong behavioral corroboration, such as >400 NXDOMAIN responses with at least 200 distinct names, at least 20 distinct long/high-entropy DNS names from one client to one parent in 15 minutes, >=10 distinct clients with the same error, or a confirmed malicious reputation paired with a detection signal. | Escalated NXDOMAIN/tunneling/multi-client; corroborated enrichment. |
| Critical | A trusted analyst or incident-response confirmation of material exfiltration, service impairment, or integrity loss, with evidence recorded. | No automatic Critical in the current unverified DNS data; incident declaration or trusted impact evidence can set it. |

The existing 200-response NXDOMAIN threshold, 2x escalation, 10-client
threshold, 100-character and 4-bit tunneling thresholds, and 20-name campaign
boundary are starting policy boundaries, not universal
standards. Review them against benign lab traffic and analyst verdicts before
production use. A model alarm and an `attack_signature` computed from the
same DNS fields do not count as independent corroboration. Overflow summaries
inherit the strongest severity among omitted member alerts; their volume
alone does not make them High.

## Evidence and limitations

The project code and artifacts are the primary evidence: `attacks/attack.c`,
`src/dns_detect/features/extractor.py`, `src/dns_detect/fusion/bridge.py`,
`models/fusion_lr.json`, `models/fusion_lr_tiers.json`,
`models/evaluation_metrics.json`, and `src/dns_detect/detection/engine.py`.
External guidance supports separating confidence from impact and basing
priority on scope and consequence:

- [NIST SP 800-61r3, incident response](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf)
- [Microsoft Sentinel alert schema](https://learn.microsoft.com/en-us/azure/sentinel/security-alert-schema)
- [MITRE ATT&CK DNS technique](https://attack.mitre.org/techniques/T1071/004/)
- [Scikit-learn probability calibration](https://scikit-learn.org/stable/modules/calibration.html)

The current capture cannot establish actual exfiltration or service impact.
The policy therefore does not manufacture Critical alerts to populate a chart.

## Representative replay

The 16,088-row `week3_features_with_ml.json` snapshot was scored with the
staged detector without sending DNS traffic. It produced 504 alert records:
301 Low (300 capped Z-score leads and their overflow summary), 201 Medium
(200 fused ML alerts and their overflow summary), and 2 High NXDOMAIN bursts.
There was no verified impact, so there was no Critical alert. These counts
sum to the exported alert count. The previous 3,415-record output had 203
High and 3,212 Medium records but its summary only counted the 203 High ones.

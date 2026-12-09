# Event Explorer N/A columns: audit and fix

**Date:** 2026-12-09
**Scope:** Why the Event explorer (`/events`) showed **N/A** for Query Type,
Anomaly and ML Combined, what was changed, and what still needs work.

---

## 1. Symptom

In the Event explorer, almost every row showed `N/A` in three columns:
**Query Type**, **Anomaly** and **ML Combined**. The event detail drawer showed
`Pipeline details (verbatim): {}`.

## 2. Verdict

**The attack did not cause this, and capture works.** It was a data-format bug
in the detection engine.

The feature file `data/processed/week3_features_with_ml.json` had:

- `query_type` on all 16,088 rows (A, TXT, MX, ANY, CNAME, AAAA, …), parsed
  from the Technitium log `QTYPE:` field;
- `ml_combined_score` on all 16,088 rows.

The values existed. They were lost when alerts were built.

## 3. Root cause

The dashboard reads these three columns from the alert's `details` object
(`dashboard/server.py`, `_list_events`):

| Column | Field read |
|---|---|
| Query Type | `details.query_type` |
| Anomaly | `details.zscore` |
| ML Combined | `details.ml_combined_score` |

The Z-score rule in `src/dns_detect/detection/engine.py`
(`ZScoreDetector.get_anomaly_alerts`) built a flat alert dict:

- `zscore` was stored at the **top level**, not in `details`, so the
  dashboard never found it;
- `query_type` and the ML scores were **never copied** into the alert;
- `details` was **missing**, which is why the drawer showed `{}`.

The ML rules (5 and 6) stored ML scores in `details` but also never
included `query_type`.

**Impact:** in the 2026-12-09 output, 3,212 of 3,415 alerts (94%) were
Z-score alerts with empty `details`.

## 4. Fixes applied

### 4.1 Alert format (`src/dns_detect/detection/engine.py`)

- New helper `_num(v)` returns a finite float, or `None` for NaN, missing or
  invalid values, so the UI shows N/A instead of a misleading `0`.
- New helper `_row_context(row)` returns the per-query context every
  per-query alert now carries: `query_type`, `ml_score_A`, `ml_score_B`,
  `ml_combined_score`, `ml_threat_score`, `ml_confidence`.
- Z-score alerts now have a full `details` object: the row context plus
  `row_id`, `query_time`, `feature`, `value`, `zscore`, `threshold`,
  `baseline_mean`, `baseline_std`, `reasons`. The old top-level keys stay for
  backward compatibility.
- Rules 3 (tunneling), 5 (ML label) and 6 (ML threat score) now include the
  row context in `details`.
- Aggregate rules (NXDOMAIN, multi-client, deep subdomain) summarise many
  queries, so they correctly have no single query type. N/A is expected there.

### 4.2 Fallback for older alerts (`dashboard/server.py`)

`_list_events` now copies `zscore`, `query_type`, `feature`, `value`,
`baseline_mean`, `baseline_std` and `query_time` from the top level into
`details` when `details` lacks them. Older alert files then show the Anomaly
column without a pipeline rerun. Query Type and ML Combined can only appear
after a rerun, because older alerts never stored them.

### 4.3 Z-score alert volume cap

The Z-score rule had no cap, while the ML rules were capped at 200. One
attack burst produced thousands of Z-score alerts that buried the ML
detections.

- `ALERT_CAPS['zscore'] = 300`.
- `_cap_zscore()` keeps the 300 strongest alerts (largest |z| first, newest
  first on ties). The rest go into **one overflow summary alert**
  (`details.overflow = true`, `suppressed`, `top_domains`, `top_clients`,
  `first_time`, `last_time`). This is the same mechanism the other rules
  already used.
- The overflow alert's severity follows `docs/SEVERITY_POLICY.md`: it takes
  the strongest severity among the alerts it summarises.

### 4.4 MITRE mapping

Z-score alerts were tagged **T1046 (Network Service Discovery)**, which is
port/service scanning and does not match this signal. They now use a shared
`ZSCORE_RULE` definition:

- Tactics: `CommandAndControl`, `Exfiltration`
- Techniques: **T1071.004** (Application Layer Protocol: DNS), **T1568**
  (Dynamic Resolution)

The demo-mode rule table in `dashboard/server.py` was updated to match.

### 4.5 Regression test

`tests/test_engine_alert_schema.py` fails if the alert format breaks again:

- Z-score alerts carry `query_type`, `zscore`, `ml_combined_score`,
  `reasons`, `query_time` and the new MITRE tags in `details`;
- ML alerts carry `query_type`;
- the Z-score cap keeps N alerts plus exactly one overflow summary;
- missing or NaN values become `None`, not `0`.

## 5. Verification

| Check | Result |
|---|---|
| Engine replay on the real feature file (scratch output) | Every Z-score alert had query type, Z-score and ML score |
| Live pipeline run, 2026-12-09 13:58 | 504 alerts (down from 3,415), see table below |
| Full test suite | 655 passed, 2 failed (see note) |

Live alerts file after the fix:

| Rule | Alerts | query_type | zscore | ml_combined_score |
|---|---|---|---|---|
| Z-score Statistical Detection | 301 | 300 | 300 | 300 |
| ML Model Attack Detection | 201 | 200 | n/a | 200 |
| Excessive NXDOMAIN | 2 | aggregate | aggregate | aggregate |

The one missing value in each per-query rule is its overflow summary alert,
which covers many queries.

**Note on the 2 test failures:** neither touches the changed code.

- `test_sidebar_links_to_model_training_and_the_page_mounts_the_shell`
  checks the Model training page HTML, which this work did not change.
- `test_time_range_filters_events_and_alert_feed` fails on the alert count
  after time filtering. The `server.py` change only fills fields on records
  after filtering and counting, so it cannot change a count.

## 6. Open issues (not fixed)

### 6.1 All traffic appears to come from one IP

16,084 of 16,088 queries show client `172.18.0.1`, the Docker bridge
gateway. `infra/technitium-elk/docker-compose.yml` publishes Technitium on
`5353:53`, and Docker's address translation hides the real client IP.

Consequences:

- the Z-score baseline is built **per client IP**, so the attack traffic
  becomes part of its own "normal" baseline;
- attacker and victim cannot be told apart in triage.

Options, depending on where `attacks/attack.c` runs:

- **Attacker in a container:** attach it to the same Docker network as
  `technitium-dns` and query the container IP directly.
- **Attacker on another machine:** disable Docker's userland proxy
  (`"userland-proxy": false` in `/etc/docker/daemon.json`) so the source IP
  is kept, or use a macvlan network.
- **Technitium on the host network** (`network_mode: host`) also works, but
  it moves the DNS port from 5353 to 53, so lab scripts would need updating.

### 6.2 The model misses slow attacks

255 tunnel-style queries were missed by the ML fusion (model A = 0,
combined score ≈ 0.001). They all came from the slower 07:00 attack run on
2026-12-06, which mixed record types (MX, ANY, DNAME, AAAA, TXT, …). The
3,836 queries that were caught came from the faster 08:00 run.

Model A depends on 5-minute rate features (`uniq_subdomains_5m`,
`qpm_client_5m`, `info_chars_per_min`, …), so slow traffic scores near zero.

- **Do not** add a model-B-only rule. Model B scores ≥ 0.5 on about 99.7% of
  all rows, so it would be noise.
- **Recommended:** label the 07:00 capture as attack and retrain through
  the learner (`scripts/lab_capture.sh` capture trigger). Also consider
  adding per-name features that don't depend on rate, so single slow queries
  still score.

### 6.3 Dashboard restart

The live services (`scripts/soc_supervisor.py detector`, `dashboard/server.py`
on :9002, the Go gateway on :9000) run as **root**. Engine changes take effect
on the next pipeline run, because the server starts the engine as a fresh
process each time. **`server.py` changes (section 4.2 and the demo MITRE
table) need a restart:**

```bash
sudo bash scripts/soc.sh restart detector
```

## 7. Files changed

| File | Change |
|---|---|
| `src/dns_detect/detection/engine.py` | `_num`, `_row_context`, Z-score `details`, rule 3/5/6 context, `ZSCORE_RULE`, `ALERT_CAPS['zscore']`, `_cap_zscore` |
| `dashboard/server.py` | `_list_events` top-level fallback; demo Z-score MITRE tags |
| `tests/test_engine_alert_schema.py` | New regression tests |

Related: `docs/SEVERITY_POLICY.md` (severity levels for Z-score and overflow
alerts, built on the cap above).

---
name: dns-alert-playbooks
description: Load when writing, updating or reviewing the Tier 1 SOC triage playbooks for DNS alerts in this project (dashboard/static/playbooks/dns_playbooks.json) or the Playbook tab in dashboard/alerts.html that renders them. Covers the playbook JSON schema, how the UI picks a playbook for an alert, and the sourced triage methodology for DNS tunneling / exfiltration (ML Detection), NXDOMAIN floods and DGA, entropy / Z-score statistical anomalies (including the overflow roll-up alert), and the generic DNS fallback.
---

# DNS Alert Playbooks (Tier 1)

## Purpose and scope

The dashboard's only user is a **Tier 1 SOC analyst**. Playbooks tell that analyst how to
triage, enrich, record a verdict, and close or escalate a DNS alert.

- Guidance only. Nothing in a playbook runs automatically.
- Tier 1 **never** blocks domains, isolates hosts, or changes firewall/DNS/allowlist config.
  Those are written as "escalate to Tier 2 / IR with this evidence and request X".
- Verdicts are exported as ML retraining labels, so verdict guidance must separate
  "real but harmless" (benign_positive) from "the model was wrong" (fp_model_logic) and
  "the data was wrong" (fp_bad_data).

Data file: `dashboard/static/playbooks/dns_playbooks.json`
Optional research notes: `.claude/skills/dns-alert-playbooks/references/research-notes.md`

## JSON schema

```
{
  "version": 1,
  "updated": "YYYY-MM-DD",
  "scope": "Tier 1 SOC triage for DNS alerts. Guidance only; nothing runs automatically.",
  "playbooks": [ {
      "id": "kebab-case",                 // dns-tunneling | nxdomain-dga | statistical-anomaly | dns-generic
      "title": "...",
      "match": { "types": [UI type strings], "rule_regex": "case-insensitive JS regex on rule_name" },
      "summary": "1-2 sentences: what the alert means + the main question Tier 1 answers",
      "severity_hint": "how to prioritise",
      "mitre": [ { "id": "T1071.004", "name": "...", "url": "https://attack.mitre.org/..." } ],
      "phases": [                          // always these 4, in this order
        { "name": "Triage",             "steps": [ { "text": "...", "field": "details.x" } ] },
        { "name": "Investigate",        "steps": [...] },
        { "name": "Escalate / Contain", "steps": [...] },
        { "name": "Close",              "steps": [...] }
      ],
      "escalate_when": ["concrete criterion", ...],
      "benign_when":   ["concrete benign explanation to rule out", ...],
      "verdict_guide": { "true_positive": "...", "benign_positive": "...", "fp_model_logic": "...",
                         "fp_bad_data": "...", "duplicate": "...", "undetermined": "..." },
      "references": [ { "title": "...", "url": "https://..." } ]
  } ]
}
```

Field meanings:
- `match.types` - exact UI alert "type" strings (e.g. `ML Detection`, `NXDOMAIN Flood`, `Statistical Anomaly`).
- `match.rule_regex` - tested case-insensitively against the alert's `rule_name`.
- `step.text` - one imperative, specific action, <= 220 chars.
- `step.field` - optional dotted path of the alert field the step is about
  (`domain`, `client_ip`, `enriched_reputation`, `details.ml_confidence`, `details.sample_domains`, ...).
  Only set it when the step really is about that field; the UI can highlight / show its value.
- `verdict_guide` keys must match the dashboard verdict list exactly.

## How the UI picks a playbook

For an alert, iterate `playbooks` in file order and take the **first** one where
`match.types` contains the alert's type **or** `new RegExp(rule_regex, "i")` matches `rule_name`.
`dns-generic` has `types: []` and `rule_regex: ".*"`, so it must stay **last** as the fallback.
When adding a playbook, insert it before `dns-generic` and make sure its regex does not steal
alerts from an earlier, more specific playbook.

Alert types and their source rules:

| UI type | rule_name | Key fields |
|---|---|---|
| ML Detection | ML Model Attack Detection (ML Bridge Path A + B) | domain, client_ip, details.ml_score_A/B, ml_combined_score, ml_confidence, ml_combined_verdict, attack_signature, query_type, enriched_reputation |
| NXDOMAIN Flood | Excessive NXDOMAIN DNS Queries (Sentinel ASIM DNS) | client_ip, details.nxdomain_count, unique_domains, threshold, time_window (15 min), sample_domains |
| Statistical Anomaly | Z-score Statistical Detection[ - entropy] | domain, client_ip, details.feature, value, zscore, threshold, baseline_mean, baseline_std (+ ML fields); roll-up: details.overflow, suppressed, top_domains, top_clients, first_time, last_time |
| anything else | any | falls to dns-generic |

## Methodology summary (sourced)

### DNS tunneling / exfiltration (`dns-tunneling`) - T1071.004, T1572, T1048.003
- Data or commands hidden in subdomain labels of an attacker-controlled parent domain
  (MITRE T1071.004 / T1048.003; APT32 and APT41 encode stolen data as subdomains).
- Indicators: long random-looking labels; many **unique** subdomains under one parent, each
  queried once (high unique-to-total ratio); TXT (most common), CNAME, AAAA answers;
  NULL/PRIVATE records have few legitimate uses (Unit 42, Elastic).
- Elastic thresholds: subdomain > 180 chars, or 2+ labels > 52 chars = highly suspicious.
- Splunk: normal names are ~13-16 chars; many long, uniform queries (e.g. 255-byte chunks) are
  suspicious; also check beaconing (regular intervals) and unique subdomains per parent domain.
- MITRE detection: high-volume or long-subdomain DNS from non-browser processes
  (PowerShell, rundll32, python); tools like iodine and dnscat2.
- Benign look-alikes: security vendors (AV/reputation checks) using DNS channels, CDN
  hash-like CNAMEs, DNSBL/ASN lookups (Spamhaus, Team Cymru), update/monitoring/service
  discovery tooling. DNS-tunnel VPNs used to bypass policy are a policy issue, not malware (Unit 42).
- Escalate with: client + owner, parent domain, 3-5 sample queries, query types, first/last
  seen, ML scores. Request sinkhole/block and host investigation from Tier 2.

### NXDOMAIN flood / DGA (`nxdomain-dga`) - T1568.002, T1568, T1008, T1499.002
- Reference rule: Microsoft Sentinel DNS Essentials "Excessive NXDOMAIN DNS Queries" -
  > 200 NXDOMAIN from one source IP in a 15-minute bin, Medium severity, mapped to T1568/T1008,
  no built-in domain exclusions. The anomaly variant uses series_decompose_anomalies.
- Shape of `sample_domains` decides the hypothesis:
  - random names across many parents/TLDs -> DGA malware searching for C2 (T1568.002);
  - random prefixes under **one** parent, often many sources -> pseudo-random subdomain
    (PRSD / "water torture") DoS against that domain's authoritative servers (Akamai);
  - same few names repeating -> misconfigured app, stale hostname, search-suffix issue.
- MITRE DGA detection: high NXDOMAIN rates, repeated failed resolutions, random-looking or
  odd word-concatenation names, especially from non-browser processes.
- Entropy alone is unreliable: "google" (2.24) and "clearing-house" (3.77) overlap DGA names
  like "sdfe3454hhdf" (3.09); letter-pair frequency scoring works better (SANS ISC 19893).
- NXDOMAIN bursts after C2 loss can be a fallback channel (T1008). A generated name that
  finally resolves is the likely live C2 domain - escalate it.
- Benign: in-addr.arpa reverse lookups (unverified community report on the Sentinel rule; confirm locally), stale hostnames,
  wrong search suffix, resolvers aggregating user typos.

### Statistical anomaly (`statistical-anomaly`) - T1071.004, T1568
- Z-score on a feature (usually label entropy) vs baseline_mean/baseline_std. It is
  weak on its own; Splunk's comparable "DNS Query Length With High Standard Deviation"
  (> 2 std) is an anomaly that only adds risk score 20, and lists legitimate long names as FPs.
- Check how far over threshold it is and whether baseline_std is tiny (inflated Z-scores).
- Raise priority only when ML verdict, reputation, or related alerts agree.
- **Overflow roll-up** (`details.overflow=true`): one alert summarising `suppressed` alerts
  beyond the 300-alert cap. Use top_domains (one parent? -> tunnel or noisy app) and top_clients
  (one host vs fleet) and first/last_time; escalate as a possible incident or tuning issue.
- Benign: CDN/cloud hash hostnames, long marketing names, reputation lookups, narrow baseline.

### Generic (`dns-generic`)
- Who queried what, domain reputation/age, client role (resolver IPs hide the real source),
  Related tab, check whether it matches tunneling/DGA patterns and switch playbook if so.
- PDNS / resolver blocking of known-malicious domains is the containment Tier 2 applies;
  DNS query logs support IR and hunting (CISA/NSA).

## Authoring rules

1. Every claim in a step, threshold or benign case must come from a source you actually
   read; add the URL to that playbook's `references` (3-8 per playbook). No invented numbers.
2. Tier 1 never blocks, isolates, or edits config/allowlists. Escalate / Contain steps say
   what evidence to hand over and what action to *request* from Tier 2 / IR.
3. Steps are specific and tied to real alert fields (set `field` when applicable). No filler
   like "investigate thoroughly". 3-6 steps per phase, <= 220 chars each.
4. Keep the four phase names exactly: Triage, Investigate, Escalate / Contain, Close.
5. `dns-generic` stays last. New playbooks go before it; check regex overlap.
6. Bump `updated` on every change; keep `version` at 1 unless the shape changes
   (the UI depends on the shape - coordinate with whoever owns dashboard/alerts.html).
7. Validate before committing:
   ```bash
   python3 -m json.tool dashboard/static/playbooks/dns_playbooks.json > /dev/null && echo OK
   ```
   and check step counts / lengths / regex compile:
   ```bash
   python3 -c "import json,re;d=json.load(open('dashboard/static/playbooks/dns_playbooks.json'));[re.compile(p['match']['rule_regex']) or [None for ph in p['phases'] for s in ph['steps'] if len(s['text'])>220 and print('LONG',p['id'],s['text'])] for p in d['playbooks']];print([p['id'] for p in d['playbooks']])"
   ```

## Sources

- MITRE ATT&CK T1071.004 DNS - https://attack.mitre.org/techniques/T1071/004/
- MITRE ATT&CK T1572 Protocol Tunneling - https://attack.mitre.org/techniques/T1572/
- MITRE ATT&CK T1048.003 Exfil over unencrypted non-C2 protocol - https://attack.mitre.org/techniques/T1048/003/
- MITRE ATT&CK T1568 / T1568.002 DGA - https://attack.mitre.org/techniques/T1568/002/
- MITRE ATT&CK T1008 Fallback Channels - https://attack.mitre.org/techniques/T1008/
- MITRE ATT&CK T1499.002 Service Exhaustion Flood - https://attack.mitre.org/techniques/T1499/002/
- Unit 42, DNS Tunneling in the Wild - https://unit42.paloaltonetworks.com/dns-tunneling-in-the-wild/
- Elastic, The plight at the end of the tunnel - https://www.elastic.co/blog/plight-end-tunnel
- Elastic Security rule "DNS Tunneling" - https://www.elastic.co/guide/en/security/8.18/dns-tunneling.html
- Splunk, Hunting Your DNS Dragons - https://www.splunk.com/en_us/blog/security/detect-hunt-dns-exfiltration.html
- Splunk ESCU, DNS Query Length With High Standard Deviation - https://research.splunk.com/network/1a67f15a-f4ff-4170-84e9-08cf6f75d6f5/
- Microsoft Sentinel DNS Essentials, Excessive NXDOMAIN (static) - https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/DNS%20Essentials/Analytic%20Rules/ExcessiveNXDOMAINDNSQueriesStaticThresholdBased.yaml
- Microsoft Sentinel DNS Essentials, Potential DGA (anomaly) - https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/DNS%20Essentials/Analytic%20Rules/PotentialDGADetectedviaRepetitiveFailuresAnomalyBased.yaml
- SANS ISC diary 19893, Detecting Random (DGA) - https://isc.sans.edu/diary/Detecting+Random+Finding+Algorithmically+chosen+DNS+names+DGA/19893
- Akamai, Pseudo random subdomain attacks - https://www.akamai.com/glossary/what-are-pseudo-random-subdomain-attacks
- CISA/NSA Protective DNS alert - https://www.cisa.gov/news-events/alerts/2021/03/04/joint-nsa-and-cisa-guidance-strengthening-cyber-defense-through
- NIST SP 800-61r3 - https://csrc.nist.gov/pubs/sp/800/61/r3/final

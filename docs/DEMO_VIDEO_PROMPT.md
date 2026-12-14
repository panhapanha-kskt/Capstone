# DNSGuard — 3–4 minute demo video: prompt & storyboard

A complete, simulation-only walkthrough of DNSGuard: the customer website
(`http://127.0.0.1:5173`) and the SOC console (`http://127.0.0.1:9000`). This file is both
the **storyboard** to record against and the **implementation prompt** for a Claude Code
Opus 5.5 session that drives the demo.

> **Everything here is simulation.** Simulated accounts, a simulated domain, a simulated
> (sandbox) payment, a simulated attack, and a training run on bundled sample datasets. No
> real customer data, no real money, no real DNS traffic leaves the machine. The one
> state-changing action — promoting a trained model — is reversible (rollback), and the demo
> notes that.

---

## 0. Simulation rules (read first)

1. **Fresh slate on both sides before recording** (see §2). The video must start empty so
   the attack results are obviously from this run.
2. **Domain for the demo:** `svr.edu.kh`. It is created through the website's Input Domain
   form, which clones the `cadt.edu.kh` template zone — the same way `mptc.gov.kh` was set
   up. No real `svr.edu.kh` is touched; it only exists inside the local Technitium.
3. **Payment is sandbox** — the checkout always succeeds, no card is charged.
4. **Attack is simulated** — `attacks/run-attack.sh severity-demo` against the local
   Technitium only. Critical comes from a recorded impact confirmation, not from traffic.
5. **Training uses bundled sample datasets** already in
   `dashboard/training-gui/gui_data/datasets/` (e.g. `dataset_DNS_exfiltration.csv`,
   `normal_*.pcap`) — public DNS datasets, shown on screen as "from the internet".
6. **Target length 3–4 minutes.** The model-training wait is cut in editing (marked **✂ CUT**).

---

## 1. Pre-flight (services up, as user `Panha`, not root)

| Terminal | Command | Ready when |
|---|---|---|
| 1 | `cd "DNSGuard Website" && npm run emulators` | "All emulators ready!" |
| 2 | `cd "DNSGuard Website" && npm run dev -- --host 127.0.0.1` | `Local: http://127.0.0.1:5173/` |
| 3 | `bash scripts/soc.sh up` | gateway + dashboard "running" |

Technitium (Docker, `:5380`/`:5353`) runs on its own. Confirm all up:
`for p in 5173 9000 5380; do curl -s -o /dev/null -w "$p:%{http_code}\n" http://127.0.0.1:$p/; done`

---

## 2. Reset to a clean slate (do this, then start recording)

```bash
# SOC: clears logs, alerts, events, confirmed impacts (keeps logins/settings)
scripts/reset_soc_data.py --yes
bash scripts/soc.sh restart detector

# Website: wipe all accounts/subscriptions so the demo registers fresh
#   In Terminal 1 press Ctrl+C, then:
cd "DNSGuard Website" && rm -rf .emulator-data && npm run emulators
```

`scripts/demo_reset_all.sh` does the SOC half and prints the website step.

---

## SCENE 1 — Website: register → subscribe → simulate the domain  (~0:00–1:30)

**Browser: http://127.0.0.1:5173**

1. **Register** (caption: *"A customer signs up for DNS monitoring"*)
   - Click **Get Started / Register**.
   - Username `svradmin`, Organization `SVR`, Gmail `svradmin.demo@gmail.com`,
     Password `DemoPass123!@#` (12+ chars, letter+number+symbol), confirm. **Create account.**

2. **Subscribe** (caption: *"Choose a plan — sandbox billing, nothing is charged"*)
   - Go to **Subscription / Checkout** → pick **Pro**.
   - Billing details → Payment method (Card) → Review → **Confirm and subscribe**.
   - **Order confirmation** shows "Subscription active" and the access token `DNSG-…`.
   - **Save it:** click **Copy token** (caption: *"This token signs the customer into the SOC"*).
   - The emulator autosaves within 30 s, so the subscription persists.

3. **Simulate the domain** (caption: *"Host my own domain on the SOC's DNS, set up like cadt.edu.kh"*)
   - Sidebar → **Input Domain**.
   - Domain `www.svr.edu.kh`, Record type `A`, value `203.0.113.10` → **Simulate**.
   - Show: green "svr.edu.kh is now simulated on Technitium", the lookup **resolved**, and
     **"Your simulated domain"** listing records cloned from `cadt.edu.kh`.
   - Add one more to mirror `mptc.gov.kh`: type `MX`, value `mail`, Priority `10` → **Simulate**.

4. **Inspect the website features** (quick pass, caption: *"Everything a customer gets"*)
   - **Overview** (live SOC numbers), **Subscription**, **Billing** (downloadable invoice),
     **Activation Keys** (the token), **Settings**. Keep each ~2–3 s.

5. **Hand off to the SOC** (caption: *"Same username, password, and token sign into the SOC"*)
   - Reveal/copy the token from **Activation Keys**, then open **http://127.0.0.1:9000**.

---

## SCENE 2 — SOC: sign in → tour → attack → investigate  (~1:30–3:00)

**Browser: http://127.0.0.1:9000/login**

1. **Sign in** — Username `svradmin`, Password `DemoPass123!@#`, Access token `DNSG-…`.
   - Header shows `svradmin (customer) · Customer · Tier 3` and **"Your domain: svr.edu.kh"**
     (caption: *"The customer sees only their own domain"*).

2. **Tour the console** (quick, ~2–3 s each): **Monitoring overview**, **Triage**, **Alerts**,
   **Event explorer**, **Sources & collection**, **Model training**.
   - On **Model training**, when prompted for the admin/access token, paste:
     `9b252b9aaaca8ca9ce2dd2cceedd2d11060f6c805601c821e079ff01f09ab817`
     (caption: *"Model training is unlocked with the access token"*). Show the console loads.

3. **Run the attack** (switch to Terminal, caption: *"Simulate an attack on svr.edu.kh — all severities"*)
   ```bash
   cd attacks && DOMAIN=svr.edu.kh ./run-attack.sh 127.0.0.1 severity-demo
   ```
   - Show the tool firing (random subdomains → NXDOMAIN flood → exfil beacon → "Confirmed").

4. **See the results** (back to the SOC, caption: *"~1 minute later the SOC has analyzed it"*)
   - **Monitoring overview**: severity donut now shows **Low / Medium / High / Critical**.

5. **Investigate each feature in detail** (the heart of the demo):
   - **Event explorer** — filter/scroll: show **Query Type**, **Anomaly (z-score)**,
     **ML Combined**, **Severity**, **MITRE technique (T1572 etc.)**. Open one Critical
     `…exfil.svr.edu.kh` row — show its evidence (confirmed impact).
   - **Alerts** — open a High NXDOMAIN alert: counts, distinct names, MITRE mapping.
   - **Triage** — show a case grouped by entity, the checklist, verdict buttons.
   - **Sources & collection** — the client IP, query count, and the raw log files.

---

## SCENE 3 — Model training in the GUI  (~3:00–3:45)

**SOC → Model training** (caption: *"Retrain the detector on public DNS datasets"*)

1. **Datasets** — show the bundled datasets on screen (caption: *"Sample data from public
   sources"*): `dataset_DNS_exfiltration.csv`, `normal_00000_…pcap`, `dnspot.pcap`.
2. **Start training** — pick the dataset(s) → **Train**. Show the job start and progress bar.
3. **✂ CUT** — stop recording the wait; resume when the run finishes (a few minutes).
4. **Result** — show the finished run's metrics (accuracy / the gate result) and the new
   model version (e.g. `v10`).
5. **Promote** — click **Promote to production** (caption: *"Promote the new model — reversible
   with rollback"*). Show the live model switch to the new version.

**Closing frame** (~3:45–4:00): back on **Monitoring overview**, pill shows **Live · Processing**,
the new model version, and the severity spread for `svr.edu.kh`. Caption: *"DNSGuard —
end-to-end DNS threat monitoring, fully simulated."*

---

## Narration / caption script (one line per beat, for subtitles)

1. "DNSGuard — DNS security monitoring, from customer sign-up to threat detection."
2. "A customer registers and subscribes — sandbox billing, nothing is charged."
3. "They simulate their own domain, svr.edu.kh, hosted on our DNS like a real zone."
4. "One token signs them into the SOC — where they see only their own domain."
5. "We simulate an attack: floods, tunneling, and a confirmed exfiltration incident."
6. "The SOC detects it — Low to Critical, with query type, anomaly score, ML score, and MITRE mapping."
7. "Analysts investigate each alert in detail and triage it."
8. "Then we retrain the detector on public DNS datasets and promote the new model."
9. "DNSGuard — end-to-end, fully simulated."

---

## Implementation prompt for Claude Code Opus 5.5

> Record a 3–4 minute screen demo of DNSGuard following `docs/DEMO_VIDEO_PROMPT.md`, scenes 1→3,
> in order. **Simulation only** — obey §0. Before recording: bring up the three terminals (§1),
> run the reset (§2) so both the website and the SOC start empty, and confirm all services
> answer. Drive the browser through each scene; type the exact field values given; keep quick
> feature tours to 2–3 seconds per screen so the whole thing fits 3–4 minutes. Use the domain
> `svr.edu.kh`, the Model-training token in Scene 2.2, and the bundled datasets in Scene 3.1.
> Run the attack with `DOMAIN=svr.edu.kh ./run-attack.sh 127.0.0.1 severity-demo` and wait ~60 s
> before showing SOC results. Cut the model-training wait (Scene 3.3) and resume at the result.
> Narrate with the caption script. If a screen-recording tool is available, record continuously;
> otherwise capture each beat as a screenshot/GIF and assemble. Never use real customer data or
> real money; the trained model can be rolled back after the demo (`Model training → rollback`).

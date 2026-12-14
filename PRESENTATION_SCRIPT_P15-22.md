# Presentation Script — Pages 15–22

Target audience: Capstone review panel.
Section covered: Workflow of System (p15–16) and Methodology & Tools (p17–22).
Estimated time: ~6 minutes 30 seconds total.

---

## Page 15 — Workflow of System (6-step pipeline)
**Target: 45 sec**

"This slide shows the end-to-end workflow of our system. Every DNS query that enters the network passes through six stages.

First — **Capture.** A client sends a DNS query, Technitium DNS answers it, and writes a log line.

Second — **Extract features.** We turn each query into 14 numbers: how the name looks, and how the client has behaved in the last 5 minutes.

Third — **Score with ML.** Random Forest and Isolation Forest each give it a score, and a small Fusion model combines them. This is where the new model gets re-applied when we retrain.

Fourth — **Detect.** Rules, Z-score, and the ML result together produce an alert — tagged with severity and a MITRE ATT&CK technique.

Fifth — **Respond.** The alert lands on the SOC dashboard. An analyst investigates, then closes or escalates it.

Sixth — **Improve.** If the data drifts, or the analyst marks a false positive, the feedback can trigger a retrain.

So it's a full loop: capture, detect, respond, and learn."

**Transition:** "That's the engineering view. Next slide is the customer view."

---

## Page 16 — DNSGuard Customer Workflow
**Target: 40 sec**

"This slide is the customer-facing side — the DNSGuard website.

A customer goes through four steps.

One — **Register** an account, Gmail only.

Two — **Choose a plan** and get an access token.

Three — **Add their domain.** Behind the scenes this creates a dedicated Technitium primary zone for that customer, cloned from our template.

Four — **Sign in to the SOC** with three factors: username, password, and the access token. From that point they see only their own domain's alerts — read-only.

The screenshot on the right shows the customer workspace: Overview, Input Domain, Subscription, Billing, Activation Keys. The access token is both the third sign-in factor and what links the workspace to the SOC."

**Transition:** "So that's how the system is used. Now let's open the methodology."

---

## Page 17 — Dataset and Features
**Target: 50 sec**

"Starting with the data.

Our dataset has **380,004 DNS queries** in total — **201,670** attack queries, which is 53%, and **178,334** normal queries, 47%. So it's nearly balanced, which matters a lot for training.

The attack queries come from nine different DNS tunneling tools. The biggest is **DNSExfiltrator** with 76,983 queries, then **DNSpot** with 26,687. The remaining seven — Cobalt Strike, DET, dns_shell, dnscat2, Iodine, OzymanDNS — each contribute around 15,000 queries, and dns2tcp has 8,000.

On the right is the feature design — **14 features** in two groups.
Eight describe the **shape of the domain name** — length, randomness or entropy, digits, subdomain depth, letter patterns.
Six describe the **client's recent behaviour** in the last 5 minutes — unique subdomains, query rate and timing, data sent, failed lookups.

The source is the public CIC-Bell-DNS-EXF-2021 dataset."

**Transition:** "With the data defined, here's which models we picked, and why."

---

## Page 18 — Models and Results
**Target: 50 sec**

"Three models work together.

**Random Forest (Path A)** learns from labelled attack and normal traffic — strong when we know what attacks look like.

**Isolation Forest (Path B)** learns from normal traffic only — so it can flag anything unusual, including attacks we've never seen.

**Fusion**, a logistic regression, combines both scores and the rule hits, with weights we can explain to an analyst.

Results on the **frozen test set, 2,568 queries:**

- Random Forest catches **1,400 out of 1,400 attacks — 100% recall** — with **9 false alarms out of 1,168** benign queries, which is **0.77%.**
- Isolation Forest catches **100%** with **zero false alarms** on this slice.
- Fusion catches **100%** with **0.77%** false alarms.

Across all three, recall is perfect and false alarms stay below 1%. And the test attacks here come from one tool only — this is a strong baseline, not a claim that we generalise to every tool in the wild."

**Transition:** "Now let's zoom out and look at the whole pipeline from raw data to that result."

---

## Page 19 — Methodology: From Raw DNS Data to Result
**Target: 60 sec**

"Four stages.

**Stage 1 — Data preparation**, 380,004 queries. We Collect tunnel traffic and normal traffic, Build features for name shape and recent behaviour, Clean out impossible names and exact duplicates, Label each query as attack or benign based on its source file, then Split into train (320,623), validation (56,813), and test (2,568).

**Stage 2 — Training**, two parallel paths.
Path A, **Random Forest**, learns attack and benign traffic, scoring one query at a time with 14 features.
Path B, **Isolation Forest**, learns benign traffic only, scoring 20 queries together with 11 features.

**Stage 3 — Fusion.** A logistic regression combines score A, score B, and rule hits. The validation set teaches it how much to trust each one.

**Stage 4 — Result**, on the frozen test set:
Recall **100%** — 1,400 of 1,400.
False alarms **0.77%** — 9 of 1,168 benign.
**F1 score 0.997.**
And again, this is one tool only — a controlled baseline."

**Transition:** "That's the training-time view. Let me show what happens when a single query arrives in production."

---

## Page 20 — How ML Detects Suspicious Activity (Live Example)
**Target: 55 sec**

"One query, one alert.

A client asks for a domain. Technitium DNS logs it.

We extract **Features** — the name's length, randomness, digits, plus the last five minutes of that client's behaviour.

Random Forest answers: **does this query look like a known attack?**
Isolation Forest answers a different question: **are the last 20 queries unusual for normal traffic?**

**Fusion** joins score A, score B, and rule hits into one number between 0 and 1. If it's **0.504 or higher**, we raise an alarm, attach a severity and a MITRE ATT&CK technique, and send it to the SOC analyst.

Look at the real example.

Row one — `services.mozilla.com`. Only 2 subdomains. Score A is 0.00, Score B 0.45, Fused 0.0005. Decision: **Normal.**

Row two — a 200-subdomain query under `api.daumel.xyz`, clearly a long randomised name. Score A is 1.00, Score B 0.99, Fused 0.999. Decision: **Alert.**

So the system reliably separates ordinary traffic from tunneling."

**Transition:** "To make this reproducible, the whole training path is broken into explicit steps."

---

## Page 21 — Training Pipeline (12 Steps)
**Target: 50 sec**

"Twelve steps. Each writes its output to disk so anyone can re-run from any point.

Steps 1 and 2 are **setup** — Check models, Check setup — make sure Python and the packages are ready.

Steps 3 to 5 are **data** — Find data, Explore raw data for the first EDA, Pre-process logs and captures into feature files.

Steps 6 and 7 are **cleaning** — Merge and clean all sources, then Explore features for the second EDA.

Steps 8 and 9 are **labelling and splitting** — mark each query as attack or benign (leaving out unsure ones), and Split by time while keeping the test set frozen so we never peek.

Step 10 trains **Path A, Random Forest.**
Step 11 trains **Path B, Isolation Forest.**
Step 12 trains **Fusion** and runs the final test.

The whole pipeline is scripted, deterministic, and reproducible."

**Transition:** "And finally, the tools that make this work end to end."

---

## Page 22 — Tools We Used
**Target: 35 sec**

"Six categories.

- **DNS server:** Technitium DNS.
- **Machine learning:** Random Forest, Isolation Forest, logistic regression — we also tested Gradient Boosting but didn't need it.
- **Dashboard and login:** a Python dashboard with a Go login gateway.
- **Log storage and export:** Elasticsearch and syslog.
- **Attack reference:** MITRE ATT&CK.
- **Customer website:** React with Firebase, running on the local Firebase emulator.

That covers everything from the DNS packet arriving to the customer logging in."

**Closing transition:** "That concludes the workflow and methodology. Next, I'll walk through the live demo."

---

## Delivery notes

- Keep energy up on slides 15 and 20 — those are the two "aha" moments for a non-technical reviewer.
- On slide 18, pause briefly after each result row — three strong numbers in a row is more memorable than a rush.
- On slide 19, point at the diagram as you name each stage; otherwise the audience reads instead of listens.
- Slide 20 — read the Fused score out loud for both rows. The contrast between **0.0005** and **0.999** is your strongest visual.
- Slide 22 — fast, confident, no deep dive. The methodology is already made; this is just the materials list.

Total runtime: **~6 min 25 sec.** Trim 5 seconds per slide if you need 5 minutes flat.

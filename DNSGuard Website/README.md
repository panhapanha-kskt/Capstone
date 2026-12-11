# DNSGuard local SaaS demo

This website demonstrates a customer journey for the DNSGuard capstone:
account creation, a simulated plan checkout, a customer workspace, a local
capture link, and DNS detection visibility. It is a prototype, not a production
SaaS service.

**No real payment, billing entitlement, production activation, customer
installer, or external payment API is connected.** The mock checkout and
organization backend are restricted to the local Firebase Emulator Suite.
Plan prices are illustrative only.

## Project files

```text
DNSGuard Website/
├── src/
│   ├── App.jsx                         # Public website and plan selection
│   ├── Auth.jsx                        # Sign-in, registration, workspace routing
│   ├── Checkout.jsx                    # Mock-only checkout wizard
│   ├── CustomerSaaSDashboard.jsx       # Customer pages and local DNS overview
│   ├── CustomerSaaSDashboard.css       # Responsive light/dark portal styles
│   ├── demoPlans.js                    # Illustrative plan catalog
│   ├── demoService.js                  # Firebase callable wrappers
│   └── invoicePdf.js                   # Watermarked demo invoice PDF
├── functions/
│   ├── index.js                        # Emulator-only demo backend
│   ├── domain.js                       # Customer domain normalization
│   ├── paymentProvider.js              # Mock payment provider
│   ├── paymentProvider.test.js         # Mock outcome tests
│   ├── domain.test.js                  # Domain input tests
│   └── seed-demo-accounts.js           # Emulator-only demo accounts
├── firestore.rules
├── firebase.json
└── README.md
```

## Quick start (website + SOC together)

Run everything from WSL. Three terminals:

```bash
# Terminal 1 - Firebase emulators (accounts, subscriptions, tokens). Data is
# saved to .emulator-data on Ctrl+C and loaded again on the next start.
cd "DNSGuard Website"
npm run emulators

# Terminal 2 - once per fresh emulator data: demo accounts; then the website
cd "DNSGuard Website"
npm run seed
npm run dev -- --host 127.0.0.1

# Terminal 3 - the SOC (analyst login + the routes the website uses)
bash scripts/soc.sh up
```

- Website: `http://127.0.0.1:5173` · SOC analyst login: `http://127.0.0.1:9000/login`
- First time only: `npm ci && npm --prefix functions install` in `DNSGuard Website`.
- After changing files under `functions/` or `src/`, restart Terminal 1 or 2.
- If the emulator table shows no Functions port, the functions took too long to
  load from the slow `/mnt/c` drive. `npm run emulators` already allows 120
  seconds (`FUNCTIONS_DISCOVERY_TIMEOUT`); restart it if it still happens.
  File watching does not work for projects stored under `/mnt/c` in WSL.

**Customer flow:** Register with a **Gmail address, username, and password**
(12+ characters with a letter, a number, and a symbol) -> choose a plan ->
checkout (card, bank transfer, or invoice; billing is a sandbox, nothing is
charged) -> the `DNSG-XXXX-...` access token is shown.

**SOC sign-in:** at `http://127.0.0.1:9000/login` the customer enters the same
username and password plus the access token. The SOC checks all three in
Firebase and signs them in with full SOC access (shown as "Customer · Tier 3").
Revoking the token, an expired subscription, or a suspended workspace ends the
session within a minute. The four analyst accounts keep working as before.

**Live data in the website:** Settings: add and confirm a domain -> Activation
Keys: **Link SOC to this workspace**. The Overview then shows the SOC's
detections instead of sample data.

**DNS Test Lab:** each test is a real query (A, AAAA, CNAME, MX, NS, TXT, SOA,
SRV, or CAA) sent to the SOC's Technitium DNS server (`detector.dns_test_resolver`
in `config/soc.yaml`, default `127.0.0.1:5353`). Technitium logs it, so the SOC
pipeline analyzes it like any other query.

The website talks to the SOC gateway on port 9000 (`--customer-portal` in
`config/soc.yaml`). Only five workspace routes are open to the local website
without an analyst login; every other SOC page and API still needs the login.
The older single-process setup below (dashboard directly on port 9001) still
works if you start the website with
`VITE_DASHBOARD_API_URL=http://127.0.0.1:9001 npm run dev -- --host 127.0.0.1`.

## Requirements

- Node.js 24 and npm
- Firebase CLI
- Python 3 for the local SOC dashboard

## Run locally

Run commands from the `DNSGuard Website` directory unless stated otherwise.

1. Install the website and Functions dependencies:

   ```powershell
   npm ci
   npm --prefix functions install
   ```

2. In a separate terminal, start only the local Firebase emulators:

   ```powershell
   firebase emulators:start --project dnsguard-9e0e1 --only auth,firestore,functions
   ```

   The Vite development app connects to emulators by default. Firebase Auth,
   Firestore, and Functions use ports `9099`, `8080`, and `5001`. Do not deploy
   the demo Functions; they intentionally reject calls outside the emulator.

3. In another terminal, seed the Owner, Admin, Viewer, and plan records:

   ```powershell
   $env:GCLOUD_PROJECT = "dnsguard-9e0e1"
   $env:FIREBASE_AUTH_EMULATOR_HOST = "127.0.0.1:9099"
   $env:FIRESTORE_EMULATOR_HOST = "127.0.0.1:8080"
   npm --prefix functions run seed:demo
   ```

4. Start the website:

   ```powershell
   npm run dev -- --host 127.0.0.1
   ```

5. To display actual local detection results and the customer workspace
   summary in the admin dashboard, run the existing dashboard API from the
   project root in another terminal while the Firebase emulators are running:

   ```powershell
   $env:GCLOUD_PROJECT = "dnsguard-9e0e1"
   $env:FIRESTORE_EMULATOR_HOST = "127.0.0.1:8080"
   python dashboard\server.py --watch infra\technitium-elk\data\dns_logs --port 9001 --no-initial-run
   ```

   The customer portal requests
   `http://127.0.0.1:9001/api/customer-state?org_id=...`; it receives local
   detection results only for the workspace linked to the capture. If the
   service is not running, no capture is linked, or no results exist, seeded
   overview values are labeled **Sample data**. The dashboard will only run the
   DNS pipeline when that workspace has an active demo subscription, active
   `DEMO-` key, and is not suspended. Protect existing generated files before
   enabling live processing.

   The admin customer overview shows organization/domain verification status,
   demo plan and subscription status, key status, and capture/suspension state;
   it does not show customer DNS logs. **Suspend** blocks new pipeline runs
   and DNS Test Lab writes; a pipeline step already in progress may finish.
   Existing dashboard results remain read-only.
   **Resume** processes the current watched log files, which may include entries
   written while monitoring was suspended.

   Domain TXT verification is simulated and clearly labeled. The displayed TXT
   record is an example challenge only; the demo never queries public DNS.

   ## Link the local capture

   1. Register/sign in and complete a successful mock checkout. Free Demo
      access lasts 14 days; paid-looking plans and payments are still mock data.
   2. In **Settings**, add a primary domain, save it, then choose
      **Simulate domain verification**. This changes only the demo status; it
      does not prove domain ownership.
   3. In **Activation Keys**, choose **Link local DNS capture**. The active
      key is checked against the local Firestore emulator and is not saved in
      the dashboard's local binding file. Only its document ID and subscription
      ID are stored.
   4. In the admin console at `http://127.0.0.1:9001/admin`, verify the linked
      workspace and use **Suspend**/**Resume** to demonstrate the ingestion
      gate. The one local capture can be bound to only one workspace at a time.
      An Owner/Admin can **Unlink capture** before linking another workspace.

   ## DNS Test Lab

   After linking an active demo key, open **DNS Test Lab** in the customer
   workspace sidebar (or select **Test DNS** from Overview). Enter a domain,
   choose an A or AAAA record, and run a test. The lookup is performed on the
   computer running the local dashboard, using that computer's configured system
   DNS resolver. Each run also creates a clearly labeled synthetic record in the
   SOC dashboard under **Event Explorer → DNS Test Lab · Synthetic Events**.

   Synthetic test records are stored in `dashboard/data/dns_test_events.json`,
   separate from actual pipeline events; they do not create alerts, affect ML
   scores, or change detection totals. If the computer's resolver is configured
   to use the local Technitium server, the real lookup may also appear in
   Technitium logs and be processed by the normal pipeline. The lookup itself
   does not guarantee resolver logging or domain ownership verification.

The Firebase Emulator UI is available at `http://127.0.0.1:4000` when enabled.
Open the Vite URL printed in the terminal for the website.

## Demo logins

These accounts exist only in the local Auth emulator after seeding:

| Role | Email | Password |
|---|---|---|
| Owner | `owner@demo.dnsguard.local` | `DemoOwner!2026` |
| Admin | `admin@demo.dnsguard.local` | `DemoAdmin!2026` |
| Viewer | `viewer@demo.dnsguard.local` | `DemoViewer!2026` |

Use the Owner account for reset actions. Admin can manage demo subscriptions
and keys. Viewer is read-only.

## Demo workflow checklist

- **Create account:** Register with a Gmail address, a username, and a password
  of at least 12 characters with a letter, a number, and a symbol (organization
  name is optional). Other email domains are rejected. The local
  backend creates an Owner workspace. Gmail ownership is not verified; no email is sent.
- **Successful checkout:** Choose a plan, enter demo billing contact details,
  select **Test success**, and finish. A demo subscription, watermarked PDF
  invoice, audit entries, and `DEMO-...` key are recorded locally.
- **Declined checkout:** Select **Test declined**. A mock failed payment and
  audit record are retained; no subscription, invoice, or key is issued.
- **Timeout checkout:** Select **Test timeout**. No subscription or key is
  issued; try another mock outcome from the result screen.
- **Cancel:** Sign in as Owner or Admin, open Subscription, and confirm
  cancellation. Access continues until the period end; no real service is affected.
- **Renew or change plan:** Select Renew, Upgrade, or Downgrade and use one of
  the mock outcomes.
- **Invoice:** Download a PDF from Billing and verify the
  `DEMO - NOT A REAL INVOICE` watermark.
- **Activation key:** Copy and revoke a demo key. It is not a production
  license and registers no customer installation. An active key can be used
  to link this computer's existing local capture after simulated domain
  verification.
- **Role access:** Sign in as Viewer and verify subscription/key management is
  disabled or restricted.
- **Reset:** As Owner, select Reset demo data and confirm. Demo subscriptions,
  invoices, mock payments, keys, and DNS demo records are cleared; accounts,
  plans, team roles, and audit history remain.
- **Local DNS data:** Start the Python dashboard on port 9001. Overview cards
  should say local detection results; stop the service and verify the portal
  labels fallback values as sample data.
- **DNS Test Lab integration:** Sign in, run an A or AAAA test, and verify its
  result and synthetic label in the customer portal and the dashboard's Event
  Explorer. Confirm that it remains separate from real detections and does not
  change alert totals or ML scores.
- **Suspend/resume:** In the admin workspace table, suspend the linked
  organization. Verify the customer portal shows prior results as read-only and
  rejects new DNS Test Lab writes. Resume it and verify the pipeline can process
  the current watched logs again.
- **Workspace isolation:** Link one workspace, sign into another, and confirm
  it receives no local detection history. Unlink the first workspace before
  deliberately binding the capture to another one.

## Validation

```powershell
npm run build
npm run lint
npm --prefix functions test
```

This local demo has no production billing or licensing. Do not treat demo
invoices, plan labels, activation keys, sample data, or dashboard output as
customer entitlements or a production security service.

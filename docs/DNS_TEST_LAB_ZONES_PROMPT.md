# Prompt: DNS Test Lab → automatic Technitium zones for the customer's own domain

## Who I am and what I want

I run DNSGuard as a capstone project on one PC: a customer website (React + Firebase
emulator), a SOC console (Go gateway + Python backend) and a Technitium DNS server in
Docker (DNS `127.0.0.1:5353`, web/API `127.0.0.1:5380`). Technitium already hosts the
real-looking zone **`cadt.edu.kh`** (Primary zone) and logs every query ("Log All
Queries" on, logs in `infra/technitium-elk/data/dns_logs`), which the SOC analyzes.

I want a customer who signs in to the website to use their **own domain** (for example
`mycompany.com`) in the DNS Test Lab without me opening the Technitium console. The
website must set Technitium up for them automatically, the same way `cadt.edu.kh` is
set up, so the domain is *simulated* as if Technitium were its authoritative server.

## Behaviour

**One form ("Input Domain" page):** Domain + Record type + Value → **Simulate**. The first
simulated record makes the domain (e.g. `www.mycompany.com` → `mycompany.com`) the workspace's
domain and hosts it on Technitium; the record is added and looked up at once, so the SOC
monitors it. An empty value only looks the domain up. Below the form, "Your simulated domain"
lists the zone's records (delete a record or remove the domain).


1. **Create the zone automatically.** In the DNS Test Lab the customer types their domain
   and clicks one button. The SOC backend creates a **Primary Zone** for it in
   Technitium through the Technitium HTTP API (the same as *Zones → Add Zone →
   Primary Zone* in the console).
2. **Same configuration as `cadt.edu.kh`.** The new zone copies the records of the
   template zone `cadt.edu.kh` (everything except SOA), with every name and every value
   that ends in `cadt.edu.kh` rewritten to the customer's domain. If the template zone
   can't be read, a small default set is used (A, www CNAME, mail A, MX, SPF TXT) on
   documentation IPs (`192.0.2.x`).
3. **Add records from the website.** The customer picks a record **type** (A, AAAA,
   CNAME, MX, NS, TXT, SRV, CAA), a **name** (`@`, `www`, `_dmarc`, …), a value and a TTL.
   The backend adds it to the customer's zone in Technitium, then immediately **runs a
   DNS Test Lab lookup** for that name and type through Technitium, so the result shows
   up straight away, the query lands in Technitium's log, and the SOC analyzes it.
4. **See and remove records.** The website lists the zone's records (read live from
   Technitium) and can delete a record or remove the whole zone.
5. **Lookups keep working as before.** Any domain and record type can still be looked up
   through Technitium; lookups for the customer's zone are answered by that zone.

## Rules and safety

* Only a workspace with a working subscription/token can create or change a zone (the same
  check the DNS Test Lab already uses).
* A workspace may only create a zone for **its own domain** (the domain saved in
  Settings). Entering a new domain in the Test Lab saves it to the workspace first
  (Owner/Admin only).
* One zone per workspace. A zone that belongs to another workspace, the template zone
  `cadt.edu.kh`, and any zone that already exists in Technitium but wasn't created by
  DNSGuard can't be taken over, changed or deleted from the website.
* The Technitium API token stays on the SOC side (`TECHNITIUM_API_KEY` in the
  environment or in the project's `.env`); it never reaches the browser.
* Clear messages when Technitium is down, the token is missing or wrong, or the input is
  invalid.
* Customer-facing wording reads like a real product (no "demo/mock" wording).

## Out of scope

Real domain ownership proof, per-customer SOC data, real public delegation of the domain.

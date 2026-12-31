---
id: SEC-CLD-02
title: "Email Security & Domain Anti-Spoofing (SPF, DKIM, DMARC & MTA-STS) Baseline"
domain: "60-cloud-saas"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-30
applies_to:
  - "Corporate DNS Zones (all active & parked domains)"
  - "Microsoft 365 Exchange Online / Google Workspace / On-Premise Mail Relays"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-04", "POL-05", "POL-06"]
isms_procedure: ["PROC-01", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-03", "TECH-BRIDGE-05"]
iso_27001_2022: ["A.5.14", "A.5.23", "A.8.7", "A.8.23", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.g"
  - "D.Lgs. 138/2024 Art. 24.2.h"
acn_annex1: ["ID.AM-04", "PR.DS-02", "DE.CM-09"]
gdpr: ["Art. 32.1.a"]
cis_v8_1: ["9.5", "9.7"]
nist_csf_2: ["ID.AM-04", "PR.DS-02", "DE.CM-09"]
tags:
  - hardening
  - baseline
  - email
  - dns
  - spf
  - dkim
  - dmarc
  - mta-sts
  - anti-phishing
---

# Email Security & Domain Anti-Spoofing — SPF, DKIM, DMARC & MTA-STS (`SEC-CLD-02`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-04`, `POL-05` (Vulnerabilities & Network), `POL-06` (Supply Chain & Cloud); Procedures: `PROC-01`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-03`, `TECH-BRIDGE-05`; ISO/IEC 27001:2022: `A.5.14`, `A.5.23`, `A.8.7`, `A.8.23`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.a/g/h`; ACN Annex 1: `ID.AM-04`, `PR.DS-02`, `DE.CM-09`.

## 1. Objective & Scope

Without strict DNS email authentication, anyone on the internet can send spoofed invoices or CEO-fraud emails claiming to come from your corporate domain (`@company.it`)—targeting both your employees and your customers/suppliers. Furthermore, unauthenticated opportunistic SMTP TLS allows downgrade attacks on emails in transit. This playbook enforces **SPF (`-all`)**, **2048-bit DKIM signing**, **DMARC (`p=quarantine` / `p=reject`)**, **MTA-STS + TLS-RPT**, **parked-domain lockdown**, and **inbound anti-phishing filters** (matching **CIS v8.1 9.5 / 9.7**).

* **In Scope:** SPF record hygiene (≤ 10 DNS lookups), DKIM 2048-bit signing for all authorized senders (M365/Google + ERP/marketing relays), phased DMARC rollout (`none` → `quarantine` → `reject`), parked domain defense, MTA-STS / TLS-RPT, and inbound anti-phishing/attachment filtering.
* **Out of Scope:** Microsoft 365 Entra ID & Conditional Access (see [Microsoft 365 & Entra ID](sec-cld-01-microsoft-365-entra-id.md)) and M365 mailbox backups (see [Windows Backup (Veeam VBR)](../20-windows-core/sec-win-04-backup-veeam-vbr.md)).
* **Tested On:** Corporate public DNS zones with Microsoft 365 Exchange Online / Google Workspace and Italian SME ERP/newsletter senders.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **NEVER jump directly to DMARC `p=reject` without a monitoring phase (`p=none`).** Many SMEs have forgotten legitimate senders—ERP invoicing relays (TeamSystem), CRM/ticketing systems, website contact forms, or HR payroll platforms—that send mail using `@company.it`. Deploying `p=reject` before auditing DMARC `rua` reports will silently bounce legitimate invoices and business emails!

* Administrative access to your authoritative public DNS registrar/provider (protected by MFA and tracked in `reg-03-suppliers-inventory.csv`).
* Complete inventory of **every** corporate domain (active + parked/defensive domains, matching the ACN annual domain declaration in `05-nis2-italy-overlay/acn-obligations-calendar.md`) and every third-party service sending email on your behalf.

---

## 3. Implementation Steps

### 3.1 SPF (Sender Policy Framework — Max 10 DNS Lookups)
Publish **exactly one** SPF `TXT` record at the domain apex (`@`) listing strictly authorized sending services and ending with **`-all`** (hard fail) once all senders are verified (use `~all` only during initial discovery):

```dns
; Example for Microsoft 365 + one verified transactional sender (stay strictly <= 10 DNS lookups!)
@  IN TXT "v=spf1 include:spf.protection.outlook.com include:spf.authorized-erp-relay.example -all"
```

* **Avoid SPF PermError:** Exceeding **10 DNS lookups** (`include:`, `a`, `mx`, `redirect`) causes receiving servers to evaluate SPF as `PermError` (broken!). Use dedicated subdomains (e.g., `mail.company.it` or `news.company.it`) for marketing/newsletter platforms to keep the root domain clean and protect root reputation.

### 3.2 DKIM (DomainKeys Identified Mail — 2048-Bit Keys)
Enable **2048-bit DKIM** cryptographic signing on **every** authorized mail source (Microsoft 365 Exchange Online, Google Workspace, ERP/ticketing relays) so emails survive forwarding where SPF breaks:
* **Microsoft 365:** Publish the two `selector1._domainkey` and `selector2._domainkey` `CNAME` records in public DNS, then enable signing under **Microsoft 365 Defender > Email authentication settings > DKIM** (rotate keys periodically).
* **Third-Party Senders:** Configure custom DKIM selectors aligned with your domain (or dedicated subdomain) for every legitimate sender in `reg-03`.

### 3.3 Phased DMARC Rollout (`none` → `quarantine` → `reject`)
Publish a `_dmarc` `TXT` record and collect daily XML aggregate reports (`rua`) into a dedicated mailbox or DMARC analyzer (e.g., open-source `parsedmarc` or managed analyzer):

1. **Phase 1 — Discovery (2–4 weeks):** Identify every legitimate and shadow sender from `rua` XML reports and fix their SPF/DKIM alignment:
   ```dns
   _dmarc  IN TXT "v=DMARC1; p=none; rua=mailto:dmarc-reports@company.it; fo=1; adkim=r; aspf=r;"
   ```
2. **Phase 2 — Quarantine (2–4 weeks):** Move unauthenticated spoofed mail to Spam/Junk (`pct=25` → `pct=100`):
   ```dns
   _dmarc  IN TXT "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc-reports@company.it; adkim=r; aspf=r;"
   ```
3. **Phase 3 — Enforcement (Target Production State — CIS v8.1 `9.5`):** Reject spoofed mail outright:
   ```dns
   _dmarc  IN TXT "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc-reports@company.it; adkim=s; aspf=s;"
   ```

### 3.4 Lock Down Parked / Non-Sending Domains & Enable MTA-STS (`PR.DS-02`)
* **Parked / Defensive Domains** (domains you own that never send email — e.g., `.com` / `.eu` / typo variants): publish null MX + strict SPF/DMARC immediately so attackers cannot spoof them:
  ```dns
  @       IN MX  0 .
  @       IN TXT "v=spf1 -all"
  *._domainkey IN TXT "v=DKIM1; p="
  _dmarc  IN TXT "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc-reports@company.it;"
  ```
* **MTA-STS & TLS-RPT (`A.8.24`):** Publish `_mta-sts` and `_smtp._tls` TXT records plus `https://mta-sts.company.it/.well-known/mta-sts.txt` (`mode: testing` → `mode: enforce`, `max_age: 604800`) to require verified TLS on inbound SMTP connections and prevent plaintext downgrade attacks.
* **Inbound Anti-Phishing & Attachment Filtering (`DE.CM-09`, CIS v8.1 `9.7`):** Block dangerous attachment extensions (`.exe`, `.js`, `.vbs`, `.hta`, `.iso`, `.lnk`, `.ps1`, `.bat`, `.scr`), enable **External Sender Tagging** (`[EXTERNAL]`), and configure **Executive / Domain Impersonation Protection** for Board/Finance staff (`POL-04`).

---

## 4. Verification & Audit Evidence

Run these **read-only** DNS queries for **every** corporate domain (active and parked) and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
DOMAIN="company.it"

# 1. Verify single SPF record ending in -all
dig +short TXT "$DOMAIN" | grep -i "v=spf1"

# 2. Verify DMARC record (target: p=quarantine or p=reject with rua reporting)
dig +short TXT "_dmarc.$DOMAIN"

# 3. Verify DKIM selectors (example for Microsoft 365; adapt for Google / custom relays)
dig +short CNAME "selector1._domainkey.$DOMAIN"
dig +short CNAME "selector2._domainkey.$DOMAIN"
dig +short TXT "selector1._domainkey.$DOMAIN"

# 4. Verify MTA-STS, TLS-RPT, and DNSSEC status
dig +short TXT "_mta-sts.$DOMAIN"
dig +short TXT "_smtp._tls.$DOMAIN"
dig +dnssec +short SOA "$DOMAIN"
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **SPF Valid (`<= 10` lookups)** | Single `v=spf1 ... -all` record, zero PermError | Timestamped `dig` output + lookup count check |
| **DKIM 2048-bit Active** | Valid DKIM selector records & `dkim=pass` in test email headers | `dig` output + sanitized test email `Authentication-Results` header |
| **DMARC Enforced (`CIS 9.5`)** | `p=reject` (or documented `p=quarantine` transition) + active `rua` reports | `dig _dmarc` output + latest monthly DMARC compliance summary |
| **Parked Domains & MTA-STS** | Null `MX 0 .`, `v=spf1 -all`, `p=reject` on parked domains; MTA-STS active | `dig` output across full ACN domain list |

---

## 5. Monitoring & Alerting Integration

* **DMARC & TLS-RPT Monitoring:** Review weekly/monthly DMARC `rua` aggregate reports (via `parsedmarc` feeding OpenSearch/Wazuh or a DMARC monitoring service) to detect new unauthorized spoofing campaigns targeting your brand (`IS-1` precursor) or newly onboarded SaaS tools (`Shadow IT`!) sending unaligned mail.
* **Zabbix / DNS Drift Check:** Monitor public DNS records (`SPF`, `_dmarc`, `MX`, `mta-sts.company.it` HTTPS certificate expiry) so accidental registrar edits or expired MTA-STS certs trigger immediate alerts.

---

## 6. Rollback & Troubleshooting

1. **Legitimate ERP/newsletter emails rejected after switching to `p=reject`:** Temporarily step back from `p=reject` to `p=quarantine` (or `p=none`), inspect the DMARC `rua` report to identify the failing sender's IP/domain, configure proper **DKIM signing** (preferred) or SPF inclusion for that service, and return to `p=reject`.
2. **SPF fails with `PermError` (> 10 DNS lookups):** Move marketing/CRM mailers to dedicated subdomains (`news.company.it`) or consolidate redundant `include:` entries rather than relying on fragile manual IP copying.

**Common Pitfalls:**
* Publishing **two** separate `v=spf1` TXT records on the same domain (RFC 7208 mandates immediate `PermError`, breaking SPF completely!).
* Leaving DMARC stuck permanently on `p=none` forever (provides reporting only and **zero** protection against spoofing).
* Forgetting to lock down **parked/secondary domains** registered by the company (attackers spoof `company.com` while you only protected `company.it`).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 9.5:** Single valid SPF (`-all`, `<= 10` lookups), 2048-bit DKIM signing on all authorized senders, and DMARC (`p=quarantine`/`p=reject` with `rua`) active across 100% of corporate domains.
- [ ] **Parked Domains Locked:** All non-sending domains publish `MX 0 .`, `v=spf1 -all`, and `DMARC p=reject`.
- [ ] **Transit Encryption (`PR.DS-02`):** MTA-STS and TLS-RPT configured and verified.
- [ ] **CIS v8.1 9.7 (`DE.CM-09`):** Inbound dangerous attachment blocking, external sender tagging, and executive impersonation protection active.
- [ ] **Governance Alignment:** Domain inventory matches the annual ACN portal declaration (`acn-obligations-calendar.md`), and all authorized mail relays are listed in `ISO27001-open-toolkit` (`03-registers/reg-03-suppliers-inventory.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Microsoft 365 & Entra ID](sec-cld-01-microsoft-365-entra-id.md) · [TeamSystem & ERP Security](../30-services-applications/sec-svc-08-teamsystem-erp.md) · [Incident Response & SIEM Dashboard](../50-soc-monitoring/sec-soc-02-incident-response-siem.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `05-nis2-italy-overlay/acn-obligations-calendar.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/05-nis2-italy-overlay/acn-obligations-calendar.md) · [`reg-03-suppliers-inventory.csv`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/03-registers/reg-03-suppliers-inventory.csv)
* **Official Standards:** [RFC 7208 (SPF)](https://datatracker.ietf.org/doc/html/rfc7208) · [RFC 7489 (DMARC)](https://datatracker.ietf.org/doc/html/rfc7489) · [RFC 8461 (MTA-STS)](https://datatracker.ietf.org/doc/html/rfc8461)

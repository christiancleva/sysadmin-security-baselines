---
id: SEC-CLD-01
title: "Microsoft 365 & Microsoft Entra ID Tenant Hardening Baseline"
domain: "60-cloud-saas"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-30
applies_to:
  - "Microsoft 365 Business Basic / Standard / Premium & Enterprise (E3/E5)"
  - "Microsoft Entra ID (Free / P1 / P2)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03", "POL-04", "POL-06", "POL-07"]
isms_procedure: ["PROC-01", "PROC-02", "PROC-04"]
isms_bridge: ["TECH-BRIDGE-01", "TECH-BRIDGE-05"]
iso_27001_2022: ["A.5.15", "A.5.16", "A.5.18", "A.5.23", "A.8.2", "A.8.5", "A.8.12", "A.8.13", "A.8.15"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.b"
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.d"
  - "D.Lgs. 138/2024 Art. 24.2.i"
  - "D.Lgs. 138/2024 Art. 24.2.l"
acn_annex1: ["ID.AM-04", "PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-01", "PR.DS-11", "PR.PS-04", "DE.CM-01"]
gdpr: ["Art. 32", "Art. 33"]
cis_v8_1: ["5.4", "6.3", "6.5", "8.2", "11.2"]
nist_csf_2: ["ID.AM-04", "PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-01", "PR.DS-11", "PR.PS-04", "DE.CM-01"]
tags:
  - hardening
  - baseline
  - cloud
  - microsoft-365
  - entra-id
  - mfa
  - conditional-access
---

# Microsoft 365 & Microsoft Entra ID Tenant Hardening (`SEC-CLD-01`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-04`, `POL-06` (Supply Chain & Cloud), `POL-07` (AI Governance & OAuth/Shadow AI Control); Procedures: `PROC-01`, `PROC-02`, `PROC-04`; Technical Bridge: `TECH-BRIDGE-01`, `TECH-BRIDGE-05`; ISO/IEC 27001:2022: `A.5.15`, `A.5.16`, `A.5.18`, `A.5.23`, `A.8.2`, `A.8.5`, `A.8.12`, `A.8.13`, `A.8.15`; D.Lgs. 138/2024: `Art. 24.2.b/c/d/i/l`; ACN Annex 1: `ID.AM-04`, `PR.AA-01`, `PR.AA-03`, `PR.AA-05`, `PR.DS-01`, `PR.DS-11`, `PR.PS-04`, `DE.CM-01`.

## 1. Objective & Scope

Compromised Microsoft 365 accounts (via password spraying, legacy IMAP/POP/SMTP auth bypass, Adversary-in-the-Middle phishing, or illicit OAuth app consent) are the #1 cloud breach vector for European SMEs, directly triggering **GDPR Art. 33** and **NIS2 `IS-1` (Confidentiality)** incidents. This playbook hardens **Entra ID Conditional Access / Security Defaults**, **Global Admin separation & Break-Glass accounts**, **OAuth app consent**, **Exchange/SharePoint external sharing**, and **Unified Audit Log** ingestion into Wazuh.

* **In Scope:** Mandatory MFA & blocking Legacy Auth, dedicated cloud-only Global Admin + Break-Glass accounts, restricting user OAuth app consent, disabling automatic external email forwarding, SharePoint/OneDrive sharing caps, Unified Audit Logging -> Wazuh, and Microsoft Secure Score baseline.
* **Out of Scope:** Email DNS authentication (see [Email Security: SPF, DKIM, DMARC & MTA-STS](sec-cld-02-email-security-spf-dkim-dmarc.md)) and off-cloud M365 backups (see [Windows Backup (Veeam VBR & VB365)](../20-windows-core/sec-win-04-backup-veeam-vbr.md) / `TECH-BRIDGE-05`).
* **Tested On:** Microsoft 365 Business Premium / E3 / E5 and Entra ID Free / P1 / P2.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Create and test TWO Break-Glass Emergency Access accounts BEFORE enforcing Conditional Access.** A misconfigured Conditional Access policy (e.g., blocking all countries or requiring compliant devices on all accounts) can lock out every Global Administrator simultaneously. Exclude only your two cloud-only Break-Glass accounts (`bg1@<tenant>.onmicrosoft.com`, FIDO2 hardware keys stored in physical safe) from Conditional Access policies, and alert immediately on any sign-in to them.

* Global Administrator / Conditional Access Administrator role on the Microsoft 365 tenant.
* Licensing check: **Conditional Access** requires Entra ID P1 (included in **M365 Business Premium** / E3); tenants on Business Basic/Standard without P1 must enable **Microsoft Security Defaults** as the mandatory baseline.
* Microsoft 365 registered as a critical cloud supplier in `ISO27001-open-toolkit` (`03-registers/reg-03-suppliers-inventory.csv`).

---

## 3. Implementation Steps

### 3.1 Privileged Account Separation & Break-Glass Hygiene (`PR.AA-01`, `PR.AA-05`)
* **Dedicated Cloud-Only Admin Accounts (2-Account Model):** Never assign `Global Administrator` to a user's daily email account. Use dedicated cloud-only accounts (`adm.m.rossi@<tenant>.onmicrosoft.com`) with **no Exchange mailbox/license** and **phishing-resistant MFA (FIDO2 Security Key / Windows Hello for Business)**.
* **Minimize Global Admins:** Keep **2 to 4** total Global Administrators (including Break-Glass accounts); delegate daily helpdesk tasks using least-privilege roles (*Helpdesk Admin*, *Exchange Admin*, *User Admin*).
* **Two Break-Glass Accounts:** Cloud-only (`*.onmicrosoft.com`), 32+ char passwords + FIDO2 keys stored in physical safe (`SEC-SVC-09`), excluded from Conditional Access, monitored with a critical Wazuh/Purview alert on any login.

### 3.2 Mandatory MFA & Blocking Legacy Authentication (`PR.AA-03`, `A.8.5`)
* **Entra ID P1 / Business Premium — Core Conditional Access Policies (start in `Report-only` for 7 days, then `On`):**
  1. **CA-01 Block Legacy Authentication:** Block `Exchange ActiveSync` and `Other clients` (IMAP/POP3/SMTP AUTH) for all users (legacy protocols bypass MFA completely!).
  2. **CA-02 Require MFA for All Users:** Enforce Authenticator App / FIDO2 (disable SMS/Voice fallback where possible).
  3. **CA-03 Require Phishing-Resistant MFA for Admins:** Enforce FIDO2 / Passkey authentication strength for all administrative roles and require re-authentication every `4 hours` (no persistent browser sessions).
  4. **CA-04 Geo-Blocking (Named Locations):** Block sign-ins from countries where the organization has zero business operations or travel (handle temporary business travel via a time-bound exception group).
* **Entra ID Free (Business Basic/Standard):** Enable **Entra ID > Properties > Manage Security Defaults = Enabled** (blocks legacy auth and enforces MFA automatically).

### 3.3 OAuth App Consent, Exchange Forwarding & SharePoint Sharing (`A.8.12`)
Block the most common post-phishing persistence and exfiltration (`IS-1`) techniques:
* **Restrict User OAuth App Consent:** In **Entra ID > Enterprise Applications > Consent and permissions**, set *User consent for applications* to **Do not allow user consent** (or allow only Microsoft-verified publishers for low-impact permissions) and enable the **Admin consent workflow** so IT reviews every third-party SaaS and Shadow AI integration (`POL-06`, `POL-07`).
* **Block Automatic External Email Forwarding:** In **Microsoft 365 Defender > Policies & rules > Threat policies > Anti-spam outbound policy**, set *Automatic forwarding rules* to **Off – Forwarding is disabled** (stops attackers from silently forwarding compromised mailboxes outside the company!).
* **SharePoint & OneDrive External Sharing:** Under **SharePoint Admin Center > Policies > Sharing**, disable anonymous **"Anyone" links** (require *Specific people* / authenticated guests), set default link scope to *Specific people*, and enforce automatic expiration (e.g., 30 days) on external links.

### 3.4 Unified Audit Logging & Independent M365 Backups (`PR.PS-04`, `PR.DS-11`)
* Confirm **Microsoft Purview Unified Audit Log** ingestion is enabled (default retention: 180 days on Standard, 1 year on Audit Premium).
* Ensure **Veeam Backup for Microsoft 365 (`VB365`)** or equivalent independent backup (`SEC-WIN-04` / `TECH-BRIDGE-05`) backs up Exchange, SharePoint, OneDrive, and Teams off-tenant using certificate-based Entra ID Modern Auth.

---

## 4. Verification & Audit Evidence

Run these **read-only** Microsoft Graph / Exchange Online PowerShell checks quarterly (`PROC-04`) and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```powershell
# Requires Microsoft.Graph & ExchangeOnlineManagement modules (read-only scopes)
Connect-MgGraph -Scopes "Policy.Read.All","Directory.Read.All","RoleManagement.Read.Directory","UserAuthenticationMethod.Read.All"

# 1. Audit Global Administrator role members (expect 2–4 cloud-only accounts, zero daily email accounts)
$gaRole = Get-MgDirectoryRole -Filter "DisplayName eq 'Global Administrator'"
Get-MgDirectoryRoleMember -DirectoryRoleId $gaRole.Id | ForEach-Object {
  Get-MgUser -UserId $_.Id -ErrorAction SilentlyContinue | Select-Object DisplayName, UserPrincipalName, AccountEnabled
}

# 2. Export active Conditional Access policies (verify Block Legacy Auth & Require MFA are 'enabled')
Get-MgIdentityConditionalAccessPolicy | Select-Object DisplayName, State

# 3. Verify Security Defaults status (only if not using Conditional Access)
Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy | Select-Object IsEnabled

# 4. Exchange Online: verify Unified Audit Log enabled & Automatic External Forwarding blocked
Connect-ExchangeOnline -ShowBanner:$false
Get-AdminAuditLogConfig | Select-Object UnifiedAuditLogIngestionEnabled
Get-HostedOutboundSpamFilterPolicy | Select-Object Name, AutoForwardingMode
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **MFA & Legacy Auth (`PR.AA-03`)** | CA policies `enabled` (or Security Defaults `True`); 100% users registered for MFA | `Get-MgIdentityConditionalAccessPolicy` + Entra MFA Registration report |
| **Global Admin Hygiene (`PROC-04`)** | 2–4 cloud-only accounts; zero daily user accounts with Global Admin | Quarterly Global Admin membership export |
| **OAuth & Auto-Forwarding (`A.8.12`)** | User OAuth consent restricted; `AutoForwardingMode = Off`; anonymous SharePoint links disabled | PowerShell outputs + Admin Center screenshots |
| **Unified Audit & Secure Score** | `UnifiedAuditLogIngestionEnabled = True`; Secure Score tracked quarterly | Microsoft Secure Score PDF export + VB365 backup logs |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM (`office365` Wodle):** Enable Wazuh's official **`<office365>`** module on the Wazuh Manager (`/var/ossec/etc/ossec.conf`, authenticated via a read-only Entra ID App Registration) to pull `Audit.AzureActiveDirectory`, `Audit.Exchange`, `Audit.SharePoint`, and `Audit.General` logs into your SIEM—alerting immediately on:
  * **Any sign-in to a Break-Glass account** (Critical!).
  * New **Inbox forwarding/deletion rules** (classic BEC indicator `IS-1`).
  * New **Global Admin** role assignments or **OAuth app consent** grants.
  * Impossible-travel / foreign-country sign-ins and mass SharePoint downloads (`IS-1`).
* **Alert Policies:** Enable Microsoft Purview Alert Policies forwarding critical alerts to the CSIRT Referent mailbox/channel (`PROC-01`).

---

## 6. Rollback & Troubleshooting

1. **Multifunction printer / ERP server breaks after blocking Legacy SMTP AUTH:** Migrate the device to **OAuth 2.0**, **Exchange Online Direct Send / High Volume Email**, or an internal authenticated SMTP relay (`VLAN 20`) rather than re-enabling Legacy Auth globally.
2. **Locked out by a Conditional Access policy:** Sign in using one of the two excluded **Break-Glass accounts** (FIDO2 key from physical safe), switch the faulty CA policy back to `Report-only`, document the incident, and test again on a pilot group.

**Common Pitfalls:**
* Leaving `Global Administrator` assigned to the IT Manager's daily Outlook mailbox (one phished session compromises the entire tenant).
* Turning on Conditional Access without excluding two tested Break-Glass accounts.
* Relying on Microsoft 365's 30-day Recycle Bin as a "backup" (does not satisfy `A.8.13` / `PR.DS-11` — use VB365 per `SEC-WIN-04`).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 5.4 / 6.5:** 2–4 cloud-only Global Admins (no daily mailboxes) with phishing-resistant MFA; 2 Break-Glass accounts tested and stored in physical safe.
- [ ] **CIS v8.1 6.3 (`PR.AA-03`):** Conditional Access (or Security Defaults) enforces MFA for 100% of users, blocks Legacy Auth, and applies Geo-Blocking.
- [ ] **Exfiltration Prevention (`A.8.12`):** User OAuth app consent restricted, automatic external email forwarding `Off`, and anonymous SharePoint `"Anyone"` links disabled.
- [ ] **CIS v8.1 8.2 / 11.2:** Unified Audit Log enabled & ingested by Wazuh `<office365>` wodle; independent M365 backups active (`SEC-WIN-04` / `PROC-02`).
- [ ] Tenant registered in `ISO27001-open-toolkit` (`03-registers/reg-03-suppliers-inventory.csv`) and quarterly `PROC-04` review scheduled.

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Email Security: SPF, DKIM, DMARC & MTA-STS](sec-cld-02-email-security-spf-dkim-dmarc.md) · [Windows Backup (Veeam VBR & VB365)](../20-windows-core/sec-win-04-backup-veeam-vbr.md) · [Windows Endpoints & EDR](../20-windows-core/sec-win-06-endpoints-workstations-edr.md) · [Bastion & Vaultwarden](../30-services-applications/sec-svc-09-bastion-vaultwarden.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/immutable-backup-veeam-m365.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/immutable-backup-veeam-m365.md) · [`pol-06-supply-chain-security.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/01-policies/pol-06-supply-chain-security.md) · [`pol-07-ai-governance-and-acceptable-use.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/01-policies/pol-07-ai-governance-and-acceptable-use.md)
* **Official Docs:** [CIS Microsoft 365 Foundations Benchmark](https://www.cisecurity.org/benchmark/microsoft_365) · [Wazuh Documentation — Monitoring Microsoft 365](https://documentation.wazuh.com/current/cloud-security/office365/index.html)

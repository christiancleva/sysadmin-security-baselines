---
id: SEC-SVC-01
title: "Microsoft Active Directory Domain Services (AD DS) Hardening Baseline"
domain: "30-services-applications"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Windows Server 2022 / 2025 (Active Directory Domain Services)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-04", "POL-05"]
isms_procedure: ["PROC-04", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-01"]
iso_27001_2022: ["A.5.15", "A.5.16", "A.5.17", "A.5.18", "A.8.2", "A.8.5", "A.8.9", "A.8.15", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
  - "D.Lgs. 138/2024 Art. 24.2.l"
acn_annex1: ["PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-02", "PR.PS-04", "DE.CM-01"]
gdpr: ["Art. 32"]
cis_v8_1: ["5.1", "5.2", "5.4", "6.1", "6.5", "13.1"]
nist_csf_2: ["PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-02", "PR.IR-02", "PR.PS-01", "DE.CM-01"]
tags:
  - hardening
  - baseline
  - identity
  - active-directory
  - kerberos
  - gpo
---

# Microsoft Active Directory Domain Services — AD DS (`SEC-SVC-01`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-04` (User Lifecycle & Access Review), `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`; ISO/IEC 27001:2022: `A.5.15–A.5.18`, `A.8.2`, `A.8.5`, `A.8.9`, `A.8.15`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.c/h/i/l`; ACN Annex 1: `PR.AA-01`, `PR.AA-03`, `PR.AA-05`, `PR.DS-02`, `PR.PS-04`, `DE.CM-01`.

## 1. Objective & Scope

Active Directory Domain Services (AD DS) is the Tier-0 identity control plane of Windows infrastructures. Compromise of a Domain Controller or Domain Admin credential grants complete control over every joined server and workstation. This playbook enforces the **Tiered Administration Model**, **2-account separation**, **MFA on Tier-0**, Kerberos AES-256 hardening, **LDAP Signing & Channel Binding**, **Protected Users**, **gMSA**, and **AD Recycle Bin** resilience.

* **In Scope:** Tiered OU/GPO model, privileged account hygiene, Kerberos / `krbtgt` rotation, LDAP Signing & Channel Binding, SMB Signing, gMSA service accounts, AD Recycle Bin, and AD audit telemetry.
* **Out of Scope:** Member server BitLocker/LAPS/local policies (see [Windows BitLocker & Security Policies](../20-windows-core/sec-win-02-bitlocker-policies.md)), Sysmon/Wazuh Windows Agent setup (see [Windows Logging & Wazuh Agent](../20-windows-core/sec-win-05-logging-wazuh-agent.md)), and Samba AD DC (see [Samba AD DC](sec-svc-02-samba-ad-dc.md)).
* **Tested On:** Windows Server 2022 / 2025 (Domain/Forest Functional Level `Windows2016` or higher).

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Test GPO and protocol restrictions in a staging OU first.** Enforcing LDAP Signing, LDAP Channel Binding, or Kerberos AES-only before auditing legacy applications (printers, ERP connectors, appliances) can break authentication immediately. Never restore a Domain Controller via hypervisor snapshot (USN rollback risk) — always use System State / AD-aware backups (`PROC-02`).

* Domain Admin / Enterprise Admin privileges on a dedicated Privileged Access Workstation (PAW) or hardened Management Jump-Host.
* Verified **AD System State backup** (see [Windows Backup (Veeam VBR)](../20-windows-core/sec-win-04-backup-veeam-vbr.md)) before modifying Forest/Domain policies or rotating `krbtgt`.
* Separate OU structure: `OU=Tier0-DomainControllers`, `OU=Tier1-Servers`, `OU=Tier2-Workstations`.

---

## 3. Implementation Steps

### 3.1 Tiered Administration & 2-Account Separation (`PR.AA-01`, `PR.AA-05`)
* **Dedicated Privileged Accounts (2-Account Model):** Every IT administrator holds a standard unprivileged account (`m.rossi`) for email/browsing and a separate privileged account (`adm.m.rossi`) with **no email inbox** and **no internet browsing**.
* **Enforce Tier Boundaries via GPO (*User Rights Assignment*):**
  * **Tier 0 (Domain Controllers & PKI):** Only `Domain Admins` / `Enterprise Admins` logging in exclusively from a hardened PAW / Jump-Host with **MFA** (Windows Hello for Business, FIDO2, or PrivacyIDEA/Duo/Entra ID MFA per `PR.AA-03`).
  * **Tier 1 (Member Servers — SQL, ERP, File):** Apply a GPO denying `Domain Admins` interactive/RDP/network logon (`Deny log on locally`, `Deny log on through Remote Desktop Services`) on Tier-1 and Tier-2 OUs so Tier-0 hashes are never cached on lower-trust hosts.
  * **Tier 2 (Workstations):** Managed via dedicated Tier-2 admin accounts and **Windows LAPS** (never Domain Admins).
* **Service Accounts:** Replace user-based service accounts with **Group Managed Service Accounts (`gMSA`)** wherever supported (SQL Server, IIS, ERP services) to eliminate static, Kerberoastable passwords.

### 3.2 Kerberos, `Protected Users` & `krbtgt` Rotation (`A.8.24`, `PR.AA-03`)
* **Protected Users Group:** Add all human `Domain Admins`, `Enterprise Admins`, and Tier-0 accounts to the built-in **`Protected Users`** group (blocks NTLM, DES/RC4 Kerberos, delegation, and offline credential caching).
* **Disable Legacy Kerberos Ciphers:** Via GPO (*Network security: Configure encryption types allowed for Kerberos*), enable **AES128_HMAC_SHA1** and **AES256_HMAC_SHA1** only (disable DES and RC4 after verifying no legacy service accounts depend on RC4).
* **Rotate `krbtgt` Twice a Year (Two-Step Procedure):** Reset `krbtgt` using the official Microsoft `New-KrbtgtKeys.ps1` script — wait **at least 10+ hours** (longer than max TGT lifetime) between the first and second reset so active Kerberos tickets do not break domain-wide authentication.
* **Password Policy & Fine-Grained PSOs (`A.5.17`):** Default Domain Policy minimum **14 characters**, lockout threshold **5** (15–30 min); apply a Fine-Grained Password Policy (PSO) requiring **16+ characters** for privileged groups.

### 3.3 LDAP Signing, Channel Binding & AD Recycle Bin (`PR.DS-02`, `A.5.30`)
Enforce encrypted/signed directory traffic to prevent NTLM-to-LDAP relay attacks, and enable the AD Recycle Bin (irreversible, one-time forest change) for rapid accidental-deletion recovery:

```powershell
# 1. Enforce LDAP Server Signing (2 = Require signing) & Channel Binding (2 = Always) on Domain Controllers
#    (Audit Event IDs 2889 and 3039 first before switching from 1 to 2!)
$ntdsPath = "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
Set-ItemProperty -Path $ntdsPath -Name "LDAPServerIntegrity" -Value 2 -Type DWord
Set-ItemProperty -Path $ntdsPath -Name "LdapEnforceChannelBinding" -Value 2 -Type DWord

# 2. Enable AD Recycle Bin (requires Enterprise Admin; irreversible forest-wide feature)
$forest = (Get-ADForest).RootDomain
Enable-ADOptionalFeature 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target $forest
```

* **ADCS Hygiene (if Active Directory Certificate Services is deployed):** Audit certificate templates periodically (e.g., `Certify` / `Locksmith`) to eliminate **ESC1–ESC8** misconfigurations (enrollee-supplies-subject + client authentication, overly broad enrollment ACLs, HTTP Web Enrollment without EPA).

---

## 4. Verification & Audit Evidence

Run these **read-only** PowerShell commands on a Domain Controller and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits (quarterly per `PROC-04`).

```powershell
# 1. Verify Domain/Forest Functional Level & AD Recycle Bin status
Get-ADDomain | Select-Object DNSRoot, DomainMode
Get-ADOptionalFeature -Filter 'Name -like "Recycle Bin Feature"' | Select-Object Name, EnabledScopes

# 2. Audit Domain Admins, Enterprise Admins, and Protected Users membership
Get-ADGroupMember "Domain Admins" -Recursive | Select-Object SamAccountName, Name, ObjectClass
Get-ADGroupMember "Protected Users" -Recursive | Select-Object SamAccountName, Name

# 3. Check privileged accounts with PasswordNeverExpires or inactive > 90 days
$cutoff = (Get-Date).AddDays(-90)
Get-ADUser -Filter 'Enabled -eq $true' -Properties MemberOf, PasswordNeverExpires, LastLogonDate |
  Where-Object { $_.MemberOf -match "Admins" -and ($_.PasswordNeverExpires -or $_.LastLogonDate -lt $cutoff) } |
  Select-Object SamAccountName, PasswordNeverExpires, LastLogonDate

# 4. Verify krbtgt password last set date (target: < 180 days)
Get-ADUser -Identity "krbtgt" -Properties PasswordLastSet | Select-Object Name, PasswordLastSet

# 5. Verify LDAP Signing & Channel Binding on DC
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" |
  Select-Object LDAPServerIntegrity, LdapEnforceChannelBinding
```

* **Automated Read-Only Audit Script:** Run [`audit_ad_baseline.ps1`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/windows/audit_ad_baseline.ps1) from `ISO27001-open-toolkit` quarterly (`PROC-04`) to automatically export privileged group members, inactive enabled accounts (`> 90d`), weak password flags, Default Domain Policy, and Fine-Grained PSOs to timestamped CSV evidence.

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Privileged Group Review (`PROC-04`)** | Minimal named admin accounts; zero shared accounts; Tier-0 in `Protected Users` | Quarterly CSV from `audit_ad_baseline.ps1` |
| **Password Policy & PSOs** | Default `>= 14` chars, Privileged PSO `>= 16` chars, lockout `5` | Output of `audit_ad_baseline.ps1` + `Get-GPOReport` |
| **`krbtgt` Hygiene** | `PasswordLastSet` `< 180 days` | Output of `Get-ADUser krbtgt` |
| **LDAP Signing & Recycle Bin** | `LDAPServerIntegrity = 2`, `LdapEnforceChannelBinding = 2`, Recycle Bin enabled | Output of Registry & `Get-ADOptionalFeature` |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Deploy [`local_rules_nis2_iso27001.xml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/wazuh/local_rules_nis2_iso27001.xml) on the Wazuh Manager alongside [Windows Logging & Wazuh Agent](../20-windows-core/sec-win-05-logging-wazuh-agent.md) on every Domain Controller:
  * **`100105`**: Privileged AD group changes (**Event IDs `4728` / `4732`** — e.g., `Domain Admins`, `Enterprise Admins`).
  * **`100106`**: Security Audit Log cleared (**Event ID `1102`**).
  * **`100107`**: New AD user account created (**Event ID `4720`**).
  * Also alert on **Event ID `4740`** (account lockout), **`4769`** with RC4 encryption type `0x17` (Kerberoasting indicator), and **`4662`** (`DS-Replication-Get-Changes-All` — DCSync indicator).
* **Zabbix:** Apply [`template_nis2_windows_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_windows_compliance.yaml) to monitor `NTDS`, `DNS`, `DFSR`, `WazuhSvc`, `WinDefend`, and PDC NTP drift (`> 5s`).

---

## 6. Rollback & Troubleshooting

1. **Legacy LDAP client fails after enforcing LDAP Signing/Channel Binding:**
   * Inspect **Directory Service** Event Log for **Event ID `2889`** (unsigned LDAP bind) and **`3039`** (missing channel binding) to identify the exact client IP.
   * Reconfigure the client to use **LDAPS (`636/tcp`)** or **StartTLS** with valid certificates; only temporarily revert `LDAPServerIntegrity` to `1` during remediation while logging an exception in `reg-02`.
2. **Admin locked out after adding to `Protected Users`:**
   * `Protected Users` requires Kerberos (FQDN/hostname, not raw IP address) and rejects NTLM. Connect using the server's FQDN (e.g., `dc01.corp.local`) rather than its IP.

**Common Pitfalls:**
* Resetting `krbtgt` twice in rapid succession (< 10 hours apart) — immediately invalidates all active TGTs across the domain.
* Allowing `Domain Admins` to RDP into standard workstations or member servers (exposes Tier-0 credentials in LSASS memory).
* Restoring a Domain Controller from a Proxmox snapshot after a failed change instead of using AD-aware System State restore (causes USN rollback and breaks replication).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 5.1 / 5.4:** Tiered Administration Model and 2-account separation active; GPO blocks Tier-0 logon on Tier-1/Tier-2 hosts; gMSA used for Windows services.
- [ ] **CIS v8.1 6.5:** MFA enforced on Tier-0 / DC administrative logons (`PR.AA-03`); Tier-0 admins enrolled in `Protected Users`.
- [ ] **CIS v8.1 5.2 / 6.1:** Default Domain Policy `>= 14` chars, Privileged PSO `>= 16` chars, Lockout `5`, and quarterly `audit_ad_baseline.ps1` review scheduled (`PROC-04`).
- [ ] **Kerberos & LDAP:** AES-only Kerberos configured, `krbtgt` rotated (`< 180d`), LDAP Signing & Channel Binding enforced (`= 2`), and AD Recycle Bin enabled.
- [ ] **CIS v8.1 13.1:** Wazuh rules `100105–100107` and Zabbix `template_nis2_windows_compliance.yaml` active on all Domain Controllers.
- [ ] Baseline validated in staging and Domain Controllers registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Windows BitLocker & Security Policies](../20-windows-core/sec-win-02-bitlocker-policies.md) · [Windows Logging & Wazuh Agent](../20-windows-core/sec-win-05-logging-wazuh-agent.md) · [Samba AD DC](sec-svc-02-samba-ad-dc.md) · [SQL Server (Windows)](sec-svc-03-sql-server-windows.md) · [TeamSystem & ERP Security](sec-svc-08-teamsystem-erp.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md) · [`audit_ad_baseline.ps1`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/windows/audit_ad_baseline.ps1)
* **Vendor Docs:** [Microsoft Learn — Securing Active Directory](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory) · [CIS Microsoft Windows Server Benchmarks](https://www.cisecurity.org/cis-benchmarks)

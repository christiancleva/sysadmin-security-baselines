---
id: SEC-SVC-08
title: "TeamSystem & Enterprise ERP Hardening Baseline"
domain: "30-services-applications"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "TeamSystem Enterprise / Alyante / Gamma / Polyedro (Windows Server + SQL Server)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03", "POL-04", "POL-05", "POL-06"]
isms_procedure: ["PROC-02", "PROC-03", "PROC-04", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-01", "TECH-BRIDGE-05"]
iso_27001_2022: ["A.5.15", "A.5.18", "A.5.19", "A.5.20", "A.5.30", "A.8.2", "A.8.5", "A.8.13", "A.8.15", "A.8.22", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.d"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
  - "D.Lgs. 138/2024 Art. 24.2.l"
acn_annex1: ["GV.SC-05", "PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-01", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-04", "RC.RP-01"]
gdpr: ["Art. 32", "Art. 33", "Art. 35"]
cis_v8_1: ["3.1", "3.10", "3.11", "4.1", "5.4", "6.1", "6.5", "15.1"]
nist_csf_2: ["GV.SC-05", "PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-01", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-01", "PR.PS-04", "RC.RP-01"]
tags:
  - hardening
  - baseline
  - erp
  - teamsystem
  - supply-chain
  - finance
---

# TeamSystem & Enterprise ERP Hardening Baseline (`SEC-SVC-08`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network), `POL-06` (Supply Chain & Cloud); Procedures: `PROC-02`, `PROC-03`, `PROC-04`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`, `TECH-BRIDGE-05`; ISO/IEC 27001:2022: `A.5.15`, `A.5.18–A.5.20`, `A.5.30`, `A.8.2`, `A.8.5`, `A.8.13`, `A.8.15`, `A.8.22`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.a/c/d/h/i/l`; ACN Annex 1: `GV.SC-05`, `PR.AA-01`, `PR.AA-03`, `PR.AA-05`, `PR.DS-01`, `PR.DS-02`, `PR.DS-11`, `PR.IR-01`, `PR.PS-04`, `RC.RP-01`.

## 1. Objective & Scope

The Enterprise Resource Planning (ERP) platform (e.g., **TeamSystem**) is typically the financial and operational "crown jewel" of an Italian SME, concentrating invoicing, payroll/HR data, IBANs, and customer/supplier PII. Compromise triggers both **GDPR Art. 33** breach obligations and **NIS2 `IS-1`/`IS-2`/`IS-3`** significant-incident impacts. This playbook secures ERP identity/MFA, VLAN isolation, service accounts, document repositories, **vendor/partner remote support governance (`POL-06` / `PROC-03`)**, and SIEM monitoring.

* **In Scope:** ERP authentication/MFA & session timeouts, VLAN & firewall isolation, least-privilege service accounts, encrypted attachment/document storage, vendor remote-support access controls, and Wazuh FIM/audit alerting.
* **Out of Scope:** SQL Server database engine hardening (see [SQL Server (Windows)](sec-svc-03-sql-server-windows.md)), Windows OS/BitLocker hardening (see [Windows BitLocker & Security Policies](../20-windows-core/sec-win-02-bitlocker-policies.md)), and Veeam immutable backup setup (see [Windows Backup (Veeam VBR)](../20-windows-core/sec-win-04-backup-veeam-vbr.md)).
* **Tested On:** TeamSystem Enterprise / Polyedro / Gamma deployments on Windows Server 2022 / 2025 + SQL Server 2019 / 2022.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Coordinate service-account and firewall changes with your TeamSystem integrator in a staging environment first.** Changing the ERP Windows service account or restricting NTFS ACLs on shared document folders without testing can halt fiscal invoicing (SDI) or batch jobs. Take a verified Veeam application-aware backup (`SEC-WIN-04`) before applying hardening changes.

* Administrative access to the ERP Application Server, SQL Server, and Active Directory.
* Current vendor/partner entry documented in `ISO27001-open-toolkit` (`03-registers/reg-03-suppliers-inventory.csv`) per `PROC-03`.
* Dedicated **Production / ERP VLAN (`VLAN 20`)** separated from user workstations (`VLAN 40`) and guest networks.

---

## 3. Implementation Steps

### 3.1 Identity, MFA & Session Governance (`PR.AA-01`, `PR.AA-03`, `PR.AA-05`)
* **Directory Integration & Named Accounts:** Integrate ERP logins with Active Directory / SSO wherever supported. Eliminate shared generic ERP accounts (`CONTABILITA`, `ADMIN`, `UFFICIO`) so every accounting and HR transaction is attributable to a named individual.
* **MFA Enforcement (`PR.AA-03`):** Enforce **MFA** for all remote ERP access (VPN + MFA per [VPN WireGuard & OpenVPN](../40-network-connectivity/sec-net-02-vpn-wireguard-openvpn.md), RD Gateway/Web portal with MFA, or Polyedro/cloud IdP MFA).
* **Session Timeout & RBAC:** Configure automatic idle session lock/logout (**15 minutes**), enforce Segregation of Duties (e.g., separate invoice creation vs. bank payment approval), and run **quarterly ghost-user reviews** (`PROC-04`) reconciling active ERP users against HR/AD leavers.

### 3.2 Network Isolation & Least-Privilege Service Account (`PR.IR-01`, `A.8.2`)
* **VLAN & Firewall Scoping:** Place the TeamSystem Application Server and SQL Server in `VLAN 20`. Allow **only** authorized Finance/Operations workstation subnets to reach strictly required ERP web/client ports (`443/tcp` via reverse proxy or explicit app ports); block direct user-workstation access to the SQL Server (`1433/tcp`) unless a legacy fat client explicitly requires it (if so, document the compensating control in `reg-02`).
* **Dedicated Service Account:** Run TeamSystem Windows services under a dedicated **gMSA** or low-privilege AD service account granted only `Log on as a service` and explicit NTFS permissions on ERP folders—**never** `Domain Admins` or `LocalSystem` unless strictly vendor-mandated.

### 3.3 Data Protection & Encrypted Document Storage (`PR.DS-01`, `PR.DS-02`)
* **Encryption in Transit:** Terminate web-based ERP portals behind TLS 1.2/1.3 (see [Nginx Reverse Proxy & TLS](sec-svc-07-nginx-reverse-proxy-tls.md)) and enforce SQL Server Force Encryption (`SEC-SVC-03`).
* **Encrypted Document/Attachment Shares:** Store PDFs, XML electronic invoices, payroll documents, and contracts on a BitLocker-encrypted volume (`SEC-WIN-02`) with strict NTFS/SMB3-signed shares (`Access-Based Enumeration` enabled; no `Everyone` permissions).
* **Credential Hygiene:** Audit `web.config`, `.ini`, and batch scripts for hardcoded plaintext SQL/SMTP passwords; migrate to Windows Integrated Auth / gMSA or encrypted configuration sections.

### 3.4 Third-Party Vendor & Remote Support Governance (`POL-06`, `PROC-03`, `GV.SC-05`)
TeamSystem local partners and software support technicians frequently request remote access for updates and troubleshooting—a prime **NIS2 Supply Chain (`Art. 24.2.d`)** attack vector:
* **Zero Always-On Unattended Remote Access:** Prohibit persistent, always-on TeamViewer/AnyDesk unattended agents on production ERP or SQL servers.
* **Just-in-Time (JIT) VPN + MFA:** Provision a **named** vendor VPN account (`ext.partner.name`) protected by MFA, disabled by default and enabled strictly for the duration of an approved support ticket (`PROC-03`), with session supervision or recording.
* **Contractual Security Addendum (`GV.SC-05`):** Ensure the supplier contract / DPA (`reg-03-suppliers-inventory.csv`) specifies patch SLAs for security advisories, breach notification timelines, and handling of exported database dumps during support.

---

## 4. Verification & Audit Evidence

Run these **read-only** checks quarterly (aligned with `PROC-04` and `PROC-03`) and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```powershell
# 1. Verify TeamSystem Windows services do NOT run as Domain Admin (inspect StartName)
Get-CimInstance Win32_Service | Where-Object { $_.Name -match "TeamSystem|Polyedro|Alyante|Gamma" } |
  Select-Object Name, State, StartMode, StartName

# 2. Verify no unauthorized persistent remote-support tools (TeamViewer/AnyDesk/RustDesk) are running
Get-Service | Where-Object { $_.Name -match "TeamViewer|AnyDesk|RustDesk|ScreenConnect" } |
  Select-Object Name, Status, StartType

# 3. Audit NTFS permissions on ERP installation & document repository paths
icacls "D:\TeamSystem\Documents"

# 4. Scan ERP config files for potential plaintext password keys (review output securely; do NOT archive secrets!)
Select-String -Path "C:\Program Files\TeamSystem\**\*.config","C:\Program Files\TeamSystem\**\*.ini" `
  -Pattern "Password=|Pwd=" -ErrorAction SilentlyContinue | Select-Object Filename, LineNumber
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Service Account Least Privilege** | Dedicated service account / gMSA (not `Domain Admins`) | Timestamped output of `Win32_Service` check |
| **Zero Persistent Vendor Tools** | Empty output (or documented, disabled-by-default JIT process) | Output of `Get-Service` + VPN access logs (`PROC-03`) |
| **Ghost-User Reconciliation (`PROC-04`)** | 100% of active ERP users match active HR/AD employees | Quarterly ERP-vs-AD reconciliation sign-off |
| **Encrypted Storage & Backups** | BitLocker `XtsAes256` + SQL TLS + quarterly Veeam restore drill (`PROC-02`) | Restore drill report (`PROC-02`) |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM (FIM & Application Logs):** Enable real-time FIM on the TeamSystem installation and config folders in `C:\Program Files (x86)\ossec-agent\ossec.conf` (without `report_changes="yes"` on files containing connection strings) and forward ERP Windows Event / application logs ([Windows Logging & Wazuh Agent](../20-windows-core/sec-win-05-logging-wazuh-agent.md)):

```xml
<!-- Wazuh Manager (/var/ossec/etc/rules/local_rules.xml) -->
<group name="syscheck,erp,">
  <rule id="100250" level="10">
    <if_sid>550,553,554</if_sid>
    <field name="file" type="pcre2">^c:\\program files.*\\teamsystem\\</field>
    <description>ERP: Critical TeamSystem file modified/deleted — verify authorized change (SEC-SVC-08).</description>
  </rule>
</group>
```

  Correlate with **SQL Server Audit** (`SEC-SVC-03`) and **VPN logs** (`SEC-NET-02`) to alert on off-hours ERP/vendor logons and bulk data exports.
* **Zabbix:** Apply [`template_nis2_windows_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_windows_compliance.yaml) plus explicit monitoring of TeamSystem core Windows services and ERP web endpoint availability (`IS-3` SLA baseline).

---

## 6. Rollback & Troubleshooting

1. **ERP service fails to start after changing service account:** Grant `Log on as a service` (`SeServiceLogonRight`) to the service account via GPO/`secpol.msc` and verify Modify NTFS rights on the ERP temp/log/document folders and required SQL Server database roles.
2. **Electronic invoicing (SDI) or banking connector fails after firewall tightening:** Inspect firewall drop logs (`SEC-NET-01`) to whitelist strictly the documented vendor HTTPS endpoints rather than opening unrestricted outbound internet access.
3. **Emergency rollback after a failed ERP update:** Stop ERP services, restore the pre-update application-aware Veeam backup (`SEC-WIN-04`), and verify database/document consistency before reopening user access.

**Common Pitfalls:**
* Leaving an always-on TeamViewer/AnyDesk session open for the ERP partner (frequent ransomware supply-chain entry point).
* Allowing HR/Finance leavers to retain active internal ERP accounts after disabling their Active Directory login (when SSO is not used).
* Backing up the SQL database without backing up the accompanying TeamSystem PDF/XML document repository (leaves broken attachments on restore).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 5.4 / 6.1 / 6.5:** Named ERP user accounts (AD/SSO where supported), MFA on all remote access, 15-min idle timeout, least-privilege service account (non-Domain Admin), and quarterly user review (`PROC-04`).
- [ ] **CIS v8.1 3.1 / 3.10 / 3.11:** ERP & SQL isolated in `VLAN 20`, TLS 1.2/1.3 active, document shares on BitLocker-encrypted storage with strict NTFS ACLs, and zero hardcoded plaintext credentials.
- [ ] **CIS v8.1 15.1 (`POL-06`):** No persistent vendor remote-support agents; JIT named VPN + MFA process active; vendor/partner registered in `ISO27001-open-toolkit` (`03-registers/reg-03-suppliers-inventory.csv`).
- [ ] **Continuity & Monitoring:** Consistent SQL + document repository backups tested quarterly (`PROC-02`); Wazuh FIM (`rule 100250`) and Zabbix service/SLA alerts active.
- [ ] Baseline validated in staging and ERP registered as a Tier-1 critical asset in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [SQL Server (Windows)](sec-svc-03-sql-server-windows.md) · [Active Directory DS](sec-svc-01-active-directory-ds.md) · [Windows BitLocker & Security Policies](../20-windows-core/sec-win-02-bitlocker-policies.md) · [Windows Backup (Veeam VBR)](../20-windows-core/sec-win-04-backup-veeam-vbr.md) · [VPN WireGuard & OpenVPN](../40-network-connectivity/sec-net-02-vpn-wireguard-openvpn.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md) · [`04-technical-bridge/immutable-backup-veeam-m365.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/immutable-backup-veeam-m365.md)
* **Governance Registers:** `ISO27001-open-toolkit` — `01-policies/pol-06-supply-chain-security.md`, `02-procedures/proc-03-supplier-security-onboarding.md`, `03-registers/reg-03-suppliers-inventory.csv`

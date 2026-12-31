---
id: SEC-WIN-03
title: "Windows Update & Patching Hardening Baseline"
domain: "20-windows-core"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Windows Server 2022 / 2025"
  - "Windows 11 Enterprise / Pro"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-05"]
isms_procedure: ["PROC-05"]
isms_bridge: ["TECH-BRIDGE-01", "TECH-BRIDGE-06"]
iso_27001_2022: ["A.8.8", "A.8.9", "A.8.19"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.e"
  - "D.Lgs. 138/2024 Art. 24.2.f"
acn_annex1: ["ID.RA-01", "ID.RA-08", "PR.PS-02"]
gdpr: ["Art. 32"]
cis_v8_1: ["7.1", "7.2", "7.3", "7.4"]
nist_csf_2: ["ID.RA-01", "ID.RA-08", "PR.PS-02", "PR.PS-05"]
tags:
  - hardening
  - baseline
  - windows
  - patching
  - vulnerability-management
---

# Windows Update & Patching Hardening Baseline (`SEC-WIN-03`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policy: `POL-05` (Vulnerabilities & Network); Procedure: `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`, `TECH-BRIDGE-06`; ISO/IEC 27001:2022: `A.8.8`, `A.8.9`, `A.8.19`; D.Lgs. 138/2024: `Art. 24.2.e/f`; ACN Annex 1: `ID.RA-01`, `ID.RA-08`, `PR.PS-02`.

## 1. Objective & Scope

Unpatched Windows Server and endpoint vulnerabilities are among the most rapidly exploited ransomware entry vectors. This playbook defines a controlled patching baseline aligned with `POL-05` SLAs (72 hours for Critical / CISA KEV / CSIRT Italia advisories; monthly staged rollout for Patch Tuesday), Delivery Optimization hardening, VirtIO driver protection, and continuous CVE visibility via Wazuh 4.8+ Vulnerability Detection.

* **In Scope:** Windows Update GPO/Registry policies, Delivery Optimization restrictions, Microsoft product updates (SQL/.NET), staged reboot management, and Wazuh Vulnerability Detection integration.
* **Out of Scope:** Linux APT patching (see [Linux OS Updates & Repos](../10-linux-core/sec-lnx-03-os-updates-repos.md)) and active network vulnerability scanning (see [Vulnerability Management (OpenVAS)](../50-soc-monitoring/sec-soc-03-vulnerability-mgmt-openvas.md) / `SEC-SOC-03`).
* **Tested On:** Windows Server 2022 / 2025, Windows 11 Enterprise / Pro.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Snapshot or back up before Patch Tuesday.** Always test cumulative updates on a staging VM or secondary Domain Controller first, and take a verified Proxmox snapshot or Veeam backup (see [Windows Backup (Veeam VBR)](sec-win-04-backup-veeam-vbr.md)) before patching Tier-0 servers (AD DS, SQL Server, ERP).

* Local Administrator / Domain Admin privileges (GPO Editor or elevated PowerShell).
* Supported OS release only (`PR.PS-02`) — decommission or isolate any End-of-Life Windows Server (e.g., 2012 R2 / 2016 approaching EOL) and record compensating controls in `reg-02`.
* Approved maintenance window per server tier (e.g., Staging: Wednesday; Secondary/App Servers: Friday; Primary DC/ERP: Sunday 03:00).

---

## 3. Implementation Steps

### 3.1 Automatic Updates Policy (GPO / Registry)
Configure Windows Update via **GPO** (*Computer Configuration > Administrative Templates > Windows Components > Windows Update > Manage end user experience > Configure Automatic Updates*) using **Option 4 (Auto download and schedule the install)** for standard servers/endpoints, or **Option 3 (Auto download and notify for install)** for Tier-0 servers patched during supervised windows:

```powershell
# Equivalent local Registry baseline for non-domain / workgroup servers (e.g. Veeam VBR)
$auPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
New-Item -Path $auPath -Force | Out-Null

# AUOptions: 3 = Auto download & notify | 4 = Auto download & scheduled install
Set-ItemProperty -Path $auPath -Name "NoAutoUpdate" -Value 0 -Type DWord
Set-ItemProperty -Path $auPath -Name "AUOptions" -Value 4 -Type DWord
Set-ItemProperty -Path $auPath -Name "ScheduledInstallDay" -Value 1 -Type DWord   # 0=Daily, 1=Sunday
Set-ItemProperty -Path $auPath -Name "ScheduledInstallTime" -Value 3 -Type DWord  # 03:00 AM
# Prevent forced reboots while an admin is logged on during manual maintenance (1=Enabled on critical servers)
Set-ItemProperty -Path $auPath -Name "NoAutoRebootWithLoggedOnUsers" -Value 1 -Type DWord

# Enable Microsoft Update to patch SQL Server, .NET, and other Microsoft products
Set-ItemProperty -Path $auPath -Name "AllowMUUpdateService" -Value 1 -Type DWord
```

### 3.2 Driver Hygiene & Delivery Optimization Hardening
* **Exclude Uncontrolled Drivers on Virtualized Servers:** On Proxmox VE VMs, set *Do not include drivers with Windows Updates* (`ExcludeWUDriversInQualityUpdate = 1`) so Windows Update does not overwrite tested **VirtIO** storage/network drivers unexpectedly; update VirtIO drivers deliberately from the signed Fedora/Proxmox ISO during maintenance.
* **Disable P2P Internet Sharing (Delivery Optimization):** Prevent Windows from uploading or downloading update chunks to/from unknown internet peers (`DODownloadMode`): set to **`0` (HTTP only, no peering)**, **`1` (LAN peering only)**, or **`99` (Simple / direct download)** via GPO (*Computer Configuration > Administrative Templates > Windows Components > Delivery Optimization*):

```powershell
$wuPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
New-Item -Path $wuPath -Force | Out-Null
Set-ItemProperty -Path $wuPath -Name "ExcludeWUDriversInQualityUpdate" -Value 1 -Type DWord

$doPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization"
New-Item -Path $doPath -Force | Out-Null
Set-ItemProperty -Path $doPath -Name "DODownloadMode" -Value 99 -Type DWord
```

### 3.3 Reboot Discipline & Emergency Out-of-Band Patching
* **Patches take effect only after reboot:** Track pending reboots and complete them within the assigned maintenance window (within **72 hours** for Critical CVEs / CISA KEV / CSIRT Italia advisories per `POL-05`).
* **Never leave WSUS/Windows Update unmonitored:** If using an internal WSUS server, enforce TLS (`HTTPS` on `8531/tcp`) and review newly declined/superseded updates monthly.

---

## 4. Verification & Audit Evidence

Run these **read-only** PowerShell commands to verify patch currency, policy compliance, and pending reboots, and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```powershell
# 1. Inspect OS version/build (confirm supported release per PR.PS-02)
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, LastBootUpTime

# 2. List the 10 most recently installed updates (HotFixes)
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10 HotFixID, Description, InstalledOn

# 3. Verify last Windows Update install success timestamp
(New-Object -ComObject Microsoft.Update.AutoUpdate).Results | Select-Object LastSearchSuccessDate, LastInstallationSuccessDate

# 4. Check for pending reboots (expected: False outside maintenance window)
Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"

# 5. Verify Automatic Updates & Delivery Optimization policy settings
Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -ErrorAction SilentlyContinue |
  Select-Object NoAutoUpdate, AUOptions, ScheduledInstallDay, ScheduledInstallTime
Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization" -ErrorAction SilentlyContinue |
  Select-Object DODownloadMode
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Supported OS (`PR.PS-02`)** | Supported Windows Server 2022/2025 or Windows 11 build | Timestamped output of `Win32_OperatingSystem` |
| **Patch Currency** | Latest monthly Cumulative Update installed within SLA | Output of `Get-HotFix` + Wazuh Vulnerability Dashboard export |
| **Update Policy** | `AUOptions = 3` or `4`, `DODownloadMode = 0/1/99`, drivers excluded on VMs | Output of Registry / `Get-GPOReport` |
| **Reboot Hygiene** | `RebootRequired = False` (or scheduled maintenance ticket open) | Output of `Test-Path` check |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM — Vulnerability Detection (Wazuh 4.8+):** Enable `<vulnerability-detection>` on the **Wazuh Manager** (which pulls Microsoft CVE feeds via Wazuh CTI automatically) and ensure `syscollector` collects OS + hotfix inventory on every Windows Agent (`C:\Program Files (x86)\ossec-agent\ossec.conf`):

```xml
<!-- Wazuh Agent (Windows ossec.conf) -->
<wodle name="syscollector">
  <disabled>no</disabled>
  <interval>1h</interval>
  <os>yes</os>
  <packages>yes</packages>
  <hotfixes>yes</hotfixes>
</wodle>
```

  *(Legacy note: `<vulnerability-detector><provider name="msu">` applies only to pre-4.8 Wazuh Managers and is deprecated in Wazuh 4.8+.)*

* **Zabbix:** Monitor pending reboot state (`RebootRequired` registry key present `> 7 days`), `wuauserv` status, and server uptime alongside [`template_nis2_windows_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_windows_compliance.yaml).

---

## 6. Rollback & Troubleshooting

1. **Cumulative update breaks an application or service:**
   * Identify the installed KB via `Get-HotFix` and uninstall cleanly during a maintenance window:
     ```powershell
     wusa /uninstall /kb:<KB_NUMBER> /norestart
     ```
   * Alternatively, revert to the pre-patching Proxmox VM snapshot (for non-DC servers; **never** roll back an Active Directory Domain Controller via snapshot without following AD authoritative/non-authoritative restore procedures).
2. **Windows Update stuck or failing with `0x80070002` / `0x8024402f`:**
   * Check `Get-WindowsUpdateLog`, verify outbound proxy/firewall access to Microsoft Update endpoints, and reset the local cache (`Stop-Service wuauserv,bits`, rename `C:\Windows\SoftwareDistribution`, restart services).

**Common Pitfalls:**
* Rolling back an Active Directory Domain Controller via hypervisor snapshot after patching (triggers **USN rollback** and breaks AD replication).
* Allowing Windows Update to push generic VirtIO drivers on Proxmox VMs without testing.
* Leaving servers with `RebootRequired = True` for weeks, leaving critical kernel/RDP patches inactive despite appearing "installed".

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 7.1 / 7.2:** Host runs a supported Windows release (`PR.PS-02`) and reports OS + hotfixes to Wazuh `syscollector` / Vulnerability Detection.
- [ ] **CIS v8.1 7.3 / 7.4:** Automatic Updates GPO/Registry configured (`AUOptions = 3` or `4`), Microsoft product updates enabled, and Delivery Optimization restricted (`DODownloadMode = 0/1/99`).
- [ ] **Virtualization Safety:** `ExcludeWUDriversInQualityUpdate = 1` set on Proxmox VMs; pre-patch backup/snapshot workflow documented.
- [ ] **Reboot & SLA Compliance:** No overdue Critical/High KBs beyond `POL-05` SLA and no stale `RebootRequired` flags.
- [ ] Baseline validated in staging and host registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Windows BitLocker & Security Policies](sec-win-02-bitlocker-policies.md) · [Windows Backup (Veeam VBR)](sec-win-04-backup-veeam-vbr.md) · [Windows Logging & Wazuh Agent](sec-win-05-logging-wazuh-agent.md) · [Linux OS Updates & Repos](../10-linux-core/sec-lnx-03-os-updates-repos.md) · [Vulnerability Management (OpenVAS)](../50-soc-monitoring/sec-soc-03-vulnerability-mgmt-openvas.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/vulnerability-management-openvas.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/vulnerability-management-openvas.md) · [`04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md)
* **Official Docs:** [Microsoft Learn — Windows Update Management](https://learn.microsoft.com/en-us/windows/deployment/update/) · [Wazuh Documentation — Vulnerability Detection](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/index.html)

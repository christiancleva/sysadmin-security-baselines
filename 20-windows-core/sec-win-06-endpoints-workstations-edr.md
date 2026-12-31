---
id: SEC-WIN-06
title: "Windows 11 Endpoints, Laptops & Microsoft Defender EDR Hardening Baseline"
domain: "20-windows-core"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-30
applies_to:
  - "Windows 11 Pro / Enterprise (23H2 / 24H2+)"
  - "Active Directory GPO / Microsoft Intune"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-05", "POL-07"]
isms_procedure: ["PROC-04", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-01", "TECH-BRIDGE-02"]
iso_27001_2022: ["A.7.7", "A.7.9", "A.7.10", "A.8.1", "A.8.2", "A.8.7", "A.8.9", "A.8.19", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.e"
  - "D.Lgs. 138/2024 Art. 24.2.g"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
acn_annex1: ["ID.AM-01", "PR.AA-01", "PR.AA-05", "PR.DS-01", "PR.PS-02", "DE.CM-09"]
gdpr: ["Art. 32.1.a", "Art. 32.1.b"]
cis_v8_1: ["1.1", "3.11", "4.1", "4.3", "4.5", "5.4", "10.1", "10.3", "10.5"]
nist_csf_2: ["ID.AM-01", "PR.AA-01", "PR.AA-05", "PR.DS-01", "PR.PS-01", "PR.PS-02", "DE.CM-09"]
tags:
  - hardening
  - baseline
  - windows
  - endpoints
  - laptops
  - defender
  - edr
  - asr
---

# Windows 11 Endpoints, Laptops & Microsoft Defender EDR (`SEC-WIN-06`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-05` (Vulnerabilities & Network), `POL-07` (Acceptable Use Employees); Procedures: `PROC-04`, `PROC-05`; Registers: `03-registers/reg-07-endpoint-fleet-inventory.csv`; Technical Bridge: `TECH-BRIDGE-01`, `TECH-BRIDGE-02`; ISO/IEC 27001:2022: `A.7.7`, `A.7.9`, `A.7.10`, `A.8.1`, `A.8.2`, `A.8.7`, `A.8.9`, `A.8.19`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.e/g/h/i`; ACN Annex 1: `ID.AM-01`, `PR.AA-01`, `PR.AA-05`, `PR.DS-01`, `PR.PS-02`, `DE.CM-09`.

## 1. Objective & Scope

Employee workstations and mobile laptops are the primary initial-access vector for phishing, infostealers, malicious USB drives, and ransomware. This playbook translates `POL-07` and `TECH-BRIDGE-01` into concrete Windows 11 GPO/Intune controls: **zero local admin for daily users**, **100% BitLocker laptop encryption**, **USB mass-storage blocking**, **automatic screen lock**, **Microsoft Defender Antivirus + Attack Surface Reduction (ASR)** (`DE.CM-09`), and **Windows Defender Firewall** across all profiles.

* **In Scope:** Standard user enforcement & Windows LAPS, BitLocker for mobile laptops (`A.7.9`), USB removable storage restriction (`A.7.10`), automatic screen lock (`A.7.7`), Microsoft Defender + ASR rules + Tamper Protection (`DE.CM-09`), browser/macro hardening, and Windows Firewall.
* **Out of Scope:** Windows Server storage/BitLocker base controls (see [Windows BitLocker & Security Policies](sec-win-02-bitlocker-policies.md)) and Windows Update policy (see [Windows Updates & Patching](sec-win-03-updates-patching.md)).
* **Tested On:** Windows 11 Pro / Enterprise (23H2 / 24H2+), managed via AD GPO (`OU=Workstations`) or Microsoft Intune.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Deploy ASR rules in `AuditMode` first (`2`) before switching to `Block` (`1`).** Blocking Office child processes or untrusted macros without a 2-week audit phase can disrupt accounting Excel macros or ERP export plugins. Always test on a pilot workstation OU before linking GPOs company-wide.

* Active Directory GPO (`OU=Workstations`) or Microsoft Intune administrative access.
* Every corporate endpoint inventoried in `ISO27001-open-toolkit` (`03-registers/reg-07-endpoint-fleet-inventory.csv`).
* **Windows LAPS** configured (`SEC-WIN-02`) before removing standard users from the local `Administrators` group.

---

## 3. Implementation Steps

### 3.1 Zero Local Admin, Screen Lock & Software Restriction (`A.7.7`, `A.8.2`, `A.8.19`)
* **Remove Local Admin Rights:** Use GPO **Restricted Groups** (or Intune Account Protection) on `OU=Workstations` so standard employees are strictly members of `Users` (never `Administrators`)—blocking unauthorized software installs (`A.8.19`) and silently elevated infostealers. Manage local break-glass admin passwords exclusively via **Windows LAPS**.
* **Automatic Screen Lock (`A.7.7` — 5 to 10 minutes):** Via GPO (*Computer Configuration > Windows Settings > Security Settings > Local Policies > Security Options > Interactive logon: Machine inactivity limit*), set **`300`** to **`600`** seconds (`5–10 min`).
* **BitLocker Mandatory on 100% of Laptops (`A.7.9`, `PR.DS-01`):** Enforce `XtsAes256` with TPM 2.0 + AD/Entra ID Recovery Password escrow (`SEC-WIN-02`).

### 3.2 USB Removable Storage Restriction (`A.7.10`, `PR.DS-01`)
Block unauthorized USB flash drives (prevents both malware delivery and data exfiltration `IS-1`) via GPO (*Computer Configuration > Administrative Templates > System > Removable Storage Access*):
* Enable **Removable Disks: Deny execute access** (baseline for all workstations).
* Enable **Removable Disks: Deny read access** and **Deny write access** (or enforce **BitLocker To Go** write-only encryption for authorized exception groups documented in `reg-07`).
* Disable **AutoPlay / AutoRun** on all drives (`NoDriveTypeAutoRun = 255`).

### 3.3 Microsoft Defender Antivirus, ASR Rules & Firewall (`A.8.7`, `DE.CM-09`)
Harden Microsoft Defender (or equivalent enterprise EDR) via GPO (*Windows Components > Microsoft Defender Antivirus*) or Intune Endpoint Security:
* Enable **Real-Time Protection**, **Cloud-Delivered Protection (MAPS)**, **PUA Protection** (Potentially Unwanted Applications), **Network Protection** (`Enabled`), and **Tamper Protection** (prevents ransomware from disabling Defender).
* Enable **Windows Defender Firewall** (`Domain`, `Private`, and `Public` profiles all **ON**, default inbound **Block**).
* Deploy core **Attack Surface Reduction (ASR)** rules (start with `AuditMode` for 14 days, then switch to `Enabled` — requires Windows 11 Enterprise/Defender for Business or compatible GPO/Intune license; verify effective mode via `Get-MpPreference`):

```powershell
# Core Microsoft Defender hardening & high-value ASR rules (test in AuditMode first!)
Set-MpPreference -PUAProtection Enabled
Set-MpPreference -EnableNetworkProtection Enabled
Set-MpPreference -DisableRealtimeMonitoring $false

# High-value ASR Rule GUIDs:
#   3B576869-A4EC-4529-8536-B80A7769E899 : Block all Office apps from creating executable content
#   D4F940AB-401B-4EFC-AADC-AD5F3C50688A : Block all Office apps from creating child processes
#   9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2 : Block credential stealing from LSASS (lsass.exe)
#   B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4 : Block untrusted/unsigned processes running from USB
#   5BEB7EFE-FD9A-4556-801D-275E5FFC04CC : Block execution of potentially obfuscated scripts
$asrIds = @(
  "3B576869-A4EC-4529-8536-B80A7769E899",
  "D4F940AB-401B-4EFC-AADC-AD5F3C50688A",
  "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2",
  "B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4",
  "5BEB7EFE-FD9A-4556-801D-275E5FFC04CC"
)
# Use AuditMode initially; switch to Enabled after 14-day pilot validation
$asrActions = @("AuditMode","AuditMode","AuditMode","AuditMode","AuditMode")
Set-MpPreference -AttackSurfaceReductionRules_Ids $asrIds -AttackSurfaceReductionRules_Actions $asrActions
```

* **Office Macro Hardening:** Via Microsoft 365 Apps GPO, enable **Block macros from running in Office files from the Internet** (prevents Mark-of-the-Web phishing payloads).

---

## 4. Verification & Audit Evidence

Run these **read-only** PowerShell commands on a sample of corporate endpoints (or via GPO/Intune compliance reports) and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```powershell
# 1. Verify Defender Antivirus, Real-Time Protection, Tamper Protection, and signature age (< 48h)
Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled,
  IsTamperProtected, AntivirusSignatureLastUpdated, QuickScanAge

# 2. Verify PUA, Network Protection, and active ASR rules
Get-MpPreference | Select-Object PUAProtection, EnableNetworkProtection, AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions

# 3. Verify BitLocker encryption status on OS drive (100% of laptops)
Get-BitLockerVolume -MountPoint "C:" | Select-Object MountPoint, ProtectionStatus, EncryptionMethod

# 4. Verify Windows Firewall enabled on all 3 profiles (Domain, Private, Public)
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction

# 5. Audit local Administrators group (confirm standard user is NOT listed)
Get-LocalGroupMember -Group "Administrators" | Select-Object Name, PrincipalSource

# 6. Verify screen lock inactivity timeout (expect 300-600 seconds)
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name InactivityTimeoutSecs -ErrorAction SilentlyContinue
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Antimalware / EDR (`DE.CM-09`)** | `RealTimeProtectionEnabled=True`, `IsTamperProtected=True`, signatures `< 48h` | `Get-MpComputerStatus` / EDR console fleet export |
| **BitLocker Laptops (`A.7.9`)** | `ProtectionStatus=On`, `XtsAes256` on 100% of laptops | Fleet BitLocker report + `reg-07-endpoint-fleet-inventory.csv` |
| **No Local Admin & Screen Lock** | Only Tier-2 admin / LAPS in `Administrators`; `InactivityTimeoutSecs <= 600` | `Get-LocalGroupMember` + `Get-GPOReport` |
| **Firewall & USB Control (`A.7.10`)** | All 3 firewall profiles `Enabled=True` (`Block` inbound); USB policy active | `Get-NetFirewallProfile` + GPO export |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Deploy the Wazuh Agent on corporate endpoints ([Windows Logging & Wazuh Agent](sec-win-05-logging-wazuh-agent.md)) ingesting `Microsoft-Windows-Windows Defender/Operational` (**Event IDs `1116`/`1117`** malware detected/remediated, **`1118`/`1119`** quarantine failure — `IS-2` critical!, **`5001`** real-time protection disabled, **`1121`/`1122`** ASR block/audit events).
* **Zabbix / Intune:** Track antivirus health (`WinDefend`), patch currency, and fleet inventory status against `03-registers/reg-07-endpoint-fleet-inventory.csv`.

---

## 6. Rollback & Troubleshooting

1. **Accounting Excel macro or ERP export blocked by ASR rule:** Inspect `Microsoft-Windows-Windows Defender/Operational` **Event ID `1121`** to identify the exact process path and ASR GUID; add a narrowly scoped path exclusion (`Add-MpPreference -AttackSurfaceReductionOnlyExclusions`) rather than disabling the ASR rule globally.
2. **Employee legitimately needs USB drive for a vendor/client transfer:** Prefer secure encrypted file sharing (Nextcloud / SharePoint expiring link). If USB is unavoidable, add the user to a time-bound AD exception group (`SG-USB-BitLockerToGo`) enforcing encrypted-write-only USBs and log the exception.

**Common Pitfalls:**
* Leaving users as local Administrators "so they can install printers/Zoom" — single biggest cause of infostealer & ransomware outbreaks.
* Leaving Microsoft Defender running without **Tamper Protection** (trivial for elevated malware to disable).
* Failing to update `reg-07-endpoint-fleet-inventory.csv` when laptops are reassigned or retired (`SEC-STG-02`).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 5.4 / 4.3:** Standard users removed from local `Administrators`; Windows LAPS active; screen lock set to `5–10 min` (`A.7.7`).
- [ ] **CIS v8.1 3.11 (`A.7.9`):** BitLocker `XtsAes256` enabled on 100% of laptops with recovery keys escrowed in AD/Entra ID.
- [ ] **CIS v8.1 10.1 / 10.3 / 10.5 (`DE.CM-09`):** Defender Real-Time, Cloud Protection, PUA, Network Protection, Tamper Protection, and core ASR rules active; Office internet macros blocked; AutoRun disabled.
- [ ] **CIS v8.1 4.5 / `A.7.10`:** Windows Firewall active on Domain/Private/Public profiles; USB removable storage restricted via GPO/Intune.
- [ ] **CIS v8.1 1.1:** Defender Operational events forwarded to Wazuh SIEM and endpoint registered in `ISO27001-open-toolkit` (`03-registers/reg-07-endpoint-fleet-inventory.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Windows BitLocker & Security Policies](sec-win-02-bitlocker-policies.md) · [Windows Updates & Patching](sec-win-03-updates-patching.md) · [Windows Logging & Wazuh Agent](sec-win-05-logging-wazuh-agent.md) · [Secure Wiping & Hardware Decommissioning](../15-storage-nas/sec-stg-02-secure-wiping-decommissioning.md) · [Microsoft 365 & Entra ID](../60-cloud-saas/sec-cld-01-microsoft-365-entra-id.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md) · [`reg-07-endpoint-fleet-inventory.csv`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/03-registers/reg-07-endpoint-fleet-inventory.csv) · [`pol-07-acceptable-use-employees.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/01-policies/pol-07-acceptable-use-employees.md)
* **Vendor Docs:** [Microsoft Learn — Attack Surface Reduction (ASR) Rules](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction) · [CIS Microsoft Windows 11 Benchmark](https://www.cisecurity.org/cis-benchmarks)

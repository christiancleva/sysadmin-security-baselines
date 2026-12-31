---
id: SEC-WIN-02
title: "BitLocker, Local Security Policies & Protocol Hardening (Windows) Baseline"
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
isms_policy: ["POL-02", "POL-05"]
isms_procedure: ["PROC-04", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-01"]
iso_27001_2022: ["A.5.17", "A.7.7", "A.7.9", "A.7.10", "A.8.1", "A.8.2", "A.8.9", "A.8.19", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
acn_annex1: ["PR.AA-01", "PR.AA-05", "PR.DS-01", "PR.DS-02"]
gdpr: ["Art. 32.1.a"]
cis_v8_1: ["3.11", "4.1", "4.8", "5.2", "5.4"]
nist_csf_2: ["PR.AA-01", "PR.AA-05", "PR.DS-01", "PR.DS-02", "PR.PS-01"]
tags:
  - hardening
  - baseline
  - windows
  - bitlocker
  - gpo
  - laps
  - encryption
---

# BitLocker, Local Security Policies & Protocol Hardening — Windows (`SEC-WIN-02`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-04`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`; ISO/IEC 27001:2022: `A.5.17`, `A.7.7`, `A.7.9`, `A.7.10`, `A.8.1`, `A.8.2`, `A.8.9`, `A.8.19`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.a/h/i`; ACN Annex 1: `PR.AA-01`, `PR.AA-05`, `PR.DS-01`, `PR.DS-02`.

## 1. Objective & Scope

This playbook enforces volume-level encryption (**BitLocker AES-256** with TPM 2.0 / Proxmox vTPM), core account lockout and **Windows LAPS** controls, strict UAC elevation, and elimination of legacy credential-leakage protocols (**SMBv1**, **LLMNR**, **NetBIOS**, **NTLMv1**). It protects data at rest on servers and laptops (`PR.DS-01`) and blocks common internal lateral-movement vectors.

* **In Scope:** BitLocker XTS-AES-256 with TPM/vTPM & off-host recovery key escrow, Password & Account Lockout baseline, Windows LAPS, UAC hardening, Guest account disabling, and legacy network protocol disabling (SMBv1, SMB Signing, LLMNR, NetBIOS, NTLMv1).
* **Out of Scope:** Domain-wide Active Directory Kerberos/Tiering/GPO architecture (see [Active Directory DS](../30-services-applications/sec-svc-01-active-directory-ds.md) / `SEC-SVC-01`), Windows patching (see [Windows Updates & Patching](sec-win-03-updates-patching.md)), and Sysmon/Wazuh telemetry (see [Windows Logging & Wazuh Agent](sec-win-05-logging-wazuh-agent.md)).
* **Tested On:** Windows Server 2022 / 2025, Windows 11 Enterprise / Pro.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Escrow BitLocker recovery keys BEFORE rebooting.** If a TPM/vTPM state is lost or modified (e.g., UEFI update or VM restore without `tpmstate0`), Windows will refuse to boot without the 48-digit BitLocker recovery password. Store recovery keys in Active Directory / Entra ID **and** in an offline password manager before enabling encryption in production.

* Local Administrator / Domain Admin privileges (elevated PowerShell).
* Physical **TPM 2.0** enabled in UEFI, or Proxmox VE VM configured with **OVMF (UEFI)**, `efidisk0`, and **TPM State v2.0 (`tpmstate0`)**.
* Verified backup of both VM disks and `tpmstate0` / `efidisk0` (see [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md)).

---

## 3. Implementation Steps

### 3.1 BitLocker Encryption with TPM 2.0 / Proxmox vTPM (`PR.DS-01`, `A.7.9`)
Install the BitLocker feature on Windows Server (if not already present), enforce **XTS-AES-256**, add a 48-digit recovery password protector, and back it up to Active Directory or your off-host vault immediately.

```powershell
# 1. Windows Server only: install BitLocker feature (requires reboot once)
Install-WindowsFeature BitLocker -IncludeAllSubFeature -IncludeManagementTools

# 2. Enforce XTS-AES-256 via Policy registry (or GPO: Computer > Admin Templates > Windows Components > BitLocker)
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\FVE" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\FVE" -Name "EncryptionMethodWithXtsOs" -Value 7 -Type DWord
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\FVE" -Name "EncryptionMethodWithXtsFdv" -Value 7 -Type DWord

# 3. Enable BitLocker on C: with TPM + Recovery Password
Enable-BitLocker -MountPoint "C:" -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector
Add-BitLockerKeyProtector -MountPoint "C:" -RecoveryPasswordProtector

# 4. Retrieve Recovery Password and escrow to AD (domain-joined) or off-host vault (workgroup)
$kp = (Get-BitLockerVolume -MountPoint "C:").KeyProtector | Where-Object KeyProtectorType -eq "RecoveryPassword"
# Domain-joined hosts:
Backup-BitLockerKeyProtector -MountPoint "C:" -KeyProtectorId $kp.KeyProtectorId
# Workgroup hosts: record $kp.RecoveryPassword securely in Vaultwarden / offline safe, NEVER on the host disk!
```

> [!WARNING]
> **Proxmox vTPM Backup Rule:** On Proxmox VE, vTPM secrets live in the VM's `tpmstate0` disk. Always verify that PBS or Veeam backs up both `efidisk0` and `tpmstate0`, and test a restore with recovery key fallback during quarterly `PROC-02` drills.

### 3.2 Account Lockout, Password Policy, Windows LAPS & UAC (`PR.AA-01`, `PR.AA-05`)
Apply via domain GPO (or local `secpol.msc` on workgroup hosts such as Veeam VBR), matching `TECH-BRIDGE-01`:

* **Password Policy (`A.5.17`):** Minimum length **14 characters** (16+ for privileged accounts via Fine-Grained Password Policies); password complexity enabled.
* **Account Lockout Policy:**
  * Account lockout threshold: **5 invalid logon attempts**
  * Account lockout duration: **15–30 minutes**
  * Reset account lockout counter after: **15 minutes**
* **Local Admin & Guest Hygiene (`A.8.2`):**
  * Deploy **Windows LAPS** (native in Windows Server 2019+/2022/2025 & Windows 11) so every workstation and member server has a unique, automatically rotated local administrator password backed up to AD/Entra ID.
  * Disable the built-in `Guest` account (`Disable-LocalUser -Name "Guest"`) and rename the default local `Administrator` account.
  * Enforce automatic screen lock after **5–10 minutes** of inactivity (`A.7.7`) and restrict USB mass storage on endpoints via GPO (`A.7.10`) except authorized exceptions.
* **UAC Enforcement (Secure Desktop):** Set `ConsentPromptBehaviorAdmin` to **`2`** (*Prompt for consent on the secure desktop*) or **`1`** (*Prompt for credentials on the secure desktop* — strongest):

```powershell
# Harden UAC to Prompt for Credentials on Secure Desktop (1) or Consent on Secure Desktop (2)
$uacPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
Set-ItemProperty -Path $uacPath -Name "EnableLUA" -Value 1 -Type DWord
Set-ItemProperty -Path $uacPath -Name "ConsentPromptBehaviorAdmin" -Value 2 -Type DWord
Set-ItemProperty -Path $uacPath -Name "PromptOnSecureDesktop" -Value 1 -Type DWord
```

### 3.3 Legacy Network Protocol Hardening (`A.8.24`, `PR.DS-02`)
Disable legacy protocols commonly abused by **Responder** and relay attacks (SMBv1, LLMNR, NetBIOS, NTLMv1) and enforce **SMB Signing**:

```powershell
# 1. Disable SMBv1 server & client
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force

# 2. Enforce SMB Signing (prevents NTLM relay attacks)
Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force
Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force

# 3. Disable LLMNR (prevents Responder MITM spoofing)
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -Value 0 -Type DWord

# 4. Enforce NTLMv2 only (LmCompatibilityLevel = 5: Send NTLMv2 response only, refuse LM & NTLM)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LmCompatibilityLevel" -Value 5 -Type DWord

# 5. Disable NetBIOS over TCP/IP on all static-IP network adapters (NetbiosOptions = 2)
Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces" | ForEach-Object {
  Set-ItemProperty -Path $_.PSPath -Name "NetbiosOptions" -Value 2 -Type DWord
}
```

---

## 4. Verification & Audit Evidence

Run these **read-only** PowerShell commands to verify encryption, lockout, UAC, and protocol hardening, and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```powershell
# 1. Verify BitLocker protection status & encryption method
Get-BitLockerVolume | Select-Object MountPoint, ProtectionStatus, EncryptionMethod, VolumeStatus, EncryptionPercentage

# 2. Verify Account Lockout & Password policy
net accounts

# 3. Verify UAC & Guest account status
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" |
  Select-Object EnableLUA, ConsentPromptBehaviorAdmin, PromptOnSecureDesktop
Get-LocalUser -Name "Guest" | Select-Object Name, Enabled

# 4. Verify SMBv1 disabled, SMB Signing enforced, LLMNR disabled, NTLMv2-only
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, RequireSecuritySignature
Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name EnableMulticast -ErrorAction SilentlyContinue
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name LmCompatibilityLevel
```

* **Automated Read-Only Audit Script (Domain Policy & Accounts):** On Domain Controllers, run [`audit_ad_baseline.ps1`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/windows/audit_ad_baseline.ps1) from `ISO27001-open-toolkit` to extract Default Domain Policy, Fine-Grained PSOs, weak password flags, and privileged groups into timestamped CSV evidence.

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **BitLocker Active (`PR.DS-01`)** | `ProtectionStatus : On`, `EncryptionMethod : XtsAes256` | Timestamped output of `Get-BitLockerVolume` |
| **Lockout & Password Policy** | Lockout threshold `5`, min length `>= 14` | Output of `net accounts` / `audit_ad_baseline.ps1` |
| **UAC & Guest Hardening** | `EnableLUA=1`, `ConsentPromptBehaviorAdmin=1` or `2`, `Guest` disabled | Output of PowerShell checks |
| **Legacy Protocols Disabled** | `EnableSMB1Protocol=False`, `RequireSecuritySignature=True`, `EnableMulticast=0`, `LmCompatibilityLevel=5` | Output of SMB / Registry checks |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Collect the Windows `Security` and `Microsoft-Windows-BitLocker/BitLocker Management` event channels via [Windows Logging & Wazuh Agent](sec-win-05-logging-wazuh-agent.md):
  * Monitor **Event IDs `4625`** (Failed Logon), **`4740`** (Account Lockout), **`4672`** (Special Privileges Assigned), and BitLocker suspension/decryption events (**`773`**, **`774`**, **`775`**, **`849`**).
  * Use Wazuh's native **CIS Windows Server SCA policy** to continuously audit SMBv1, SMB Signing, UAC, NTLMv2, and Guest account status without fragile custom scripts.
* **Zabbix:** Apply [`template_nis2_windows_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_windows_compliance.yaml) to monitor `WinDefend` (Antimalware/EDR), `WazuhSvc`, and NTP drift.

---

## 6. Rollback & Troubleshooting

1. **BitLocker prompts for recovery key after UEFI / Proxmox upgrade:**
   * Enter the 48-digit recovery password from AD / offline vault to boot.
   * Suspend and resume BitLocker (`Suspend-BitLocker -MountPoint "C:" -RebootCount 1`, reboot, then `Resume-BitLocker -MountPoint "C:"`) to reseal the TPM PCR values.
2. **Legacy scanner or printer fails after disabling SMBv1 or NTLMv1:**
   * Do **not** re-enable SMBv1 or NTLMv1 globally. Upgrade device firmware to SMBv2/v3 + NTLMv2, or isolate the legacy device in a restricted VLAN with a dedicated relay/drop-box and document the risk exception in `reg-02`.
3. **SMB Signing breaks a legacy NAS share:**
   * Enable SMB Signing on the NAS appliance (TrueNAS/Synology/Samba all support SMB2/3 signing) before rolling out `RequireSecuritySignature` on clients.

**Common Pitfalls:**
* Enabling BitLocker without backing up the 48-digit recovery password off-host first.
* Using `Aes256` instead of `XtsAes256` (XTS-AES-256 is the modern standard resilient against ciphertext manipulation).
* Applying `LmCompatibilityLevel = 5` in a mixed environment before auditing `Event ID 4624` logs for legacy NTLMv1 clients.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 3.11:** BitLocker (`XtsAes256`) active on `C:` and sensitive data drives; 48-digit recovery password escrowed in AD and/or offline safe.
- [ ] **CIS v8.1 5.2 / 5.4:** Password length `>= 14`, Lockout threshold `5` (15–30 min), Windows LAPS deployed, `Guest` disabled, and UAC set to Secure Desktop (`1` or `2`).
- [ ] **CIS v8.1 4.1 / 4.8:** SMBv1 disabled, SMB Signing enforced, LLMNR & NetBIOS disabled, and `LmCompatibilityLevel = 5` (NTLMv2 only).
- [ ] **Monitoring & Audit:** Wazuh CIS SCA & BitLocker event channel active; `template_nis2_windows_compliance.yaml` active in Zabbix.
- [ ] Baseline validated in staging and host registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Windows Partitioning & ReFS](sec-win-01-partitioning-refs.md) · [Windows Updates & Patching](sec-win-03-updates-patching.md) · [Windows Logging & Wazuh Agent](sec-win-05-logging-wazuh-agent.md) · [Active Directory DS](../30-services-applications/sec-svc-01-active-directory-ds.md) · [Linux LUKS2 Encryption](../10-linux-core/sec-lnx-02-luks-encryption.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md) · [`audit_ad_baseline.ps1`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/windows/audit_ad_baseline.ps1)
* **Vendor Docs:** [Microsoft Learn — BitLocker Overview & Deployment](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/) · [Microsoft Learn — Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview)

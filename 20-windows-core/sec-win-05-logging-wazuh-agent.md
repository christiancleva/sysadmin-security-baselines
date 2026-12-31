---
id: SEC-WIN-05
title: "Logging, Time Sync, Sysmon & Wazuh Agent (Windows) Hardening Baseline"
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
  - "Wazuh Agent 4.x & Microsoft Sysmon"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-04", "POL-05"]
isms_procedure: ["PROC-01", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-02"]
iso_27001_2022: ["A.8.6", "A.8.7", "A.8.9", "A.8.15", "A.8.16", "A.8.17"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.b"
  - "D.Lgs. 138/2024 Art. 24.2.e"
  - "D.Lgs. 138/2024 Art. 25"
acn_annex1: ["DE.CM-01", "DE.CM-09", "PR.PS-04", "RS.MA-01", "RS.CO-02"]
gdpr: ["Art. 32.1.b", "Art. 32.1.c"]
cis_v8_1: ["8.1", "8.2", "8.3", "8.4", "8.5", "8.9", "8.11"]
nist_csf_2: ["DE.CM-01", "DE.CM-03", "DE.CM-09", "PR.PS-04", "RS.MA-01", "RS.CO-02"]
tags:
  - hardening
  - baseline
  - windows
  - logging
  - sysmon
  - wazuh
  - powershell
  - ntp
  - siem
---

# Logging, Time Sync, Sysmon & Wazuh Agent — Windows (`SEC-WIN-05`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-01` (Incident Management & CSIRT), `PROC-05`; Technical Bridge: `TECH-BRIDGE-02`; ISO/IEC 27001:2022: `A.8.6`, `A.8.7`, `A.8.9`, `A.8.15`, `A.8.16`, `A.8.17`; D.Lgs. 138/2024: `Art. 24.2.b/e`, `Art. 25`; ACN Annex 1: `DE.CM-01`, `DE.CM-09`, `PR.PS-04`, `RS.MA-01`, `RS.CO-02`.

## 1. Objective & Scope

Default Windows logging misses critical attacker behaviors such as process command lines, fileless PowerShell execution, and lateral movement. This playbook establishes **NTP clock synchronization (`A.8.17`)**, **Advanced Audit Policy**, **PowerShell Script Block Logging**, **Microsoft Sysmon**, appropriately sized local event channels, and authenticated **Wazuh Agent 4.x** telemetry forwarding to support **CSIRT Italia** incident triage (`IS-1..IS-3`).

* **In Scope:** Windows Time (`w32tm`) NTP sync, Advanced Audit Policy (`Event ID 4688` command-line logging), PowerShell Script Block & Module Logging (`Event ID 4104`), Sysmon deployment, Event Log sizing, and Wazuh Agent 4.x Windows installation/configuration.
* **Out of Scope:** Wazuh Manager & Indexer server installation (see [Wazuh Manager](../50-soc-monitoring/sec-soc-01-wazuh-manager.md) / `SEC-SOC-01`), Linux logging/auditd (see [Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)), and Active Directory GPO/Tiering design (see [Active Directory DS](../30-services-applications/sec-svc-01-active-directory-ds.md)).
* **Tested On:** Windows Server 2022 / 2025, Windows 11 Enterprise / Pro (Wazuh Agent 4.x).

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Avoid version skew and secret leakage.**
> * Always install a Wazuh Agent `.msi` matching the **exact major/minor version** of your Wazuh Manager.
> * Never pass `WAZUH_REGISTRATION_PASSWORD` interactively on a shared/logged terminal without clearing PowerShell history, or deploy via encrypted GPO/Ansible/MDM tooling.
> * Test your **Sysmon XML configuration** on a staging server first — an overly noisy Sysmon config on a busy Domain Controller or SQL Server can spike CPU and saturate SIEM ingestion.

* Local Administrator / Domain Admin privileges (elevated PowerShell).
* Reachable **Wazuh Manager** on `1514/tcp` (events) and `1515/tcp` (enrollment) with password authentication enabled.
* Authoritative internal NTP source (PDC Emulator on domain-joined hosts; internal NTP server on workgroup hosts).

---

## 3. Implementation Steps

### 3.1 Clock Synchronization (`w32tm` — ISO 27001 `A.8.17`)
Accurate timestamps across Windows and Linux hosts are mandatory for Kerberos stability and forensic CSIRT timelines.
* **Domain-Joined Hosts:** Sync automatically via **NT5DS** from the domain hierarchy; configure the **PDC Emulator** to sync against your authoritative internal NTP servers (`w32tm /config /manualpeerlist:"<NTP1>,<NTP2>" /syncfromflags:manual /reliable:YES /update`).
* **Workgroup Hosts (e.g., Veeam VBR):** Point directly to internal NTP servers:

```powershell
# Workgroup servers only: sync directly with authoritative internal NTP servers
w32tm /config /manualpeerlist:"<INTERNAL_NTP_1>,0x8 <INTERNAL_NTP_2>,0x8" /syncfromflags:manual /update
Restart-Service w32time
w32tm /resync
```

### 3.2 Advanced Audit Policy, Command-Line & PowerShell Logging
Apply via **GPO** (*Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration*) and enable **Force audit policy subcategory settings** (*Security Options*) so legacy audit categories do not override granular rules:

* **Logon/Logoff:** Success & Failure for *Logon*, *Logoff*, *Account Lockout*, and *Special Logon*.
* **Account Management:** Success & Failure for *User Account Management* (`4720`, `4726`), *Security Group Management* (`4728`, `4732`), and *Computer Account Management*.
* **Policy Change & System:** Success & Failure for *Audit Policy Change* (`4719`) and *Security State Change* / *Audit Log Cleared* (`1102`).
* **Detailed Tracking:** Success for *Process Creation* (`4688`) + enable **Include command line in process creation events**.
* **PowerShell Logging (Fileless Malware Detection — `TECH-BRIDGE-01`):** Enable **Script Block Logging** (`Event ID 4104`) and **Module Logging** (`Event ID 4103`).

```powershell
# Enable Process Creation command-line auditing (4688) and PowerShell Script Block Logging (4104)
New-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" `
  -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1 -Type DWord

New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" `
  -Name "EnableScriptBlockLogging" -Value 1 -Type DWord

New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" `
  -Name "EnableModuleLogging" -Value 1 -Type DWord
```

### 3.3 Event Log Sizing (CIS v8.1 `8.3`)
Increase local log buffers so high-volume bursts do not overwrite forensic evidence before Wazuh ships them:

```powershell
# Set Security log to 1 GB (1024 MB) on servers (2–4 GB on Domain Controllers) and Application/System to 256 MB
wevtutil sl Security /ms:1073741824 /rt:false
wevtutil sl Application /ms:268435456 /rt:false
wevtutil sl System /ms:268435456 /rt:false
```

### 3.4 Microsoft Sysmon Deployment
Deploy **Sysmon** (Sysinternals) using a tuned, community-vetted modular configuration (e.g., **Olaf Hartong `sysmon-modular`** or **SwiftOnSecurity**) to capture process lineage (`Event ID 1`), network connections (`Event ID 3`), DLL loads (`Event ID 7`), and registry persistence (`Event ID 13`):

```powershell
# Download verified Sysmon64.exe & reviewed XML config from your internal software repo, then install:
.\Sysmon64.exe -accepteula -i .\sysmonconfig-reviewed.xml

# To update rules later without reinstalling:
# .\Sysmon64.exe -c .\sysmonconfig-reviewed.xml
```

### 3.5 Wazuh Agent 4.x Installation & Channel Configuration
Install the matching **Wazuh Agent 4.x** `.msi` silently (passing the enrollment password from a secure automation variable) and configure `C:\Program Files (x86)\ossec-agent\ossec.conf` to ingest **Sysmon**, **PowerShell**, and **Defender/BitLocker** channels alongside `Security`/`Application`/`System`:

```powershell
# Silent MSI deployment (match Manager version; replace placeholders securely)
msiexec.exe /i wazuh-agent-4.x.y-1.msi /q `
  WAZUH_MANAGER="<WAZUH_MANAGER_IP>" `
  WAZUH_REGISTRATION_SERVER="<WAZUH_MANAGER_IP>" `
  WAZUH_REGISTRATION_PASSWORD="<ENROLLMENT_SECRET>" `
  WAZUH_AGENT_GROUP="windows-servers"

Start-Service WazuhSvc
```

Add the following `<localfile>` blocks inside `<ossec_config>` in `C:\Program Files (x86)\ossec-agent\ossec.conf`, then run `Restart-Service WazuhSvc`:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>

<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>

<localfile>
  <location>Microsoft-Windows-Windows Defender/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>

<localfile>
  <location>Microsoft-Windows-BitLocker/BitLocker Management</location>
  <log_format>eventchannel</log_format>
</localfile>
```

---

## 4. Verification & Audit Evidence

Run these **read-only** PowerShell commands to confirm time sync, Sysmon, PowerShell/4688 auditing, and Wazuh Agent health, and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits. *(Never run `agent-auth.exe` during an audit—it re-enrolls the agent and overwrites `client.keys`.)*

```powershell
# 1. Verify NTP synchronization (A.8.17)
w32tm /query /status

# 2. Verify Wazuh Agent, Sysmon, and Windows Defender services are Running
Get-Service -Name "WazuhSvc", "Sysmon64", "WinDefend" -ErrorAction SilentlyContinue |
  Select-Object Name, Status, StartType

# 3. Verify PowerShell Script Block Logging & 4688 Command-Line auditing
Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -ErrorAction SilentlyContinue
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -ErrorAction SilentlyContinue

# 4. Verify Security Event Log max size (bytes) and Audit Policy subcategories
wevtutil gl Security | Select-String "maxSize|enabled"
auditpol /get /category:* | Select-String "Process Creation|Logon|Security Group|Audit Policy"

# 5. Inspect Wazuh Agent log for active Manager connection (read-only)
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 25
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Time Sync (`A.8.17`)** | Valid NTP `Source` and low offset (`< 1s`) | Timestamped output of `w32tm /query /status` |
| **Services Active** | `WazuhSvc`, `Sysmon64`, `WinDefend` all `Running` / `Automatic` | Output of `Get-Service` + Wazuh Manager `agent_control -l` |
| **PowerShell & 4688 Auditing** | `EnableScriptBlockLogging = 1`, `ProcessCreationIncludeCmdLine_Enabled = 1` | Output of Registry + `auditpol` checks |
| **Event Log Capacity** | `Security` `maxSize >= 1073741824` (1 GB+; 2–4 GB on DCs) | Output of `wevtutil gl Security` |

---

## 5. Monitoring & Alerting Integration

* **Wazuh Manager (Compliance Rules):** Deploy [`local_rules_nis2_iso27001.xml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/wazuh/local_rules_nis2_iso27001.xml) from `ISO27001-open-toolkit`, which covers critical Windows security events directly:
  * **`100105`**: Privileged AD group membership changes (**Event IDs `4728` / `4732`**).
  * **`100106`**: Windows Security Audit Log cleared (**Event ID `1102`** — high-severity Indicator of Attack).
  * **`100107`**: New AD user account created (**Event ID `4720`**).
  * **`100108` / `100109`**: Disconnected Wazuh agent alert and rapid FIM burst detection (`IS-2` ransomware heuristic).
  * Alongside native Wazuh Windows/Sysmon/PowerShell rules (**`60106`**, **`92601`**, **`91802`**).
* **Zabbix:** Apply [`template_nis2_windows_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_windows_compliance.yaml) to actively monitor `WazuhSvc`, Antimalware/EDR (`WinDefend`), NTP drift (`> 5s`), heartbeat (`IS-3`), and `C:` disk capacity (`85%`/`95%`).

---

## 6. Rollback & Troubleshooting

1. **Wazuh Agent shows `Disconnected` or `Never connected`:**
   * Test TCP reachability from PowerShell: `Test-NetConnection <WAZUH_MANAGER_IP> -Port 1514` and `-Port 1515`.
   * Inspect `C:\Program Files (x86)\ossec-agent\ossec.log` for enrollment password mismatches or duplicate agent name collisions on the Manager.
2. **Sysmon causes excessive CPU or log flood on SQL/AD servers:**
   * Exclude legitimate high-frequency internal processes (e.g., `sqlservr.exe`, backup agents, antivirus engines) in your `sysmonconfig-reviewed.xml` and reload live with `Sysmon64.exe -c .\sysmonconfig-reviewed.xml`.
3. **PowerShell Script Block Logging fills `Microsoft-Windows-PowerShell/Operational`:**
   * Increase the channel max size (`wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:268435456`) rather than disabling Script Block Logging.

**Common Pitfalls:**
* Running `agent-auth.exe` as a "connectivity test" during an audit — it re-enrolls the host and can break existing agent keys.
* Leaving `Security` event log at the Windows default **20 MB** on Domain Controllers (wraps in minutes during an attack).
* Enabling `Process Creation` auditing (`4688`) without enabling `ProcessCreationIncludeCmdLine_Enabled = 1`, which hides all attacker arguments.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 8.4 / ISO `A.8.17`:** Windows Time (`w32tm`) synchronized to domain hierarchy or authoritative internal NTP servers.
- [ ] **CIS v8.1 8.1 / 8.2 / 8.3:** Advanced Audit Policy enabled (`4688` with command line, logon/lockout, group changes, `1102`); `Security` log sized `>= 1 GB` (`2–4 GB` on DCs).
- [ ] **CIS v8.1 8.5:** PowerShell Script Block (`4104`) & Module Logging enabled; **Sysmon** running with reviewed XML configuration.
- [ ] **CIS v8.1 8.9 / 8.11:** Wazuh Agent 4.x installed (version matched to Manager), reporting `Active` on Manager (`agent_control -l`), ingesting Sysmon, PowerShell, Defender, and BitLocker channels.
- [ ] **Monitoring & Compliance:** `local_rules_nis2_iso27001.xml` active on Wazuh Manager and `template_nis2_windows_compliance.yaml` active in Zabbix (`WazuhSvc`, `WinDefend`, NTP, `C:` capacity).
- [ ] Baseline validated in staging and host registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Windows BitLocker & Security Policies](sec-win-02-bitlocker-policies.md) · [Windows Updates & Patching](sec-win-03-updates-patching.md) · [Wazuh Manager](../50-soc-monitoring/sec-soc-01-wazuh-manager.md) · [Incident Response & SIEM](../50-soc-monitoring/sec-soc-02-incident-response-siem.md) · [Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/monitoring-wazuh-zabbix.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/monitoring-wazuh-zabbix.md) · [`local_rules_nis2_iso27001.xml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/wazuh/local_rules_nis2_iso27001.xml) · [`template_nis2_windows_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_windows_compliance.yaml)
* **Vendor Docs:** [Microsoft Sysinternals — Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Wazuh Documentation — Windows Agent](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html)

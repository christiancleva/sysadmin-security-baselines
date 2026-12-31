---
id: SEC-WIN-01
title: "Windows Partitioning, ReFS & Storage Hardening Baseline"
domain: "20-windows-core"
priority: P1
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Windows Server 2022 / 2025"
  - "Windows 11 Enterprise / Pro (applicable NTFS controls)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03", "POL-05"]
isms_procedure: ["PROC-05"]
isms_bridge: ["TECH-BRIDGE-01"]
iso_27001_2022: ["A.8.6", "A.8.9", "A.8.13", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.h"
acn_annex1: ["PR.DS-01", "PR.DS-11"]
gdpr: ["Art. 32.1.c"]
cis_v8_1: ["3.3", "3.11", "4.1"]
nist_csf_2: ["PR.DS-01", "PR.DS-10", "PR.PS-01"]
tags:
  - hardening
  - baseline
  - windows
  - storage
  - refs
  - ntfs
---

# Windows Partitioning, ReFS & Storage Hardening Baseline (`SEC-WIN-01`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-05` (Vulnerabilities & Network); Procedure: `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`; ISO/IEC 27001:2022: `A.8.6`, `A.8.9`, `A.8.13`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.a/c/h`; ACN Annex 1: `PR.DS-01`, `PR.DS-11`.

## 1. Objective & Scope

This playbook defines the Windows Server storage and partitioning baseline. Separating the operating system (`C:`) from application data, database files, and logs prevents a full data or log volume from crashing Windows (local DoS), simplifies backup/restore scopes, and enforces least-privilege filesystem ACLs. Where supported, **ReFS** adds block-cloning performance and resilient metadata/data integrity for File Servers and Veeam repositories.

* **In Scope:** GPT/UEFI disk layout, OS vs. Data/Log volume separation, NTFS/ReFS formatting (64 KB allocation unit for SQL/Veeam), Integrity Streams guidance, 8.3 short-name disabling, and root volume ACL hardening.
* **Out of Scope:** BitLocker volume encryption and local security policies (see [Windows BitLocker & Security Policies](sec-win-02-bitlocker-policies.md) / `SEC-WIN-02`), SQL Server engine hardening (see [SQL Server (Windows)](../30-services-applications/sec-svc-03-sql-server-windows.md)), and Veeam repository architecture (see [Windows Backup (Veeam VBR)](sec-win-04-backup-veeam-vbr.md)).
* **Tested On:** Windows Server 2022 / 2025 (on Proxmox VE UEFI + VirtIO-SCSI and bare metal).

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Formatting destroys all existing data.** Always verify the exact disk number (`Get-Disk`) and drive letter (`Get-Volume`) before initializing or formatting a volume. Take a verified VM snapshot or backup before modifying disk layouts or NTFS root permissions. Never format the Windows boot volume (`C:`) as ReFS — Windows requires **NTFS** for the OS partition.

* Local Administrator / Domain Admin privileges (elevated PowerShell session).
* UEFI firmware enabled on the physical host or Proxmox VM (`OVMF (UEFI)` + EFI disk) for **GPT** disks.
* Documented capacity plan aligned with `POL-03` and `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 3. Implementation Steps

### 3.1 Disk Layout & Role Separation (GPT / UEFI)
Always initialize disks with **GPT** (GUID Partition Table) rather than legacy MBR, and isolate workloads across dedicated virtual or physical disks so storage growth on one tier cannot starve the OS:

| Drive Letter | Recommended Role | Filesystem & Cluster Size | Indicative Size | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **`C:`** | OS & Windows Binaries only | `NTFS`, default (4 KB) | `100–120 GB` | Never store user shares, SQL DBs, or backup repositories on `C:` |
| **`D:`** | File Shares / App Data / Veeam Repo | `ReFS` (64 KB) or `NTFS` (64 KB) | Workload-dependent | ReFS 64 KB enables Fast Clone on Veeam Windows repositories |
| **`E:`** | SQL Server Data (`.mdf` / `.ndf`) | `NTFS` or `ReFS` (64 KB) | Workload-dependent | Keep Integrity Streams **OFF** on active SQL `.mdf`/`.ldf` volumes |
| **`L:`** | SQL Transaction Logs (`.ldf`) / TempDB | `NTFS` (64 KB) | Workload-dependent | Separate I/O queue and independent backup/snapshot lifecycle |

### 3.2 Volume Initialization & ReFS / NTFS Formatting
Initialize a new secondary disk with GPT and format with **64 KB** allocation units for SQL Server, large file shares, or Veeam repositories:

```powershell
# 1. Inspect available raw disks first!
Get-Disk | Select-Object Number, FriendlyName, PartitionStyle, Size, OperationalStatus

# 2. Initialize Disk 1 as GPT and create a data partition (adjust DiskNumber and DriveLetter!)
Initialize-Disk -Number 1 -PartitionStyle GPT
New-Partition -DiskNumber 1 -UseMaximumSize -DriveLetter D

# 3A. Format for File Server / Veeam Backup Repository (ReFS 64KB + Integrity Streams)
Format-Volume -DriveLetter D -FileSystem ReFS -AllocationUnitSize 65536 `
  -NewFileSystemLabel "DATA" -SetIntegrityStreams $true -Confirm:$false

# 3B. Alternative for active SQL Server Data/Logs (64KB, Integrity Streams OFF to avoid copy-on-write penalty)
# Format-Volume -DriveLetter E -FileSystem NTFS -AllocationUnitSize 65536 `
#   -NewFileSystemLabel "SQL_DATA" -Confirm:$false
```

> [!WARNING]
> **ReFS Integrity Streams & SQL Server:** ReFS Integrity Streams (`-SetIntegrityStreams $true`) are ideal for archival File Servers and Veeam repositories (especially on mirrored Storage Spaces where ReFS can auto-heal bit rot), but Microsoft advises **against** enabling Integrity Streams on active OLTP SQL Server `.mdf`/`.ldf` files due to write-amplification overhead.

### 3.3 Storage Hygiene & Root Volume ACL Hardening
Disable legacy **8.3 short filename creation** (reduces filesystem overhead and eliminates 8.3 path-traversal quirks) and strip default `Authenticated Users` / `Users` write permissions from the root of non-OS data drives so standard users cannot create arbitrary folders at `D:\`:

```powershell
# 1. Disable 8.3 short name creation system-wide (0=enable all, 1=disable all, 2=per-volume)
fsutil 8dot3name set 1

# 2. Harden root permissions on data volume D:\ (keep SYSTEM and Administrators Full Control; remove Users Create/Write)
icacls D:\ /inheritance:r
icacls D:\ /grant "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F"
# Grant scoped NTFS permissions only on explicit child folders (e.g. D:\Shares\<Department>)
```

---

## 4. Verification & Audit Evidence

Run these **read-only** PowerShell commands to confirm GPT layout, cluster sizing, Integrity Streams, 8.3 settings, and volume ACLs, and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```powershell
# 1. Verify GPT partition style on all disks
Get-Disk | Select-Object Number, FriendlyName, PartitionStyle, @{N="SizeGB";E={[math]::Round($_.Size/1GB,1)}}

# 2. Verify filesystem type, cluster size, and free space on all volumes
Get-Volume | Where-Object DriveLetter | Select-Object DriveLetter, FileSystemLabel, FileSystem, AllocationUnitSize,
  @{N="SizeGB";E={[math]::Round($_.Size/1GB,1)}}, @{N="FreePct";E={[math]::Round(($_.SizeRemaining/$_.Size)*100,1)}}

# 3. Check ReFS Integrity Streams status on ReFS volumes
Get-FileIntegrity -FileName "D:\"

# 4. Verify 8.3 short name setting (expect registry state 1 = disabled on all volumes)
fsutil 8dot3name query

# 5. Audit root ACLs on data drives (confirm Users have no write rights at root)
icacls D:\
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **GPT Layout** | `PartitionStyle : GPT` on all disks | Timestamped output of `Get-Disk` |
| **Volume Separation & Block Size** | OS on `C:` (NTFS); Data/SQL/Logs separated with `65536` allocation unit | Output of `Get-Volume` |
| **Integrity Streams** | `Enabled : True` on File Server/Backup ReFS volumes (`False` on active SQL) | Output of `Get-FileIntegrity` |
| **8.3 Disabled & Root ACLs** | `8dot3name` state `1`; only `SYSTEM` and `Administrators` at `D:\` root | Output of `fsutil` and `icacls D:\` |

---

## 5. Monitoring & Alerting Integration

* **Zabbix (Primary Capacity & Availability Monitoring):** Apply [`template_nis2_windows_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_windows_compliance.yaml) from `ISO27001-open-toolkit`, which actively monitors `C:` disk capacity (Warning `85%`, Critical `95%`) and extend filesystem discovery to all data volumes (`D:`, `E:`, `L:`) to prevent local DoS (`A.8.6`).
* **Wazuh SIEM:** Ingest Windows `System` and `Microsoft-Windows-ReFS/Operational` / `NTFS` event channels via the Wazuh Agent (see [Windows Logging & Wazuh Agent](sec-win-05-logging-wazuh-agent.md)) to alert on disk I/O errors (`Event ID 7`, `51`, `55`) and ReFS corruption/repair events (`Event ID 133`, `134`), and use FIM (`<syscheck>`) on critical share roots to detect unauthorized ACL tampering.

---

## 6. Rollback & Troubleshooting

1. **Legacy installer fails without 8.3 short names:** Re-enable per-volume mode (`fsutil 8dot3name set 2`) and enable 8.3 strictly on the affected volume (`fsutil 8dot3name set C: 0`), documenting the exception in `reg-02`.
2. **Service or application loses access to `D:\AppFolder` after root ACL hardening:** Restore explicit least-privilege NTFS grants on the specific child directory (`icacls D:\AppFolder /grant "<ServiceAccount>:(OI)(CI)M"`) rather than re-granting `Users` write access at `D:\`.
3. **ReFS volume mounts as `RAW` after an unclean power loss:** Never reformat immediately; inspect `Microsoft-Windows-ReFS/Operational` logs, verify underlying Proxmox/RAID storage health, and restore from verified backup (`PROC-02`) if corruption persists.

**Common Pitfalls:**
* Placing SQL Server databases, IIS logs, or file shares on `C:`, causing Windows crashes and failed patching when `C:` fills up.
* Enabling ReFS Integrity Streams on high-churn SQL Server `.mdf`/`.ldf` volumes, causing severe I/O degradation.
* Leaving `Authenticated Users: (CI)(S,WD,AD)` on the root of `D:\`, allowing any compromised domain user to stage tools or drop payloads at the drive root.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 4.1:** All disks initialized as **GPT**; OS (`C:`) strictly isolated from Data (`D:`), SQL Data (`E:`), and Logs (`L:`).
- [ ] **CIS v8.1 4.1:** Data/SQL/Veeam volumes formatted with **64 KB** allocation units; ReFS Integrity Streams enabled on File Server/Backup volumes (and disabled on active SQL volumes).
- [ ] **CIS v8.1 3.3:** `fsutil 8dot3name set 1` applied and `D:\` root ACLs restricted to `SYSTEM` and `Administrators`.
- [ ] **CIS v8.1 3.11:** Volume encryption verified via [Windows BitLocker & Security Policies](sec-win-02-bitlocker-policies.md) (`SEC-WIN-02`).
- [ ] Baseline validated in staging, Zabbix `85%/95%` capacity alerts active on all volumes, and server registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Windows BitLocker & Security Policies](sec-win-02-bitlocker-policies.md) · [Windows Backup (Veeam VBR)](sec-win-04-backup-veeam-vbr.md) · [Windows Logging & Wazuh Agent](sec-win-05-logging-wazuh-agent.md) · [SQL Server (Windows)](../30-services-applications/sec-svc-03-sql-server-windows.md) · [Proxmox VE](../00-hypervisors/sec-hyp-01-proxmox-ve.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md) · [`template_nis2_windows_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_windows_compliance.yaml)
* **Vendor Docs:** [Microsoft Learn — Resilient File System (ReFS) Overview](https://learn.microsoft.com/en-us/windows-server/storage/refs/refs-overview) · [CIS Microsoft Windows Server Benchmarks](https://www.cisecurity.org/cis-benchmarks)

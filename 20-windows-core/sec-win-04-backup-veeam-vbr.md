---
id: SEC-WIN-04
title: "Veeam Backup & Replication (VBR) & Hardened Repository Baseline"
domain: "20-windows-core"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Veeam Backup & Replication 12.x (Community Edition / VUL)"
  - "Veeam Backup for Microsoft 365 (VB365) Community Edition"
  - "Veeam Hardened Linux Repository (Ubuntu LTS / Debian / Veeam ISO)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03", "POL-06"]
isms_procedure: ["PROC-02"]
isms_bridge: ["TECH-BRIDGE-05"]
iso_27001_2022: ["A.5.23", "A.5.29", "A.5.30", "A.8.13", "A.8.14", "A.8.17", "A.8.22", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.d"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
  - "D.Lgs. 138/2024 Art. 24.2.l"
acn_annex1: ["ID.AM-04", "ID.IM-04", "PR.AA-01", "PR.AA-03", "PR.DS-01", "PR.DS-11", "PR.IR-01", "RC.RP-01"]
gdpr: ["Art. 32.1.a", "Art. 32.1.c"]
cis_v8_1: ["11.1", "11.2", "11.3", "11.4", "11.5"]
nist_csf_2: ["ID.AM-04", "ID.IM-04", "PR.AA-01", "PR.AA-03", "PR.DS-01", "PR.DS-11", "PR.IR-01", "RC.RP-01"]
tags:
  - hardening
  - baseline
  - windows
  - backup
  - veeam
  - immutability
  - m365
  - ransomware-resilience
---

# Veeam Backup & Replication (VBR) & Hardened Repository (`SEC-WIN-04`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-06` (Supply Chain & Cloud); Procedure: `PROC-02` (Backup & Restore Testing); Technical Bridge: `TECH-BRIDGE-05`; ISO/IEC 27001:2022: `A.5.23`, `A.5.29`, `A.5.30`, `A.8.13`, `A.8.14`, `A.8.17`, `A.8.22`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.c/d/h/i/l`; ACN Annex 1: `ID.AM-04`, `ID.IM-04`, `PR.AA-01`, `PR.AA-03`, `PR.DS-01`, `PR.DS-11`, `PR.IR-01`, `RC.RP-01`.

## 1. Objective & Scope

Veeam Backup & Replication (VBR) and Veeam Backup for Microsoft 365 (VB365) protect hybrid Windows/SQL/Proxmox servers and cloud SaaS data against ransomware and catastrophic deletion. If VBR is joined to Active Directory or writes to mutable SMB shares, a single domain compromise can wipe every recovery point. This playbook enforces **Workgroup isolation**, **console MFA**, **AES-256 encryption**, **Hardened Linux Repository (`chattr +i`) immutability**, Proxmox Worker hardening, and the **3-2-1-1-0** architecture.

* **In Scope:** VBR Server isolation (`VLAN 30`, non-domain-joined), Console MFA, Hardened Linux Repository (XFS + `chattr +i` + SSH disabled), AES-256 job & configuration backup encryption, Proxmox VE Worker RBAC, and VB365 Modern Authentication baseline.
* **Out of Scope:** Proxmox Backup Server (see [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md) / `SEC-HYP-03`) and Linux Restic file-level backups (see [Linux Backup (Restic)](../10-linux-core/sec-lnx-06-backup-restic.md)).
* **Tested On:** Veeam Backup & Replication 12.x (CE / VUL), VB365 CE, Ubuntu LTS / Veeam Hardened Repository ISO.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Store the Configuration Backup & encryption passwords off-host.** Without the Veeam Configuration Backup encryption password and job encryption passwords, encrypted `.vbk`/`.vib` restore points cannot be recovered after losing the VBR server. Archive both in an offline password manager and physical cold storage before enabling encryption.
>
> **Community Edition Licensing Limits:** VBR CE covers up to **10 workloads** and does **not** include direct S3 Object Storage / S3 Object Lock or automated SureBackup (paid VUL/Enterprise features). In VBR CE, achieve zero-license **3-2-1-1-0** immutability using an on-site **Hardened Linux Repository (XFS)** paired with a **second off-site Hardened Linux Repository** (via Backup Copy over VPN) or rotated air-gapped disks, plus quarterly manual restore tests (`PROC-02`). VB365 CE covers up to **10 users / 10 teams / 1 TB SharePoint** and supports S3 Object Storage natively.

* Dedicated Windows Server (bare metal or isolated management host) in `VLAN 30 (BACKUP)` — **not joined to AD**.
* Dedicated bare-metal Linux host for the **Hardened Linux Repository** (do **not** host the immutable repository on the same production hypervisor it backs up).
* Out-of-band console access (IPMI/iDRAC/iLO/physical) on the Linux repository host before disabling SSH permanently.

---

## 3. Implementation Steps

### 3.1 The Workgroup Rule, Console MFA & Network Isolation (`PR.AA-01`, `PR.AA-03`, `A.8.22`)
* **Never Join VBR/VB365 to Production Active Directory:** Keep the backup server in a standalone **Workgroup** inside `VLAN 30 (BACKUP)` with unique local credentials stored outside AD.
* **Enforce Console MFA:** Under **VBR Console > Users and Roles**, enable **Multi-Factor Authentication (TOTP)** for every operator account (and enable **Four-Eyes Authorization** on paid editions).
* **Restrict Administrative Access:** Allow RDP (`3389/tcp`) to the VBR server **strictly** from the Management Jump-Host (`VLAN 10`); block all access from user workstations (`VLAN 40`) and standard VPNs.
* **Encrypt Configuration Backups:** Enable encrypted daily **Configuration Backups** saved off-server (e.g., on the Hardened Linux Repository or dedicated secure target).

### 3.2 Hardened Linux Repository (`chattr +i` Immutability — `PR.DS-11`)
Deploy a dedicated bare-metal Linux server (or official **Veeam Hardened Repository ISO**) using **XFS with Reflink** so Veeam sets the kernel immutable bit (`chattr +i`) on backup files until the retention window (14–30+ days) expires:

```bash
# 1. On the dedicated Linux Repository host: format the backup volume with XFS + Reflink + CRC
mkfs.xfs -b size=4096 -m reflink=1,crc=1 /dev/sdX

# 2. Mount persistently in /etc/fstab and create a non-root service account
useradd -m -s /bin/bash veeamrepo
install -d -m 700 -o veeamrepo -g veeamrepo /mnt/veeam-repo

# 3. During VBR Repository Wizard:
#    - Add Linux Server using "Single-use credentials for hardened repository" (temporary sudo)
#    - Enable "Use fast cloning on XFS volumes"
#    - Enable "Make recent backups immutable for: 14–30 days"

# 4. IMMEDIATELY after VBR deploys the Transport Service:
#    - Revoke sudo from the temporary setup account (or delete the temporary sudo user)
#    - Permanently disable SSH (manage only via physical console / isolated IPMI on VLAN 10)
systemctl disable --now ssh
```

* **Firewall & Time Protection (`A.8.17`):** Restrict inbound access to the Linux Repository strictly to the VBR Server IP on Veeam Transport ports (`6162/tcp` and ephemeral data mover range `2500–3300/tcp`). Lock down NTP and monitor clock drift via Zabbix/Wazuh so an attacker cannot fast-forward the clock to expire immutability locks prematurely.

### 3.3 Job Encryption-at-Rest & Proxmox VE Worker Hardening (`PR.DS-01`, `A.8.24`)
* **AES-256 Backup Encryption:** Enable **Enable backup file encryption** on every Backup Job and Backup Copy Job using a unique high-entropy password archived off-host.
* **Proxmox VE Integration (Worker VMs):** When backing up Proxmox VE via VBR:
  1. Create a dedicated least-privilege Proxmox user/role scoped strictly to backup/restore privileges (`VM.Backup`, `Datastore.Audit`, etc. — never `Administrator` / `root@pam`).
  2. Place Veeam **Worker VMs** on a restricted backup network segment with **no public IP** and firewall rules permitting communication strictly with VBR and the PVE API (`8006/tcp`).
  3. Keep Worker VMs ephemeral (auto-powered-off / removed when idle) and patched via Veeam updates.

### 3.4 Microsoft 365 Backup Baseline (`VB365` — `A.5.23`)
* Cover **Exchange Online**, **SharePoint Online**, **OneDrive for Business**, and **Microsoft Teams** for all in-scope users (`reg-01-critical-assets.csv`).
* Authenticate using a dedicated **Microsoft Entra ID Application** with **certificate-based Modern Authentication** (never legacy basic auth or an MFA-exempt user account).
* Store encrypted VB365 repositories on isolated `VLAN 30` storage or S3-compatible Object Storage with **Object Lock** enabled.

---

## 4. Verification & Audit Evidence

Run these **read-only** commands on the VBR Server (PowerShell) and Linux Repository console to verify isolation, immutability, and backup integrity for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```powershell
# 1. Confirm VBR Server is NOT joined to Active Directory (PartOfDomain must be False)
Get-CimInstance Win32_ComputerSystem | Select-Object Name, Domain, PartOfDomain, Workgroup

# 2. Audit Veeam Backup Repositories & Immutability status (requires Veeam.Backup.PowerShell module)
Import-Module Veeam.Backup.PowerShell -ErrorAction SilentlyContinue
Get-VBRBackupRepository | Select-Object Name, Type, @{N="Immutable";E={$_.GetImmutabilitySettings().IsEnabled}},
  @{N="ImmutableDays";E={$_.GetImmutabilitySettings().Period}}

# 3. Audit Backup Jobs encryption status (EncryptionEnabled must be True)
Get-VBRJob | Select-Object Name, IsScheduleEnabled, @{N="Encrypted";E={$_.Options.BackupStorageOptions.EnableEncryption}}

# 4. Validate backup file integrity on demand (Veeam Backup Validator)
# & "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Validator.exe" /backup:"<JobName>" /report:"C:\Temp\val.html"
```

```bash
# On the Hardened Linux Repository (via physical/IPMI console):
# 1. Confirm SSH is disabled
systemctl is-enabled ssh 2>&1; systemctl is-active ssh 2>&1

# 2. Confirm XFS reflink is active and backup files carry the immutable attribute (+i)
xfs_info /mnt/veeam-repo | grep reflink
lsattr /mnt/veeam-repo/*/*.vbk 2>/dev/null | head -n 10
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Workgroup Isolation** | `PartOfDomain : False` (Workgroup in `VLAN 30`) | Timestamped output of `Win32_ComputerSystem` |
| **Immutability Active (`PR.DS-11`)** | `Immutable : True` (14–30+ days), `lsattr` shows `i` flag, `ssh` disabled | VBR PowerShell output + HLR console output |
| **AES-256 Encryption (`PR.DS-01`)** | `Encrypted : True` on 100% of jobs + Configuration Backup | Output of `Get-VBRJob` |
| **Console MFA (`PR.AA-03`)** | TOTP MFA enabled for all VBR/VB365 operators | Screenshot of *Users and Roles* |
| **Quarterly Restore Drill (`RC.RP-01`)** | Isolated VLAN 70 VM/DB & M365 restore tested against RTO/RPO | Completed `PROC-02` restore record |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:**
  * Configure **VBR Syslog forwarding** (and collect Windows Event Logs via [Windows Logging & Wazuh Agent](sec-win-05-logging-wazuh-agent.md)) to alert on failed backup jobs (**Event ID `190` / `29000`**), repository/immutability changes, failed local logins on the Workgroup VBR server (**`4625`**), and audit log clearing (**`1102`**, covered by `local_rules_nis2_iso27001.xml`).
  * Add a Wazuh SCA check confirming VBR remains non-domain-joined (`PartOfDomain: False`).
* **Zabbix:** Apply [`template_nis2_windows_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_windows_compliance.yaml) on the VBR Server (monitoring `VeeamBackupSvc`, `WazuhSvc`, `WinDefend`, NTP drift) and monitor the Hardened Linux Repository datastore capacity (`85%`/`95%`) and NTP drift via [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml).

---

## 6. Rollback & Troubleshooting

1. **VBR server lost or corrupted:** Rebuild a clean non-domain-joined Windows Server in `VLAN 30`, install VBR, and run **Configuration Restore** using the off-host encrypted Configuration Backup file (re-importing all jobs, credentials, and repository links).
2. **Backup job fails with `Access denied` or `Permission denied` on Hardened Linux Repository:** Verify `veeamrepo` owns `/mnt/veeam-repo`, check `veeamtransport.service` is running on the Linux host, and confirm `6162/tcp` + `2500–3300/tcp` are allowed from VBR.
3. **Locked out of VBR Console MFA:** Follow Veeam's documented local administrator MFA reset procedure via the VBR server local console and immediately re-enroll TOTP.

**Common Pitfalls:**
* Joining VBR to Active Directory "for convenience" — exposes the entire backup plane to any Domain Admin compromise.
* Leaving `sshd` enabled or keeping a persistent `sudo` user on the Hardened Linux Repository (defeats immutability if credentials are stolen).
* Attempting to use S3 Object Lock with VBR **Community Edition** (unsupported in CE; use a Hardened Linux Repository instead).
* Forgetting to run quarterly manual restore tests (`PROC-02`) for both Windows/SQL servers and M365 data.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 11.1 / 11.2:** Automated daily backup schedules and Configuration Backup active per `POL-03` (and VB365 covering Exchange/SharePoint/OneDrive/Teams if applicable).
- [ ] **CIS v8.1 11.3:** AES-256 encryption enabled on 100% of jobs & Configuration Backups; passwords archived off-host in vault + cold storage.
- [ ] **CIS v8.1 11.4:** VBR non-domain-joined in `VLAN 30` with console MFA; Hardened Linux Repository running XFS + `chattr +i` immutability with `sudo` revoked and `sshd` disabled; off-site copy active.
- [ ] **CIS v8.1 11.5:** Backup integrity validated (`Veeam.Backup.Validator` / SureBackup) and quarterly isolated restore test (`VLAN 70`) scheduled per `PROC-02`.
- [ ] Baseline validated in staging, Wazuh/Zabbix alerts verified, and backup infrastructure registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Windows Partitioning & ReFS](sec-win-01-partitioning-refs.md) · [Windows Logging & Wazuh Agent](sec-win-05-logging-wazuh-agent.md) · [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md) · [Linux Backup (Restic)](../10-linux-core/sec-lnx-06-backup-restic.md) · [SQL Server (Windows)](../30-services-applications/sec-svc-03-sql-server-windows.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/immutable-backup-veeam-m365.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/immutable-backup-veeam-m365.md)
* **Vendor Docs:** [Veeam Hardened Repository Documentation](https://helpcenter.veeam.com/docs/backup/vsphere/hardened_repository.html) · [Veeam Backup for Microsoft 365 User Guide](https://helpcenter.veeam.com/docs/vbo365/guide/vbo_introduction.html)

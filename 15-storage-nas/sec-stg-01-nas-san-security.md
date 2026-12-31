---
id: SEC-STG-01
title: "NAS, SAN & Immutable Storage Hardening Baseline"
domain: "15-storage-nas"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-30
applies_to:
  - "TrueNAS SCALE / CORE (ZFS)"
  - "Synology DSM 7.2+ / QNAP QTS & QuTS hero"
  - "iSCSI / NFS / SMB3 Storage Targets"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03", "POL-05"]
isms_procedure: ["PROC-02", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-03", "TECH-BRIDGE-04", "TECH-BRIDGE-05"]
iso_27001_2022: ["A.8.2", "A.8.5", "A.8.9", "A.8.13", "A.8.20", "A.8.22", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
  - "D.Lgs. 138/2024 Art. 24.2.l"
acn_annex1: ["PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-01", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-02"]
gdpr: ["Art. 32.1.a", "Art. 32.1.c"]
cis_v8_1: ["3.3", "3.10", "3.11", "4.1", "6.5", "11.4", "12.2"]
nist_csf_2: ["PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-01", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-01", "PR.PS-02"]
tags:
  - hardening
  - baseline
  - storage
  - nas
  - san
  - iscsi
  - zfs
  - immutability
---

# NAS, SAN & Immutable Storage Hardening Baseline (`SEC-STG-01`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-02`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-03`, `TECH-BRIDGE-04`, `TECH-BRIDGE-05`; ISO/IEC 27001:2022: `A.8.2`, `A.8.5`, `A.8.9`, `A.8.13`, `A.8.20`, `A.8.22`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.a/c/h/i/l`; ACN Annex 1: `PR.AA-01`, `PR.AA-03`, `PR.AA-05`, `PR.DS-01`, `PR.DS-02`, `PR.DS-11`, `PR.IR-01`, `PR.PS-02`.

## 1. Objective & Scope

NAS and SAN appliances host VM datastores, corporate file shares, and backup repositories—making them primary targets for ransomware groups (who routinely wipe NAS snapshots, abuse vendor cloud relays like QuickConnect/myQNAPcloud, or exploit unauthenticated iSCSI/NFS targets). This playbook hardens the **storage management plane**, **SMB3/NFS/iSCSI protocols**, **non-routed SAN VLAN isolation + Mutual CHAP**, **at-rest dataset encryption**, and **WORM Snapshot Locking**.

* **In Scope:** Management plane isolation (`VLAN 10`), disabling vendor cloud relays/UPnP, SMB3 signing & encryption, NFSv4 host scoping, iSCSI dedicated non-routed VLAN + Mutual CHAP, ZFS/volume encryption, and immutable snapshots (WORM).
* **Out of Scope:** Proxmox Backup Server (see [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md)), Veeam Hardened Linux Repository (see [Windows Backup (Veeam VBR)](../20-windows-core/sec-win-04-backup-veeam-vbr.md)), and disk disposal (see [Secure Wiping & Hardware Decommissioning](sec-stg-02-secure-wiping-decommissioning.md)).
* **Tested On:** TrueNAS SCALE / CORE, Synology DSM 7.2+, QNAP QTS / QuTS hero.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Test protocol changes in a maintenance window.** Enabling mandatory SMB3 encryption, changing iSCSI CHAP credentials, or moving storage traffic onto a dedicated non-routed VLAN will immediately disconnect live hypervisor datastores (Proxmox VE / ESXi) if initiators are not updated synchronously. Always stop/migrate VMs and back up the NAS configuration file before modifying storage transport settings.

* Out-of-band console/IPMI access or dedicated `VLAN 10 (MGMT)` interface separated from data/storage NICs.
* Dedicated **non-routed Storage/SAN VLAN** (e.g., dedicated L2 VLAN with jumbo frames if supported, zero default gateway/routing to `VLAN 40` or WAN) for iSCSI/NFS VM datastores.
* Off-host vault ([Bastion & Vaultwarden](../30-services-applications/sec-svc-09-bastion-vaultwarden.md)) ready to store ZFS/volume encryption keys and recovery passphrases.

---

## 3. Implementation Steps

### 3.1 Management Plane Hardening & Zero Cloud Relays (`PR.AA-01`, `PR.AA-03`)
* **Dedicated Management Interface (`VLAN 10`):** Bind Web GUI, SSH, and SNMPv3 strictly to `VLAN 10 (MGMT-SOC)`; never expose the NAS Web GUI to `VLAN 40 (USERS)` or WAN.
* **Disable Vendor Cloud Relays & UPnP:** Immediately disable **Synology QuickConnect**, **QNAP myQNAPcloud**, UPnP router port-forwarding, and unused multimedia/consumer apps (Photo/Media Station, Download Station).
* **MFA & No Default Accounts:** Disable the built-in `admin`/`root` web login where supported, create named administrator accounts with **TOTP / WebAuthn MFA**, and **never join a Backup NAS (`VLAN 30`) to Active Directory** (same Workgroup isolation principle as PBS/Veeam).
* **Firmware Hygiene (`PR.PS-02`):** Subscribe to vendor security advisories and patch NAS OS/firmware promptly within `POL-05` SLAs (NAS appliances are frequently targeted by zero-day ransomware campaigns).

### 3.2 File Sharing Hardening (SMB3 & NFS — `PR.DS-02`, `A.8.24`)
* **SMB Hardening:**
  * Set minimum protocol to **SMB2_10** or **SMB3** (strictly disable SMBv1 and NTLMv1).
  * Enforce **SMB Signing (Required)** and **SMB3 Transport Encryption (AES-256-GCM / AES-128-GCM)** for sensitive corporate shares.
  * Enable **Access-Based Enumeration (ABE)** so users only see folders they have NTFS/ACL permissions to access, and disable Guest/Anonymous access completely.
* **NFS Hardening (VM Datastores):**
  * Restrict NFS exports strictly to explicit hypervisor IP addresses (never `*` or broad subnets), enforce `root_squash` on non-VM shares, and isolate NFS storage traffic on a dedicated non-routed Storage VLAN.

### 3.3 SAN / iSCSI Isolation & Mutual CHAP (`A.8.22`)
Unauthenticated iSCSI over a shared LAN allows any host on the subnet to mount raw VM disks:
* **Dedicated Non-Routed VLAN:** Place all iSCSI Target and Initiator interfaces on an isolated, non-routed Layer 2 VLAN (no firewall gateway to user or DMZ VLANs).
* **IQN Initiator Whitelisting:** Bind every LUN/Extent strictly to the explicit **Initiator IQN** and source IP of authorized hypervisor/server nodes.
* **Mutual CHAP Authentication:** Enable **Mutual CHAP** (bi-directional authentication where both Initiator and Target verify unique 12–16+ char secrets stored in your vault) on all iSCSI portals.

### 3.4 Encryption-at-Rest & Immutable WORM Snapshots (`PR.DS-01`, `PR.DS-11`)
* **Volume / Dataset Encryption:** Enable **ZFS native encryption (`AES-256-GCM`)** (TrueNAS) or **Volume/Shared Folder AES-256 Encryption** (Synology/QNAP) and archive the `.key` / recovery passphrase off-host immediately.
* **Snapshot Locking (WORM Immutability):** Enable **Immutable Snapshots** (Synology *Snapshot Replication > Immutable Snapshots* with 14–30 day lock; TrueNAS ZFS `hold` / off-site ZFS replication via read-only pull; QNAP WORM volumes) so even a compromised NAS admin account cannot delete locked snapshots prior to retention expiry.
* **Automated Config Backup (`A.8.13`):** Export encrypted NAS system configuration backups regularly into off-device backup storage.

---

## 4. Verification & Audit Evidence

Run these **read-only** checks from the Admin Jump-Host / NAS CLI and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify SMB protocol & encryption settings on TrueNAS/Linux-based NAS
testparm -v --suppress-prompt 2>/dev/null | grep -iE "server min protocol|server signing|smb encrypt|ntlm auth"

# 2. Verify ZFS native encryption & snapshot retention / holds (TrueNAS)
zfs get -r encryption,keystatus,encryptionroot <pool>
zfs list -t snapshot -o name,creation,used | tail -n 20

# 3. Verify exposed ports on NAS management IP (confirm Telnet/HTTP/UPnP/SMB1 absent)
nmap -Pn -p 22,23,80,443,445,3260,5000,5001 <NAS_MGMT_IP>

# 4. Verify non-routed SAN isolation from a VLAN 40 workstation (must timeout/fail!)
nc -zv -w 3 <ISCSI_TARGET_IP> 3260
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Zero Cloud Relays & MFA** | QuickConnect/myQNAPcloud disabled; MFA active on named admins; WebGUI on `VLAN 10` only | NAS Control Panel / Access Control screenshots |
| **SMB3 & Encryption (`PR.DS-01/02`)** | SMBv1 disabled, SMB signing & encryption active, ZFS/Volume AES-256 enabled | Output of `testparm` & `zfs get encryption` |
| **SAN Isolation & Mutual CHAP** | iSCSI unreachable from `VLAN 40`; IQN ACLs + Mutual CHAP configured | `nc` test output + Target portal config screenshot |
| **Immutable Snapshots (`PR.DS-11`)** | 14–30 day WORM Snapshot Locking active on critical/backup volumes | Snapshot policy screenshot + `zfs list -t snapshot` |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Forward NAS Syslog (TLS `6514/tcp` or `VLAN 10` `514/udp`) to Wazuh Manager ([Wazuh Manager](../50-soc-monitoring/sec-soc-01-wazuh-manager.md)) to alert on failed GUI/SSH/SMB logins, snapshot policy changes, admin account modifications, and abnormal mass file deletions (`IS-2` ransomware heuristic).
* **Zabbix:** Monitor NAS/SAN via **SNMPv3 (`authPriv`)** from `VLAN 10` ([Zabbix Monitoring & SLA](../50-soc-monitoring/sec-soc-04-zabbix-monitoring-sla.md)) tracking RAID/ZFS pool health (`DEGRADED`/`FAULTED`), SMART disk errors, volume capacity (`80%`/`90%` — snapshots consume space rapidly during ransomware!), temperature, PSU redundancy, and NTP drift (`> 5s`).

---

## 6. Rollback & Troubleshooting

1. **Hypervisor loses iSCSI datastore after enabling Mutual CHAP:** Verify identical username/secret pairs (12–16 chars, no unsupported special chars) on both Target and Initiator and confirm CHAP secrets for Initiator vs. Target are distinct (RFC 3720 requires different secrets for mutual direction).
2. **Storage pool nears 95% due to locked immutable snapshots:** Expand the pool or temporarily shift new non-critical jobs; remember WORM snapshots intentionally **cannot** be deleted early—always size pools with at least **30–40% snapshot headroom** when using Snapshot Locking.
3. **Old client fails to map SMB share after enforcing SMB3 encryption:** Upgrade the client OS/driver or isolate the legacy device in `VLAN 70` with a documented exception (`reg-02`) rather than lowering the global NAS minimum to SMBv1.

**Common Pitfalls:**
* Leaving Synology QuickConnect or QNAP myQNAPcloud enabled on a corporate NAS (exposes the device directly to internet-wide NAS ransomware campaigns).
* Joining a **backup NAS** to Active Directory (allows a compromised Domain Admin to wipe backups).
* Enabling WORM Snapshot Locking on a pool that is already > 85% full (risks filling the pool to 100% with un-deletable snapshots).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 4.1 / 6.5:** Management GUI/SSH bound strictly to `VLAN 10`, MFA enabled on named admins, default `admin` disabled, QuickConnect/myQNAPcloud/UPnP disabled.
- [ ] **CIS v8.1 3.3 / 3.10:** SMBv1/NTLMv1 disabled; SMB3 signing & encryption active; NFS exports IP-scoped; Guest access disabled.
- [ ] **CIS v8.1 12.2:** iSCSI/SAN isolated on dedicated non-routed VLAN with IQN whitelisting and **Mutual CHAP** enabled.
- [ ] **CIS v8.1 3.11 / 11.4:** Volume/ZFS AES-256 encryption active (keys archived off-host) and **14–30 day Immutable Snapshot Locking** active with `>= 30%` free headroom.
- [ ] **Monitoring & Governance:** Syslog forwarded to Wazuh, SNMPv3 pool/SMART/capacity alerts active in Zabbix, encrypted config backed up, and NAS/SAN registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Secure Wiping & Hardware Decommissioning](sec-stg-02-secure-wiping-decommissioning.md) · [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md) · [Windows Backup (Veeam VBR)](../20-windows-core/sec-win-04-backup-veeam-vbr.md) · [Firewall Rules (pfSense / OPNsense)](../40-network-connectivity/sec-net-01-firewall-pfsense-opnsense.md) · [Zabbix Monitoring & SLA](../50-soc-monitoring/sec-soc-04-zabbix-monitoring-sla.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/immutable-backup-proxmox-pbs.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/immutable-backup-proxmox-pbs.md) · [`04-technical-bridge/immutable-backup-veeam-m365.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/immutable-backup-veeam-m365.md)
* **Vendor Docs:** [TrueNAS Security Documentation](https://www.truenas.com/docs/) · [Synology Security Guide](https://kb.synology.com/)

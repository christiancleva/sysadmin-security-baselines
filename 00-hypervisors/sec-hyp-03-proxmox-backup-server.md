---
id: SEC-HYP-03
title: "Proxmox Backup Server (PBS) Hardening Baseline"
domain: "00-hypervisors"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Proxmox Backup Server 3.x (Debian 12)"
  - "Proxmox Backup Server 4.x (Debian 13)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03"]
isms_procedure: ["PROC-02"]
isms_bridge: ["TECH-BRIDGE-04"]
iso_27001_2022: ["A.5.29", "A.5.30", "A.8.6", "A.8.13", "A.8.14", "A.8.22", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
  - "D.Lgs. 138/2024 Art. 24.2.l"
acn_annex1: ["PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-01", "PR.DS-11", "ID.IM-04", "RC.RP-01"]
gdpr: ["Art. 32.1.a", "Art. 32.1.c"]
cis_v8_1: ["11.1", "11.2", "11.3", "11.4", "11.5"]
nist_csf_2: ["PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-01", "PR.DS-11", "ID.IM-04", "RC.RP-01"]
tags:
  - hardening
  - baseline
  - backup
  - proxmox
  - ransomware-resilience
---

# Proxmox Backup Server (PBS) Hardening Baseline (`SEC-HYP-03`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity); Procedure: `PROC-02` (Backup & Restore Testing); Technical Bridge: `TECH-BRIDGE-04`; ISO/IEC 27001:2022: `A.5.29`, `A.5.30`, `A.8.6`, `A.8.13`, `A.8.14`, `A.8.22`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.c/h/i/l`; ACN Annex 1: `PR.AA-01`, `PR.AA-03`, `PR.AA-05`, `PR.DS-01`, `PR.DS-11`, `ID.IM-04`, `RC.RP-01`.

## 1. Objective & Scope

Proxmox Backup Server (PBS) is the last line of defense against ransomware and catastrophic data loss. If PBS is misconfigured with overly broad permissions or joined to Active Directory, an attacker who compromises Proxmox VE or the domain can wipe all backups. This playbook enforces **append-only immutability**, client-side encryption, network isolation, off-site **pull-sync**, and automated verification (3-2-1-1-0 strategy).

* **In Scope:** PBS host OS (Debian), Web GUI & API (`8007/tcp`), datastores and namespaces, API tokens/RBAC, Verification/Prune/GC jobs, and off-site Pull-Sync / Removable Datastore air-gap.
* **Out of Scope:** Proxmox VE hypervisor hardening (see [Proxmox VE](sec-hyp-01-proxmox-ve.md)) and guest Linux/Windows OS hardening (see [Linux Core](../10-linux-core/sec-lnx-01-partitioning-filesystems.md) and [Windows Core](../20-windows-core/sec-win-01-partitioning-refs.md)).
* **Tested On:** Proxmox Backup Server 3.x (Debian 12) / Proxmox Backup Server 4.x (Debian 13).

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Protect encryption keys off-host.** Client-side encrypted backups are **permanently unrecoverable** without the `.enc` key file or paper recovery key. Export and store keys in at least two independent locations outside the Proxmox cluster (e.g., hardened password manager + physical safe) before running production backups.

* Root shell access on the PBS host (and off-site PBS host, if deploying Pull-Sync).
* Dedicated backup storage pool (ZFS mirror/RAIDZ recommended).
* Out-of-band console access (IPMI/iDRAC/iLO) before applying host firewall rules.

---

## 3. Implementation Steps

### 3.1 Encryption-at-Rest (Client-Side AES-256-GCM + ZFS)
Enforce client-side encryption so backup chunks are encrypted before leaving Proxmox VE, protecting confidentiality even if the PBS storage or off-site replica is compromised.

* **Client-Side Encryption:** When adding the PBS storage in Proxmox VE (**Datacenter > Storage > Add > Proxmox Backup Server > Encryption**), select **Auto-generate a new encryption key**, then immediately export both the `.enc` file and the **Paper Key (QR code)** to offline cold storage.
* **Underlying Storage (Defense-in-Depth):** Create the PBS ZFS datastore pool with native encryption (`encryption=aes-256-gcm`) or LUKS2 on non-ZFS volumes.

### 3.2 Least-Privilege Access Control (Append-Only API Tokens)
Never authenticate Proxmox VE nodes with `root@pam` and **never join PBS to Active Directory**. Use dedicated API tokens with **Privilege Separation** enabled and strictly restricted to **`DatastoreBackup`**, so a compromised PVE host can *write* new snapshots but **cannot delete, prune, or modify** existing ones (`DatastoreModify` and `DatastorePowerUser` must not be granted).

```bash
# 1. Create a dedicated backup user and privilege-separated API token
proxmox-backup-manager user create pve-backup@pbs --comment "PVE append-only backup client"
proxmox-backup-manager user generate-token pve-backup@pbs prod-cluster --privsep 1

# 2. Create a dedicated namespace and assign strictly DatastoreBackup to the token
proxmox-backup-manager acl update /datastore/<datastore-name>/ns/prod DatastoreBackup \
  --auth-id 'pve-backup@pbs!prod-cluster'
```

* **MFA on Human Admins:** Enforce TOTP or WebAuthn for `root@pam` and all human PBS administrators under **Configuration > Access Control > Two Factor Authentication**.
* **Centralize Prune & Garbage Collection:** Configure **Prune** and **GC** jobs exclusively *locally on PBS* under administrative control—never allow PVE clients to prune backups remotely.

### 3.3 Network Isolation & Host Security
Isolate PBS in a dedicated **Backup VLAN (`VLAN 30`)** unreachable from user workstations and standard VPNs.

* **Firewall Filtering (`8007/tcp`):** Allow `8007/tcp` strictly from Proxmox VE node IPs (for push backups) and the Management VLAN/bastion (for GUI administration). Apply host firewalling via UFW/nftables (see [Linux Firewall & Fail2Ban](../10-linux-core/sec-lnx-05-firewall-fail2ban.md)).
* **SSH Hardening:** Apply key-only SSH hardening with `/etc/ssh/sshd_config.d/00-pbs-hardening.conf` (see [Linux SSH Hardening](../10-linux-core/sec-lnx-04-ssh-hardening.md)), allowing SSH exclusively from the Management VLAN.
* **Valid TLS Certificate:** Configure ACME (DNS-01) under **Configuration > Certificates** or install a certificate signed by your Internal CA.

### 3.4 Off-Site Pull-Sync & Offline Air-Gap (3-2-1-1-0)
Never push backups from primary `PBS1` to off-site `PBS2`. Always use **Pull-based Sync Jobs** initiated by `PBS2` over an encrypted VPN tunnel, so a compromise of `PBS1` cannot reach or wipe `PBS2`.

```bash
# On On-Site PBS1: create a strictly read-only sync user and token
proxmox-backup-manager user create sync-reader@pbs --comment "Off-site pull-sync reader"
proxmox-backup-manager user generate-token sync-reader@pbs offsite-pull --privsep 1

proxmox-backup-manager acl update /datastore/<datastore-name> DatastoreReader \
  --auth-id 'sync-reader@pbs!offsite-pull'
```

* **Firewall Direction:** Block all outbound connections from `PBS1` to `PBS2`; allow `PBS2 → PBS1:8007/tcp` only over the site-to-site WireGuard/IPsec tunnel.
* **Extra Immutability / Air-Gap:** Enable automated local ZFS snapshots on `PBS2` (e.g., via `sanoid`) and/or configure a PBS **Removable Datastore** (encrypted external disk rotated monthly offline) for true air-gap resilience.

### 3.5 Automated Verify, Prune & Garbage Collection Jobs
Configure scheduled maintenance locally on both `PBS1` and `PBS2` to catch silent corruption (bit rot) early:

```bash
# Example: create a weekly Verify job (re-verifies snapshots older than 30 days)
proxmox-backup-manager verify-job create verify-prod \
  --store <datastore-name> \
  --schedule "sun 03:00" \
  --ignore-verified true \
  --outdated-after 30
```

* Schedule **Prune** jobs matching `POL-03` retention targets (e.g., `--keep-daily 14 --keep-weekly 4 --keep-monthly 6`) and weekly **Garbage Collection** (`proxmox-backup-manager garbage-collection`).
* Run quarterly manual restore tests in an isolated lab VLAN per `PROC-02` (`ISO27001-open-toolkit`).

---

## 4. Verification & Audit Evidence

Run these **read-only** commands directly on PBS to verify append-only immutability, job schedules, and datastore health for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify datastores and capacity
proxmox-backup-manager datastore list

# 2. Audit all ACLs (confirm PVE tokens have ONLY DatastoreBackup and sync tokens ONLY DatastoreReader)
proxmox-backup-manager acl list

# 3. Verify scheduled Verify, Prune, and Sync jobs
proxmox-backup-manager verify-job list
proxmox-backup-manager prune-job list
proxmox-backup-manager sync-job list

# 4. Inspect recent task results (backups, verify, GC, sync)
proxmox-backup-manager task list --limit 25

# 5. Verify TFA presence (presence only; do NOT export contents)
ls -la /etc/proxmox-backup/tfa.cfg
```

* **Automated Read-Only Audit Script:** Run [`verify_pbs_immutability.sh`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/backup/verify_pbs_immutability.sh) from `ISO27001-open-toolkit` (`sudo ./verify_pbs_immutability.sh --export /root/private-audits`) to generate a timestamped audit snapshot of datastores, append-only token ACLs, and Verify/Sync/Prune job statuses.

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Append-Only ACLs** | `pve-backup@pbs!prod-cluster` has strictly `DatastoreBackup` | Output of `proxmox-backup-manager acl list` or `verify_pbs_immutability.sh` |
| **Off-Site Pull-Sync** | `sync-reader@pbs!offsite-pull` has `DatastoreReader`; Sync jobs `OK` | Sync job list & last 30d task logs from `PBS2` |
| **Encryption Active** | Snapshots report `encrypted: true` in PVE/PBS GUI | Screenshot / output confirming client-side encryption |
| **Automated Verify** | Weekly Verify jobs active with `0` corrupted chunks | Verify job task logs |
| **MFA & Isolation** | TFA enabled on `root@pam`; PBS not joined to AD | Screenshot of PBS *Access Control > Two Factor* |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Deploy the Wazuh agent on the PBS host (see [Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)) and monitor `/var/log/proxmox-backup/api/auth.log` and `/var/log/proxmox-backup/tasks/index` alongside `ISO27001-open-toolkit` rules (`local_rules_nis2_iso27001.xml`) to alert on failed PBS logins, privilege changes, or failed backup/verify jobs.
* **Zabbix:** Apply [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml) to monitor `proxmox-backup-proxy.service`, `wazuh-agent.service`, NTP drift (`> 5s`), and datastore disk capacity (Warning `85%`, Critical `95%`). Configure PBS **Notifications** (SMTP/Webhook) to alert the CSIRT Referent immediately on any failed Verify or Sync job.

---

## 6. Rollback & Troubleshooting

1. **PVE backup fails with `403 Permission check failed`:** Confirm the token has `--privsep 1` and that the ACL path matches the exact datastore and namespace (e.g., `/datastore/<name>/ns/prod`) with role `DatastoreBackup`.
2. **Locked out of PBS Web GUI / MFA lost:** Connect via out-of-band console as `root` and disable or reset the broken TFA entry with `proxmox-backup-manager user tfa delete <userid> <id>`, then immediately re-enroll MFA.
3. **Locked out by host firewall:** Connect via console, inspect rules (`ufw status numbered` or `nft list ruleset`), and restore Management VLAN access on `8007/tcp` and `22/tcp`.

**Common Pitfalls:**
* Granting `DatastorePowerUser` or `DatastoreAdmin` to the PVE backup token—this allows ransomware on a compromised PVE host to prune and delete all backup history.
* Losing the client-side `.enc` encryption key (or forgetting to test restoring with it during quarterly `PROC-02` drills).
* Running Prune without Garbage Collection (`GC`), causing the datastore to hit 100% capacity because unreferenced chunks are never reclaimed.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 11.1 / 11.2:** Automated daily backup schedules and local PBS Prune/GC policies configured per `POL-03`.
- [ ] **CIS v8.1 11.3:** Client-side AES-256-GCM encryption enabled; `.enc` file and Paper Key verified in offline cold storage.
- [ ] **CIS v8.1 11.4:** Append-only `DatastoreBackup` token enforced for PVE, PBS isolated in Backup VLAN (no AD join), and off-site Pull-Sync (`PBS2`) active.
- [ ] **CIS v8.1 11.5:** Weekly Verify jobs active with `0` errors and quarterly isolated restore test scheduled (`PROC-02`).
- [ ] Baseline validated in staging, `verify_pbs_immutability.sh` passed, monitoring verified, and PBS registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Proxmox VE](sec-hyp-01-proxmox-ve.md) · [Proxmox VE Networking & SDN](sec-hyp-02-proxmox-ve-networking-sdn.md) · [Linux Backup (Restic)](../10-linux-core/sec-lnx-06-backup-restic.md) · [Windows Backup (Veeam VBR)](../20-windows-core/sec-win-04-backup-veeam-vbr.md) · [Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/immutable-backup-proxmox-pbs.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/immutable-backup-proxmox-pbs.md) · [`verify_pbs_immutability.sh`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/backup/verify_pbs_immutability.sh)
* **Vendor Docs:** [Proxmox Backup Server Administration Guide — Access Control, Encryption & Sync Jobs](https://pbs.proxmox.com/docs/)

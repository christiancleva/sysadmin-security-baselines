---
id: SEC-PBS-01
title: "Proxmox Backup Server (PBS) Hardening Baseline"
domain: "00-hypervisors"
priority: P0
status: stable
version: "1.1.0"
last_review: 2026-12-29
applies_to:
  - "Proxmox Backup Server 3.x (Debian 12)"
  - "Proxmox Backup Server 4.x (Debian 13)"
# --- Governance & Compliance Mapping ---
isms_policy: ["POL-02", "POL-03"]
isms_procedure: ["PROC-02"]
iso27001: ["A.5.29", "A.5.30", "A.8.13", "A.8.24"]
nis2: ["Art. 21.2.c", "Art. 21.2.e"]
acn_measure: ["PR.DS-11", "ID.IM-04", "RC.RP-01"]
gdpr: ["Art. 32.1.a", "Art. 32.1.c"]
cis_v8: ["11.1", "11.2", "11.3", "11.4"]
nist_csf_2: ["PR.DS-11", "RC.RP-01"]
tags:
  - hardening
  - baseline
  - backup
  - proxmox
  - ransomware-resilience
---

# Proxmox Backup Server (PBS) Hardening Baseline (`SEC-PBS-01`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity); Procedure: `PROC-02` (Backup & Restore Testing); ISO 27001:2022 Annex A: `A.5.29`, `A.5.30`, `A.8.13`, `A.8.24`.

## 1. Objective & Scope

Proxmox Backup Server (PBS) is the last line of defense against ransomware and catastrophic data loss. If PBS is compromised or misconfigured with overly broad permissions, an attacker who breaches Proxmox VE can delete all backups. This playbook enforces encryption-at-rest, append-only least-privilege access, immutability, and off-site replication.

* **In Scope:** PBS host OS (Debian), Web GUI & API (port `8007`), datastores, API tokens/RBAC, verification/GC/prune jobs, and off-site sync jobs.
* **Out of Scope:** Proxmox VE hypervisor hardening (see `[[proxmox-ve]]`) and Linux/Windows host-level OS patching (see `10-linux-core/`).
* **Tested On:** Proxmox Backup Server 3.x / 4.x.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Protect encryption keys off-host.** Client-side encrypted backups are **unrecoverable** without the `.enc` key file or paper master key. Store encryption keys in a hardened password manager (e.g., Vaultwarden / KeePassXC) AND in physical cold storage before enabling encryption on production jobs.

* Root shell access on the PBS host.
* Dedicated backup storage pool (ZFS recommended).
* Out-of-band console access (IPMI/iDRAC/iLO) before applying host firewall rules.

---

## 3. Implementation Steps

### 3.1 Encryption-at-Rest (GDPR & NIS2 Critical)
Enforce client-side encryption so backup chunks are encrypted before leaving Proxmox VE, protecting data even if the PBS storage or off-site replica is compromised.

* **Client-Side Encryption:** When adding the PBS storage in Proxmox VE, generate and export a client-side encryption key (`.enc`) and a paper recovery key.
* **Underlying Storage:** Use ZFS with native encryption (`encryption=aes-256-gcm`) on the PBS datastore pool for defense-in-depth.

### 3.2 Least-Privilege Access Control (Append-Only API Tokens)
Never authenticate Proxmox VE nodes using `root@pam`. Use dedicated API tokens restricted to `DatastoreBackup` so a compromised PVE host can **write** new backups but **cannot delete or prune** existing snapshots.

```bash
# 1. Create a dedicated backup user and API token on PBS
proxmox-backup-manager user create pve-backup@pbs
proxmox-backup-manager user generate-token pve-backup@pbs prod-cluster

# 2. Restrict the token to DatastoreBackup ONLY on a dedicated namespace
proxmox-backup-manager acl update /datastore/<datastore-name>/ns/prod DatastoreBackup --auth-id 'pve-backup@pbs!prod-cluster'
```

* **Separate Namespaces:** Isolate different clusters or environments (e.g., `ns/prod`, `ns/staging`) using PBS Namespaces.
* **MFA on Admin Accounts:** Enforce TOTP or WebAuthn for `root@pam` and all human PBS administrators under **Configuration > Access Control > Two Factor Authentication**.

### 3.3 Network & Traffic Security
Restrict port `8007/tcp` strictly to Proxmox VE node IPs and the

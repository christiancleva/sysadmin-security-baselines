---
id: SEC-LX-50
title: "Fail2Ban & Firewall (Active Defense) Hardening Baseline"
domain: "10-linux-core"
priority: P1
status: stable
version: "1.1.0"
last_review: 2026-12-29
applies_to:
  - "Debian 12 / 13"
  - "Ubuntu 22.04 / 24.04 LTS"
  - "UFW (iptables-nft compatibility backend)"
  - "Fail2Ban 1.x"
# --- Governance & Compliance Mapping ---
isms_policy: ["POL-04", "POL-05"]
isms_procedure: ["PROC-01", "PROC-05"]
iso27001: ["A.8.9", "A.8.15", "A.8.16", "A.8.20", "A.8.21", "A.8.22"]
nis2: ["Art. 21.2.a", "Art. 21.2.e"]
acn_measure: ["PR.IR-01", "PR.DS-02", "DE.CM-01", "DE.CM-09"]
gdpr: ["Art. 32"]
cis_v8: ["4.4", "12.8"]
nist_csf_2: ["PR.NW-01", "PR.NW-02", "DE.AE-01"]
tags:
  - hardening
  - baseline
  - linux
  - firewall
  - ufw
  - fail2ban
  - active-defense
---

# Fail2Ban & Firewall — Active Defense (`SEC-LX-50`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-01`, `PROC-05`; ISO 27001:2022 Annex A: `A.8.9`, `A.8.15`, `A.8.16`, `A.8.20`, `A.8.21`, `A.8.22`.

## 1. Objective & Scope

This playbook establishes host-level **Default Deny** filtering with **UFW** (which on modern Debian/Ubuntu releases typically operates via the `iptables-nft` layer on top of `nftables`), automated brute-force blocking with **Fail2Ban**, and persistent **network-stack `sysctl` hardening**.

In **Proxmox** environments, host firewalling provides **Defense in Depth** alongside the hypervisor layer:
* **Proxmox Datacenter / VM Firewall (Macro-segmentation):** Controls VLANs, SDN zones, and inter-subnet traffic (see `[[proxmox-ve-networking-sdn]]`).
* **Linux UFW (Micro-segmentation):** Restricts exact local service ports inside the guest OS, keeping workloads protected even if an upstream firewall rule is misconfigured.

* **In Scope:** UFW baseline rules (IPv4/IPv6), Fail2Ban `sshd` jail with `systemd`/`journald` backend, persistent network `sysctl` parameters, Wazuh log ingestion, and Zabbix agent access restrictions.
* **Out of Scope:** Perimeter firewalls (`[[firewall-pfsense-opnsense-linux]]`), Layer 2 switch security (`[[network-switches-layer2]]`), and SSH daemon cryptography/key-only auth (`[[linux-ssh-hardening]]` / `SEC-LX-40`).
* **Tested On:** Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Prevent remote lockout.** Always add explicit allow rules for SSH from your Management VLAN / bastion **before** running `ufw enable`, and include your admin/monitoring subnets in Fail2Ban's `ignoreip`. Keep your current SSH session open, validate a second login in a new terminal, and maintain out-of-band console access (Proxmox noVNC / IPMI / physical access).

* Root or `sudo` privileges on the target host.
* Documented subnet/IP

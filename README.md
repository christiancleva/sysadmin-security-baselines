# SysAdmin Hardening Playbooks (`v1.1.0`)

[![Version](https://img.shields.io/badge/version-1.1.0-blue.svg)]()
[![Playbooks](https://img.shields.io/badge/playbooks-37%20stable-brightgreen.svg)]()
[![Standard](https://img.shields.io/badge/ISO%2FIEC-27001%3A2022%20%7C%20CIS%20v8.1-green.svg)]()
[![NIS2](https://img.shields.io/badge/NIS2%20Italy-D.Lgs.%20138%2F2024%20%7C%20ACN%20379907%2F2025-orange.svg)]()
[![Companion](https://img.shields.io/badge/companion-ISO27001--open--toolkit-purple.svg)](https://github.com/christiancleva/ISO27001-open-toolkit)

> 🇮🇹 **Versione Italiana disponibile qui:** [`README.it.md`](README.it.md)

An operational, audit-ready collection of **37 technical hardening playbooks** across **8 infrastructure domains**, designed for **System Administrators (AdS)** securing hybrid SME infrastructures (Proxmox VE/PBS, Debian/Ubuntu, Windows Server/11, Active Directory/Samba, SQL/PostgreSQL, Docker, Nginx, pfSense/OPNsense, Wazuh, Zabbix, OpenVAS, NAS/SAN, and Microsoft 365).

### Two-Repository Architecture (Governance ↔ Operations)

This repository is the **operational companion** to [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit):

```mermaid
flowchart LR
    subgraph GOV["ISO27001-open-toolkit (CISO / Governance & Audit)"]
        CORE["00-isms-core/<br/>Scope, RACI & 93-Control SoA"]
        POL["01-policies/ & 02-procedures/<br/>'7+1' Policies & SOPs"]
        REG["03-registers/ & 05-nis2-italy-overlay/<br/>Live CSVs & ACN 37 Measures"]
        BRIDGE["04-technical-bridge/<br/>TECH-BRIDGE-01..06 & Read-Only Snippets"]
        CORE --> POL --> REG
        POL -.-> BRIDGE
    end

    subgraph OPS["sysadmin-hardening-playbooks (SysAdmin / Hardening Runbooks)"]
        P0["00-hypervisors & 15-storage-nas<br/>Proxmox VE/PBS, NAS/SAN, Wiping"]
        P1["10-linux-core & 20-windows-core<br/>OS, LUKS2, BitLocker, Veeam, EDR"]
        P2["30-services-applications<br/>AD/Samba, SQL, PG, Docker, Nginx, ERP, Bastion"]
        P3["40-network, 50-soc & 60-cloud-saas<br/>pfSense/OPNsense, VPN, Wi-Fi, Wazuh, Zabbix, M365"]
        MAT["compliance-matrix.csv<br/>master-audit-checklist.md"]
    end

    BRIDGE <-->|"SEC-DOM-NN ↔ TECH-BRIDGE-XX<br/>POL-XX / PROC-XX / ACN Annex 1"| OPS
```

* **`ISO27001-open-toolkit` (Governance & Audit):** Defines *what* is required, *why*, and *which evidence* auditors need (Board-approved policies ex Art. 23 D.Lgs. 138/2024, SOPs, CSV registers, 93-control SoA, ACN overlay, and read-only audit scripts).
* **`sysadmin-hardening-playbooks` (Operations & Hardening):** Defines *how* to harden every layer step-by-step with copy-pasteable commands, read-only verification checks, Wazuh/Zabbix integration, rollback steps, and CIS v8.1 pre-production sign-off checklists.

---

## Repository Structure (8 Domains · 37 Playbooks)

| Folder | Code | Count | Focus & Core Stack | Primary Governance Bridge |
| :--- | :---: | :---: | :--- | :--- |
| **`00-hypervisors/`** | `HYP` | 3 | Proxmox VE, SDN/Virtual Networking, Proxmox Backup Server (PBS) | `TECH-BRIDGE-01`, `03`, `04` |
| **`10-linux-core/`** | `LNX` | 7 | Partitioning, LUKS2, APT/Repos, SSH+MFA, UFW/Fail2Ban, Restic, Auditd/Wazuh | `TECH-BRIDGE-01`, `02`, `03`, `04`, `06` |
| **`15-storage-nas/`** | `STG` | 2 | NAS/SAN (TrueNAS/Synology/iSCSI Mutual CHAP/WORM) & NIST 800-88 Disk Wiping | `TECH-BRIDGE-01`, `03`, `04`, `05` |
| **`20-windows-core/`** | `WIN` | 6 | ReFS/Storage, BitLocker/LAPS/SMB, Patching, Veeam VBR/HLR, Sysmon/Wazuh, Win 11 EDR | `TECH-BRIDGE-01`, `02`, `05`, `06` |
| **`30-services-applications/`** | `SVC` | 9 | AD DS, Samba AD DC, SQL (Win/Docker), PostgreSQL, Docker, Nginx TLS, ERP, Bastion/Vaultwarden | `TECH-BRIDGE-01`, `03`, `05`, `06` |
| **`40-network-connectivity/`** | `NET` | 4 | pfSense/OPNsense 7-VLAN & Suricata, OpenVPN/WireGuard, L2 Switches, Enterprise/Guest Wi-Fi | `TECH-BRIDGE-03` |
| **`50-soc-monitoring/`** | `SOC` | 4 | Wazuh Manager/ISM, Incident Response (`IS-1..IS-3`), OpenVAS, Zabbix TLS/PSK & SLA | `TECH-BRIDGE-02`, `06` |
| **`60-cloud-saas/`** | `CLD` | 2 | Microsoft 365 & Entra ID Conditional Access, Email Security (SPF/DKIM/DMARC/MTA-STS) | `TECH-BRIDGE-01`, `03`, `05` |
| **`99-templates/`** | — | 1 | Standardized playbook template ([`template-playbook.md`](99-templates/template-playbook.md)) | All `TECH-BRIDGE` |

* **Compliance Index (CSV):** [`compliance-matrix.csv`](compliance-matrix.csv) — machine-readable mapping of all 37 playbooks to `POL-*`, `PROC-*`, `TECH-BRIDGE-*`, ISO/IEC 27001:2022, D.Lgs. 138/2024, ACN Det. 379907/2025 Annex 1 (37 measures), GDPR, CIS Controls v8.1, and NIST CSF 2.0.
* **Master Audit Checklist:** [`master-audit-checklist.md`](master-audit-checklist.md) — consolidated infrastructure audit checklist spanning all 8 domains.

---

## Complete Playbook Catalog (`SEC-<DOM>-<NN>`)

### `00-hypervisors/` — Hypervisors & Virtualization Backup
| ID | Priority | Playbook | Policies | Bridge |
| :--- | :---: | :--- | :--- | :--- |
| **`SEC-HYP-01`** | `P0` | [Proxmox VE Hardening Baseline](00-hypervisors/sec-hyp-01-proxmox-ve.md) | `POL-02`, `POL-03`, `POL-05` | `TECH-BRIDGE-01`, `04` |
| **`SEC-HYP-02`** | `P1` | [Proxmox VE Networking & SDN Hardening Baseline](00-hypervisors/sec-hyp-02-proxmox-ve-networking-sdn.md) | `POL-05` | `TECH-BRIDGE-03` |
| **`SEC-HYP-03`** | `P0` | [Proxmox Backup Server (PBS) Hardening Baseline](00-hypervisors/sec-hyp-03-proxmox-backup-server.md) | `POL-02`, `POL-03` | `TECH-BRIDGE-04` |

### `10-linux-core/` — Linux Base OS Hardening
| ID | Priority | Playbook | Policies | Bridge |
| :--- | :---: | :--- | :--- | :--- |
| **`SEC-LNX-01`** | `P1` | [Linux Partitioning & File Systems Hardening Baseline](10-linux-core/sec-lnx-01-partitioning-filesystems.md) | `POL-02`, `POL-03`, `POL-04`, `POL-05` | `TECH-BRIDGE-01` |
| **`SEC-LNX-02`** | `P0` | [Data-at-Rest Encryption (Linux / LUKS2) Hardening Baseline](10-linux-core/sec-lnx-02-luks-encryption.md) | `POL-02`, `POL-03`, `POL-05` | `TECH-BRIDGE-01` |
| **`SEC-LNX-03`** | `P0` | [OS Update & Repositories (Linux) Hardening Baseline](10-linux-core/sec-lnx-03-os-updates-repos.md) | `POL-05`, `POL-06` | `TECH-BRIDGE-01`, `06` |
| **`SEC-LNX-04`** | `P0` | [SSH Server & Access Control (Linux) Hardening Baseline](10-linux-core/sec-lnx-04-ssh-hardening.md) | `POL-02`, `POL-04`, `POL-05` | `TECH-BRIDGE-01` |
| **`SEC-LNX-05`** | `P1` | [Firewall, Fail2Ban & Network Stack (Linux) Hardening Baseline](10-linux-core/sec-lnx-05-firewall-fail2ban.md) | `POL-04`, `POL-05` | `TECH-BRIDGE-01`, `03` |
| **`SEC-LNX-06`** | `P0` | [Backup & Recovery (Restic Client) Hardening Baseline](10-linux-core/sec-lnx-06-backup-restic.md) | `POL-02`, `POL-03` | `TECH-BRIDGE-04` |
| **`SEC-LNX-07`** | `P0` | [Logging, Time Sync, Auditd & Wazuh Agent (Linux) Baseline](10-linux-core/sec-lnx-07-logging-wazuh-agent.md) | `POL-04`, `POL-05` | `TECH-BRIDGE-02` |

### `15-storage-nas/` — NAS, SAN & Media Sanitization
| ID | Priority | Playbook | Policies | Bridge |
| :--- | :---: | :--- | :--- | :--- |
| **`SEC-STG-01`** | `P0` | [NAS, SAN & Immutable Storage Hardening Baseline](15-storage-nas/sec-stg-01-nas-san-security.md) | `POL-02`, `POL-03`, `POL-05` | `TECH-BRIDGE-03`, `04`, `05` |
| **`SEC-STG-02`** | `P1` | [Secure Disk Wiping & Hardware Decommissioning (NIST SP 800-88)](15-storage-nas/sec-stg-02-secure-wiping-decommissioning.md) | `POL-01`, `POL-02` | `TECH-BRIDGE-01` |

### `20-windows-core/` — Windows Server & Endpoint Hardening
| ID | Priority | Playbook | Policies | Bridge |
| :--- | :---: | :--- | :--- | :--- |
| **`SEC-WIN-01`** | `P1` | [Windows Partitioning, ReFS & Storage Hardening Baseline](20-windows-core/sec-win-01-partitioning-refs.md) | `POL-02`, `POL-03`, `POL-05` | `TECH-BRIDGE-01` |
| **`SEC-WIN-02`** | `P0` | [BitLocker, Local Security Policies & Protocol Hardening (Windows)](20-windows-core/sec-win-02-bitlocker-policies.md) | `POL-02`, `POL-05` | `TECH-BRIDGE-01` |
| **`SEC-WIN-03`** | `P0` | [Windows Update & Patching Hardening Baseline](20-windows-core/sec-win-03-updates-patching.md) | `POL-05` | `TECH-BRIDGE-01`, `06` |
| **`SEC-WIN-04`** | `P0` | [Veeam Backup & Replication (VBR) & Hardened Repository Baseline](20-windows-core/sec-win-04-backup-veeam-vbr.md) | `POL-02`, `POL-03`, `POL-06` | `TECH-BRIDGE-05` |
| **`SEC-WIN-05`** | `P0` | [Logging, Time Sync, Sysmon & Wazuh Agent (Windows) Baseline](20-windows-core/sec-win-05-logging-wazuh-agent.md) | `POL-04`, `POL-05` | `TECH-BRIDGE-02` |
| **`SEC-WIN-06`** | `P0` | [Windows 11 Endpoints, Laptops & Microsoft Defender EDR Baseline](20-windows-core/sec-win-06-endpoints-workstations-edr.md) | `POL-00`, `POL-02`, `POL-05` | `TECH-BRIDGE-01`, `02` |

### `30-services-applications/` — Identity, Databases, Containers, Web, ERP & Bastion
| ID | Priority | Playbook | Policies | Bridge |
| :--- | :---: | :--- | :--- | :--- |
| **`SEC-SVC-01`** | `P0` | [Microsoft Active Directory Domain Services (AD DS) Baseline](30-services-applications/sec-svc-01-active-directory-ds.md) | `POL-02`, `POL-04`, `POL-05` | `TECH-BRIDGE-01` |
| **`SEC-SVC-02`** | `P0` | [Samba Active Directory Domain Controller (AD DC) Baseline](30-services-applications/sec-svc-02-samba-ad-dc.md) | `POL-02`, `POL-03`, `POL-04`, `POL-05` | `TECH-BRIDGE-01` |
| **`SEC-SVC-03`** | `P0` | [Microsoft SQL Server (Windows) Hardening Baseline](30-services-applications/sec-svc-03-sql-server-windows.md) | `POL-02`, `POL-03`, `POL-04`, `POL-05` | `TECH-BRIDGE-01`, `05` |
| **`SEC-SVC-04`** | `P1` | [Microsoft SQL Server on Docker Hardening Baseline](30-services-applications/sec-svc-04-sql-server-docker.md) | `POL-02`, `POL-03`, `POL-05` | `TECH-BRIDGE-01` |
| **`SEC-SVC-05`** | `P1` | [PostgreSQL (Linux) Hardening Baseline](30-services-applications/sec-svc-05-postgresql-linux.md) | `POL-02`, `POL-03`, `POL-04`, `POL-05` | `TECH-BRIDGE-01` |
| **`SEC-SVC-06`** | `P1` | [Docker Engine & Container Security Hardening Baseline](30-services-applications/sec-svc-06-docker-engine-containers.md) | `POL-05`, `POL-06` | `TECH-BRIDGE-01`, `06` |
| **`SEC-SVC-07`** | `P0` | [Nginx Reverse Proxy & TLS Hardening Baseline](30-services-applications/sec-svc-07-nginx-reverse-proxy-tls.md) | `POL-04`, `POL-05` | `TECH-BRIDGE-03` |
| **`SEC-SVC-08`** | `P0` | [TeamSystem & Enterprise ERP Hardening Baseline](30-services-applications/sec-svc-08-teamsystem-erp.md) | `POL-02`–`POL-06` | `TECH-BRIDGE-01`, `05` |
| **`SEC-SVC-09`** | `P0` | [Admin Bastion (Guacamole) & Password Manager (Vaultwarden)](30-services-applications/sec-svc-09-bastion-vaultwarden.md) | `POL-02`, `POL-03`, `POL-06` | `TECH-BRIDGE-01`, `03` |

### `40-network-connectivity/` — Perimeter, VPN, Switching & Wi-Fi
| ID | Priority | Playbook | Policies | Bridge |
| :--- | :---: | :--- | :--- | :--- |
| **`SEC-NET-01`** | `P0` | [Firewall Rules, VLAN Segmentation & IDS/IPS (pfSense / OPNsense)](40-network-connectivity/sec-net-01-firewall-pfsense-opnsense.md) | `POL-02`, `POL-04`, `POL-05` | `TECH-BRIDGE-03` |
| **`SEC-NET-02`** | `P0` | [Remote Access & Site-to-Site VPN (OpenVPN & WireGuard)](40-network-connectivity/sec-net-02-vpn-wireguard-openvpn.md) | `POL-02`, `POL-05`, `POL-06` | `TECH-BRIDGE-03` |
| **`SEC-NET-03`** | `P1` | [Managed Network Switches (Layer 2) Hardening Baseline](40-network-connectivity/sec-net-03-network-switches-layer2.md) | `POL-02`, `POL-05` | `TECH-BRIDGE-03` |
| **`SEC-NET-04`** | `P1` | [Corporate Wi-Fi & Guest Network Hardening Baseline](40-network-connectivity/sec-net-04-wifi-enterprise-guest.md) | `POL-00`, `POL-02`, `POL-05` | `TECH-BRIDGE-03` |

### `50-soc-monitoring/` — SIEM, Incident Response, Vulnerability Mgmt & SLA
| ID | Priority | Playbook | Policies | Bridge |
| :--- | :---: | :--- | :--- | :--- |
| **`SEC-SOC-01`** | `P0` | [Wazuh Manager, Indexer & Dashboard Hardening Baseline](50-soc-monitoring/sec-soc-01-wazuh-manager.md) | `POL-03`, `POL-04`, `POL-05` | `TECH-BRIDGE-02` |
| **`SEC-SOC-02`** | `P0` | [Incident Response, SIEM Alerting & CSIRT Triage Playbook](50-soc-monitoring/sec-soc-02-incident-response-siem.md) | `POL-04` | `TECH-BRIDGE-02` |
| **`SEC-SOC-03`** | `P1` | [Vulnerability Management & Scanning (Greenbone / OpenVAS)](50-soc-monitoring/sec-soc-03-vulnerability-mgmt-openvas.md) | `POL-05` | `TECH-BRIDGE-06` |
| **`SEC-SOC-04`** | `P0` | [Zabbix Server, Agent 2 (TLS/PSK) & Service Level (IS-3) Monitoring](50-soc-monitoring/sec-soc-04-zabbix-monitoring-sla.md) | `POL-03`, `POL-04`, `POL-05` | `TECH-BRIDGE-02` |

### `60-cloud-saas/` — Cloud Identity & Email Security
| ID | Priority | Playbook | Policies | Bridge |
| :--- | :---: | :--- | :--- | :--- |
| **`SEC-CLD-01`** | `P0` | [Microsoft 365 & Microsoft Entra ID Tenant Hardening Baseline](60-cloud-saas/sec-cld-01-microsoft-365-entra-id.md) | `POL-02`, `POL-03`, `POL-04`, `POL-06`, `POL-07` | `TECH-BRIDGE-01`, `05` |
| **`SEC-CLD-02`** | `P0` | [Email Security & Domain Anti-Spoofing (SPF, DKIM, DMARC & MTA-STS)](60-cloud-saas/sec-cld-02-email-security-spf-dkim-dmarc.md) | `POL-04`, `POL-05`, `POL-06` | `TECH-BRIDGE-03`, `05` |

---

## Quick-Start Adoption Guide

1. **Clone into a Private Ops Vault (Git + Obsidian):** Never commit real IP addresses, hostnames, credentials, or audit logs to a public repository.
2. **Start with `P0` Foundations:** Harden the network perimeter (`SEC-NET-01`, `SEC-NET-02`), hypervisors & immutable backups (`SEC-HYP-01`, `SEC-HYP-03`, `SEC-WIN-04`), identity (`SEC-SVC-01`/`02`, `SEC-CLD-01`), and SIEM/SLA monitoring (`SEC-SOC-01`, `SEC-SOC-04`).
3. **Test in Staging First:** Every playbook includes a **Prerequisites & Risk Warning** and a **Rollback & Troubleshooting** section—always validate in a lab VM or pilot OU before touching production.
4. **Collect Audit Evidence:** Run the **Section 4 read-only commands** (plus the executable read-only scripts in [`ISO27001-open-toolkit/04-technical-bridge/snippets/`](https://github.com/christiancleva/ISO27001-open-toolkit/tree/main/04-technical-bridge/snippets)) and complete [`master-audit-checklist.md`](master-audit-checklist.md) during internal audits.

---

## Disclaimer & License

> [!CAUTION]
> **Test before deploying to production.** Hardening settings can restrict administrative access or break legacy integrations. Always test in a staging environment, keep an out-of-band console ready, and take verified backups before applying changes.

Dual-licensed under **CC BY-SA 4.0** (documentation, playbooks & CSV) and **MIT** (commands, snippets, configs & CI) — see [`LICENSE.md`](LICENSE.md) and [`CHANGELOG.md`](CHANGELOG.md).

**Maintainer:** Christian Cleva · **Companion Governance Repo:** [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit)

# SysAdmin Hardening Playbooks (`v1.1.0`)

[![Versione](https://img.shields.io/badge/versione-1.1.0-blue.svg)]()
[![Playbook](https://img.shields.io/badge/playbook-37%20stabili-brightgreen.svg)]()
[![Standard](https://img.shields.io/badge/ISO%2FIEC-27001%3A2022%20%7C%20CIS%20v8.1-green.svg)]()
[![NIS2](https://img.shields.io/badge/NIS2%20Italia-D.Lgs.%20138%2F2024%20%7C%20ACN%20379907%2F2025-orange.svg)]()
[![Companion](https://img.shields.io/badge/companion-ISO27001--open--toolkit-purple.svg)](https://github.com/christiancleva/ISO27001-open-toolkit)

> 🇬🇧 **English version available here:** [`README.md`](README.md)

Una raccolta operativa e pronta per l'audit di **37 playbook tecnici di hardening** suddivisi in **8 domini infrastrutturali**, progettata per gli **Amministratori di Sistema (AdS)** che mettono in sicurezza infrastrutture ibride di PMI (Proxmox VE/PBS, Debian/Ubuntu, Windows Server/11, Active Directory/Samba, SQL/PostgreSQL, Docker, Nginx, pfSense/OPNsense, Wazuh, Zabbix, OpenVAS, NAS/SAN e Microsoft 365).

### Architettura a Due Repository (Governance ↔ Operatività)

Questo repository è il **braccio operativo** di [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit):

```mermaid
flowchart LR
    subgraph GOV["ISO27001-open-toolkit (CISO / Governance & Audit)"]
        CORE["00-isms-core/<br/>Perimetro, RACI & SoA 93 Controlli"]
        POL["01-policies/ & 02-procedures/<br/>Policy '6+1' & Procedure SOP"]
        REG["03-registers/ & 05-nis2-italy-overlay/<br/>Registri CSV & 37 Misure ACN"]
        BRIDGE["04-technical-bridge/<br/>TECH-BRIDGE-01..06 & Snippet Read-Only"]
        CORE --> POL --> REG
        POL -.-> BRIDGE
    end

    subgraph OPS["sysadmin-hardening-playbooks (AdS / Runbook di Hardening)"]
        P0["00-hypervisors & 15-storage-nas<br/>Proxmox VE/PBS, NAS/SAN, Wiping"]
        P1["10-linux-core & 20-windows-core<br/>OS, LUKS2, BitLocker, Veeam, EDR"]
        P2["30-services-applications<br/>AD/Samba, SQL, PG, Docker, Nginx, ERP, Bastion"]
        P3["40-network, 50-soc & 60-cloud-saas<br/>pfSense/OPNsense, VPN, Wi-Fi, Wazuh, Zabbix, M365"]
        MAT["compliance-matrix.csv<br/>master-audit-checklist.md"]
    end

    BRIDGE <-->|"SEC-DOM-NN ↔ TECH-BRIDGE-XX<br/>POL-XX / PROC-XX / ACN Allegato 1"| OPS
```

* **`ISO27001-open-toolkit` (Governance & Audit — CISO / Management / Auditor):** stabilisce *cosa* va fatto, *perché* e *quali evidenze servono* (policy approvate dal CdA ex Art. 23 D.Lgs. 138/2024, procedure, registri CSV, SoA, overlay ACN/NIS2 e script read-only di verifica).
* **`sysadmin-hardening-playbooks` (Operatività & Hardening — Amministratori di Sistema):** spiega *come* configurare concretamente ogni componente con comandi pronti all'uso, verifiche read-only, integrazione Wazuh/Zabbix, procedure di rollback e checklist pre-produzione CIS v8.1.

*(Nota sulla lingua: i 37 playbook operativi sono redatti in inglese per massima riusabilità open-source e coerenza con `04-technical-bridge/` di `ISO27001-open-toolkit`, mantenendo però la mappatura esplicita su **D.Lgs. 138/2024 Art. 24/25**, **Determinazione ACN 379907/2025 Allegato 1 — 37 misure Soggetti Importanti**, **Garante Privacy AdS 27/11/2008** e **GDPR**.)*

---

## Struttura del Repository (8 Domini · 37 Playbook)

| Cartella | Codice | N. | Contenuto Principale | Ponte Governance (`ISO27001`) |
| :--- | :---: | :---: | :--- | :--- |
| **`00-hypervisors/`** | `HYP` | 3 | Proxmox VE, SDN/Rete Virtuale, Proxmox Backup Server (PBS) | `TECH-BRIDGE-01`, `03`, `04` |
| **`10-linux-core/`** | `LNX` | 7 | Partizionamento, LUKS2, APT/Repo, SSH+MFA, UFW/Fail2Ban, Restic, Auditd/Wazuh | `TECH-BRIDGE-01`, `02`, `03`, `04`, `06` |
| **`15-storage-nas/`** | `STG` | 2 | NAS/SAN (TrueNAS/Synology/iSCSI Mutual CHAP/WORM) & Wiping NIST 800-88 | `TECH-BRIDGE-01`, `03`, `04`, `05` |
| **`20-windows-core/`** | `WIN` | 6 | ReFS/Storage, BitLocker/LAPS/SMB, Patching, Veeam VBR/HLR, Sysmon/Wazuh, Win 11 EDR | `TECH-BRIDGE-01`, `02`, `05`, `06` |
| **`30-services-applications/`** | `SVC` | 9 | AD DS, Samba AD DC, SQL (Win/Docker), PostgreSQL, Docker, Nginx TLS, ERP, Bastion/Vaultwarden | `TECH-BRIDGE-01`, `03`, `05`, `06` |
| **`40-network-connectivity/`** | `NET` | 4 | pfSense/OPNsense 7-VLAN & Suricata, OpenVPN/WireGuard, Switch L2, Wi-Fi Enterprise/Guest | `TECH-BRIDGE-03` |
| **`50-soc-monitoring/`** | `SOC` | 4 | Wazuh Manager/ISM, Incident Response (`IS-1..IS-3`), OpenVAS, Zabbix TLS/PSK & SLA | `TECH-BRIDGE-02`, `06` |
| **`60-cloud-saas/`** | `CLD` | 2 | Microsoft 365 & Entra ID Conditional Access, Sicurezza Email (SPF/DKIM/DMARC/MTA-STS) | `TECH-BRIDGE-01`, `03`, `05` |
| **`99-templates/`** | — | 1 | Template standardizzato ([`template-playbook.md`](99-templates/template-playbook.md)) | Tutti i `TECH-BRIDGE` |

* **Matrice di Compliance (CSV):** [`compliance-matrix.csv`](compliance-matrix.csv) — indice completo e navigabile su GitHub di tutti i 37 playbook con mapping a `POL-*`, `PROC-*`, `TECH-BRIDGE-*`, ISO/IEC 27001:2022, D.Lgs. 138/2024, ACN Allegato 1 (37 misure), GDPR, CIS Controls v8.1 e NIST CSF 2.0.
* **Checklist Master di Audit:** [`master-audit-checklist.md`](master-audit-checklist.md) — checklist operativa consolidata su tutti gli 8 domini per gli audit tecnici periodici.

---

## Catalogo Completo dei 37 Playbook (`SEC-<DOM>-<NN>`)

| Dominio | Playbook |
| :--- | :--- |
| **00 · Hypervisor** | [`SEC-HYP-01` Proxmox VE](00-hypervisors/sec-hyp-01-proxmox-ve.md) · [`SEC-HYP-02` PVE Networking & SDN](00-hypervisors/sec-hyp-02-proxmox-ve-networking-sdn.md) · [`SEC-HYP-03` Proxmox Backup Server](00-hypervisors/sec-hyp-03-proxmox-backup-server.md) |
| **10 · Linux Core** | [`SEC-LNX-01` Partizionamento](10-linux-core/sec-lnx-01-partitioning-filesystems.md) · [`SEC-LNX-02` LUKS2](10-linux-core/sec-lnx-02-luks-encryption.md) · [`SEC-LNX-03` Patching & Repo](10-linux-core/sec-lnx-03-os-updates-repos.md) · [`SEC-LNX-04` SSH & MFA](10-linux-core/sec-lnx-04-ssh-hardening.md) · [`SEC-LNX-05` UFW & Fail2Ban](10-linux-core/sec-lnx-05-firewall-fail2ban.md) · [`SEC-LNX-06` Restic Backup](10-linux-core/sec-lnx-06-backup-restic.md) · [`SEC-LNX-07` Auditd & Wazuh](10-linux-core/sec-lnx-07-logging-wazuh-agent.md) |
| **15 · Storage & NAS** | [`SEC-STG-01` NAS/SAN & WORM](15-storage-nas/sec-stg-01-nas-san-security.md) · [`SEC-STG-02` Wiping NIST 800-88](15-storage-nas/sec-stg-02-secure-wiping-decommissioning.md) |
| **20 · Windows Core** | [`SEC-WIN-01` ReFS & Storage](20-windows-core/sec-win-01-partitioning-refs.md) · [`SEC-WIN-02` BitLocker & LAPS](20-windows-core/sec-win-02-bitlocker-policies.md) · [`SEC-WIN-03` Windows Update](20-windows-core/sec-win-03-updates-patching.md) · [`SEC-WIN-04` Veeam VBR & HLR](20-windows-core/sec-win-04-backup-veeam-vbr.md) · [`SEC-WIN-05` Sysmon & Wazuh](20-windows-core/sec-win-05-logging-wazuh-agent.md) · [`SEC-WIN-06` Endpoint Win 11 & EDR](20-windows-core/sec-win-06-endpoints-workstations-edr.md) |
| **30 · Servizi & App** | [`SEC-SVC-01` Active Directory DS](30-services-applications/sec-svc-01-active-directory-ds.md) · [`SEC-SVC-02` Samba AD DC](30-services-applications/sec-svc-02-samba-ad-dc.md) · [`SEC-SVC-03` SQL Server Win](30-services-applications/sec-svc-03-sql-server-windows.md) · [`SEC-SVC-04` SQL Server Docker](30-services-applications/sec-svc-04-sql-server-docker.md) · [`SEC-SVC-05` PostgreSQL](30-services-applications/sec-svc-05-postgresql-linux.md) · [`SEC-SVC-06` Docker Engine](30-services-applications/sec-svc-06-docker-engine-containers.md) · [`SEC-SVC-07` Nginx & TLS](30-services-applications/sec-svc-07-nginx-reverse-proxy-tls.md) · [`SEC-SVC-08` TeamSystem ERP](30-services-applications/sec-svc-08-teamsystem-erp.md) · [`SEC-SVC-09` Bastion & Vaultwarden](30-services-applications/sec-svc-09-bastion-vaultwarden.md) |
| **40 · Rete** | [`SEC-NET-01` Firewall 7-VLAN](40-network-connectivity/sec-net-01-firewall-pfsense-opnsense.md) · [`SEC-NET-02` VPN OpenVPN/WG](40-network-connectivity/sec-net-02-vpn-wireguard-openvpn.md) · [`SEC-NET-03` Switch L2](40-network-connectivity/sec-net-03-network-switches-layer2.md) · [`SEC-NET-04` Wi-Fi & Guest](40-network-connectivity/sec-net-04-wifi-enterprise-guest.md) |
| **50 · SOC & Monitoraggio** | [`SEC-SOC-01` Wazuh Manager](50-soc-monitoring/sec-soc-01-wazuh-manager.md) · [`SEC-SOC-02` Incident Response](50-soc-monitoring/sec-soc-02-incident-response-siem.md) · [`SEC-SOC-03` OpenVAS](50-soc-monitoring/sec-soc-03-vulnerability-mgmt-openvas.md) · [`SEC-SOC-04` Zabbix & SLA](50-soc-monitoring/sec-soc-04-zabbix-monitoring-sla.md) |
| **60 · Cloud & SaaS** | [`SEC-CLD-01` Microsoft 365 & Entra ID](60-cloud-saas/sec-cld-01-microsoft-365-entra-id.md) · [`SEC-CLD-02` Email SPF/DKIM/DMARC](60-cloud-saas/sec-cld-02-email-security-spf-dkim-dmarc.md) |

---

## Guida Rapida all'Adozione

1. **Clona in un Repository Privato (Git + Obsidian):** non caricare mai IP pubblici reali, password, chiavi o report di audit su un repository pubblico.
2. **Parti dalle fondamenta `P0`:** segmentazione perimetrale (`SEC-NET-01`, `SEC-NET-02`), hypervisor e backup immutabili (`SEC-HYP-01`, `SEC-HYP-03`, `SEC-WIN-04`), identità (`SEC-SVC-01`/`02`, `SEC-CLD-01`) e SIEM/SLA (`SEC-SOC-01`, `SEC-SOC-04`).
3. **Testa sempre in staging:** ogni playbook include prerequisiti, avvisi di lockout e procedura di rollback.
4. **Raccogli evidenze per l'audit:** esegui i comandi read-only della **Sezione 4** di ciascun playbook (insieme agli snippet in [`ISO27001-open-toolkit/04-technical-bridge/snippets/`](https://github.com/christiancleva/ISO27001-open-toolkit/tree/main/04-technical-bridge/snippets)) e compila [`master-audit-checklist.md`](master-audit-checklist.md).

---

## Disclaimer e Licenza

> [!CAUTION]
> **Testa sempre in laboratorio prima della produzione.** Le misure di hardening possono bloccare accessi amministrativi o integrazioni legacy. Mantieni sempre una console out-of-band (IPMI/iDRAC/noVNC) e un backup verificato prima di applicare modifiche.

Doppia licenza **CC BY-SA 4.0** (documentazione, playbook e CSV) e **MIT** (comandi, snippet, configurazioni e CI) — vedi [`LICENSE.md`](LICENSE.md) e [`CHANGELOG.md`](CHANGELOG.md).

**Maintainer:** Christian Cleva · **Repository di Governance Collegato:** [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit)

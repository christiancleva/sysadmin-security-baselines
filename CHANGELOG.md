# Changelog

All notable changes to `sysadmin-hardening-playbooks` will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] - 2026-06-01

Initial infrastructure hardening vault (originally published as `sysadmin-security-baselines`), providing 29 draft operational baselines across 6 infrastructure domains (`Hypervisors`, `Linux Core`, `Windows Core`, `Services & Applications`, `Network & Connectivity`, `SOC & Monitoring`) and a consolidated infrastructure audit checklist.

---

## [1.1.0] - 2026-12-31

Major architectural overhaul, repository rename to **`sysadmin-hardening-playbooks`**, full compliance alignment with **[`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) (`v1.2.0`)**, expansion to **37 stable playbooks across 8 domains**, and automated CI validation.

### Added
* **Two New Infrastructure Domains & 8 New Playbooks (29 → 37 playbooks):**
  * **`15-storage-nas/`:** `SEC-STG-01` (NAS/SAN Hardening, SMB3, non-routed iSCSI + Mutual CHAP, WORM Snapshot Locking) and `SEC-STG-02` (Secure Disk Wiping & Hardware Decommissioning per NIST SP 800-88 / ISO `A.7.14` & `A.8.10`).
  * **`60-cloud-saas/`:** `SEC-CLD-01` (Microsoft 365 & Entra ID Conditional Access, Break-Glass accounts, OAuth consent & Unified Audit Log) and `SEC-CLD-02` (Email Security: SPF, 2048-bit DKIM, phased DMARC `p=reject`, parked domains & MTA-STS).
  * **Core Domain Additions:** `SEC-WIN-06` (Windows 11 Endpoints, Laptops & Microsoft Defender ASR / EDR), `SEC-SVC-09` (Admin Bastion Apache Guacamole + Vaultwarden & offline KeePassXC Break-Glass), `SEC-NET-04` (Enterprise Wi-Fi WPA3 & isolated `VLAN 60` Guest Network), and `SEC-SOC-04` (Zabbix Server, TLS/PSK Active-Check Agent 2 & `IS-3` Services/SLA Tree).
* **Root Governance & Audit Artifacts:**
  * Bilingual [`README.md`](README.md) and [`README.it.md`](README.it.md) with two-repository Mermaid architecture and full 37-playbook catalog.
  * [`compliance-matrix.csv`](compliance-matrix.csv) generated directly from all 37 YAML frontmatters (`POL-*`, `PROC-*`, `TECH-BRIDGE-*`, ISO/IEC 27001:2022, D.Lgs. 138/2024, ACN Annex 1, GDPR, CIS v8.1, NIST CSF 2.0).
  * [`master-audit-checklist.md`](master-audit-checklist.md) covering all 8 domains and cross-linking read-only verification scripts in `ISO27001-open-toolkit`.
  * [`.github/workflows/lint.yml`](.github/workflows/lint.yml) enforcing YAML schema completeness, ID/filename parity, zero broken relative links, valid NIST CSF 2.0 / D.Lgs. 138/2024 / ACN Annex 1 codes, `compliance-matrix.csv` parity, and anti-leak hygiene.
* **Dual Licensing (`LICENSE.md`):** Aligned with `ISO27001-open-toolkit` (**CC BY-SA 4.0** for playbooks/docs/CSV + **MIT** for commands, configs, scripts, and CI workflows, with explicit SME private-adoption clarification).

### Changed
* **Unified Taxonomy & Naming (`SEC-<DOM>-<NN>`):** Renamed all folders to lowercase `kebab-case`, standardized all 37 playbook IDs and filenames (`sec-<dom>-<nn>-<slug>.md`), migrated all internal references from Obsidian `[[wikilinks]]` to GitHub/Obsidian-compatible relative Markdown links, and aligned `99-templates/template-playbook.md` to the `ISO27001-open-toolkit` YAML schema.
* **Bidirectional Bridge with `ISO27001-open-toolkit`:** Mapped every playbook explicitly to `isms_policy`, `isms_procedure`, and `isms_bridge` (`TECH-BRIDGE-01..06`), and standardized on the shared **7-VLAN (`VLAN 10`–`70`)** segmentation schema.

### Fixed
* **Regulatory & Framework Accuracy:**
  * Corrected **D.Lgs. 138/2024 Art. 24(2)** lettering (`a–i, l`; removed swapped EU `Art. 21.2.x` letters and non-existent `Art. 24.2.j`) and CSIRT reporting citation (`Art. 25` instead of `Art. 23`).
  * Scoped `acn_annex1` strictly to the **37 Important Entity measures** of **ACN Det. 379907/2025 Annex 1** (removed Annex 2 Essential-only `PR.PS-01` from `acn_annex1`).
  * Replaced retired/non-existent **NIST CSF** codes (`PR.AC-*`, `PR.PT-*`, `PR.NW-*`, `DE.AE-01`) with valid **NIST CSF 2.0** identifiers (`PR.AA-*`, `PR.PS-*`, `PR.IR-*`, `DE.AE-02+`).
  * Updated **CIS Controls** references to **v8.1** and corrected Docker/container mappings from Control `18` (*Penetration Testing*) to Control `16` (*Application Software Security*) & Control `4`.
* **Completed Truncated Playbooks & Technical Bug Fixes:**
  * Restored and completed 3 previously truncated playbooks (`SEC-HYP-03` Proxmox PBS, `SEC-LNX-04` Linux SSH & MFA, `SEC-LNX-05` Linux Firewall & Fail2Ban) plus repaired broken YAML in `SEC-SVC-07` (Nginx) and broken image embed in `SEC-SOC-02`.
  * Fixed broken Markdown URLs inside copy-pasteable Bash blocks (`SEC-LNX-03`, `SEC-LNX-06`, `SEC-LNX-07`), OpenSSH `00-*` *first-match-wins* drop-in precedence (`SEC-HYP-01`, `SEC-LNX-04`), Wazuh 4.8+ `<vulnerability-detection>` & `<wodle name="docker-listener">` configs, OpenSearch ISM terminology, SQL Server Docker `encrypt_option` / `mssql-tools18`, non-destructive Windows Wazuh verification (removed `agent-auth.exe` from audit steps), and Wazuh TCP `1514/tcp` firewall rules.

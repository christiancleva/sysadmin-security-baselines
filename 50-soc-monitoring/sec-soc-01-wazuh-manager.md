---
id: SEC-SOC-01
title: "Wazuh Manager, Indexer & Dashboard Hardening Baseline"
domain: "50-soc-monitoring"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator / CSIRT Referent"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Wazuh Central Components 4.8+ / 4.9+ / 4.10+ (Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-03", "POL-04", "POL-05"]
isms_procedure: ["PROC-01", "PROC-02", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-02"]
iso_27001_2022: ["A.5.28", "A.5.33", "A.8.6", "A.8.7", "A.8.9", "A.8.13", "A.8.15", "A.8.16", "A.8.17"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.b"
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.e"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.l"
  - "D.Lgs. 138/2024 Art. 25"
acn_annex1: ["DE.CM-01", "DE.CM-09", "PR.AA-01", "PR.AA-03", "PR.DS-01", "PR.DS-02", "PR.DS-11", "PR.PS-04"]
gdpr: ["Art. 32.1.b", "Art. 32.1.c"]
cis_v8_1: ["8.1", "8.2", "8.3", "8.5", "8.9", "8.11"]
nist_csf_2: ["DE.CM-01", "DE.CM-03", "DE.CM-09", "PR.AA-01", "PR.AA-03", "PR.DS-01", "PR.DS-02", "PR.DS-11", "PR.PS-04"]
tags:
  - hardening
  - baseline
  - wazuh
  - siem
  - soc
  - garantes-ads
---

# Wazuh Manager, Indexer & Dashboard Hardening Baseline (`SEC-SOC-01`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-03`, `POL-04` (Detection & Incidents), `POL-05`; Procedures: `PROC-01`, `PROC-02`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-02`; ISO/IEC 27001:2022: `A.5.28`, `A.5.33`, `A.8.6`, `A.8.7`, `A.8.9`, `A.8.13`, `A.8.15–A.8.17`; D.Lgs. 138/2024: `Art. 24.2.b/c/e/h/l`, `Art. 25`; ACN Annex 1: `DE.CM-01`, `DE.CM-09`, `PR.AA-01`, `PR.AA-03`, `PR.DS-01`, `PR.DS-02`, `PR.DS-11`, `PR.PS-04`.

## 1. Objective & Scope

The Wazuh Central Components (Manager, OpenSearch-based Indexer, and Dashboard) act as the SIEM/XDR and compliance log archive for the entire infrastructure. If the SIEM is exposed, uses default credentials, loses logs due to disk saturation, or lacks tamper-evident retention, both forensic readiness (`A.5.28`) and Italian **Garante Privacy *Amministratori di Sistema* (27/11/2008)** obligations fail. This playbook hardens Wazuh deployment, authentication, retention (**ISM**), custom NIS2/ISO 27001 compliance rules, and disaster recovery.

* **In Scope:** Dedicated Linux host sizing & partitioning (`VLAN 10`), TLS & credential rotation, password-authenticated agent enrollment (`authd.pass`), API/Dashboard lockdown + MFA/SSO, Index State Management (ISM) + 6–12 month immutable retention, `local_rules_nis2_iso27001.xml` deployment, and backups.
* **Out of Scope:** Linux/Windows agent deployment (see [Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md) and [Windows Logging & Wazuh Agent](../20-windows-core/sec-win-05-logging-wazuh-agent.md)) and incident triage workflow (see [Incident Response & SIEM Dashboard](sec-soc-02-incident-response-siem.md)).
* **Tested On:** Wazuh 4.8+ / 4.9+ / 4.10+ on Debian 12 / 13 and Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Isolate the SIEM inside `VLAN 10 (MGMT-SOC)` and never leave default passwords active.** Never expose the Wazuh Dashboard (`443/tcp`), Indexer (`9200/tcp`), or Wazuh API (`55000/tcp`) to user workstations (`VLAN 40`) or WAN. Always upgrade the Wazuh Central Components **before** upgrading any endpoint agents.

* Dedicated Linux VM or bare-metal server in `VLAN 10 (MGMT-SOC)` hardened per `10-linux-core/`:
  * Minimum sizing for SME fleet (~20–100 agents): **4–8 vCPU**, **8–16 GB RAM** (allocate ~50% RAM to Indexer JVM heap, never > 31 GB), dedicated fast SSD volumes for **`/var/lib/wazuh-indexer`** and **`/var/ossec/logs`** (`SEC-LNX-01`) on LUKS2 (`SEC-LNX-02`).
* Synchronized `chrony` NTP (`UTC` — `A.8.17`).

---

## 3. Implementation Steps

### 3.1 Secure Installation & Credential Rotation (`PR.AA-01`)
1. Deploy using the official Wazuh Installation Assistant (`wazuh-install.sh -a` for all-in-one SMEs, or distributed nodes for larger fleets) which generates unique TLS certificates for Indexer, Filebeat, and Dashboard.
2. Rotate all internal service passwords immediately with the official tool and archive them in your off-host vault:
   ```bash
   # Rotate all Wazuh Indexer & API passwords securely
   bash wazuh-passwords-tool.sh -a
   ```
3. Disable the Wazuh APT repository after installation (same discipline as `SEC-LNX-07`) so unintended package upgrades never break Indexer/Manager schema compatibility.

### 3.2 Hardening the Management Plane & Agent Enrollment (`PR.AA-03`, `PR.DS-02`)
* **Dashboard & API Lockdown:**
  * Restrict Dashboard (`443/tcp`) and Wazuh API (`55000/tcp`) strictly to the Admin Jump-Host / Admin VPN (`VLAN 10`) via firewall (`SEC-NET-01` & `SEC-LNX-05`).
  * Install a valid TLS certificate (Internal CA) on the Dashboard and integrate **OIDC / SAML SSO with MFA** (e.g., Authentik / Keycloak / Entra ID) for all SOC/CSIRT analysts. Remove any unused/test accounts.
* **Authenticated Agent Enrollment (`1515/tcp`):** Enforce password authentication in `/var/ossec/etc/ossec.conf` so rogue hosts cannot enroll into the SIEM:
  ```xml
  <auth>
    <disabled>no</disabled>
    <port>1515</port>
    <use_source_ip>no</use_source_ip>
    <purge>yes</purge>
    <use_password>yes</use_password>
    <ciphers>HIGH:!ADH:!EXP:!MD5:!RC4:!3DES:!SSLv3:@STRENGTH</ciphers>
  </auth>
  ```
  Store a high-entropy secret in `/var/ossec/etc/authd.pass` (`chmod 640`, `root:wazuh`).
* **Vulnerability Detection (Wazuh 4.8+):** Confirm `<vulnerability-detection><enabled>yes</enabled></vulnerability-detection>` is active on the Manager to correlate agent `syscollector` software/hotfix inventories with Wazuh CTI feeds.

### 3.3 Deploy Compliance Rules (`local_rules_nis2_iso27001.xml`)
Deploy the pre-built compliance ruleset from `ISO27001-open-toolkit` ([`local_rules_nis2_iso27001.xml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/wazuh/local_rules_nis2_iso27001.xml), rules `100101–100109`) covering **Garante AdS SSH/`sudo` sessions**, direct `root` logins, SSH/sudoers FIM, Windows AD events (`4728`/`4732`/`1102`/`4720`), agent disconnects, and `IS-2` ransomware FIM bursts:

```bash
# Copy local_rules_nis2_iso27001.xml into /var/ossec/etc/rules/ with strict permissions
chown wazuh:wazuh /var/ossec/etc/rules/local_rules_nis2_iso27001.xml
chmod 660 /var/ossec/etc/rules/local_rules_nis2_iso27001.xml

# Validate rules with wazuh-logtest BEFORE restarting Manager
/var/ossec/bin/wazuh-analysisd -t
systemctl restart wazuh-manager
```

### 3.4 Log Retention, ISM & Garante Privacy AdS Compliance (`A.5.33`, `PR.PS-04`)
* **OpenSearch Index State Management (ISM):** Configure an ISM policy in **Wazuh Dashboard > Index Management > State management policies** aligned with `POL-04`:
  * **Hot Phase:** `0–30 days` (fast search/dashboards).
  * **Warm / Cold Phase:** `31–180+ days` (read-only, compressed; retain **at least 6–12 months** to satisfy **Garante Privacy *Provvedimento AdS 27/11/2008*** and NIS2 forensic needs).
  * **Deletion Phase:** Purge indices after the approved maximum retention window in `POL-04` to respect GDPR data minimization.
* **Immutability & Unalterability (`Garante AdS`):** Enable daily compressed Wazuh Manager alert archives (`/var/ossec/logs/archives/`) paired with SHA-256 verification and automated **OpenSearch Indexer Snapshots** backed up to immutable storage ([Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md) or [Veeam Hardened Repository](../20-windows-core/sec-win-04-backup-veeam-vbr.md)). Back up `/var/ossec/etc/` (including `client.keys`, rules, decoders, and `ossec.conf`) daily (target **RTO <= 4h**).

---

## 4. Verification & Audit Evidence

Run these **read-only** commands on the Wazuh host and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify all three central services are active
systemctl status wazuh-manager wazuh-indexer wazuh-dashboard filebeat --no-pager

# 2. Verify Filebeat -> Wazuh Indexer TLS pipeline & syntax of rules
filebeat test output
/var/ossec/bin/wazuh-analysisd -t

# 3. Verify TLS certificate expiration dates
openssl x509 -in /etc/filebeat/certs/filebeat.pem -noout -dates
openssl x509 -in /etc/wazuh-dashboard/certs/dashboard.pem -noout -dates

# 4. Audit agent coverage (cross-check against reg-01-critical-assets.csv)
/var/ossec/bin/agent_control -l

# 5. Verify authd.pass permissions & <use_password>yes</use_password>
stat -c "%a %U:%G %n" /var/ossec/etc/authd.pass
grep -A8 "<auth>" /var/ossec/etc/ossec.conf

# 6. Check disk capacity on Indexer & Wazuh log partitions
df -h /var/lib/wazuh-indexer /var/ossec/logs
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Pipeline & Rules Healthy** | Services active, `filebeat test output` OK, `wazuh-analysisd -t` OK | Timestamped CLI outputs |
| **100% Asset Coverage** | All `reg-01-critical-assets.csv` hosts listed `Active` in `agent_control -l` | Quarterly coverage matrix |
| **Retention & Immutability (`PR.PS-04`)** | ISM policy `>= 6–12m` active + immutable PBS/Veeam snapshots verified | ISM JSON export + oldest index date + `PROC-02` log |
| **Access & Enrollment Hardening** | `<use_password>yes</use_password>`, MFA/SSO on Dashboard, API restricted to `VLAN 10` | Sanitized `ossec.conf` + Dashboard user audit |

---

## 5. Monitoring & Alerting Integration

* **Zabbix (Independent Watchdog — "Who Watches the Watchman"):** Never rely solely on Wazuh to monitor itself. Apply [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml) on the Wazuh server and monitor `wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard`, `filebeat`, `/var/lib/wazuh-indexer` capacity (Warning `80%`, Critical `90%` — OpenSearch locks indices read-only at `95%` watermark!), TLS cert expiry, and NTP drift (`> 5s`).
* **Alert Routing:** Connect Wazuh email/Telegram/Webhook alerting (see [Incident Response & SIEM Dashboard](sec-soc-02-incident-response-siem.md)) so high-severity compliance rules (`level >= 10`) reach the CSIRT Referent immediately.

---

## 6. Rollback & Troubleshooting

1. **Wazuh Indexer switches indices to `read_only_allow_delete`:** Disk usage hit OpenSearch's `95%` flood-stage watermark. Expand the `/var/lib/wazuh-indexer` LVM volume (`lvextend -r`) or purge expired cold indices via ISM, then clear the read-only block via OpenSearch API.
2. **Manager fails to restart after adding custom rules:** Run `/var/ossec/bin/wazuh-analysisd -t` to find the exact XML syntax or duplicate rule ID error, fix or revert the XML file, and restart `wazuh-manager`.
3. **Full SIEM loss / disaster recovery:** Rebuild the VM from the latest PBS/Veeam backup (`SEC-HYP-03` / `SEC-WIN-04`), restore `/var/ossec/etc/` (including `client.keys` so agents reconnect automatically without re-enrollment) and OpenSearch snapshots.

**Common Pitfalls:**
* Placing `/var/lib/wazuh-indexer` on `/` instead of a dedicated partition (`SEC-LNX-01`), crashing the host when logs spike during an incident.
* Calling OpenSearch retention "ILM" (Elasticsearch terminology) instead of configuring **ISM (Index State Management)** in Wazuh Dashboard.
* Upgrading `wazuh-agent` packages on endpoints to a newer minor version than `wazuh-manager` (breaks agent compatibility).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 8.1 / 8.2 / 8.3:** Wazuh deployed in `VLAN 10` on dedicated `/var/lib/wazuh-indexer` and `/var/ossec/logs` LUKS2 volumes; `filebeat test output` passing.
- [ ] **CIS v8.1 8.5 / 8.9:** Default passwords rotated (`wazuh-passwords-tool.sh`), `<use_password>yes</use_password>` active, Dashboard MFA/SSO enabled, and API (`55000/tcp`) restricted to `VLAN 10`.
- [ ] **Compliance Rules & CVE Feed:** `local_rules_nis2_iso27001.xml` validated (`wazuh-analysisd -t`) and Wazuh 4.8+ `<vulnerability-detection>` active.
- [ ] **CIS v8.1 8.11 (`Garante AdS`):** OpenSearch ISM configured for `>= 6–12m` retention; daily `/var/ossec/etc/` and immutable Indexer snapshots backed up (`PROC-02`).
- [ ] **Independent Watchdog:** Zabbix monitors all Wazuh daemons, disk watermarks, TLS cert expiry, and NTP sync; host registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Incident Response & SIEM Dashboard](sec-soc-02-incident-response-siem.md) · [Vulnerability Management (OpenVAS)](sec-soc-03-vulnerability-mgmt-openvas.md) · [Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md) · [Windows Logging & Wazuh Agent](../20-windows-core/sec-win-05-logging-wazuh-agent.md) · [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/monitoring-wazuh-zabbix.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/monitoring-wazuh-zabbix.md) · [`local_rules_nis2_iso27001.xml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/wazuh/local_rules_nis2_iso27001.xml)
* **Official Docs:** [Wazuh Installation & Security Hardening Guide](https://documentation.wazuh.com/current/installation-guide/index.html)

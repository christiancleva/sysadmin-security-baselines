---
id: SEC-SOC-02
title: "Incident Response, SIEM Alerting & CSIRT Triage Playbook"
domain: "50-soc-monitoring"
priority: P0
status: stable
version: "1.1.0"
owner: "CSIRT Referent / System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Wazuh 4.8+ SIEM & Zabbix 6.4 / 7.0+ (aligned with ISO27001-open-toolkit PROC-01)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-04"]
isms_procedure: ["PROC-01", "PROC-02"]
isms_bridge: ["TECH-BRIDGE-02"]
iso_27001_2022: ["A.5.24", "A.5.25", "A.5.26", "A.5.27", "A.5.28", "A.6.8", "A.8.16"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.b"
  - "D.Lgs. 138/2024 Art. 25"
acn_annex1: ["DE.CM-01", "PR.PS-04", "RS.MA-01", "RS.CO-02", "RC.RP-01"]
gdpr: ["Art. 33", "Art. 34"]
cis_v8_1: ["17.1", "17.3", "17.4", "17.5", "17.7"]
nist_csf_2: ["DE.CM-01", "DE.AE-02", "DE.AE-08", "RS.MA-01", "RS.AN-03", "RS.CO-02", "RC.RP-01"]
tags:
  - incident-response
  - siem
  - soc
  - csirt
  - nis2
  - wazuh
  - zabbix
---

# Incident Response, SIEM Alerting & CSIRT Triage Playbook (`SEC-SOC-02`)

> [!NOTE]
> **Governance Link:** This playbook provides the **technical execution runbook** for [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policy: `POL-04` (Incident Management & CSIRT); Procedure: `PROC-01` (`proc-01-csirt-incident-workflow.md`); Overlay: `05-nis2-italy-overlay/acn-significant-incidents-all3.md` & `form-csirt-notification-draft.md`; Technical Bridge: `TECH-BRIDGE-02`; ISO/IEC 27001:2022: `A.5.24–A.5.28`, `A.6.8`, `A.8.16`; D.Lgs. 138/2024: `Art. 24.2.b`, `Art. 25`; ACN Annex 1: `DE.CM-01`, `PR.PS-04`, `RS.MA-01`, `RS.CO-02`, `RC.RP-01`.

## 1. Objective & Scope

When Wazuh or Zabbix fires a critical alert, ad-hoc troubleshooting destroys forensic evidence and wastes the mandatory **24-hour CSIRT Italia Early Warning** clock (`Art. 25 D.Lgs. 138/2024`). This playbook defines the technical SIEM dashboard, real-time alert routing, ACN Annex 3 (`IS-1`/`IS-2`/`IS-3`) triage criteria, technical containment steps (Proxmox, Active Directory, Firewall/VPN), forensic preservation, and clean recovery workflow aligned with **NIST SP 800-61r3** and `PROC-01`.

* **In Scope:** SIEM/Zabbix alert routing, `IS-1`/`IS-2`/`IS-3` technical trigger mapping, containment commands (Proxmox VM isolation, AD/VPN revocation, safe Active Response), forensic snapshotting, and recovery verification.
* **Out of Scope:** Formal legal notification forms & Board communication templates (maintained in `ISO27001-open-toolkit` — `05-nis2-italy-overlay/` and `02-procedures/proc-01-csirt-incident-workflow.md`) and Wazuh server setup (see [Wazuh Manager](sec-soc-01-wazuh-manager.md)).
* **Tested On:** Wazuh 4.8+, Zabbix 6.4 / 7.0+, Proxmox VE 8.x/9.x, Active Directory, OPNsense/pfSense.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Preserve evidence before wiping or rebooting a compromised host.** Powering off a compromised VM immediately destroys volatile RAM evidence (in-memory implants, active C2 sockets, ransomware keys). Disconnect the virtual NIC (`Link Down`) and capture a **VM snapshot WITH RAM** before eradication whenever feasible.
>
> **Active Response Safety:** Never enable Wazuh Active Response (`firewall-drop`) without whitelisting your `VLAN 10` Management subnet, Admin Jump-Host, Wazuh Manager, Zabbix Server, and OpenVAS scanner under `<global><white_list>`—otherwise a spoofed alert or scan can lock out the entire operations team.

* Offline/out-of-band contact sheet (phone numbers for **CSIRT Referent + Deputy**, **DPO**, **IT Manager**, **Management**, and **CSIRT Italia / Portale ACN** credentials) accessible even if corporate email/AD is down.
* Dedicated real-time alert channel (e.g., encrypted Telegram/Signal/Teams/Email webhook) configured on both Wazuh and Zabbix.
* Verified immutable backups ([Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md) / [Veeam VBR](../20-windows-core/sec-win-04-backup-veeam-vbr.md)).

---

## 3. Implementation Steps

### 3.1 SIEM Dashboard & Real-Time Alert Routing (`DE.CM-01`)
Configure a dedicated **SOC / CSIRT Triage Dashboard** in Wazuh tracking:
* **High-Severity Alerts (`rule.level >= 10`):** Including all `local_rules_nis2_iso27001.xml` rules (`100101–100109`).
* **Top Targeted Hosts & Auth Failures:** Brute-force/spraying patterns across SSH, VPN, and Active Directory.
* **SCA Compliance Drift & Agent Connectivity:** Immediately spot disconnected agents (`100108`) or sudden CIS score drops.
* **Zabbix SLA / Availability Tree:** Correlate service outages on `NIS2_Scope: Yes` assets against documented Service Levels (`IS-3`).

Configure outbound alerting (Email + Webhook/Telegram/Teams) for `level >= 10` in Wazuh (`/var/ossec/etc/ossec.conf` `<integration>`) and `High`/`Disaster` triggers in Zabbix.

### 3.2 ACN Annex 3 Triage Matrix (`IS-1`, `IS-2`, `IS-3` — Set `T0`)
Record exact **`T0` (time of awareness of a significant incident)** immediately in `ISO27001-open-toolkit` (`03-registers/reg-04-security-incidents.csv`) whenever an alert matches ACN Annex 3 criteria:

| ACN Code | Category | Technical Indicators (Wazuh + Zabbix) | Legal Clock (`T0`) |
| :---: | :--- | :--- | :--- |
| **`IS-1`** | **Confidentiality** | Compromised admin/VPN login + mass archive/export (`7z`/`tar`/SQL dump) + abnormal WAN egress spike | **24h** CSIRT Early Warning · **72h** CSIRT Notification + **GDPR Art. 33** (if PII) |
| **`IS-2`** | **Integrity** | Ransomware FIM burst (`rule 100109`), unauthorized AD `Domain Admins` change (`100105`), Security log cleared (`100106`), tampered binary/config | **24h** CSIRT Early Warning · **72h** CSIRT Notification · **1 month** Final Report |
| **`IS-3`** | **Availability** | `NIS2_Scope: Yes` critical asset/service down exceeding defined Zabbix Service Level / RTO threshold | **24h** CSIRT Early Warning · **72h** CSIRT Notification · **1 month** Final Report |

### 3.3 Technical Containment & Forensic Preservation (`RS.MA-01`, `A.5.28`)
Execute containment strictly in this order to stop lateral movement without destroying evidence:

1. **Isolate Network Immediately (Do NOT power off first):**
   * **Proxmox VE:** Disconnect the compromised VM's network adapter (`qm set <VMID> --net0 ...,link_down=1` or via GUI **Hardware > Network Device > Disconnect**).
   * **Physical Switch / Firewall:** Shut down the switch access port (`SEC-NET-03`) or block the host IP in pfSense/OPNsense (`SEC-NET-01`).
2. **Capture Forensic Snapshot:**
   * Take a **Proxmox VM snapshot including RAM** (`qm snapshot <VMID> incident-$(date +%Y%m%d-%H%M) --vmstate 1`) and export relevant Wazuh alert JSON + host logs with SHA-256 checksums (`sha256sum`) for chain-of-custody (`A.5.28`).
3. **Revoke Compromised Identities:**
   * Disable compromised AD accounts (`Disable-ADAccount`), force Kerberos ticket revocation (two-step `krbtgt` reset if Tier-0 was compromised, `SEC-SVC-01`), revoke OpenVPN certificates via CRL / remove WireGuard peer (`SEC-NET-02`), and terminate active M365/Entra sessions.
4. **Optional Automated Active Response (Modern `firewall-drop`, NOT deprecated `host-deny`):**
   If enabling Wazuh Active Response on edge Linux hosts, whitelist all management IPs first and use **`firewall-drop`** (uses `nftables`/`iptables`; legacy `host-deny` / TCP wrappers is deprecated on Debian 12/13):
   ```xml
   <!-- Wazuh Manager (/var/ossec/etc/ossec.conf) -->
   <global>
     <white_list>127.0.0.1</white_list>
     <white_list>10.10.10.0/24</white_list> <!-- Management / SOC VLAN -->
   </global>
   ```

### 3.4 Eradication, Clean Recovery & Legal Reporting (`RC.RP-01`, `RS.CO-02`)
1. **Root Cause Identification:** Identify initial entry vector (unpatched CVE, phished credential, exposed port, compromised supplier VPN) before bringing systems back online.
2. **Clean Recovery:** Rebuild or restore from a **known-good immutable backup** predating initial compromise (`SEC-HYP-03` / `SEC-WIN-04`) into isolated `VLAN 70 (OT-LAB)` first, apply missing patches (`SEC-LNX-03` / `SEC-WIN-03`), verify Wazuh Agent + EDR health, then re-admit to production.
3. **Mandatory Notifications & Post-Mortem:**
   * Follow `PROC-01` (`form-csirt-notification-draft.md`) for **24h / 72h / 1-month** CSIRT Italia submissions and DPO coordination for **72h GDPR Art. 33** notifications.
   * Log root cause, timeline, and preventive actions (CAPA) in `ISO27001-open-toolkit` (`reg-04-security-incidents.csv` and `reg-05-non-conformities-capa.csv`).

---

## 4. Verification & Audit Evidence

Run periodic **read-only** readiness checks and an **annual tabletop / alert-path test** (`CIS v8.1 17.7`), archiving timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify Wazuh alerting integrations & white_list on Wazuh Manager
grep -nE "<integration>|<white_list>|<email_notification>" /var/ossec/etc/ossec.conf

# 2. Validate custom compliance ruleset using wazuh-logtest (read-only simulation)
/var/ossec/bin/wazuh-logtest -q < /dev/null

# 3. Verify recent high-severity alerts (level >= 10) are being logged & triaged
tail -n 200 /var/ossec/logs/alerts/alerts.json | grep -E '"level":(1[0-5])' | tail -n 10
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Alerting Path Verified** | Simulated FIM/auth test alert reaches CSIRT Referent channel within minutes | Timestamped alert screenshot + ticket record |
| **Out-of-Band Contact Sheet** | CSIRT Referent, Deputy, DPO, and ACN portal contacts verified current | Annual review date in `PROC-01` / `raci-governance-matrix.md` |
| **Incident Register & Post-Mortems** | 100% of Critical alerts logged in `reg-04` (including false positives) | Sanitized `reg-04-security-incidents.csv` |
| **Tabletop / IR Drill (`CIS 17.7`)** | Annual ransomware / `IS-2` tabletop exercise documented | Exercise report + CAPA entries in `reg-05` |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Uses [`local_rules_nis2_iso27001.xml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/wazuh/local_rules_nis2_iso27001.xml) (`100101–100109`) as the baseline compliance detection layer feeding the SOC dashboard and webhook/email notifications.
* **Zabbix:** Uses [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml) and [`template_nis2_windows_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_windows_compliance.yaml) to guarantee heartbeat (`IS-3`), `WazuhSvc`/`wazuh-agent`, `WinDefend`, and NTP health remain continuously visible even if Wazuh itself degrades.

---

## 6. Rollback & Troubleshooting

1. **Alert fatigue hiding real incidents:** Tune noisy rules via scoped `<rule>` overrides (never silence core compliance rules `100101–100109`) and route only `level >= 10` to instant push channels (Telegram/SMS/Teams) while keeping `level 7–9` in daily review queues.
2. **Active Response accidentally blocked an admin IP:** Connect via out-of-band console, remove the IP from `nftables`/`iptables`, verify `<white_list>` includes `10.10.10.0/24` in `/var/ossec/etc/ossec.conf`, and restart `wazuh-manager`.
3. **VM re-infected after restore:** You restored a snapshot taken *after* initial dwell time or left the entry vulnerability unpatched—re-isolate immediately, audit Wazuh logs back to initial compromise date, and restore an older clean immutable snapshot into `VLAN 70`.

**Common Pitfalls:**
* Rebooting or wiping a compromised server before capturing a VM RAM snapshot and exporting logs (destroys forensic evidence needed for CSIRT / law enforcement).
* Confusing **D.Lgs. 138/2024 Art. 23** (Management liability) with **Art. 25** (Mandatory CSIRT incident notification: 24h / 72h / 1 month).
* Keeping the IR contact list and recovery passwords *only* inside corporate email or SharePoint (inaccessible during a ransomware outage).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 17.1 / 17.3:** CSIRT Referent, Deputy, and DPO roles/contacts verified current and stored offline; `PROC-01` & `form-csirt-notification-draft.md` ready.
- [ ] **CIS v8.1 17.4 / 17.5:** Wazuh `level >= 10` and Zabbix `High`/`Disaster` alerts routed to real-time CSIRT notification channel and end-to-end tested.
- [ ] **ACN Annex 3 Mapping:** `IS-1`, `IS-2`, and `IS-3` triggers mapped across Wazuh (`local_rules_nis2_iso27001.xml`) and Zabbix SLA thresholds.
- [ ] **Containment & Forensics:** Proxmox VM isolation/snapshot workflow documented; `<white_list>` configured before any Active Response; sufficient snapshot storage available on PBS/Veeam.
- [ ] **CIS v8.1 17.7:** Annual IR tabletop drill scheduled and all incidents/CAPA tracked in `ISO27001-open-toolkit` (`03-registers/reg-04-security-incidents.csv` & `reg-05-non-conformities-capa.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Wazuh Manager](sec-soc-01-wazuh-manager.md) · [Vulnerability Management (OpenVAS)](sec-soc-03-vulnerability-mgmt-openvas.md) · [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md) · [Windows Backup (Veeam VBR)](../20-windows-core/sec-win-04-backup-veeam-vbr.md) · [Active Directory DS](../30-services-applications/sec-svc-01-active-directory-ds.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/monitoring-wazuh-zabbix.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/monitoring-wazuh-zabbix.md) · [`proc-01-csirt-incident-workflow.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/02-procedures/proc-01-csirt-incident-workflow.md) · [`acn-significant-incidents-all3.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/05-nis2-italy-overlay/acn-significant-incidents-all3.md)
* **Official Docs:** [NIST SP 800-61r3 — Incident Response Recommendations](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

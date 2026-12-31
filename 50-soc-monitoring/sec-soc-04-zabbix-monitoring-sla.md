---
id: SEC-SOC-04
title: "Zabbix Server, Agent 2 (TLS/PSK) & Service Level (IS-3) Monitoring Baseline"
domain: "50-soc-monitoring"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator / CSIRT Referent"
review_cycle: annual
last_updated: 2026-12-30
applies_to:
  - "Zabbix Server & Agent 2 (6.4 LTS / 7.0 LTS) on Debian 12 / 13 or Ubuntu 22.04 / 24.04 LTS"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-03", "POL-04", "POL-05"]
isms_procedure: ["PROC-01", "PROC-02", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-02"]
iso_27001_2022: ["A.5.9", "A.5.25", "A.7.11", "A.8.6", "A.8.7", "A.8.16", "A.8.17", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.b"
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 25"
acn_annex1: ["DE.CM-01", "DE.CM-09", "PR.AA-01", "PR.AA-03", "PR.DS-02", "PR.PS-04", "RS.MA-01"]
gdpr: ["Art. 32.1.b", "Art. 32.1.c"]
cis_v8_1: ["1.1", "4.1", "6.5", "8.2", "13.1"]
nist_csf_2: ["ID.AM-01", "DE.CM-01", "DE.CM-09", "PR.AA-01", "PR.AA-03", "PR.DS-02", "PR.IR-04", "RS.MA-01"]
tags:
  - hardening
  - baseline
  - zabbix
  - monitoring
  - sla
  - availability
  - nis2
---

# Zabbix Server, Agent 2 (TLS/PSK) & Service Level (`IS-3`) Monitoring (`SEC-SOC-04`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-03` (Backup & Continuity), `POL-04` (Detection & Incidents), `POL-05`; Procedures: `PROC-01`, `PROC-02`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-02`; Snippets: `template_nis2_linux_compliance.yaml` & `template_nis2_windows_compliance.yaml`; ISO/IEC 27001:2022: `A.5.9`, `A.5.25`, `A.7.11`, `A.8.6`, `A.8.7`, `A.8.16`, `A.8.17`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.b/c/h`, `Art. 25`; ACN Annex 1: `DE.CM-01`, `DE.CM-09`, `PR.AA-01`, `PR.AA-03`, `PR.DS-02`, `PR.PS-04`, `RS.MA-01`.

## 1. Objective & Scope

**ACN `DE.CM-01`** requires defining and continuously monitoring **expected Service Levels (SL)** so the organization can objectively detect availability disruptions (**`IS-3`**) within the 24-hour CSIRT Italia reporting window, while **ISO 27001 `A.8.6` / `A.7.11`** mandates capacity and utility (UPS/hardware) monitoring. Zabbix also serves as the **independent watchdog** verifying that the Wazuh SIEM and endpoint security agents (`wazuh-agent`, `WazuhSvc`, `WinDefend`) remain running. This playbook hardens Zabbix Server, **Active-Check Agent 2 (`10051/tcp` TLS/PSK)**, the `ISO27001-open-toolkit` compliance templates, and the **Services / SLA Tree**.

* **In Scope:** Zabbix Server + PostgreSQL hardening (`VLAN 10`), Web Frontend TLS + MFA, Zabbix Agent 2 Active Checks over **TLS/PSK (`10051/tcp`)**, deploying `template_nis2_linux_compliance.yaml` & `template_nis2_windows_compliance.yaml`, `NIS2_Scope: Yes` Services/SLA tree (`IS-3`), UPS/hardware SNMPv3 monitoring, and alert routing.
* **Out of Scope:** PostgreSQL base hardening (see [PostgreSQL (Linux)](../30-services-applications/sec-svc-05-postgresql-linux.md)), Wazuh Manager setup (see [Wazuh Manager](sec-soc-01-wazuh-manager.md)), and CSIRT legal notification workflow (see [Incident Response & SIEM Dashboard](sec-soc-02-incident-response-siem.md)).
* **Tested On:** Zabbix 6.4 LTS / 7.0 LTS on Debian 12 / 13 and Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Never leave Zabbix remote commands (`AllowKey=system.run[*]`) enabled globally.** Allowing arbitrary remote command execution on agents turns a compromised Zabbix Server into an instant remote-code-execution tool across every Linux and Windows server. Use **Active Checks (`10051/tcp`) with TLS/PSK**, disable `system.run[*]` (default in Agent 2), and isolate Zabbix strictly inside `VLAN 10 (MGMT-SOC)`.

* Hardened Linux host in **`VLAN 10 (MGMT-SOC)`** (LUKS2 encrypted per `SEC-LNX-02`, dedicated PostgreSQL volume per `SEC-LNX-01` & `SEC-SVC-05`).
* Firewall rules (`SEC-NET-01`) allowing monitored VLANs (`20`, `30`, `40`, `50`) to initiate outbound **`10051/tcp`** toward Zabbix Server in `VLAN 10` (active checks eliminate inbound firewall holes from `VLAN 10` into production servers!).

---

## 3. Implementation Steps

### 3.1 Zabbix Server, Database & Web Frontend Hardening (`VLAN 10`)
* **Web Frontend (`Nginx` + TLS + MFA):** Serve the Zabbix Web UI strictly on `VLAN 10` via [Nginx Reverse Proxy & TLS](../30-services-applications/sec-svc-07-nginx-reverse-proxy-tls.md) (TLS 1.2/1.3, Internal CA cert), rotate or disable the default `Admin` (`zabbix`) account immediately, create named operator accounts, and enforce **Zabbix 7.0 native MFA (TOTP)** (or SAML/OIDC SSO with MFA).
* **Database Credentials:** Store PostgreSQL credentials in `/etc/zabbix/zabbix_server.conf` with strict permissions (`chmod 640`, `root:zabbix`) and enforce `scram-sha-256` + TLS (`SEC-SVC-05`).
* **External Alerting Channel:** Configure an out-of-band Media Type (Email via authenticated relay + Telegram/Webhook/SMS) so `High`/`Disaster` (`IS-3`) triggers reach the CSIRT Referent even if corporate email is down.

### 3.2 Zabbix Agent 2 — Active Checks with TLS/PSK (`PR.DS-02`)
Prefer **Active Checks (`10051/tcp`)** encrypted with a unique **256-bit Pre-Shared Key (PSK)** so telemetry is protected in transit and hosts require zero inbound Zabbix ports:

```bash
# 1. Generate a 256-bit hex PSK on each monitored Linux host (repeat per host or host group)
install -d -m 750 -o root -g zabbix /etc/zabbix/psk
openssl rand -hex 32 > /etc/zabbix/psk/agent.psk
chmod 640 /etc/zabbix/psk/agent.psk
chown root:zabbix /etc/zabbix/psk/agent.psk

# 2. Configure /etc/zabbix/zabbix_agent2.d/99-sec-soc-04.conf (Active-only + TLS/PSK, zero remote commands)
cat << 'EOF' > /etc/zabbix/zabbix_agent2.d/99-sec-soc-04.conf
# Disable passive checks unless strictly required (Server= left loopback-only)
Server=127.0.0.1
ServerActive=<ZABBIX_SERVER_VLAN10_IP>:10051
Hostname=<EXACT_HOST_FQDN>

# Enforce TLS/PSK encryption in transit
TLSConnect=psk
TLSAccept=psk
TLSPSKIdentity=PSK-<HOST_SHORTNAME>
TLSPSKFile=/etc/zabbix/psk/agent.psk

# Explicitly deny remote command execution
DenyKey=system.run[*]
EOF

systemctl enable --now zabbix-agent2
systemctl restart zabbix-agent2
```

*(On Windows hosts, place the equivalent directives in `C:\Program Files\Zabbix Agent 2\zabbix_agent2.conf` and protect `agent.psk` with NTFS ACLs restricted to `SYSTEM` and `Administrators`.)*

### 3.3 Import `ISO27001-open-toolkit` Compliance Templates
Import the two pre-built, CI-validated YAML templates directly from `ISO27001-open-toolkit` (**Data Collection > Templates > Import**):
* **Linux Servers:** [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml) — monitors `wazuh-agent.service` (`systemd.unit.info`), NTP clock drift (`> 5s`), heartbeat (`IS-3`), and `/` capacity (`85%` Warning / `95%` High).
* **Windows Servers & AD:** [`template_nis2_windows_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_windows_compliance.yaml) — monitors `WazuhSvc`, Antimalware/EDR (`WinDefend`), NTP drift (`> 5s`), heartbeat (`IS-3`), and `C:` capacity (`85%` / `95%`).

### 3.4 Service Level (`SL`) Tree, Asset Tagging & UPS Monitoring (`DE.CM-01`, `A.7.11`)
1. **Asset Tagging:** Tag every monitored host in Zabbix with `asset_id` matching `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`) and `NIS2_Scope: Yes` for in-scope systems.
2. **Services & SLA Tree (`IS-3` Detection):** Under **Services > Services** and **Services > SLA**, create a business service tree (e.g., `ERP / Finance`, `Active Directory / Identity`, `Firewall / VPN`, `Backup / PBS`, `Wazuh SIEM`) with documented monthly uptime SLOs (e.g., `99.5%`) and `Disaster` escalation triggers when continuous downtime approaches the `IS-3` / RTO threshold.
3. **Utilities & Network Health (`A.7.11`):** Poll UPS units (battery charge, input voltage, on-battery alerts), switches, firewalls, and NAS appliances strictly via **SNMPv3 (`authPriv`)** from `VLAN 10`.

---

## 4. Verification & Audit Evidence

Run these **read-only** checks on Zabbix Server and monitored agents, archiving quarterly SLA reports for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. On Zabbix Server: verify services & secure permissions on zabbix_server.conf
systemctl status zabbix-server postgresql nginx --no-pager
stat -c "%a %U:%G %n" /etc/zabbix/zabbix_server.conf

# 2. On monitored Linux host: verify Agent 2 active + PSK file permissions + DenyKey
systemctl status zabbix-agent2 --no-pager
stat -c "%a %U:%G %n" /etc/zabbix/psk/agent.psk
grep -E "^(TLSConnect|TLSAccept|DenyKey|ServerActive)" /etc/zabbix/zabbix_agent2.d/99-sec-soc-04.conf

# 3. Verify TLS/PSK active check handshake in agent log (expect zero plaintext / connection errors)
tail -n 20 /var/log/zabbix/zabbix_agent2.log
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Encrypted Active Checks (`PR.DS-02`)** | `TLSConnect=psk`, `DenyKey=system.run[*]`, host icon green `PSK` in Zabbix UI | Agent config snippet + Zabbix Hosts encryption screenshot |
| **NIS2 Compliance Templates Active** | Both `template_nis2_*_compliance.yaml` linked to 100% of `NIS2_Scope: Yes` hosts | Zabbix Host/Template coverage export |
| **Quarterly SLA Report (`DE.CM-01`)** | Documented uptime vs. SLO targets for all critical business services | Exported **Services > SLA report** (PDF/CSV) |
| **UPS & SIEM Watchdog (`A.7.11`)** | UPS SNMPv3 items + Wazuh daemon triggers active and tested | Trigger test screenshot (`PROC-01`) |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM (Mutual Watchdog):** Deploy the Wazuh Agent on the Zabbix Server (`SEC-LNX-07`) monitoring `zabbix-server.service`, `/etc/zabbix/zabbix_server.conf` (FIM), and Nginx Frontend access logs so Zabbix itself is watched by the SIEM, while Zabbix independently monitors Wazuh (`SEC-SOC-01`).
* **Database Backups:** Include Zabbix PostgreSQL configuration dumps (`pg_dump` excluding huge raw history tables if desired, or full PBS snapshot) in daily immutable backups (`SEC-HYP-03` / `SEC-LNX-06`).

---

## 6. Rollback & Troubleshooting

1. **Active check host shows "No data" after enabling TLS/PSK:** Verify `Hostname=` in `zabbix_agent2.conf` matches the Zabbix UI Host Name **case-sensitively**, confirm `TLSPSKIdentity` and the 64-hex-char PSK string match identically on both ends, and test `nc -zv <ZABBIX_SERVER_IP> 10051` from the agent.
2. **PostgreSQL disk fills rapidly from history/trends:** Enable **TimescaleDB** hypertable compression (supported natively by Zabbix) and tune item history retention (e.g., `30d` raw history, `365d` trends) while monitoring `/var/lib/postgresql` capacity.

**Common Pitfalls:**
* Leaving the default `Admin` / `zabbix` credentials active after setup.
* Enabling `AllowKey=system.run[*]` globally instead of scoped read-only `UserParameter` items.
* Using passive unencrypted checks (`10050/tcp`) requiring inbound firewall holes into every production server instead of TLS/PSK Active Checks (`10051/tcp`).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 4.1 / 6.5:** Zabbix isolated in `VLAN 10` behind Nginx TLS; default `Admin` rotated/disabled; MFA/SSO active for all operators; `zabbix_server.conf` `640 root:zabbix`.
- [ ] **PR.DS-02 / Least Privilege:** Zabbix Agent 2 uses Active Checks (`10051/tcp`) with **TLS/PSK** and `DenyKey=system.run[*]`; network/UPS polling uses **SNMPv3 (`authPriv`)**.
- [ ] **Compliance Templates:** `template_nis2_linux_compliance.yaml` & `template_nis2_windows_compliance.yaml` deployed across 100% of `NIS2_Scope: Yes` hosts.
- [ ] **CIS v8.1 1.1 / `DE.CM-01`:** Hosts tagged with `asset_id` (`reg-01-critical-assets.csv`); Services & SLA Tree (`IS-3`) active; out-of-band CSIRT alert channel tested.
- [ ] **Mutual Watchdog & Backups:** Wazuh Agent active on Zabbix host; Zabbix DB/config backed up (`PROC-02`); server registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Wazuh Manager](sec-soc-01-wazuh-manager.md) · [Incident Response & SIEM Dashboard](sec-soc-02-incident-response-siem.md) · [PostgreSQL (Linux)](../30-services-applications/sec-svc-05-postgresql-linux.md) · [Nginx Reverse Proxy & TLS](../30-services-applications/sec-svc-07-nginx-reverse-proxy-tls.md) · [Firewall Rules (pfSense / OPNsense)](../40-network-connectivity/sec-net-01-firewall-pfsense-opnsense.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/monitoring-wazuh-zabbix.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/monitoring-wazuh-zabbix.md) · [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml) · [`template_nis2_windows_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_windows_compliance.yaml)
* **Official Docs:** [Zabbix 7.0 LTS Encryption & Security Manual](https://www.zabbix.com/documentation/7.0/en/manual/encryption)

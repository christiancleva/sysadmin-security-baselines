---
id: SEC-NET-01
title: "Firewall Rules, VLAN Segmentation & IDS/IPS (pfSense / OPNsense) Baseline"
domain: "40-network-connectivity"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "OPNsense 24.x / 25.x / 26.x"
  - "pfSense Plus / CE 2.7+"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-04", "POL-05"]
isms_procedure: ["PROC-01", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-03"]
iso_27001_2022: ["A.5.14", "A.8.9", "A.8.13", "A.8.16", "A.8.20", "A.8.21", "A.8.22", "A.8.23", "A.8.24", "A.8.31"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.e"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.l"
acn_annex1: ["PR.AA-01", "PR.AA-03", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-04", "DE.CM-01"]
gdpr: ["Art. 32"]
cis_v8_1: ["4.1", "4.4", "8.2", "12.1", "12.2", "12.8", "13.3"]
nist_csf_2: ["PR.AA-01", "PR.AA-03", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-01", "PR.PS-04", "DE.CM-01"]
tags:
  - hardening
  - baseline
  - firewall
  - pfsense
  - opnsense
  - vlan
  - suricata
---

# Firewall Rules, VLAN Segmentation & IDS/IPS — pfSense / OPNsense (`SEC-NET-01`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-01`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-03`; ISO/IEC 27001:2022: `A.5.14`, `A.8.9`, `A.8.13`, `A.8.16`, `A.8.20–A.8.24`, `A.8.31`; D.Lgs. 138/2024: `Art. 24.2.a/c/e/h/l`; ACN Annex 1: `PR.AA-01`, `PR.AA-03`, `PR.DS-02`, `PR.DS-11`, `PR.IR-01`, `PR.PS-04`, `DE.CM-01`.

## 1. Objective & Scope

A flat LAN allows ransomware or a compromised workstation to pivot straight into hypervisors, Active Directory, ERP servers, and backups. This playbook enforces the **7-VLAN segmentation schema** aligned with `TECH-BRIDGE-03`, **Default-Deny inter-VLAN routing**, **egress filtering & DNS enforcement**, **firewall management-plane hardening**, **Suricata IDS/IPS & CrowdSec/pfBlockerNG**, encrypted **`config.xml`** backups, and **Syslog over TLS** forwarding to Wazuh.

* **In Scope:** Perimeter/core firewall (pfSense / OPNsense), VLAN trust zones (`VLAN 10`–`70`), Default-Deny & egress rules, WebGUI/SSH/console hardening, Suricata IDS/IPS, encrypted `config.xml` backups, and SIEM forwarding.
* **Out of Scope:** Remote access VPN details (see [VPN WireGuard & OpenVPN](sec-net-02-vpn-wireguard-openvpn.md)), Layer 2 physical switches (see [Network Switches (Layer 2)](sec-net-03-network-switches-layer2.md)), and Proxmox virtual bridges/SDN (see [Proxmox VE Networking & SDN](../00-hypervisors/sec-hyp-02-proxmox-ve-networking-sdn.md)).
* **Tested On:** OPNsense 24.x / 25.x / 26.x, pfSense Plus / CE 2.7+.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Prevent firewall lockout.** Never disable the default Anti-Lockout Rule or restrict the WebGUI to `VLAN 10` until an explicit allow rule from your Admin Jump-Host IP in `VLAN 10` is verified active. Keep physical/serial/IPMI console access ready and download a local encrypted backup of `config.xml` before applying rule changes.

* Administrative access to the firewall WebGUI and physical/IPMI console.
* Managed Layer 2 switches configured with matching 802.1Q VLAN trunks (see [Network Switches (Layer 2)](sec-net-03-network-switches-layer2.md)).
* Authoritative internal NTP source (`A.8.17`) and reachable Wazuh Manager in `VLAN 10`.

---

## 3. Implementation Steps

### 3.1 Reference 7-VLAN Segmentation Matrix (`A.8.22`, `PR.IR-01`)
Terminate all VLANs at the firewall so inter-VLAN traffic is inspected and logged consistently across the entire toolkit:

| VLAN ID | Name | Example Subnet | Trust Level | Key Assets | Permitted Traffic Summary |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **10** | `MGMT-SOC` | `10.10.10.0/24` | **Critical** | Proxmox VE, IPMI/iLO, Switch Mgmt, Wazuh, Zabbix, OpenVAS | Accessible **only** from Admin Jump-Host / Admin VPN; receives logs/agents from other VLANs |
| **20** | `SERVERS` | `10.10.20.0/24` | **High** | Active Directory, File Server, ERP, Databases | Explicit app ports from `VLAN 40` / `VLAN 50`; restricted outbound (update mirrors + NTP/DNS) |
| **30** | `BACKUP` | `10.10.30.0/24` | **Critical** | Proxmox Backup Server (PBS), Veeam VBR / HLR | Strictly backup ports (`8007/tcp`, `6162/tcp`) from authorized hosts; **blocked** from `VLAN 40` & user VPNs |
| **40** | `USERS` | `10.10.40.0/24` | **Medium** | Employee Workstations & Laptops | Filtered DNS/HTTPS to WAN; explicit app ports to `VLAN 20`; **blocked** from `VLAN 10`, `30`, `70` |
| **50** | `DMZ` | `10.10.50.0/24` | **Low** | Nginx Reverse Proxy, Public Web Services | Inbound `443/tcp` from WAN; whitelisted backend ports to `VLAN 20`; total block to `VLAN 10`/`30` |
| **60** | `GUEST` | `10.10.60.0/24` | **Untrusted** | Guest Wi-Fi, BYOD | Outbound `80/443/tcp` to WAN only; explicit **RFC1918 block** above WAN allow rule |
| **70** | `OT-LAB` | `10.10.70.0/24` | **Isolated** | Restore Test Lab (`PROC-02`), Dev/Test (`A.8.31`), OT | Zero internet access; no inbound from `VLAN 40` |

### 3.2 Default-Deny, Egress Filtering & DNS Enforcement (`A.8.20`, `A.8.23`)
* **Default-Deny Everywhere:** Remove all `Allow Any → Any` rules on internal interfaces. Every rule must include a description referencing its ticket or playbook ID (e.g., `[SEC-LNX-07] Allow Wazuh Agent 1514/tcp`).
* **Explicit `RFC1918_PRIVATE` Block Alias:** Define `RFC1918_PRIVATE` (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and place a `Block` rule toward `RFC1918_PRIVATE` **above** the internet-allow rule on `VLAN 60 (GUEST)` and `VLAN 50 (DMZ)`.
* **Reference Inter-VLAN Rules:**

| Source | Destination | Port / Protocol | Purpose |
| :--- | :--- | :--- | :--- |
| `VLAN 40 (USERS)` | `VLAN 20 (AD DC)` | `53/udp-tcp`, `88/tcp-udp`, `636/tcp` (LDAPS), `445/tcp` | Domain Auth & File Shares |
| `VLAN 50 (DMZ)` | `VLAN 20 (APP)` | Explicit app port (e.g. `443/tcp` / `8080/tcp`) | Reverse Proxy to Backend |
| `VLAN 20/30/40/50` | `VLAN 10 (Wazuh)` | `1514/tcp` (events), `1515/tcp` (enrollment during onboarding) | Wazuh Agent Telemetry |
| `VLAN 20/30/40/50` | `VLAN 10 (Zabbix)` | `10051/tcp` (active checks TLS/PSK) | Zabbix SLA & Health |
| `VLAN 20 (PVE)` | `VLAN 30 (PBS)` | `8007/tcp` | Append-Only Backups |

* **Egress Filtering & DNS Lockdown:** Block unrestricted outbound traffic from `VLAN 10` and `VLAN 20` (allow only internal DNS, internal NTP, and verified HTTPS OS/update mirrors + backup endpoints). Force all workstations in `VLAN 40` to use internal DNS (Unbound DNSBL / AD DNS) and block direct outbound `53/udp-tcp`, `853/tcp`, and known DoH resolvers.

### 3.3 Management Plane Hardening (`A.8.9`, `PR.AA-01`, `PR.AA-03`)
* **Bind WebGUI Strictly to `VLAN 10 (MGMT)`:** Never listen on `All` interfaces or `WAN`. Enforce HTTPS (`TLS 1.2/1.3`) with an Internal CA certificate and set WebGUI session timeout to **15 minutes**.
* **Named Admins + TOTP MFA:** Create named administrator accounts with **TOTP MFA** enabled (native in OPNsense; RADIUS/local TOTP in pfSense) and lock/avoid daily use of `root`/`admin`.
* **SSH & Physical Console:** Keep SSH disabled unless needed for automation (if enabled, `VLAN 10` only, Ed25519 key-only); enable **Password Protect the Console Menu** (`PR.AA-06`).

### 3.4 IDS/IPS (Suricata), Threat Feeds & Encrypted `config.xml` Backups
* **Suricata Phased Rollout (`DE.CM-01`):** Enable Suricata on `WAN`, `VLAN 50 (DMZ)`, and `VLAN 20 (SERVERS)` using **ET Open** and **Abuse.ch Feodo/SSLBL** rulesets in **IDS (Alert)** mode for 2–4 weeks to tune false positives before switching high-confidence rules to **IPS (Drop)** mode.
* **Blocklists & Active Defense:** Deploy **CrowdSec** + GeoIP URL aliases (OPNsense) or **pfBlockerNG-devel** (pfSense).
* **Automated Encrypted `config.xml` Backup (`PR.DS-11`):** Enable OPNsense encrypted backup to internal Git/Nextcloud (`VLAN 10`/`30`) or pfSense **AutoConfigBackup (ACB)** with a strong encryption password, and archive an offline copy after every change.

---

## 4. Verification & Audit Evidence

Run these **read-only** checks from the Admin Jump-Host / firewall WebGUI and archive timestamped exports for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify WAN management is closed (from an external test host / OpenVAS WAN scan)
nmap -Pn -p 22,80,443,8443 <PUBLIC_WAN_IP>

# 2. Verify inter-VLAN isolation from a DMZ (VLAN 50) or User (VLAN 40) host (must timeout/fail!)
nc -zv -w 3 10.10.10.10 8006   # Proxmox MGMT from non-MGMT VLAN -> MUST FAIL
nc -zv -w 3 10.10.30.10 8007   # PBS Backup VLAN from User VLAN  -> MUST FAIL

# 3. Verify direct outbound DNS bypass is blocked from VLAN 40 (must timeout/refuse!)
dig +time=2 +tries=1 @8.8.8.8 example.com
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Default-Deny & Zero Any-Any** | Implicit deny at bottom of every VLAN; explicit `RFC1918` block on DMZ/Guest | Sanitized firewall ruleset export (`config.xml` / GUI PDF) |
| **Management Hardening** | WebGUI bound only to `VLAN 10`; TOTP MFA active; console password enabled | Screenshot of *System > Settings > Administration* & Users |
| **Inter-VLAN Isolation** | Probes from `VLAN 40`/`50` to `VLAN 10`/`30` blocked and logged | Command outputs + Wazuh drop log excerpt |
| **Suricata & Encrypted Backups** | Suricata feeds current; recent encrypted `config.xml` backup verified | Suricata status + backup timestamp screenshot |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Forward firewall filter logs, VPN auth logs, system audit logs, and Suricata `eve.json`/syslog to the Wazuh Manager in `VLAN 10` over **Syslog TLS (`6514/tcp`)** (or `514/udp` restricted strictly to `VLAN 10` if TLS syslog is unsupported). Wazuh ships native pfSense/OPNsense (`87700+`) and Suricata (`86600+`) decoders/rules to detect port scans, C2 egress attempts (`IS-1`), and unauthorized inter-VLAN probes.
* **Zabbix:** Monitor WAN/VLAN interface throughput, packet drops, state-table utilization, gateway RTT, HA CARP status, and TLS cert expiry via **SNMPv3 (`authPriv`)** to detect availability incidents (`IS-3`).

---

## 6. Rollback & Troubleshooting

1. **Accidentally locked out of WebGUI:** Connect via physical/serial/IPMI console, log in with the console password, and restore the previous working configuration from OPNsense/pfSense's built-in **Config History** menu (option 15 on pfSense / `configctl` on OPNsense).
2. **Legitimate business app broken by Suricata IPS:** Inspect Suricata **Alerts** for the exact SID triggering the `Drop`, switch that single SID to `Alert` or add a scoped pass-list entry rather than disabling Suricata globally.
3. **DNS enforcement breaks an IoT/appliance with hardcoded DNS:** Either redirect `53/udp` transparently via NAT port-forward to the internal resolver or isolate the appliance in `VLAN 70 (OT-LAB)` with a documented exception (`reg-02`).

**Common Pitfalls:**
* Configuring Wazuh firewall rules for `1514/udp` instead of **`1514/tcp`** (modern Wazuh 4.x uses TCP).
* Placing a Guest/DMZ "Allow Internet" rule *above* the `Block RFC1918_PRIVATE` rule, accidentally allowing DMZ/Guest hosts to reach internal VLANs.
* Leaving `Allow Any` outbound from `VLAN 20 (SERVERS)`, enabling unrestricted ransomware C2 and data exfiltration (`IS-1`).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 12.1 / 12.2:** 7-VLAN architecture (`VLAN 10`–`70`) active with Default-Deny inter-VLAN rules and explicit `RFC1918_PRIVATE` block on DMZ and Guest.
- [ ] **CIS v8.1 4.1 / 4.4 / 12.8:** WebGUI bound strictly to `VLAN 10` (HTTPS Internal CA, 15-min timeout, TOTP MFA); WAN management closed; console password protected.
- [ ] **Egress & DNS Control:** Outbound server egress restricted; direct external `53/udp-tcp` blocked from workstations.
- [ ] **CIS v8.1 8.2 / 13.3:** Suricata IDS/IPS + CrowdSec/pfBlockerNG active; firewall & Suricata logs forwarded to Wazuh SIEM; SNMPv3 (`authPriv`) active in Zabbix.
- [ ] **Resilience:** Automated encrypted `config.xml` backups active and offline copy archived (`PROC-02`).
- [ ] Baseline validated in staging and firewall registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [VPN WireGuard & OpenVPN](sec-net-02-vpn-wireguard-openvpn.md) · [Network Switches (Layer 2)](sec-net-03-network-switches-layer2.md) · [Proxmox VE Networking & SDN](../00-hypervisors/sec-hyp-02-proxmox-ve-networking-sdn.md) · [Nginx Reverse Proxy & TLS](../30-services-applications/sec-svc-07-nginx-reverse-proxy-tls.md) · [Wazuh Manager](../50-soc-monitoring/sec-soc-01-wazuh-manager.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/network-segmentation-firewall.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/network-segmentation-firewall.md)
* **Vendor Docs:** [OPNsense Official Documentation](https://docs.opnsense.org/) · [pfSense Official Documentation](https://docs.netgate.com/pfsense/en/latest/)

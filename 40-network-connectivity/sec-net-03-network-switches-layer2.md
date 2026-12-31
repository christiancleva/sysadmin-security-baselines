---
id: SEC-NET-03
title: "Managed Network Switches (Layer 2) Hardening Baseline"
domain: "40-network-connectivity"
priority: P1
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Managed L2/L3 Switches (Cisco IOS/Catalyst, Aruba/HPE, MikroTik SwitchOS/RouterOS, UniFi Enterprise)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-05"]
isms_procedure: ["PROC-05"]
isms_bridge: ["TECH-BRIDGE-03"]
iso_27001_2022: ["A.7.4", "A.8.9", "A.8.13", "A.8.15", "A.8.20", "A.8.22", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
acn_annex1: ["PR.AA-01", "PR.AA-06", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-04"]
gdpr: ["Art. 32"]
cis_v8_1: ["4.1", "4.8", "8.2", "12.1", "12.2", "12.4"]
nist_csf_2: ["PR.AA-01", "PR.AA-06", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-01", "PR.PS-04"]
tags:
  - hardening
  - baseline
  - switching
  - layer2
  - vlan
  - network
---

# Managed Network Switches — Layer 2 (`SEC-NET-03`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-05` (Vulnerabilities & Network); Procedure: `PROC-05`; Technical Bridge: `TECH-BRIDGE-03`; ISO/IEC 27001:2022: `A.7.4`, `A.8.9`, `A.8.13`, `A.8.15`, `A.8.20`, `A.8.22`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.a/c/h/i`; ACN Annex 1: `PR.AA-01`, `PR.AA-06`, `PR.DS-02`, `PR.DS-11`, `PR.IR-01`, `PR.PS-04`.

## 1. Objective & Scope

Managed switches are the physical entry point to the corporate network. Unsecured wall jacks, default VLAN 1 trunks, Telnet/SNMPv2c management, or missing Layer 2 protections allow an attacker with physical access (or a compromised host) to perform **MAC flooding**, **VLAN hopping**, **Rogue DHCP**, **ARP spoofing (MITM)**, or **Spanning Tree hijacking**. This playbook hardens the switch management plane, physical access ports, and Layer 2 traffic integrity.

* **In Scope:** Management VLAN isolation (`VLAN 10`), SSHv2 & SNMPv3 (`authPriv`), unused port shutdown + blackhole VLAN, Port Security / 802.1X, BPDU Guard & Root Guard, DHCP Snooping, Dynamic ARP Inspection (DAI), NTP, Syslog forwarding, and automated config backups.
* **Out of Scope:** Layer 3 firewall routing rules (see [Firewall Rules (pfSense / OPNsense)](sec-net-01-firewall-pfsense-opnsense.md)) and virtual switching inside Proxmox (see [Proxmox VE Networking & SDN](../00-hypervisors/sec-hyp-02-proxmox-ve-networking-sdn.md)).
* **Tested On:** Enterprise L2/L3 managed switches (Cisco IOS/Catalyst, Aruba/HPE, MikroTik, UniFi).

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Prevent management lockout & accidental port shutdowns.** Always test management ACLs and `VLAN 10` SVI reachability before removing legacy management IPs, and do **not** save (`write memory` / `copy run start`) until you confirm SSH access from your Admin Jump-Host works. Configure **DHCP Snooping trusted uplinks** *before* enabling **Dynamic ARP Inspection (DAI)**, or all DHCP clients will lose connectivity immediately.

* Physical/console cable access (or out-of-band serial server) to the rack switches.
* Current backup of running switch configuration saved off-device.
* Documented port map identifying Access ports, Uplink/Trunk ports (firewall, Proxmox nodes, APs), and unused ports.

---

## 3. Implementation Steps

### 3.1 Management Plane Hardening (`PR.AA-01`, `PR.DS-02`)
* **Dedicated Management VLAN (`VLAN 10`):** Move the switch management IP (SVI) exclusively onto **`VLAN 10 (MGMT-SOC)`**—never manage switches from `VLAN 1` or `VLAN 40 (USERS)`.
* **Eliminate Cleartext Management:** Disable **Telnet (`23/tcp`)**, **HTTP (`80/tcp`)**, and **SNMPv1/v2c**. Enforce **SSHv2** (and HTTPS TLS 1.2+ if web UI is required) plus **SNMPv3 with `authPriv` (SHA-256 + AES)** for Zabbix polling.
* **Management ACLs & AAA:** Apply a management ACL permitting SSH/SNMPv3 strictly from the Admin Jump-Host and Zabbix Server IPs in `VLAN 10`. Use named accounts (or RADIUS/TACACS+ authentication) with strong local fallback credentials stored in your offline vault.
* **Physical Security (`PR.AA-06`):** Keep switches inside locked server racks/closets with restricted key/badge access.

### 3.2 Unused Ports, VLAN Hygiene & Port Security (`PR.IR-01`)
* **Abandon Default `VLAN 1`:** Never assign user, server, or management traffic to `VLAN 1`. Set an unused **Native VLAN** (e.g., `VLAN 998`) on 802.1Q trunk ports and explicitly prune allowed VLANs per trunk (`switchport trunk allowed vlan 10,20,30,40,50`).
* **Blackhole & Shut Down Unused Ports:** Assign every unused physical port to an unrouted **Blackhole VLAN** (e.g., `VLAN 999`) and administratively shut it down (`shutdown`).
* **Port Security / 802.1X:** On active workstation/wall-jack access ports, enable **802.1X (RADIUS NAC)** where supported, or configure **Port Security** limiting each access port to `1–2` MAC addresses (`maximum 1`, `violation restrict` or `shutdown`) so unauthorized laptops/rogue devices cannot plug into server or office ports.

### 3.3 Layer 2 Anti-Spoofing & Spanning Tree Protection
Protect the Layer 2 broadcast domain against rogue switches, rogue DHCP servers, and ARP poisoning:

```text
! Conceptual Cisco IOS-style reference (adapt exact CLI syntax to Aruba / MikroTik / UniFi):

! 1. Spanning Tree Protection (enable BPDU Guard on ALL edge/access ports; Root Guard on non-root uplinks)
spanning-tree portfast edge bpduguard default

! 2. DHCP Snooping (mark ONLY legit DHCP server / firewall uplink ports as `trust`)
ip dhcp snooping
ip dhcp snooping vlan 40,50,60
interface GigabitEthernet1/0/48
  description UPLINK_TO_FIREWALL
  ip dhcp snooping trust

! 3. Dynamic ARP Inspection (DAI — validates ARP packets against DHCP snooping binding table)
ip arp inspection vlan 40,60
interface GigabitEthernet1/0/48
  ip arp inspection trust

! 4. Storm Control (mitigate broadcast/multicast floods on access ports)
! storm-control broadcast level 10.00
```

### 3.4 Time Sync, Firmware & Automated Config Backups (`A.8.13`, `A.8.17`, `PR.PS-02`)
* Point all switches to the same internal **NTP** server (`VLAN 10`) so switch logs align with firewall and SIEM timelines.
* Track switch firmware versions in `reg-01-critical-assets.csv` and apply vendor security updates per `POL-05`.
* Back up running switch configurations automatically (e.g., **Oxidized** / **RANCID** / encrypted Ansible pull in `VLAN 10`) and archive them inside your immutable backup storage (`SEC-HYP-03` / `SEC-WIN-04`).

---

## 4. Verification & Audit Evidence

Run these **read-only** commands via SSH from the Admin Jump-Host (adapt syntax to your switch vendor) and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify Telnet (23) and HTTP (80) are refused from Management VLAN; only SSH (22) responds
nmap -Pn -p 22,23,80,161 <SWITCH_MGMT_IP>

# 2. On switch CLI (read-only audit examples):
#    show interfaces status              -> verify unused ports are disabled & in Blackhole VLAN 999
#    show port-security                  -> verify active port security limits & violation counters
#    show ip dhcp snooping               -> verify snooping enabled & only uplink ports trusted
#    show ip arp inspection              -> verify DAI active on user VLANs
#    show snmp user                      -> verify SNMPv3 authPriv only (no SNMPv1/v2c communities)
#    show ntp status                     -> verify synchronized to internal NTP server
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Secure Management Plane** | `VLAN 10` only; SSHv2 & SNMPv3 `authPriv`; Telnet/HTTP/SNMPv1-2c closed | Output of `nmap` + sanitized switch config excerpt |
| **Unused Ports & VLAN Hygiene** | All unused ports `admin-down` in Blackhole `VLAN 999`; `VLAN 1` unused | Output of `show interfaces status` / VLAN table |
| **Layer 2 Protections** | Port Security, BPDU Guard, DHCP Snooping, and DAI active | CLI status outputs |
| **Config Backups (`PR.DS-11`)** | Automated switch config backups current in Oxidized / immutable storage | Latest backup timestamp / diff log |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Forward switch Syslog events (authentication successes/failures, port-security `err-disable` violations, BPDU Guard trips, DHCP Snooping/DAI drops, config changes) to Wazuh in `VLAN 10`.
* **Zabbix:** Poll switches over **SNMPv3 (`authPriv`)** from `VLAN 10` to monitor uplink availability (`IS-3`), port error/drop counters, CPU/temperature/PSU health, and unexpected link-up events on unused ports.

---

## 6. Rollback & Troubleshooting

1. **Port locked in `err-disable` after legitimate workstation swap:** Verify the authorized device MAC, clear the violation, and bounce the port (`shutdown` / `no shutdown`), or configure controlled `errdisable recovery` only where appropriate.
2. **Static-IP server or printer loses connectivity after enabling DAI:** Create a static **ARP Access-List** entry mapping the server's IP and MAC (since static hosts have no DHCP snooping lease) before enabling DAI on that VLAN.
3. **Locked out after applying a management ACL:** Connect via physical console cable, remove the faulty ACL from the VTY/management line, and test SSH from the Admin Jump-Host before saving.

**Common Pitfalls:**
* Enabling DAI on a VLAN containing static-IP hosts without static ARP entries (drops all traffic from those hosts).
* Leaving `public`/`private` SNMPv2c community strings enabled alongside SNMPv3.
* Leaving unused wall-jack ports live on `VLAN 40` or `VLAN 20` in meeting rooms or reception areas.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 4.1 / 4.8:** Switch management isolated on `VLAN 10` with ACL; Telnet, HTTP, and SNMPv1/v2c disabled; SSHv2 and SNMPv3 (`authPriv`) active.
- [ ] **CIS v8.1 12.1 / 12.2:** `VLAN 1` unused; trunk ports carry explicit allowed VLAN lists; unused ports `admin-down` in Blackhole `VLAN 999`.
- [ ] **Layer 2 Defenses:** Port Security (or 802.1X), BPDU Guard, DHCP Snooping (trusted uplinks only), and DAI enabled on access VLANs.
- [ ] **CIS v8.1 8.2 / 12.4:** NTP synchronized; Syslog forwarded to Wazuh SIEM; SNMPv3 active in Zabbix; firmware supported (`PR.PS-02`).
- [ ] **Resilience:** Automated switch config backups verified and stored off-device; switch registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Firewall Rules (pfSense / OPNsense)](sec-net-01-firewall-pfsense-opnsense.md) · [Proxmox VE Networking & SDN](../00-hypervisors/sec-hyp-02-proxmox-ve-networking-sdn.md) · [Wazuh Manager](../50-soc-monitoring/sec-soc-01-wazuh-manager.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/network-segmentation-firewall.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/network-segmentation-firewall.md)
* **Benchmark Docs:** [CIS Network Device Benchmarks](https://www.cisecurity.org/cis-benchmarks)

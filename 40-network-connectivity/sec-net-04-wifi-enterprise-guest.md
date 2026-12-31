---
id: SEC-NET-04
title: "Corporate Wi-Fi & Guest Network Hardening Baseline"
domain: "40-network-connectivity"
priority: P1
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-30
applies_to:
  - "Enterprise Wireless Controllers & APs (UniFi, Aruba Instant, Cisco Meraki/Catalyst, MikroTik CAPsMAN)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-05", "POL-07"]
isms_procedure: ["PROC-05"]
isms_bridge: ["TECH-BRIDGE-03"]
iso_27001_2022: ["A.8.5", "A.8.9", "A.8.20", "A.8.21", "A.8.22", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
acn_annex1: ["PR.AA-01", "PR.AA-05", "PR.DS-02", "PR.IR-01", "PR.PS-04"]
gdpr: ["Art. 32.1.a"]
cis_v8_1: ["4.1", "12.1", "12.2", "12.6"]
nist_csf_2: ["PR.AA-01", "PR.AA-05", "PR.DS-02", "PR.IR-01", "PR.PS-01", "PR.PS-04"]
tags:
  - hardening
  - baseline
  - wifi
  - wireless
  - wpa3
  - vlan60
  - guest-network
---

# Corporate Wi-Fi & Guest Network Hardening Baseline (`SEC-NET-04`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-05` (Vulnerabilities & Network), `POL-07` (Acceptable Use); Procedure: `PROC-05`; Technical Bridge: `TECH-BRIDGE-03`; ISO/IEC 27001:2022: `A.8.5`, `A.8.9`, `A.8.20–A.8.22`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.a/h/i`; ACN Annex 1: `PR.AA-01`, `PR.AA-05`, `PR.DS-02`, `PR.IR-01`, `PR.PS-04`.

## 1. Objective & Scope

Wireless networks extend the physical attack surface beyond locked office doors into parking lots and neighboring buildings. Shared static Wi-Fi passwords that never rotate, bridged Guest SSIDs, or legacy WPA2-TKIP/WPS expose internal corporate VLANs to credential cracking and Evil-Twin interception. This playbook hardens the **AP management plane (`VLAN 10`)**, **Corporate SSID authentication (WPA3-Enterprise / 802.1X)**, **Guest/BYOD isolation (`VLAN 60` + L2 Client Isolation)**, and **Rogue AP detection**.

* **In Scope:** AP & Controller management on `VLAN 10`, Corporate SSID (`WPA3-Enterprise` 802.1X or `WPA3-SAE`), Guest/BYOD SSID (`VLAN 60` + L2 Client Isolation + RFC1918 block), disabling WEP/TKIP/WPS, PMF (`802.11w`), and Syslog/Zabbix monitoring.
* **Out of Scope:** Perimeter firewall rules for `VLAN 60` (see [Firewall Rules (pfSense / OPNsense)](sec-net-01-firewall-pfsense-opnsense.md)) and physical switch trunk hardening (see [Network Switches (Layer 2)](sec-net-03-network-switches-layer2.md)).
* **Tested On:** UniFi Network, Aruba Instant, Cisco, and MikroTik enterprise AP deployments.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Validate client hardware support before enforcing pure `WPA3-Only` mode.** Older barcode scanners, VoIP handsets, or IoT devices often fail to associate with `WPA3-Only` or mandatory `802.11w` (PMF). Place legacy/IoT Wi-Fi devices on a dedicated isolated `VLAN 70 (OT-LAB)` SSID with `WPA2-AES (CCMP)` rather than downgrading the main Corporate SSID.

* Managed switches configured with 802.1Q AP uplink trunks carrying `VLAN 10` (AP Management), `VLAN 40` (Corporate Users), `VLAN 60` (Guest/BYOD), and optional `VLAN 70` (IoT).
* Internal RADIUS server (e.g., **FreeRADIUS** or **Windows NPS** with TLS certificate from your Internal CA) for **WPA3-Enterprise (802.1X / EAP-TLS)**.

---

## 3. Implementation Steps

### 3.1 AP & Wireless Controller Management Plane (`VLAN 10`)
* **Management Isolation:** Place all Access Points and the Wireless Controller (e.g., UniFi Network Application) exclusively on **`VLAN 10 (MGMT-SOC)`**—never reachable from `VLAN 40` or `VLAN 60`.
* **Controller Security:** Enforce HTTPS (Internal CA cert), named admin accounts with **TOTP MFA**, and disable AP SSH access unless temporarily required for troubleshooting (if enabled, Ed25519 key-only from `VLAN 10`).
* **Firmware Currency (`PR.PS-02`):** Keep AP and controller firmware on supported vendor releases patched per `POL-05`.

### 3.2 Corporate SSID Hardening (`VLAN 40` — `PR.AA-01`, `PR.DS-02`)
* **Preferred — WPA3-Enterprise (802.1X / EAP-TLS):** Authenticate corporate laptops via per-device/per-user X.509 certificates (EAP-TLS) or PEAP-MSCHAPv2 backed by RADIUS/AD so leaving employees lose Wi-Fi access immediately upon AD offboarding (`PROC-04`) without rotating a shared password across every device.
* **SME Fallback — WPA3-SAE (or WPA2/WPA3 Transition with AES-CCMP only):** If RADIUS is not yet deployed, use **WPA3-Personal (SAE)** with a 20+ character passphrase (never WPA1, WEP, or TKIP), enable **Protected Management Frames (PMF / `802.11w`: Required on WPA3, Optional on Transition)**, and rotate the passphrase immediately whenever an employee leaves or annually.
* **Disable WPS & Legacy Rates:** Permanently disable **WPS (Wi-Fi Protected Setup)** and legacy `802.11b` rates; do **not** rely on "Hidden SSID" as a security control (it leaks client probe requests).

### 3.3 Guest & BYOD SSID Isolation (`VLAN 60` — `A.8.22`)
Employee personal smartphones and external visitors must **never** join the Corporate SSID:
* Map the Guest/BYOD SSID strictly to **`VLAN 60 (GUEST)`** (`10.10.60.0/24`).
* Enable **L2 Client Isolation (AP Isolation / Guest Policy)** so wireless guests cannot scan or attack other guests on the same AP or VLAN.
* Pair with the firewall's explicit **`Block RFC1918_PRIVATE`** rule (`SEC-NET-01`), allowing strictly outbound `80/443/tcp` (and internal filtered DNS) to the internet.
* Apply reasonable per-client bandwidth caps (e.g., 20 Mbps) and optional daily/weekly rotating guest passphrases or captive portal acceptance of guest AUP.

### 3.4 Physical & RF Hygiene
* Mount APs inside controlled areas, tune TX power so signal bleed outside the building perimeter is minimized, and enable **Rogue AP / Evil-Twin Detection** alerts on the Wireless Controller.
* On the switch ports feeding ceiling/wall APs (`SEC-NET-03`), restrict trunk VLANs strictly to the required AP VLANs (`10,40,60`) and monitor link down/up events in case an AP is unplugged and replaced with a rogue laptop.

---

## 4. Verification & Audit Evidence

Run these **read-only** checks from a test client and the Wireless Controller, archiving timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. From a laptop connected to VLAN 60 (GUEST): verify RFC1918 & L2 client isolation (ALL must fail!)
ping -c 2 -W 2 10.10.10.1       # MGMT VLAN gateway -> MUST FAIL
ping -c 2 -W 2 10.10.20.10      # Core Server VLAN  -> MUST FAIL
ping -c 2 -W 2 <OTHER_GUEST_IP> # Peer client on Guest SSID -> MUST FAIL (L2 isolation)

# 2. Verify AP management GUI / Controller is unreachable from VLAN 40 & VLAN 60
nc -zv -w 3 <CONTROLLER_VLAN10_IP> 443
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Encryption & Auth (`PR.DS-02`)** | Corporate SSID uses `WPA3-Enterprise` (or `WPA3-SAE` / AES-CCMP); WPS/TKIP/WEP disabled | Wireless Controller SSID security screenshot |
| **Guest Isolation (`A.8.22`)** | `VLAN 60` pings to `VLAN 10/20/40` and peer Guest IP fail (`100% packet loss`) | Timestamped test output + firewall `RFC1918` block rule |
| **Controller Management (`PR.AA-03`)** | Controller & APs on `VLAN 10` only; MFA active on Controller admins | Controller network & admin settings screenshot |
| **Firmware & Rogue APs** | All APs on supported firmware; zero unauthorized Rogue APs in alert log | Controller Device Inventory & Rogue AP export |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Forward Wireless Controller and RADIUS (FreeRADIUS/NPS) Syslog to Wazuh Manager (`SEC-SOC-01`) to alert on repeated 802.1X authentication failures, Rogue AP detections, and admin login/configuration changes on the controller.
* **Zabbix:** Poll Access Points and Controller over **SNMPv3 (`authPriv`)** from `VLAN 10` ([Zabbix Monitoring & SLA](../50-soc-monitoring/sec-soc-04-zabbix-monitoring-sla.md)) to monitor AP availability, unexpected physical unplugs, and RADIUS service health.

---

## 6. Rollback & Troubleshooting

1. **Corporate laptops fail 802.1X after RADIUS certificate renewal:** Ensure the new RADIUS server certificate chains to the trusted Internal CA deployed via GPO (`Computer Configuration > Policies > Windows Settings > Public Key Policies > Trusted Root Certification Authorities`) and includes `Server Authentication` EKU.
2. **Guest users cannot resolve websites after enabling `Block RFC1918_PRIVATE`:** Add an explicit allow rule for `53/udp` to the firewall's `VLAN 60` interface IP (Unbound DNSBL) *above* the `Block RFC1918_PRIVATE` rule.

**Common Pitfalls:**
* Giving visitors or employee personal phones the Corporate Wi-Fi password (bypasses endpoint controls and puts untrusted BYOD devices on `VLAN 40`).
* Configuring `VLAN 60` Guest Wi-Fi without enabling **L2 Client Isolation** on the APs (guests can ARP-spoof each other).
* Leaving AP management on `VLAN 1` or untagged `VLAN 40`.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 12.1 / 12.2:** APs and Wireless Controller managed exclusively on `VLAN 10` with MFA; switch trunks pruned to required VLANs only.
- [ ] **CIS v8.1 12.6:** Corporate SSID enforces `WPA3-Enterprise` (802.1X) or `WPA3-SAE` (AES-CCMP + PMF); WEP, WPA1, TKIP, and WPS permanently disabled.
- [ ] **Guest Isolation (`A.8.22`):** Guest/BYOD SSID mapped to `VLAN 60` with L2 Client Isolation and firewall `RFC1918` block verified via negative connectivity tests.
- [ ] **CIS v8.1 4.1:** AP firmware current (`PR.PS-02`), Rogue AP detection active, Syslog forwarded to Wazuh, and APs monitored via SNMPv3 in Zabbix.
- [ ] Baseline validated in staging and APs/Controller registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Firewall Rules (pfSense / OPNsense)](sec-net-01-firewall-pfsense-opnsense.md) · [Network Switches (Layer 2)](sec-net-03-network-switches-layer2.md) · [Windows Endpoints & EDR](../20-windows-core/sec-win-06-endpoints-workstations-edr.md) · [Zabbix Monitoring & SLA](../50-soc-monitoring/sec-soc-04-zabbix-monitoring-sla.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/network-segmentation-firewall.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/network-segmentation-firewall.md)
* **Official Docs:** [CIS Controls v8.1 — Control 12 (Network Infrastructure Management)](https://www.cisecurity.org/controls)

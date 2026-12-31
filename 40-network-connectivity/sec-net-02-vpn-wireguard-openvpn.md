---
id: SEC-NET-02
title: "Remote Access & Site-to-Site VPN (OpenVPN & WireGuard) Hardening Baseline"
domain: "40-network-connectivity"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "OpenVPN 2.6+ (OPNsense / pfSense / Debian 12–13)"
  - "WireGuard (OPNsense / pfSense / Linux Kernel)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-05", "POL-06"]
isms_procedure: ["PROC-03", "PROC-04", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-03"]
iso_27001_2022: ["A.5.14", "A.5.19", "A.6.7", "A.8.5", "A.8.20", "A.8.22", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.d"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
  - "D.Lgs. 138/2024 Art. 24.2.l"
acn_annex1: ["GV.SC-02", "PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-02", "PR.IR-01", "PR.PS-04"]
gdpr: ["Art. 32.1.a"]
cis_v8_1: ["3.10", "4.1", "6.4", "6.5", "12.8"]
nist_csf_2: ["GV.SC-02", "PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-02", "PR.IR-01", "PR.PS-04"]
tags:
  - hardening
  - baseline
  - vpn
  - openvpn
  - wireguard
  - mfa
  - remote-access
---

# Remote Access & Site-to-Site VPN — OpenVPN & WireGuard (`SEC-NET-02`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-05` (Vulnerabilities & Network), `POL-06` (Supply Chain & Cloud); Procedures: `PROC-03` (Supplier Onboarding), `PROC-04` (Access Review), `PROC-05`; Technical Bridge: `TECH-BRIDGE-03`; ISO/IEC 27001:2022: `A.5.14`, `A.5.19`, `A.6.7`, `A.8.5`, `A.8.20`, `A.8.22`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.a/d/h/i/l`; ACN Annex 1: `GV.SC-02`, `PR.AA-01`, `PR.AA-03`, `PR.AA-05`, `PR.DS-02`, `PR.IR-01`, `PR.PS-04`.

## 1. Objective & Scope

Remote access gateways are high-value perimeter targets. Under **ACN `PR.AA-03` / `PR.IR-01`** and **D.Lgs. 138/2024 Art. 24.2.l**, remote and third-party access must be encrypted, formally governed, protected by **MFA**, and isolated into least-privilege firewall zones—never exposing RDP (`3389/tcp`) or SMB (`445/tcp`) directly on WAN.

* **In Scope:** OpenVPN (TLS 1.3 + `tls-crypt` + native TOTP/RADIUS MFA + CRL), WireGuard (Curve25519 + PSK per peer for Site-to-Site and Admin-to-Bastion), VPN client isolation, dedicated supplier JIT VPN subnet (`10.10.98.0/24`), and SIEM monitoring.
* **Out of Scope:** Perimeter firewall VLAN design (see [Firewall Rules (pfSense / OPNsense)](sec-net-01-firewall-pfsense-opnsense.md)) and SSH/AD internal MFA (see [Linux SSH Hardening](../10-linux-core/sec-lnx-04-ssh-hardening.md) and [Active Directory DS](../30-services-applications/sec-svc-01-active-directory-ds.md)).
* **Tested On:** OPNsense 24.x–26.x, pfSense Plus / CE 2.7+, Debian 12 / 13.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **WireGuard does NOT provide native per-session MFA.** Because WireGuard is a stateless kernel-level protocol, do **not** use raw WireGuard alone for employee or vendor remote access where ACN `PR.AA-03` mandates MFA. Use **OpenVPN + TOTP/RADIUS MFA** for human remote access, or pair WireGuard with an **MFA-enforced Jump-Host/Bastion** (e.g., Apache Guacamole + TOTP, SSH MFA per `SEC-LNX-04`) or an IdP-backed overlay (NetBird / Firezone).

* Dedicated Internal PKI / Certificate Authority (CA) with an active **Certificate Revocation List (CRL)** linked to the OpenVPN server.
* TOTP / FreeRADIUS / PrivacyIDEA authentication backend configured for `PR.AA-03`.
* Dedicated VPN tunnel subnets separated by role:
  * **Employee VPN:** e.g., `10.10.90.0/24` (access strictly to authorized `VLAN 20` app ports; **blocked** from `VLAN 10` & `VLAN 30`).
  * **Admin VPN:** e.g., `10.10.91.0/24` (access strictly to Admin Jump-Host / `VLAN 10`).
  * **Supplier / Third-Party VPN:** e.g., `10.10.98.0/24` (disabled by default; single target host/port only per `PROC-03`).

---

## 3. Implementation Steps

### 3.1 OpenVPN Hardening (Primary Choice for Human & Supplier MFA Access)
Configure OpenVPN 2.6+ with per-user X.509 client certificates, **`tls-crypt`** (hides TLS handshake against port scans/DoS), modern AEAD ciphers, **native TOTP/RADIUS MFA**, and CRL enforcement:

```ini
# Core hardened OpenVPN 2.6+ server directives (apply via OPNsense/pfSense UI or server.conf)
proto udp
port 1194
dev tun

# Modern TLS & AEAD Data Ciphers (disable BF-CBC / AES-CBC / legacy TLS)
tls-version-min 1.2
tls-crypt /etc/openvpn/server/ta.key
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth SHA512

# Certificate Revocation List (mandatory for immediate offboarding / compromise revocation)
crl-verify /etc/openvpn/server/crl.pem

# MFA Authentication (OPNsense Local+TOTP, FreeRADIUS, or PrivacyIDEA plugin)
verify-client-cert require
reneg-sec 3600

# Client Isolation ("Land-and-Lock"): NEVER enable client-to-client!
# client-to-client  <-- MUST REMAIN COMMENTED/DISABLED

# Least-privilege daemon execution (Linux standalone deployments)
user nobody
group nogroup
persist-key
persist-tun
verb 3
```

* **Full-Tunnel vs. Split-Tunnel:** Prefer **Full-Tunnel** (`redirect-gateway def1`) when users connect from untrusted public Wi-Fi; **Split-Tunnel** is acceptable only for managed corporate laptops running hardened host firewalls and active EDR/AV (`DE.CM-09`).

### 3.2 WireGuard Hardening (Site-to-Site & Admin-to-Bastion)
Use **WireGuard** for high-throughput **Site-to-Site** tunnels (e.g., Off-Site PBS Pull-Sync per `SEC-HYP-03`) and Admin VPNs terminating at an MFA-enforced bastion:

* **Per-Peer Pre-Shared Keys (PSK):** Always generate and configure a unique `PresharedKey` (`wg genpsk`) for every peer alongside its Curve25519 key pair to add symmetric post-quantum resistance.
* **Strict `AllowedIPs`:** Never set `AllowedIPs = 0.0.0.0/0` on the **server side** for a peer; scope each peer's `AllowedIPs` strictly to its single `/32` tunnel IP (or exact remote site subnet for Site-to-Site).
* **Key Permissions & Firewalling:** Keep `/etc/wireguard/*.conf` and private keys `chmod 600` (`root:root`), disable peer-to-peer forwarding on the firewall, and restrict the `wg0` interface strictly to the authorized target subnet/ports.

### 3.3 Supplier / Third-Party JIT Access & Rapid Revocation (`GV.SC-02`, `PROC-03`)
* Keep all supplier VPN accounts (`ext.<vendor>.<name>`) **disabled by default**; enable strictly for the duration of an approved maintenance ticket (`PROC-03`) and assign them to the isolated supplier subnet (`10.10.98.0/24`).
* **Immediate Offboarding / Compromise Revocation:**
  * **OpenVPN:** Revoke the user certificate in the CA, regenerate/reload the **CRL**, and verify the user can no longer connect.
  * **WireGuard:** Delete the peer's public key block and reload the interface (`wg syncconf` or OPNsense/pfSense Apply).

---

## 4. Verification & Audit Evidence

Run these **read-only** checks quarterly (aligned with `PROC-04`) and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Linux OpenVPN: verify strong data ciphers, tls-crypt, crl-verify, and no client-to-client
grep -E "^(tls-version-min|tls-crypt|data-ciphers|crl-verify|client-to-client)" /etc/openvpn/server/*.conf 2>/dev/null

# 2. Linux WireGuard: verify private key permissions (600) and confirm PSKs are set on all peers
stat -c "%a %U:%G %n" /etc/wireguard/*.conf 2>/dev/null
wg show all preshared-keys 2>/dev/null | awk '{print $1, $2, ($3=="(none)" ? "MISSING_PSK" : "PSK_SET")}'

# 3. Verify OpenVPN CRL is valid and not expired (expired CRL breaks all VPN logins!)
openssl crl -in /etc/openvpn/server/crl.pem -noout -nextupdate 2>/dev/null
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Strong Cryptography (`PR.DS-02`)** | OpenVPN `AES-256-GCM`/`tls-crypt`; WireGuard `PSK_SET` on all peers | Config export / `wg show` sanitized output |
| **MFA Enforcement (`PR.AA-03`)** | Login attempt without TOTP token rejected on OpenVPN; MFA active on bastion for WireGuard | Test log + OPNsense/RADIUS auth server screenshot |
| **User, Supplier & CRL Audit (`PROC-04`)** | 100% of enabled VPN users match active HR/contracts; supplier accounts disabled when idle; CRL valid | Quarterly VPN user export + CRL check |
| **Client Isolation & Subnet Scoping** | `client-to-client` disabled; employee/supplier VPNs blocked from `VLAN 10`/`30` | Firewall ruleset export for VPN interfaces |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Forward OpenVPN / firewall VPN logs via Syslog TLS from pfSense/OPNsense (or `/var/log/openvpn/openvpn.log` on Linux) to Wazuh in `VLAN 10`. Wazuh ships native OpenVPN decoders/rules (**`81800–81803`**) and firewall auth rules (do **not** anchor OpenVPN rules to `if_sid 5715`, which belongs to SSHD). Alert on:
  * Failed VPN authentications / brute-force spikes.
  * Logins from unexpected GeoIP countries or off-hours supplier VPN sessions (`PROC-03`).
  * Real-time FIM (`<syscheck>`) changes to `/etc/wireguard/` or `/etc/openvpn/`.
* **Zabbix:** Monitor OpenVPN/WireGuard tunnel availability (especially Site-to-Site links to Off-Site PBS `PBS2`), VPN server certificate & CRL expiration dates (`> 15d`), and concurrent session counts.

---

## 6. Rollback & Troubleshooting

1. **All OpenVPN clients suddenly fail with `CRL has expired`:** Regenerate the CRL in your CA (`easyrsa gen-crl` or OPNsense/pfSense UI), verify `nextupdate` with `openssl crl`, and reload OpenVPN.
2. **Legacy OpenVPN 2.4 client fails cipher negotiation:** Upgrade the client to OpenVPN 2.6+ rather than re-enabling insecure `BF-CBC` or `AES-128-CBC`.
3. **WireGuard handshake never completes:** Verify UDP port forwarding (`51820/udp`), matching peer public keys + PSK, and firewall rules on the `WAN` and `wg0` interfaces (`wg show` reports `latest handshake`).

**Common Pitfalls:**
* Assuming WireGuard alone satisfies ACN `PR.AA-03` MFA for remote human access without an MFA-enforced bastion/IdP wrapper.
* Enabling `client-to-client` on OpenVPN, allowing a compromised remote laptop to scan other remote users directly.
* Leaving supplier VPN accounts permanently enabled after maintenance ends (`PROC-03` non-conformity).
* Forgetting to monitor CRL expiration dates (an expired CRL blocks every legitimate remote user).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 3.10:** OpenVPN enforces `TLS 1.2+`, `tls-crypt`, and `AES-256-GCM`/`ChaCha20-Poly1305`; WireGuard enforces per-peer PSKs (`PSK_SET`) and `600` key permissions.
- [ ] **CIS v8.1 6.4 / 6.5:** MFA (`PR.AA-03`) enforced on all remote human access (OpenVPN TOTP/RADIUS, or WireGuard + MFA bastion) and tested with negative login check.
- [ ] **CIS v8.1 4.1 / 12.8:** `client-to-client` disabled; separate firewall-enforced subnets for Employee, Admin, and Supplier VPNs; CRL active and monitored for expiry.
- [ ] **Supply Chain (`PROC-03`):** Supplier VPN accounts disabled by default and enabled JIT per approved ticket.
- [ ] **Monitoring & Governance:** VPN auth logs forwarded to Wazuh SIEM; quarterly user review (`PROC-04`) scheduled; VPN gateway registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Firewall Rules (pfSense / OPNsense)](sec-net-01-firewall-pfsense-opnsense.md) · [Linux SSH Hardening](../10-linux-core/sec-lnx-04-ssh-hardening.md) · [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md) · [TeamSystem & ERP Security](../30-services-applications/sec-svc-08-teamsystem-erp.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/network-segmentation-firewall.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/network-segmentation-firewall.md)
* **Official Docs:** [OpenVPN 2.6 Reference Manual](https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/) · [WireGuard Official Documentation](https://www.wireguard.com/)

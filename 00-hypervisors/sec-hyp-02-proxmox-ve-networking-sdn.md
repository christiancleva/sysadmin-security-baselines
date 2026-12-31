---
id: SEC-HYP-02
title: "Proxmox VE Networking & SDN Hardening Baseline"
domain: "00-hypervisors"
priority: P1
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Proxmox VE 8.x (Debian 12)"
  - "Proxmox VE 9.x (Debian 13)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-05"]
isms_procedure: ["PROC-05"]
isms_bridge: ["TECH-BRIDGE-03"]
iso_27001_2022: ["A.8.20", "A.8.21", "A.8.22", "A.8.31"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.h"
acn_annex1: ["PR.IR-01", "PR.DS-02", "PR.PS-04", "DE.CM-01"]
gdpr: ["Art. 32"]
cis_v8_1: ["8.2", "12.1", "12.2", "12.8"]
nist_csf_2: ["PR.IR-01", "PR.DS-02", "PR.PS-04", "DE.CM-01"]
tags:
  - hardening
  - baseline
  - networking
  - sdn
  - proxmox
---

# Proxmox VE Networking & SDN Hardening Baseline (`SEC-HYP-02`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policy: `POL-05` (Vulnerabilities & Network); Procedure: `PROC-05`; Technical Bridge: `TECH-BRIDGE-03`; ISO/IEC 27001:2022: `A.8.20`, `A.8.21`, `A.8.22`, `A.8.31`; D.Lgs. 138/2024: `Art. 24.2.a/c/h`; ACN Annex 1: `PR.IR-01`, `PR.DS-02`, `PR.PS-04`, `DE.CM-01`.

## 1. Objective & Scope

This playbook ensures the virtual network ("virtual wire") inside Proxmox VE enforces the same isolation and anti-spoofing guarantees as physical switches and firewalls. It mitigates ARP/MAC spoofing, rogue DHCP servers, VLAN hopping, and unauthorized east-west (inter-VM) traffic.

* **In Scope:** Linux Bridges (`vmbr*`), Proxmox SDN Zones/VNets, VM NIC firewall options (MAC/IP filtering, DHCP guarding), and Datacenter/Host firewall policies.
* **Out of Scope:** Physical Layer 2 switch hardening (see [Network Switches (Layer 2)](../40-network-connectivity/sec-net-03-network-switches-layer2.md)) and perimeter firewall rules (see [Firewall Rules (pfSense / OPNsense)](../40-network-connectivity/sec-net-01-firewall-pfsense-opnsense.md)).
* **Tested On:** Proxmox VE 8.x (Debian 12) / Proxmox VE 9.x (Debian 13).

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Test in staging first.** Modifying bridge netfilter settings, SDN zones, or default-drop inter-VM rules can immediately sever connectivity between application tiers (e.g., Web → DB). Always keep an out-of-band console (IPMI/iDRAC/iLO) available and test in a non-production VNet first.

* Proxmox VE Cluster Firewall enabled with explicit Management VLAN allow rules (see [Proxmox VE](sec-hyp-01-proxmox-ve.md)).
* Documented VLAN / Subnet plan separating Management (`VLAN 10`), Production (`VLAN 20`), Backup (`VLAN 30`), DMZ, and Lab/Test (`VLAN 70`) traffic.

---

## 3. Implementation Steps

### 3.1 Bridge Isolation & Netfilter Enforcement
Ensure bridged traffic between VMs is inspected by the host firewall and avoid enabling VLAN trunking (`bridge-vlan-aware`) on bridges that do not strictly require it. *(Note: `br_netfilter` is required for the standard `pve-firewall` iptables backend; if migrating to the `nftables`-based `proxmox-firewall` in PVE 8.2+/9.x, verify native bridge-family filtering rules accordingly.)*

```bash
# 1. Load br_netfilter and persist across reboots
modprobe br_netfilter
echo "br_netfilter" > /etc/modules-load.d/br_netfilter.conf

# 2. Enable netfilter hooks on Linux bridges
cat << 'EOF' > /etc/sysctl.d/99-pve-bridge-nf.conf
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.bridge.bridge-nf-call-arp-tables = 1
EOF

sysctl --system
```

* **MAC Spoofing Protection:** Rely on Proxmox VE's per-VM **MAC Filter** option (see Section 3.3) rather than manually disabling bridge learning unless you operate fully static segments.
* **VLAN Hygiene:** Enable `bridge-vlan-aware yes` in `/etc/network/interfaces` **only** on trunk bridges; keep dedicated Management, Corosync, or Backup/Storage bridges non-VLAN-aware.

### 3.2 SDN (Software Defined Network) Segmentation
Use Proxmox SDN (**Datacenter > SDN**) to enforce consistent micro-segmentation across all cluster nodes without manual bridge edits on each host.

1. **Create Isolated Zones:**
   * **DMZ Zone (VLAN or Simple):** Internet-facing reverse proxies and web frontends.
   * **Production / App Zone (VLAN or VXLAN):** Internal business applications.
   * **Database Zone (VLAN or VXLAN):** RDBMS and ERP backends, reachable only from the App Zone on explicit ports.
   * **Isolated Lab / Restore Test Zone:** Non-routed VNet used for quarterly backup restore testing (`PROC-02`).
2. **Apply Changes:** Navigate to **Datacenter > SDN > Apply** to push zone and VNet configurations uniformly across the cluster.

### 3.3 Guest Network Hardening (Anti-Spoofing & DHCP Guarding)
Harden every VM virtual NIC (`net0`, `net1`, ...) so a compromised guest cannot spoof MAC/IP addresses or impersonate a DHCP server.

* **Enable NIC Firewall:** Under **VM > Hardware > Network Device**, ensure the **Firewall** checkbox is ticked (`firewall=1`).
* **Enable Anti-Spoofing (VM Firewall Options):** Under **VM > Firewall > Options**, set:
  * **Firewall:** `Yes`
  * **MAC filter:** `Yes` *(prevents MAC/ARP spoofing)*
  * **IP filter:** `Yes` *(binds the VM to its allowed IPs via IPSet `ipfilter-net0` — create the IPSet BEFORE enabling!)*
  * **DHCP:** `No` *(if the VM uses a static IP, blocks rogue DHCP client/server traffic)*
* **DHCP Guarding (for DHCP-enabled segments):** Create a Datacenter **IPSet** (e.g., `legit_dhcp_servers`) containing only authorized DHCP server IPs, and block outbound `UDP 67` from all standard guest VMs via a shared **Security Group**.

---

## 4. Verification & Audit Evidence

Run these **read-only** commands on a PVE node to verify network isolation and collect timestamped evidence for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify bridge netfilter sysctl values (must be 1 for pve-firewall)
sysctl net.bridge.bridge-nf-call-iptables net.bridge.bridge-nf-call-ip6tables

# 2. Verify Proxmox Firewall is active
pve-firewall status

# 3. Audit VM configs to find any NIC missing 'firewall=1'
grep -rnE "^net[0-9]+:" /etc/pve/qemu-server/ | grep -v "firewall=1"

# 4. Inspect SDN Zones and VNets configuration
cat /etc/pve/sdn/zones.cfg /etc/pve/sdn/vnets.cfg 2>/dev/null

# 5. Inspect Datacenter firewall rules (verify Management IP whitelist)
cat /etc/pve/firewall/cluster.fw
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Bridge Netfilter** | `= 1` for iptables and ip6tables | Timestamped output of `sysctl` |
| **VM NIC Firewall** | Empty output (all VM NICs have `firewall=1`) | Output of `grep` across `/etc/pve/qemu-server/` |
| **SDN Segmentation** | Distinct Zones/VNets for DMZ, Production, DB, and Lab | Export of `zones.cfg` / `vnets.cfg` |
| **Management Whitelist** | Only Management VLAN/bastion allowed on `8006`/`22` | Sanitized `/etc/pve/firewall/cluster.fw` |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Enable firewall logging (**Node > Firewall > Options > `log_level_in` / `log_level_out`: `info` or `warning`**) and monitor `/var/log/pve-firewall.log` in `/var/ossec/etc/ossec.conf`:

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/pve-firewall.log</location>
</localfile>
```

  Create a custom Wazuh alert rule (`level >= 8`) when a VM triggers repeated `DROP` events against Datacenter-level isolation policies (potential lateral movement or internal port scanning).
* **Zabbix:** Monitor physical NIC link state, bridge packet drops/errors, and VLAN gateway reachability.

---

## 6. Rollback & Troubleshooting

1. **Inter-VM traffic unexpectedly blocked:** Inspect `/var/log/pve-firewall.log` for `DROP` entries matching the source/destination VM IP, then add the specific port/protocol rule to the relevant **Security Group** or VM firewall.
2. **SDN apply fails or breaks connectivity:** Revert the change in **Datacenter > SDN** and click **Apply**, or inspect `/etc/network/interfaces.d/sdn` on the affected node.

**Common Pitfalls:**
* Enabling **IP filter** on a VM without first creating the `ipfilter-net0` IPSet — this immediately drops all traffic from the VM.
* Setting `log_level_in: debug` on busy bridges, which can fill `/var/log` rapidly; use `warning` or `info` in production.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 12.1 / 12.2:** Network segmentation enforced via SDN Zones/VNets separating Management, DMZ, Production, Backup, and Database tiers.
- [ ] **CIS v8.1 12.2:** `net.bridge.bridge-nf-call-iptables = 1` active and persisted across reboots (for `pve-firewall`).
- [ ] **CIS v8.1 12.2:** `bridge-vlan-aware` enabled only on trunk bridges requiring VLAN tagging.
- [ ] **CIS v8.1 12.8:** `pve-firewall` running; `firewall=1`, **MAC filter**, and **IP filter** enabled on sensitive VMs; DHCP guarding active.
- [ ] **CIS v8.1 8.2:** `/var/log/pve-firewall.log` forwarded to Wazuh SIEM with alerting on policy violations.
- [ ] Baseline validated in staging and network segmentation documented in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Proxmox VE](sec-hyp-01-proxmox-ve.md) · [Firewall Rules (pfSense / OPNsense)](../40-network-connectivity/sec-net-01-firewall-pfsense-opnsense.md) · [Network Switches (Layer 2)](../40-network-connectivity/sec-net-03-network-switches-layer2.md) · [Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/network-segmentation-firewall.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/network-segmentation-firewall.md)
* **Vendor Docs:** [Proxmox VE Administration Guide — Software-Defined Network (SDN) & Firewall](https://pve.proxmox.com/pve-docs/)

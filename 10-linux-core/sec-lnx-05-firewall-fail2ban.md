---
id: SEC-LNX-05
title: "Firewall, Fail2Ban & Network Stack (Linux) Hardening Baseline"
domain: "10-linux-core"
priority: P1
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Debian 12 / 13"
  - "Ubuntu 22.04 / 24.04 LTS"
  - "UFW (iptables-nft backend) / nftables"
  - "Fail2Ban 1.x"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-04", "POL-05"]
isms_procedure: ["PROC-01", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-01", "TECH-BRIDGE-03"]
iso_27001_2022: ["A.8.9", "A.8.15", "A.8.16", "A.8.20", "A.8.21", "A.8.22"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.b"
  - "D.Lgs. 138/2024 Art. 24.2.e"
acn_annex1: ["PR.IR-01", "PR.DS-02", "PR.PS-04", "DE.CM-01"]
gdpr: ["Art. 32"]
cis_v8_1: ["4.4", "4.5", "8.2", "12.8"]
nist_csf_2: ["PR.IR-01", "PR.PS-01", "PR.PS-04", "DE.CM-01", "DE.AE-02"]
tags:
  - hardening
  - baseline
  - linux
  - firewall
  - ufw
  - fail2ban
  - sysctl
  - active-defense
---

# Firewall, Fail2Ban & Network Stack — Linux (`SEC-LNX-05`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-01`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`, `TECH-BRIDGE-03`; ISO/IEC 27001:2022: `A.8.9`, `A.8.15`, `A.8.16`, `A.8.20`, `A.8.21`, `A.8.22`; D.Lgs. 138/2024: `Art. 24.2.a/b/e`; ACN Annex 1: `PR.IR-01`, `PR.DS-02`, `PR.PS-04`, `DE.CM-01`.

## 1. Objective & Scope

This playbook establishes host-level **Default Deny** filtering with **UFW** (which on modern Debian/Ubuntu releases operates via the `iptables-nft` compatibility layer on top of `nftables`), automated brute-force blocking with **Fail2Ban**, and persistent **network-stack `sysctl` hardening**.

In **Proxmox** environments, host firewalling provides **Defense in Depth** alongside the hypervisor layer:
* **Proxmox Datacenter / VM Firewall (Macro-segmentation):** Controls VLANs, SDN zones, and inter-subnet traffic (see [Proxmox VE Networking & SDN](../00-hypervisors/sec-hyp-02-proxmox-ve-networking-sdn.md)).
* **Linux UFW (Micro-segmentation):** Restricts exact local service ports inside the guest OS, keeping workloads protected even if an upstream firewall rule is misconfigured.

* **In Scope:** UFW baseline rules (IPv4/IPv6), Fail2Ban `sshd` jail with `systemd`/`journald` backend, persistent network `sysctl` parameters, Wazuh log ingestion, and Zabbix agent port scoping.
* **Out of Scope:** Perimeter firewalls (see [Firewall Rules (pfSense / OPNsense)](../40-network-connectivity/sec-net-01-firewall-pfsense-opnsense.md)), Layer 2 switch security (see [Network Switches (Layer 2)](../40-network-connectivity/sec-net-03-network-switches-layer2.md)), and SSH daemon cryptography/MFA (see [Linux SSH Hardening](sec-lnx-04-ssh-hardening.md) / `SEC-LNX-04`).
* **Tested On:** Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Prevent remote lockout.** Always add explicit allow rules for SSH from your Management VLAN / bastion **before** running `ufw enable`, and include your admin/monitoring subnets in Fail2Ban's `ignoreip`. Keep your current SSH session open, validate a second login in a new terminal, and maintain out-of-band console access (Proxmox noVNC / IPMI / physical access).
>
> **Docker Host Warning:** Docker bypasses UFW `INPUT` rules by writing directly to `FORWARD` / NAT chains when publishing container ports (`-p 0.0.0.0:PORT`). On Docker hosts, bind published ports explicitly to `127.0.0.1` or internal interfaces (see [Docker Engine & Containers](../30-services-applications/sec-svc-06-docker-engine-containers.md)).

* Root or `sudo` privileges on the target host.
* Documented Management VLAN / bastion subnet, Zabbix Server IP, and required service ports.
* Verified backup of `/etc/ufw/` and `/etc/sysctl.d/`.

---

## 3. Implementation Steps

### 3.1 Host Firewall Baseline (`UFW` — Default Deny Inbound)
Enable IPv6 filtering in `/etc/default/ufw` (`IPV6=yes`), set default policies to deny incoming and allow outgoing, and whitelist strictly required management and service ports **before** enabling UFW.

```bash
# 1. Install UFW
apt update && apt install -y ufw

# 2. Confirm IPv6 support is enabled in /etc/default/ufw
sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw

# 3. Configure Default Deny inbound / Allow outbound (or restrict outbound on high-security nodes)
ufw default deny incoming
ufw default allow outgoing

# 4. Allow SSH strictly from Management VLAN / Bastion BEFORE enabling UFW!
ufw allow from 10.10.10.0/24 to any port 22 proto tcp comment 'SSH from Management VLAN 10'

# 5. Optional: Allow Zabbix passive checks only if used (active checks 10051/tcp are outbound)
# ufw allow from 10.10.10.20 to any port 10050 proto tcp comment 'Zabbix Server passive checks'

# 6. Allow application-specific ports strictly from authorized subnets (examples)
# ufw allow from 10.10.20.0/24 to any port 443 proto tcp comment 'HTTPS internal'

# 7. Enable low-verbosity logging (avoids /var/log saturation) and activate UFW
ufw logging low
ufw --force enable
```

*(Note: Do **not** install UFW on a **Proxmox VE** hypervisor host—use `pve-firewall` per [Proxmox VE](../00-hypervisors/sec-hyp-01-proxmox-ve.md) so you do not conflict with Proxmox's bridge/cluster firewall chains.)*

### 3.2 Brute-Force Active Defense (`Fail2Ban` 1.x with `systemd` Backend)
Minimal Debian 12/13 systems do not install `rsyslog` by default (so `/var/log/auth.log` may not exist). Configure Fail2Ban to read directly from **`systemd` (`journald`)** and place all local overrides in `/etc/fail2ban/jail.local` (never edit `jail.conf`, which package updates overwrite).

```bash
# 1. Install Fail2Ban and python3-systemd (required for journald backend on Debian 12/13)
apt update && apt install -y fail2ban python3-systemd

# 2. Create /etc/fail2ban/jail.local
cat << 'EOF' > /etc/fail2ban/jail.local
[DEFAULT]
# Never ban loopback, Management VLAN, or bastion/monitoring hosts
ignoreip = 127.0.0.1/8 ::1 10.10.10.0/24

# Use systemd/journald backend (works with or without rsyslog)
backend = systemd

# Use UFW (or nftables-multiport if not using UFW)
banaction = ufw
banaction_allports = ufw

# Progressive ban duration for repeat offenders
bantime = 1h
bantime.increment = true
bantime.factor = 2
bantime.maxtime = 24h
findtime = 10m
maxretry = 5

[sshd]
enabled = true
port = ssh
mode = aggressive
maxretry = 3
EOF

systemctl enable --now fail2ban
systemctl restart fail2ban
```

### 3.3 Persistent Kernel Network-Stack Hardening (`sysctl`)
Harden the Linux TCP/IP stack against IP spoofing, ICMP redirects, SYN floods, and source routing. *(Do **not** disable `ip_forward` on routers, VPN gateways, or Docker hosts that require packet forwarding.)*

```bash
cat << 'EOF' > /etc/sysctl.d/99-sec-lnx-05-net.conf
# Disable IP packet forwarding (comment out on routers, VPN gateways, or Docker hosts)
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0

# Strict reverse path filtering (anti-IP spoofing; use =2 on asymmetric multi-homed hosts)
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# Ignore ICMP redirects and disable sending redirects
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0

# Disable source routing
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# SYN flood protection & bogus ICMP error protection
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# Log martian packets (packets with impossible source addresses)
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# Ignore IPv6 Router Advertisements on static-IP servers
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
EOF

sysctl --system
```

---

## 4. Verification & Audit Evidence

Run these **read-only** commands to verify host firewall rules, Fail2Ban jail health, and kernel network parameters, and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify UFW status, default policy, and numbered allow rules
ufw status verbose

# 2. Verify Fail2Ban service and active sshd jail
systemctl status fail2ban --no-pager
fail2ban-client status sshd

# 3. Verify open listening sockets (confirm no unintended 0.0.0.0 listeners)
ss -tulnp

# 4. Verify hardened sysctl parameters are active
sysctl net.ipv4.tcp_syncookies net.ipv4.conf.all.rp_filter \
  net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.accept_source_route \
  net.ipv4.conf.all.log_martians
```

* **Automated Read-Only Audit Script:** Run [`verify_linux_baseline.yml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/ansible/verify_linux_baseline.yml) from `ISO27001-open-toolkit` to automatically verify host firewall (`ufw`/`nftables`) active status across your Linux fleet.

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **UFW Default Deny** | `Status: active`, `Default: deny (incoming)` | Timestamped output of `ufw status verbose` |
| **Scoped SSH & Services** | Port `22/tcp` restricted to Management VLAN; minimal `ss -tulnp` footprint | Output of `ufw status verbose` + `ss -tulnp` |
| **Fail2Ban Active** | `sshd` jail active, `Currently banned` tracked | Output of `fail2ban-client status sshd` |
| **Network `sysctl`** | `tcp_syncookies = 1`, `rp_filter = 1`, `accept_redirects = 0` | Output of `sysctl` check |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Collect `/var/log/fail2ban.log` on the Wazuh Agent (Wazuh ships native Fail2Ban decoders/rules `87900–87903` to alert on repeated bans and potential brute-force campaigns) and monitor `/etc/ufw/` and `/etc/fail2ban/jail.local` via FIM:

```xml
<!-- Wazuh Agent (/var/ossec/etc/ossec.conf) -->
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/fail2ban.log</location>
</localfile>
```

* **Zabbix:** Monitor `ufw` and `fail2ban` service health alongside [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml) (uses active checks on outbound `10051/tcp`, minimizing inbound ports on managed hosts).

---

## 6. Rollback & Troubleshooting

1. **Accidentally locked out by UFW:** Connect via out-of-band console (Proxmox noVNC / IPMI), disable UFW temporarily (`ufw disable`), add the correct Management VLAN allow rule, and re-enable (`ufw enable`).
2. **Legitimate admin IP banned by Fail2Ban:** Unban immediately and verify `ignoreip` in `/etc/fail2ban/jail.local`:
   ```bash
   fail2ban-client set sshd unbanip <ADMIN_IP>
   ```
3. **Fail2Ban fails to start on Debian 12/13 with `No file(s) found for glob /var/log/auth.log`:** Ensure `python3-systemd` is installed and `backend = systemd` is set under `[DEFAULT]` in `/etc/fail2ban/jail.local`.
4. **Multi-homed or VPN server drops packets after `sysctl` change:** If the server uses asymmetric routing or Docker/VPN forwarding, set `net.ipv4.conf.all.rp_filter = 2` (loose mode) and/or restore `net.ipv4.ip_forward = 1`, then run `sysctl --system`.

**Common Pitfalls:**
* Running `ufw enable` before allowing SSH from the Management VLAN.
* Installing UFW on a Proxmox VE host (breaks or conflicts with `pve-firewall`).
* Assuming UFW blocks Docker-published ports (`-p 8080:80` binds to `0.0.0.0` via Docker's `DOCKER` iptables/nftables chain unless bound to `127.0.0.1` or restricted at the perimeter/PVE firewall).
* Editing `/etc/fail2ban/jail.conf` directly instead of `/etc/fail2ban/jail.local`.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 4.4 / 4.5:** Host firewall (`ufw` or `nftables`) active with `Default: deny (incoming)` and explicit allow rules scoped by source subnet/IP.
- [ ] **CIS v8.1 12.8:** SSH (`22/tcp`) restricted strictly to Management VLAN/bastion; unnecessary listening ports removed (`ss -tulnp`).
- [ ] **Active Defense:** Fail2Ban running with `backend = systemd`, `sshd` jail enabled, progressive `bantime`, and Management VLAN protected in `ignoreip`.
- [ ] **Network Stack:** `/etc/sysctl.d/99-sec-lnx-05-net.conf` applied and verified (`tcp_syncookies = 1`, `accept_redirects = 0`, `rp_filter` configured).
- [ ] **CIS v8.1 8.2:** `/var/log/fail2ban.log` ingested by Wazuh SIEM and `verify_linux_baseline.yml` passed.
- [ ] Baseline validated in staging and host registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Linux SSH Hardening](sec-lnx-04-ssh-hardening.md) · [Linux Logging & Wazuh Agent](sec-lnx-07-logging-wazuh-agent.md) · [Proxmox VE Networking & SDN](../00-hypervisors/sec-hyp-02-proxmox-ve-networking-sdn.md) · [Firewall Rules (pfSense / OPNsense)](../40-network-connectivity/sec-net-01-firewall-pfsense-opnsense.md) · [Docker Engine & Containers](../30-services-applications/sec-svc-06-docker-engine-containers.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md) · [`04-technical-bridge/network-segmentation-firewall.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/network-segmentation-firewall.md)
* **Official Docs:** [UFW Manual (`ufw(8)`)](https://manpages.debian.org/bookworm/ufw/ufw.8.en.html) · [Fail2Ban Documentation](https://github.com/fail2ban/fail2ban) · [CIS Distribution Independent Linux / Debian / Ubuntu Benchmarks](https://www.cisecurity.org/cis-benchmarks)

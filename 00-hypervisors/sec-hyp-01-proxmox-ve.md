---
id: SEC-HYP-01
title: "Proxmox VE Hardening Baseline"
domain: "00-hypervisors"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Proxmox VE 8.x (Debian 12)"
  - "Proxmox VE 9.x (Debian 13)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03", "POL-05"]
isms_procedure: ["PROC-04", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-01", "TECH-BRIDGE-04"]
iso_27001_2022: ["A.8.2", "A.8.5", "A.8.8", "A.8.9", "A.8.20", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.e"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
  - "D.Lgs. 138/2024 Art. 24.2.l"
acn_annex1: ["PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-02", "PR.IR-01", "PR.PS-02"]
gdpr: ["Art. 32"]
cis_v8_1: ["3.10", "4.1", "5.4", "6.5", "7.1"]
nist_csf_2: ["PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-02", "PR.IR-01", "PR.PS-01", "PR.PS-02"]
tags:
  - hardening
  - baseline
  - hypervisor
  - proxmox
---

# Proxmox VE Hardening Baseline (`SEC-HYP-01`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-04`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`, `TECH-BRIDGE-04`; ISO/IEC 27001:2022: `A.8.2`, `A.8.5`, `A.8.8`, `A.8.9`, `A.8.20`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.a/e/h/i/l`; ACN Annex 1: `PR.AA-01`, `PR.AA-03`, `PR.AA-05`, `PR.DS-02`, `PR.IR-01`, `PR.PS-02`.

## 1. Objective & Scope

Proxmox VE (PVE) is the virtualization core of the infrastructure. Hardening the hypervisor prevents hyperjacking, unauthorized administrative access, and lateral movement between guest VMs.

* **In Scope:** Proxmox VE host OS (Debian), Web GUI (port `8006/tcp`), Cluster Firewall, Corosync links, and hardware/VM security defaults.
* **Out of Scope:** Guest VM internal OS hardening (see [Linux Core](../10-linux-core/sec-lnx-01-partitioning-filesystems.md) and [Windows Core](../20-windows-core/sec-win-01-partitioning-refs.md)), SDN/VLAN architecture (see [Proxmox VE Networking & SDN](sec-hyp-02-proxmox-ve-networking-sdn.md)), and backup server hardening (see [Proxmox Backup Server](sec-hyp-03-proxmox-backup-server.md)).
* **Tested On:** Proxmox VE 8.x (Debian 12) / Proxmox VE 9.x (Debian 13).

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Test in staging first.** Enabling the Proxmox Cluster Firewall or restricting SSH without an explicit allow rule for your management subnet will lock you out. Keep an out-of-band console (IPMI / iDRAC / iLO / physical access) ready and back up `/etc/ssh/sshd_config` and `/etc/pve/firewall/` before applying changes.

* Root shell access on the PVE node(s).
* Verified **Ed25519** SSH key pair already copied to `/root/.ssh/authorized_keys`.
* Dedicated Management VLAN or bastion/jump host IP range documented.

---

## 3. Implementation Steps

### 3.1 Management Interface Isolation & Cluster Firewall
Isolate the Web GUI (`8006/tcp`) and SSH (`22/tcp`) from the general LAN and never expose them directly to the internet.

1. Assign the PVE management IP to a dedicated **Management VLAN** (see [Proxmox VE Networking & SDN](sec-hyp-02-proxmox-ve-networking-sdn.md)).
2. Before enabling the firewall, create explicit allow rules at **Datacenter > Firewall > Add** for your Management Subnet / Jump Host on ports `8006/tcp` (Web GUI) and `22/tcp` (SSH).
3. Enable the Cluster Firewall in **Datacenter > Firewall > Options > Firewall: Yes** and set **Input Policy: DROP**.

### 3.2 Host OS Hardening (SSH & Legal Banner)
Enforce key-based authentication for `root` (required for Proxmox cluster inter-node communication and live migration) while disabling password authentication and displaying a pre-login warning banner. Use a `00-*` drop-in filename so OpenSSH's *first-match-wins* precedence overrides any later defaults.

```bash
# 1. Create a drop-in SSH hardening config (00-* wins over later files)
cat << 'EOF' > /etc/ssh/sshd_config.d/00-pve-hardening.conf
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
Banner /etc/issue.net
EOF

# 2. Set legal warning banner
cat << 'EOF' > /etc/issue.net
WARNING: Authorized access only. All activity on this hypervisor is monitored and logged.
EOF

# 3. Validate syntax BEFORE reloading SSH
sshd -t && systemctl reload ssh
```

### 3.3 Proxmox Web GUI Security (MFA, RBAC & TLS)
Eliminate single-factor logins, shared root usage, and self-signed certificate warnings on the management interface.

* **Enforce MFA (TOTP / WebAuthn):** Navigate to **Datacenter > Permissions > Two Factor** and configure TOTP or WebAuthn for `root@pam` and all administrative accounts.
* **Least Privilege (RBAC):** Create named administrative accounts (e.g., `adm.m.rossi@pve` or LDAP/OIDC-backed accounts) with scoped roles instead of using `root@pam` for daily operations.
* **Valid TLS Certificate:** Configure **ACME (Let's Encrypt via DNS-01)** under **Datacenter > ACME** or upload a certificate signed by your Internal CA under **Node > System > Certificates**.

### 3.4 Kernel, Hardware & VM Security Defaults
Enable hardware-level isolation, CPU vulnerability mitigations, and cryptographically strong entropy for guest VMs.

```bash
# Install CPU microcode (use amd64-microcode for AMD CPUs; ensure non-free-firmware repo is enabled)
apt update && apt install -y intel-microcode
```

* **IOMMU:** Ensure `intel_iommu=on` (or `amd_iommu=on`) is set in `/etc/default/grub` (or `/etc/kernel/cmdline` for systemd-boot) when using PCI passthrough, then run `update-grub` or `proxmox-boot-tool refresh`.
* **Guest CPU Type:** Configure VMs with CPU type `host` to expose AES-NI and Spectre/Meltdown mitigations (unless live migration across heterogeneous CPU models is required, in which case select the highest common named CPU model with mitigations).
* **VM Entropy:** Attach a `virtio-rng` device to all VMs so guest OS cryptographic operations (TLS/SSH/LUKS) have sufficient entropy.
* **Supported Repositories (`PR.PS-02`):** Use only official Proxmox VE (`pve-enterprise` or `pve-no-subscription`) and Debian security repositories; never run End-of-Life PVE major releases in production.

---

## 4. Verification & Audit Evidence

Run these **read-only** commands to verify the baseline and collect timestamped evidence for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. PVE Firewall status
pve-firewall status

# 2. Effective SSH configuration
sshd -T | grep -E "^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|banner)"

# 3. Named users & TFA presence (verify presence only; NEVER export tfa.cfg contents)
grep -E "^user:" /etc/pve/user.cfg
ls -la /etc/pve/priv/tfa.cfg

# 4. Corosync cluster ring redundancy (clustered nodes)
corosync-cfgtool -s

# 5. Verify PVE version & active APT repositories
pveversion -v
grep -rnE "^deb|^URIs:" /etc/apt/sources.list /etc/apt/sources.list.d/

# 6. Verify microcode & IOMMU status
dmesg | grep -iE "microcode|iommu" | head -n 10
```

* **Automated Audit Script:** For host-level Linux checks (SSH/agents/firewall/NTP), see [`verify_linux_baseline.yml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/ansible/verify_linux_baseline.yml) in `ISO27001-open-toolkit` (note: PVE nodes intentionally allow `prohibit-password` for inter-node `root` SSH).

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **PVE Firewall** | `Status: enabled/running` | Timestamped output of `pve-firewall status` |
| **SSH Hardening** | `permitrootlogin prohibit-password`, `passwordauthentication no` | Output of `sshd -T` |
| **MFA & RBAC** | Named admin accounts in `user.cfg`; TFA active on `root@pam` and admins | Screenshot of *Datacenter > Permissions > Two Factor* |
| **Corosync Redundancy** | Multiple active rings/links (`status: active`) | Output of `corosync-cfgtool -s` |
| **Supported Release** | Supported PVE 8.x / 9.x kernel & official repos | Output of `pveversion -v` |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM (SCA Policy):** Deploy the Wazuh agent on the PVE host (see [Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)) and add a custom SCA check to `/var/ossec/etc/shared/proxmox_policy.yml`:

```yaml
policy:
  id: "proxmox_ve_baseline"
  file: "proxmox_policy.yml"
  name: "Proxmox VE Hardening Baseline (SEC-HYP-01)"
  description: "Checks core Proxmox VE security controls."

checks:
  - id: 20001
    title: "Ensure PVE Firewall is running"
    condition: all
    rules:
      - 'c:pve-firewall status -> r:Status: enabled/running'
```

* **Proxmox Metric Server:** Configure **Datacenter > Metric Server** to forward host/VM telemetry to InfluxDB or Graphite for long-term capacity and behavioral analysis.
* **Zabbix:** Apply [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml) alongside the standard Proxmox VE by HTTP template to monitor node uptime, cluster quorum, NTP drift (`> 5s`), storage pool health, and TLS certificate expiration.

---

## 6. Rollback & Troubleshooting

1. **Locked out by PVE Firewall:** Connect via out-of-band console (IPMI/iDRAC/physical) and temporarily stop the firewall:
   ```bash
   pve-firewall stop
   ```
   Fix the allow rules in `/etc/pve/firewall/cluster.fw`, then run `pve-firewall start`.
2. **Locked out of SSH:** Connect via console, remove `/etc/ssh/sshd_config.d/00-pve-hardening.conf`, and run `systemctl reload ssh`.

**Common Pitfalls:**
* Enabling the Cluster Firewall before adding an explicit allow rule for your management IP on ports `8006/tcp` and `22/tcp`.
* Setting `PermitRootLogin no` on a clustered PVE host, which breaks Proxmox inter-node SSH operations (`pvecm`, live migration, shell proxy).
* Using `host` CPU type in a mixed Intel/AMD cluster, which prevents live VM migration.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 4.1:** Management interface (`8006/tcp`) isolated on Management VLAN and protected by `pve-firewall` (default `DROP`).
- [ ] **CIS v8.1 5.4 / 6.5:** Named admin accounts configured for daily ops; MFA (TOTP/WebAuthn) enforced on `root@pam` and all admins.
- [ ] **CIS v8.1 4.1:** SSH hardened (`PermitRootLogin prohibit-password`, `PasswordAuthentication no`) via `00-pve-hardening.conf` with legal banner active.
- [ ] **CIS v8.1 3.10:** Valid TLS certificate (ACME / Internal CA) installed on Web GUI.
- [ ] **CIS v8.1 7.1:** CPU microcode installed, supported repositories configured, and host packages patched.
- [ ] Baseline validated in staging, Corosync/Wazuh/Zabbix verified, and hypervisor registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Proxmox VE Networking & SDN](sec-hyp-02-proxmox-ve-networking-sdn.md) · [Proxmox Backup Server](sec-hyp-03-proxmox-backup-server.md) · [Linux SSH Hardening](../10-linux-core/sec-lnx-04-ssh-hardening.md) · [Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md) · [`04-technical-bridge/immutable-backup-proxmox-pbs.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/immutable-backup-proxmox-pbs.md)
* **Vendor Docs:** [Proxmox VE Administration Guide — Firewall & Authentication](https://pve.proxmox.com/pve-docs/)

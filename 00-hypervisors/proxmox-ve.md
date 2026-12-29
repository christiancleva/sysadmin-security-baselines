---
id: SEC-PVE-01
title: "Proxmox VE Hardening Baseline"
domain: "00-hypervisors"
priority: P0
status: stable
version: "1.1.0"
last_review: 2026-12-29
applies_to:
  - "Proxmox VE 8.x (Debian 12)"
  - "Proxmox VE 9.x (Debian 13)"
# --- Governance & Compliance Mapping ---
isms_policy: ["POL-02", "POL-03", "POL-05"]
isms_procedure: ["PROC-05"]
iso27001: ["A.8.5", "A.8.9", "A.8.20", "A.8.24"]
nis2: ["Art. 21.2.a", "Art. 21.2.c", "Art. 21.2.g"]
acn_measure: ["PR.AA-03", "PR.PS-01", "PR.DS-01"]
gdpr: ["Art. 32"]
cis_v8: ["3.3", "4.1", "5.1"]
nist_csf_2: ["PR.PS-01", "PR.AC-03", "PR.DS-01"]
tags:
  - hardening
  - baseline
  - hypervisor
  - proxmox
---

# Proxmox VE Hardening Baseline (`SEC-PVE-01`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-05` (Vulnerabilities & Network); Procedure: `PROC-05`; ISO 27001:2022 Annex A: `A.8.5`, `A.8.9`, `A.8.20`, `A.8.24`.

## 1. Objective & Scope

Proxmox VE (PVE) is the virtualization core of the infrastructure. Hardening the hypervisor prevents hyperjacking, unauthorized administrative access, and lateral movement between guest VMs.

* **In Scope:** Proxmox VE host OS (Debian), Web GUI (port `8006`), Cluster Firewall, Corosync links, and hardware/VM security defaults.
* **Out of Scope:** Guest VM internal OS hardening (see `10-linux-core/` and `20-windows-core/`), SDN/VLAN architecture (see `[[proxmox-ve-networking-sdn]]`), and backup server hardening (see `[[proxmox-backup-server]]`).
* **Tested On:** Proxmox VE 8.x / 9.x.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Test in staging first.** Enabling the Proxmox Firewall or restricting SSH without an allow rule for your management subnet will lock you out. Keep an out-of-band console (IPMI / iDRAC / iLO / physical access) ready and back up `/etc/ssh/sshd_config` and `/etc/pve/firewall/` before applying changes.

* Root shell access on the PVE node(s).
* Verified SSH key pair already copied to `/root/.ssh/authorized_keys`.
* Dedicated Management VLAN or bastion/jump host IP range defined.

---

## 3. Implementation Steps

### 3.1 Management Interface Isolation & Cluster Firewall
Isolate the Web GUI (`8006/tcp`) and SSH (`22/tcp`) from the general LAN and never expose them to the public internet.

1. Assign the PVE management IP to a dedicated **Management VLAN** (see `[[proxmox-ve-networking-sdn]]`).
2. Before enabling the firewall, create an allow rule at **Datacenter > Firewall > Add** for your Management Subnet / Jump Host on ports `8006` (Web GUI) and `22` (SSH).
3. Enable the Cluster Firewall in **Datacenter > Firewall > Options > Firewall: Yes** (and set **Input Policy: DROP**).

### 3.2 Host OS Hardening (SSH & Legal Banner)
Enforce key-based authentication for `root` and display a legal warning banner before login.

```bash
# 1. Create a drop-in SSH hardening config (safer than editing main sshd_config)
cat << 'EOF' > /etc/ssh/sshd_config.d/99-pve-hardening.conf
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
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
Eliminate single-factor logins and self-signed certificate warnings on the management interface.

* **Enforce MFA (TOTP / WebAuthn):** Navigate to **Datacenter > Permissions > Two Factor** and configure TOTP or WebAuthn for `root@pam` and all administrative users.
* **Least Privilege (RBAC):** Create named administrative accounts (e.g., `admin.name@pve` or LDAP/AD-backed accounts) with scoped roles instead of using `root@pam` for daily operations.
* **Valid TLS Certificate:** Configure **ACME (Let's Encrypt via DNS-01)** under **Datacenter > ACME** or upload a certificate signed by your Internal CA under **Node > System > Certificates**.

### 3.4 Kernel, Hardware & VM Security Defaults
Enable hardware-level isolation and CPU vulnerability mitigations.

```bash
# Install CPU microcode (use amd64-microcode for AMD CPUs)
apt update && apt install -y intel-microcode
```

* **IOMMU:** Ensure `intel_iommu=on` (or `amd_iommu=on`) is set in `/etc/default/grub` (or `/etc/kernel/cmdline` for systemd-boot) when using PCI passthrough, then run `update-grub` / `proxmox-boot-tool refresh`.
* **Guest CPU Type:** Configure VMs with CPU type `host` to expose AES-NI and Spectre/Meltdown mitigations (unless live-migration across heterogeneous CPU models is required).
* **VM Entropy:** Attach a `virtio-rng` device to all VMs so guest OS cryptographic operations (TLS/SSH) have sufficient entropy.

---

## 4. Verification & Audit Evidence

Run these **read-only** commands to verify the baseline and collect timestamped evidence for ISO 27001 / NIS2 audits.

```bash
# 1. PVE Firewall status
pve-firewall status

# 2. Effective SSH configuration
sshd -T | grep -E "^(permitrootlogin|passwordauthentication|banner)"

# 3. Active TFA entries (do not share secrets, verify presence only)
grep -E "^user:" /etc/pve/user.cfg
ls -la /etc/pve/priv/tfa.cfg

# 4. Corosync cluster ring redundancy (clustered nodes)
corosync-cfgtool -s

# 5. Verify no-subscription nag was not bypassed via untrusted/modified JS
grep "Proxmox.Utils.checked_command" /usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js

# 6. Verify microcode & IOMMU status
dmesg | grep -iE "microcode|iommu" | head -n 10
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **PVE Firewall** | `Status: enabled/running` | Output of `pve-firewall status` |
| **SSH Hardening** | `permitrootlogin prohibit-password`, `passwordauthentication no` | Output of `sshd -T` |
| **MFA Enforcement** | TFA configured for `root@pam` and admin accounts | Screenshot of *Datacenter > Permissions > Two Factor* |
| **Corosync Redundancy** | Multiple active rings/links (`status: active`) | Output of `corosync-cfgtool -s` |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM (SCA Policy):** Deploy the Wazuh agent on the PVE host (see `[[linux-logging-wazuh-agent]]`) and add a custom SCA check to `/var/ossec/etc/shared/proxmox_policy.yml`:

```yaml
policy:
  id: "proxmox_ve_baseline"
  file: "proxmox_policy.yml"
  name: "Proxmox VE Hardening Baseline (SEC-PVE-01)"
  description: "Checks core Proxmox VE security controls."

checks:
  - id: 20001
    title: "Ensure PVE Firewall is running"
    condition: all
    rules:
      - 'c:pve-firewall status -> r:Status: enabled/running'
```

* **Proxmox Metric Server:** Configure **Datacenter > Metric Server** to forward host/VM telemetry to InfluxDB or Graphite for long-term behavioral analysis.
* **Zabbix:** Monitor node uptime, cluster quorum, storage pool health, and certificate expiration (see `ISO27001-open-toolkit` — `04-technical-bridge/monitoring-wazuh-zabbix.md`).

---

## 6. Rollback & Troubleshooting

1. **Locked out by PVE Firewall:** Connect via out-of-band console (IPMI/iDRAC/physical) and temporarily stop the firewall:
   ```bash
   pve-firewall stop
   ```
   Fix the allow rules in `/etc/pve/firewall/cluster.fw`, then run `pve-firewall start`.
2. **Locked out of SSH:** Connect via console, remove `/etc/ssh/sshd_config.d/99-pve-hardening.conf`, and run `systemctl reload ssh`.

**Common Pitfalls:**
* Enabling the Cluster Firewall before adding an explicit allow rule for your management IP on ports `8006` and `22`.
* Using `host` CPU type in a mixed Intel/AMD cluster, which prevents live VM migration.

---

## 7. CIS-Based Verification Checklist

- [ ] **CIS v8 4.1:** Management interface (`8006`) isolated on a dedicated Management VLAN and protected by `pve-firewall`.
- [ ] **CIS v8 5.1:** Named admin accounts used for daily operations; MFA (TOTP/WebAuthn) enforced on `root@pam` and all admins.
- [ ] **CIS v8 4.1 / 5.2:** SSH hardened (`PermitRootLogin prohibit-password`, `PasswordAuthentication no`) with legal banner active.
- [ ] **CIS v8 3.3:** Valid TLS certificate (ACME / Internal CA) installed on Web GUI.
- [ ] **CIS v8 7.1:** CPU microcode (`intel-microcode` / `amd64-microcode`) installed and host packages up to date.
- [ ] **Operational:** Corosync redundant links verified (if clustered), `virtio-rng` attached to VMs, and external metrics/Wazuh agent active.

---

## 8. References & Related Playbooks

* **Related Playbooks:** `[[proxmox-backup-server]]`, `[[proxmox-ve-networking-sdn]]`, `[[linux-ssh-hardening]]`, `[[linux-logging-wazuh-agent]]`
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/immutable-backup-proxmox-pbs.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/immutable-backup-proxmox-pbs.md)
* **Vendor Docs:** [Proxmox VE Administration Guide — Firewall & Authentication](https://pve.proxmox.com/pve-docs/)

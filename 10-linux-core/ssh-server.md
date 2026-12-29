---
id: SEC-LX-40
title: "SSH Server & Access Control (Linux) Hardening Baseline"
domain: "10-linux-core"
priority: P0
status: stable
version: "1.1.0"
last_review: 2026-12-29
applies_to:
  - "Debian 12 / 13"
  - "Ubuntu 22.04 / 24.04 LTS"
  - "OpenSSH 9.x / 10.x"
# --- Governance & Compliance Mapping ---
isms_policy: ["POL-02", "POL-04", "POL-05"]
isms_procedure: ["PROC-04", "PROC-05"]
iso27001: ["A.5.15", "A.5.16", "A.5.18", "A.8.2", "A.8.5", "A.8.9", "A.8.15"]
nis2: ["Art. 21.2.a", "Art. 21.2.g"]
acn_measure: ["PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-01"]
gdpr: ["Art. 32"]
cis_v8: ["4.1", "5.2", "12.8"]
nist_csf_2: ["PR.AC-01", "PR.AC-03", "PR.AC-05"]
tags:
  - hardening
  - baseline
  - linux
  - ssh
  - access-control
  - identity
---

# SSH Server & Access Control — Linux (`SEC-LX-40`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-04` (Access Review / Provisioning), `PROC-05`; ISO 27001:2022 Annex A: `A.5.15`, `A.5.16`, `A.5.18`, `A.8.2`, `A.8.5`, `A.8.9`, `A.8.15`.

## 1. Objective & Scope

This playbook enforces the **Principle of Least Privilege (PoLP)** and strong remote-administration authentication on Linux hosts. It disables password-based SSH logins, restricts direct `root` access, hardens OpenSSH cryptography and session timeouts, and establishes baseline controls for individual admin accounts, `sudo` auditing, shell history, and local password complexity.

* **In Scope:** OpenSSH daemon (`sshd`) configuration via drop-in files, Ed25519 SSH key authentication, cryptographic algorithm hardening, named administrator accounts, `sudo` restrictions/logging, shell history timestamps, and baseline PAM password quality.
* **Out of Scope:** Brute-force IP banning and host firewalling (see `[[linux-fail2ban-firewall]]` / `SEC-LX-50`), Proxmox VE hypervisor root key exceptions (see `[[proxmox-ve]]` / `SEC-PVE-01`), and central Identity Providers (see `[[active-directory-ds]]` and `[[samba-ad-dc]]`).
* **Tested On:** Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Prevent self-lockout.** Disabling password authentication or setting `PermitRootLogin no` before testing key-based login and `sudo` escalation for a named user will lock you out of remote management. Keep your **current SSH session open**, verify a **second SSH login in a new terminal**, and maintain out-of-band console access (Proxmox noVNC / IPMI / iDRAC) before closing your session.

* At least one named non-root admin account (e.g., `m.rossi`) created, added to the `sudo` group, and verified to run `sudo -v`.
* Admin **Ed25519** SSH key pair generated on the workstation (`ssh-keygen -t ed25519 -a 100 -C "m.rossi@company"`) and public key installed in `~/.ssh/authorized_keys` (`chmod 700 ~/.ssh`, `chmod 600 ~/.ssh/authorized_keys`).
* Backup of `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/` before editing.

---

## 3. Implementation Steps

### 3.1 SSH Daemon Hardening (`/etc/ssh/sshd_config.d/`)
Modern Debian and Ubuntu deployments include `/etc/ssh/sshd_config.d/*.conf` near the top of `/etc/ssh/sshd_config`. **OpenSSH uses first-match-wins semantics**: the first value read for a parameter wins, and later files are ignored for that directive. On cloud images, files such as `50-cloud-init.conf` or `60-cloudimg-settings.conf` often set `PasswordAuthentication yes` — placing overrides in a `99-*.conf` file would silently fail to take effect unless the file name sorts earlier (e.g., `00-hardening.conf`) or the conflicting cloud-init file is removed/updated.

First, verify which algorithms your installed OpenSSH release supports so `sshd -t` passes cleanly:

```bash
ssh -V
ssh -Q kex | grep -E "mlkem|sntrup|curve25519"
ssh -Q cipher | grep -E "chacha20|aes256-gcm"
ssh -Q mac | grep -E "etm@openssh.com"
```

Create `/etc/ssh/sshd_config.d/00-hardening.conf` (adjust `KexAlgorithms` to match supported algorithms from `ssh -Q kex`; newer OpenSSH 9.9+/10.x builds support `mlkem768x25519-sha256` alongside `sntrup761x25519-sha512@openssh.com`):

```bash
cat << 'EOF' > /etc/ssh/sshd_config.d/00-hardening.conf
# --- Authentication & Root Access ---
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
PermitEmptyPasswords no
UsePAM yes

# Optional: restrict SSH logins

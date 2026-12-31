---
id: SEC-LNX-04
title: "SSH Server & Access Control (Linux) Hardening Baseline"
domain: "10-linux-core"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Debian 12 / 13"
  - "Ubuntu 22.04 / 24.04 LTS"
  - "OpenSSH 9.x / 10.x"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-04", "POL-05"]
isms_procedure: ["PROC-04", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-01"]
iso_27001_2022: ["A.5.15", "A.5.16", "A.5.17", "A.5.18", "A.8.2", "A.8.5", "A.8.9", "A.8.15"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
  - "D.Lgs. 138/2024 Art. 24.2.l"
acn_annex1: ["PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.PS-04"]
gdpr: ["Art. 32"]
cis_v8_1: ["4.1", "5.2", "5.4", "6.5", "12.8"]
nist_csf_2: ["PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.PS-01", "PR.PS-04"]
tags:
  - hardening
  - baseline
  - linux
  - ssh
  - mfa
  - access-control
  - identity
---

# SSH Server & Access Control — Linux (`SEC-LNX-04`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-04` (User Lifecycle & Access Review), `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`; ISO/IEC 27001:2022: `A.5.15`, `A.5.16`, `A.5.17`, `A.5.18`, `A.8.2`, `A.8.5`, `A.8.9`, `A.8.15`; D.Lgs. 138/2024: `Art. 24.2.h/i/l`; ACN Annex 1: `PR.AA-01`, `PR.AA-03`, `PR.AA-05`, `PR.PS-04`.

## 1. Objective & Scope

This playbook enforces the **Principle of Least Privilege (PoLP)**, named administrator accountability (*Garante Privacy Provvedimento AdS 27/11/2008*), and strong multi-factor remote authentication on Linux hosts. It disables password-based SSH logins, blocks direct `root` SSH access, hardens OpenSSH cryptography and session timeouts, enforces **SSH MFA** (`PR.AA-03`), and establishes `sudo` logging, shell history timestamps, and local PAM password quality.

* **In Scope:** OpenSSH daemon (`sshd`) configuration via `00-*` drop-ins, Ed25519 / FIDO2 (`sk-ssh-ed25519`) key authentication, PAM TOTP MFA (`libpam-google-authenticator`), cryptographic algorithm hardening, named admin accounts, `sudo` auditing (`/var/log/sudo.log`), shell history timestamps, and PAM password complexity.
* **Out of Scope:** Brute-force IP banning and host firewalling (see [Linux Firewall & Fail2Ban](sec-lnx-05-firewall-fail2ban.md) / `SEC-LNX-05`), Proxmox VE inter-node `root` SSH exceptions (see [Proxmox VE](../00-hypervisors/sec-hyp-01-proxmox-ve.md) / `SEC-HYP-01`), and central Identity Providers (see [Active Directory DS](../30-services-applications/sec-svc-01-active-directory-ds.md) and [Samba AD DC](../30-services-applications/sec-svc-02-samba-ad-dc.md)).
* **Tested On:** Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS (OpenSSH 9.x / 10.x).

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Prevent self-lockout.** Disabling password authentication, setting `PermitRootLogin no`, or enabling `AuthenticationMethods publickey,keyboard-interactive` before enrolling MFA and testing login will lock you out of remote management. Keep your **current SSH session open**, verify a **second SSH login in a new terminal**, and maintain out-of-band console access (Proxmox noVNC / IPMI / iDRAC) before closing your session.

* At least one named non-root admin account (e.g., `adm.m.rossi`) created, added to `sudo` and `ssh-admins`, and verified to run `sudo -v`.
* Admin **Ed25519** (or hardware FIDO2 `ed25519-sk`) SSH key pair generated on the workstation (`ssh-keygen -t ed25519 -a 100 -C "adm.m.rossi@company"`) and public key installed in `~/.ssh/authorized_keys` (`chmod 700 ~/.ssh`, `chmod 600 ~/.ssh/authorized_keys`).
* Backup of `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/`, and `/etc/pam.d/sshd` before editing.

---

## 3. Implementation Steps

### 3.1 Named Admin Accounts & Group Restriction (`PR.AA-01`)
Never share `root` or generic `admin` accounts. Create individual named administrator accounts and restrict SSH access to an explicit group (`ssh-admins`).

```bash
# 1. Create dedicated SSH access group
groupadd -f ssh-admins

# 2. Create a named admin account (repeat per sysadmin)
useradd -m -s /bin/bash -G sudo,ssh-admins adm.m.rossi
passwd adm.m.rossi

# 3. Install the user's Ed25519 public key with strict permissions
install -d -m 700 -o adm.m.rossi -g adm.m.rossi /home/adm.m.rossi/.ssh
# Copy the public key into /home/adm.m.rossi/.ssh/authorized_keys, then:
chmod 600 /home/adm.m.rossi/.ssh/authorized_keys
chown adm.m.rossi:adm.m.rossi /home/adm.m.rossi/.ssh/authorized_keys
```

### 3.2 SSH Daemon Hardening (`/etc/ssh/sshd_config.d/00-hardening.conf`)
Modern Debian and Ubuntu deployments include `/etc/ssh/sshd_config.d/*.conf` near the top of `/etc/ssh/sshd_config`. **OpenSSH uses first-match-wins semantics**: the first value read for a directive wins. On cloud images, files like `50-cloud-init.conf` or `60-cloudimg-settings.conf` often set `PasswordAuthentication yes` — placing your baseline in **`00-hardening.conf`** ensures your hardened directives always take precedence.

First, check which modern algorithms your installed OpenSSH release supports so `sshd -t` passes cleanly:

```bash
ssh -V
ssh -Q kex | grep -E "mlkem|sntrup|curve25519"
ssh -Q cipher | grep -E "chacha20|aes256-gcm"
ssh -Q mac | grep -E "etm@openssh.com"
```

Create `/etc/ssh/sshd_config.d/00-hardening.conf` (adjust `KexAlgorithms` to match supported algorithms from `ssh -Q kex`; OpenSSH 9.9+/10.x supports post-quantum `mlkem768x25519-sha256` alongside `sntrup761x25519-sha512@openssh.com`):

```bash
cat << 'EOF' > /etc/ssh/sshd_config.d/00-hardening.conf
# --- Authentication & Root Access ---
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
PermitEmptyPasswords no
UsePAM yes

# Option A (Key-only baseline — use ONLY when hardware FIDO2 sk-ssh-ed25519 keys
# or upstream MFA-enforced bastion/VPN satisfies PR.AA-03):
# KbdInteractiveAuthentication no
# AuthenticationMethods publickey

# Option B (Recommended for ACN PR.AA-03 — SSH Key + PAM TOTP MFA; see Section 3.3):
KbdInteractiveAuthentication yes
AuthenticationMethods publickey,keyboard-interactive

# --- Access Scope & Session Hardening ---
AllowGroups ssh-admins
MaxAuthTries 3
MaxSessions 4
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PermitTunnel no
DisableForwarding yes
PrintLastLog yes
LogLevel VERBOSE
Banner /etc/issue.net
EOF

# Legal warning banner
cat << 'EOF' > /etc/issue.net
WARNING: Authorized access only. All activity on this system is monitored and logged.
EOF
```

> [!NOTE]
> If automation accounts (e.g., Ansible) require non-interactive SSH without TOTP, add a scoped `Match Group ansible-svc` block at the bottom of `00-hardening.conf` (or in a higher-numbered file) restricting `AuthenticationMethods publickey` strictly to the Ansible bastion IP via `Match Group ansible-svc Address <BASTION_IP>`.

### 3.3 SSH Multi-Factor Authentication (`PR.AA-03`, `A.8.5`)
To satisfy **ACN `PR.AA-03`** and **D.Lgs. 138/2024 Art. 24.2.l** directly at the SSH layer (matching `TECH-BRIDGE-01`), choose either:

* **Option 1 — Hardware FIDO2 Keys (Preferred where issued):** Generate resident/touch-verified keys (`ssh-keygen -t ed25519-sk -O verify-required`) and enforce `PubkeyAcceptedAlgorithms sk-ssh-ed25519@openssh.com` (requires physical key + PIN/touch; no PAM TOTP needed).
* **Option 2 — SSH Key + TOTP (`libpam-google-authenticator`):**
  ```bash
  # 1. Install PAM TOTP module
  apt update && apt install -y libpam-google-authenticator

  # 2. Run as EACH admin user (e.g. su - adm.m.rossi) and save emergency scratch codes off-host
  # google-authenticator -t -d -f -r 3 -R 30 -W

  # 3. Enable in /etc/pam.d/sshd:
  #    - Comment out `@include common-auth` (so PAM does NOT re-prompt for Unix password)
  #    - Add at the bottom:
  #      auth required pam_google_authenticator.so
  ```

Validate syntax and reload **without closing your active session**:

```bash
sshd -t && systemctl reload ssh
```

Open a **second terminal** and verify full login (`ssh adm.m.rossi@<host>`) plus `sudo -v` before closing your original session.

### 3.4 Cryptographic Algorithm Hardening
Append a dedicated crypto drop-in `/etc/ssh/sshd_config.d/01-crypto.conf` restricting SSH to modern AEAD ciphers, EtM MACs, and strong key exchange algorithms (adjust `KexAlgorithms` to match `ssh -Q kex` on your host):

```bash
cat << 'EOF' > /etc/ssh/sshd_config.d/01-crypto.conf
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
EOF

# Remove legacy weak host keys if unused, validate, and reload
sshd -t && systemctl reload ssh
```

### 3.5 `sudo` Auditing, Shell History & Local PAM Password Quality
Enforce traceable privilege escalation (required for *Garante Privacy AdS* and Wazuh rule `100101` in `ISO27001-open-toolkit`) and strong local passwords:

```bash
# 1. Dedicated sudo hardening & logging drop-in (validate with visudo -cf!)
cat << 'EOF' > /etc/sudoers.d/00-audit-hardening
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults log_input, log_output
Defaults timestamp_timeout=5
Defaults passwd_tries=3
EOF
chmod 440 /etc/sudoers.d/00-audit-hardening
visudo -cf /etc/sudoers.d/00-audit-hardening

# 2. Enforce timestamped shell history for interactive bash sessions
cat << 'EOF' > /etc/profile.d/99-history-audit.sh
export HISTTIMEFORMAT="%F %T "
export HISTSIZE=5000
export HISTFILESIZE=10000
export HISTCONTROL=ignoredups
shopt -s histappend 2>/dev/null || true
EOF
chmod 644 /etc/profile.d/99-history-audit.sh

# 3. Local PAM password quality (minimum 14 chars, matching TECH-BRIDGE-01)
apt update && apt install -y libpam-pwquality
cat << 'EOF' > /etc/security/pwquality.conf.d/99-hardening.conf
minlen = 14
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
difok = 4
maxrepeat = 3
enforce_for_root
EOF
```

---

## 4. Verification & Audit Evidence

Run these **read-only** commands to confirm effective OpenSSH settings, privileged group membership, and `sudo` auditing, and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify effective OpenSSH runtime configuration
sshd -T | grep -E "^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|authenticationmethods|allowgroups|maxauthtries|x11forwarding|loglevel|banner)"

# 2. Verify effective SSH cryptographic algorithms
sshd -T | grep -E "^(kexalgorithms|ciphers|macs)"

# 3. Audit privileged groups (confirm zero shared accounts; quarterly review PROC-04)
getent group sudo ssh-admins

# 4. Verify sudoers syntax and audit log presence
visudo -c
ls -la /var/log/sudo.log

# 5. Verify PAM password quality parameters
grep -vE '^\s*(#|$)' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf 2>/dev/null
```

* **Automated Read-Only Audit Script:** Run [`verify_linux_baseline.yml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/ansible/verify_linux_baseline.yml) from `ISO27001-open-toolkit` (`ansible-playbook -i inventory.ini verify_linux_baseline.yml --check`) to automatically verify `sshd -T` settings, MFA enforcement, host firewall, NTP sync, and Wazuh/Zabbix agents across your Linux fleet and export a timestamped CSV audit report.

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Root & Password Disabled** | `permitrootlogin no`, `passwordauthentication no` | Timestamped output of `sshd -T` or `verify_linux_baseline.yml` CSV |
| **MFA Enforcement (`PR.AA-03`)** | `authenticationmethods publickey,keyboard-interactive` (or `sk-ssh-ed25519` FIDO2) | Output of `sshd -T` + `/etc/pam.d/sshd` snippet |
| **Named Admins Only (`PR.AA-01`)** | Only named accounts in `sudo` and `ssh-admins` | Quarterly output of `getent group sudo ssh-admins` (`PROC-04`) |
| **`sudo` Audit Trail** | `use_pty` & `logfile="/var/log/sudo.log"` active; `visudo -c` OK | Output of `visudo -c` + sample `/var/log/sudo.log` header |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Deploy [`local_rules_nis2_iso27001.xml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/wazuh/local_rules_nis2_iso27001.xml) on the Wazuh Manager, which includes built-in compliance rules for this baseline:
  * **`100101`**: SSH / `sudo` administrative session logging (*Garante Privacy AdS 27/11/2008*).
  * **`100102`**: High-severity alert on any direct `root` login attempt.
  * **`100103` / `100104`**: Real-time FIM alerts (`550`/`553`/`554`) on modifications to `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/`, `/etc/sudoers`, and `/etc/sudoers.d/`.
* **Zabbix:** Apply [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml) to ensure `sshd` and `wazuh-agent.service` remain continuously active and time-synchronized.

---

## 6. Rollback & Troubleshooting

1. **Locked out after SSH or PAM MFA change:**
   * Connect via out-of-band console (Proxmox noVNC / IPMI / physical access) as a local admin or `root`.
   * Inspect `/var/log/auth.log` or `journalctl -u ssh -n 50` for the exact failure reason (e.g., missing `~/.google_authenticator` file or wrong permissions on `~/.ssh/authorized_keys`).
   * Temporarily move `/etc/ssh/sshd_config.d/00-hardening.conf` to `/root/` and run `sshd -t && systemctl reload ssh` while correcting the configuration.
2. **SSH client fails with `no matching key exchange method found`:**
   * Legacy monitoring or backup clients may not support `sntrup761x25519`. Upgrade the client first; if impossible, verify supported algorithms (`ssh -Q kex`) and avoid re-enabling SHA-1 or weak DH groups.
3. **`sudo` locked out due to syntax error in `/etc/sudoers.d/`:**
   * Always validate with `visudo -cf` before closing your root shell. If broken, boot into console/recovery mode and remove `/etc/sudoers.d/00-audit-hardening`.

**Common Pitfalls:**
* Naming the SSH drop-in `99-hardening.conf` on Ubuntu/cloud images where `50-cloud-init.conf` sets `PasswordAuthentication yes` earlier (OpenSSH uses *first-match-wins*).
* Enabling `AuthenticationMethods publickey,keyboard-interactive` before enrolling `~/.google_authenticator` for every user in `ssh-admins` (immediate lockout).
* Leaving `@include common-auth` uncommented in `/etc/pam.d/sshd` when enabling TOTP, causing SSH to ask for *Key + Unix Password + TOTP* or failing unexpectedly.
* Granting `NOPASSWD: ALL` to human administrator accounts instead of requiring password confirmation for `sudo`.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 5.4:** Zero shared accounts; named admin accounts assigned to `sudo` and `ssh-admins` (`PROC-04`).
- [ ] **CIS v8.1 4.1 / 12.8:** `00-hardening.conf` and `01-crypto.conf` active (`PermitRootLogin no`, `PasswordAuthentication no`, `AllowGroups ssh-admins`, strong AEAD/EtM crypto, legal banner).
- [ ] **CIS v8.1 6.5:** SSH MFA enforced (`publickey,keyboard-interactive` + TOTP, or hardware FIDO2 `sk-ssh-ed25519`) and tested in a second terminal.
- [ ] **CIS v8.1 5.2:** `libpam-pwquality` configured (`minlen = 14`, complexity classes enforced).
- [ ] **Auditing & Monitoring:** `/var/log/sudo.log` active, `verify_linux_baseline.yml` passed, and Wazuh rules `100101–100104` verified.
- [ ] Baseline validated in staging and host registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Linux Firewall & Fail2Ban](sec-lnx-05-firewall-fail2ban.md) · [Linux Logging & Wazuh Agent](sec-lnx-07-logging-wazuh-agent.md) · [Proxmox VE](../00-hypervisors/sec-hyp-01-proxmox-ve.md) · [Active Directory DS](../30-services-applications/sec-svc-01-active-directory-ds.md) · [Samba AD DC](../30-services-applications/sec-svc-02-samba-ad-dc.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md) · [`verify_linux_baseline.yml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/ansible/verify_linux_baseline.yml)
* **Official Docs:** [OpenSSH `sshd_config(5)` Manual](https://man.openbsd.org/sshd_config) · [CIS Distribution Independent Linux / Debian / Ubuntu Benchmarks](https://www.cisecurity.org/cis-benchmarks)

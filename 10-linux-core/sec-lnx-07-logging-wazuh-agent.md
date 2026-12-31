---
id: SEC-LNX-07
title: "Logging, Time Sync, Auditd & Wazuh Agent (Linux) Hardening Baseline"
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
  - "Wazuh Agent 4.x"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-04", "POL-05"]
isms_procedure: ["PROC-01", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-02"]
iso_27001_2022: ["A.8.9", "A.8.15", "A.8.16", "A.8.17"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.b"
  - "D.Lgs. 138/2024 Art. 24.2.e"
  - "D.Lgs. 138/2024 Art. 25"
acn_annex1: ["DE.CM-01", "PR.PS-04", "RS.MA-01", "RS.CO-02"]
gdpr: ["Art. 32.1.b", "Art. 32.1.c"]
cis_v8_1: ["8.1", "8.2", "8.3", "8.4", "8.5", "8.9", "8.11"]
nist_csf_2: ["DE.CM-01", "DE.CM-03", "PR.PS-04", "RS.MA-01", "RS.CO-02"]
tags:
  - hardening
  - baseline
  - linux
  - logging
  - auditd
  - wazuh
  - ntp
  - siem
---

# Logging, Time Sync, Auditd & Wazuh Agent — Linux (`SEC-LNX-07`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-01` (Incident Management & CSIRT), `PROC-05`; Technical Bridge: `TECH-BRIDGE-02`; ISO/IEC 27001:2022: `A.8.9`, `A.8.15`, `A.8.16`, `A.8.17`; D.Lgs. 138/2024: `Art. 24.2.b/e`, `Art. 25`; ACN Annex 1: `DE.CM-01`, `PR.PS-04`, `RS.MA-01`, `RS.CO-02`.

## 1. Objective & Scope

Hardening without observability leaves attacks, misconfigurations, and privilege abuse undetected. This playbook establishes reliable **clock synchronization** (required for forensic timeline correlation), **local log retention** (`journald` and optional `rsyslog`/`logrotate`), **kernel-level auditing (`auditd`)**, and centralized telemetry shipping via the **Wazuh Agent** (log collection, File Integrity Monitoring, rootcheck, SCA, and package inventory).

* **In Scope:** `chrony` / NTP synchronization, `journald` / `rsyslog` / `logrotate` retention, minimal `auditd` rules, Wazuh Agent 4.x installation, enrollment authentication (`authd.pass`), FIM (`syscheck`), `rootcheck`, and verification tests.
* **Out of Scope:** Wazuh Manager & Indexer server installation and retention policies (see [Wazuh Manager](../50-soc-monitoring/sec-soc-01-wazuh-manager.md) / `SEC-SOC-01`), Windows Event Logging/Sysmon (see [Windows Logging & Wazuh Agent](../20-windows-core/sec-win-05-logging-wazuh-agent.md)), and host firewall/Fail2Ban tuning (see [Linux Firewall & Fail2Ban](sec-lnx-05-firewall-fail2ban.md)).
* **Tested On:** Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS (Wazuh Agent 4.x).

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Avoid unintended version skew & secret exposure.**
> * Do **not** upgrade a Wazuh Agent to a newer major/minor version than the **Wazuh Manager** — disable the Wazuh APT repository after initial installation (and update agents deliberately after upgrading the Manager).
> * Do **not** pass `WAZUH_REGISTRATION_PASSWORD` directly on an interactive command line where shell history or process lists may expose it; use `/var/ossec/etc/authd.pass` or secret-injection tooling (e.g., Ansible Vault).
> * Do **not** enable `report_changes="yes"` on directories holding secrets (`/etc/shadow`, `/etc/restic`, `/etc/ssl/private`), as FIM diffs are written to disk.

* Root or `sudo` privileges on the target Linux host.
* Reachable **Wazuh Manager** on **`1514/tcp`** (events) and **`1515/tcp`** (enrollment), with enrollment password protection (`<use_password>yes</use_password>`) enabled on the Manager.
* Dedicated `/var/log` (and ideally `/var/log/audit`) partition sized per [Linux Partitioning & File Systems](sec-lnx-01-partitioning-filesystems.md) (`SEC-LNX-01`).
* Outbound `123/udp` to approved internal NTP servers or trusted upstream NTP pools.

---

## 3. Implementation Steps

### 3.1 Clock Synchronization (`chrony` — ISO 27001 `A.8.17`)
Consistent timestamps across Linux hosts, Windows servers, firewalls, and the Wazuh Manager are essential for correlating incidents and building legally defensible **NIS2 / CSIRT** timelines. Standardize hosts on **UTC** (unless a documented application requirement dictates local time).

```bash
# 1. Standardize system timezone to UTC
timedatectl set-timezone UTC

# 2. Install chrony (preferred over basic SNTP for drift tracking and monitoring)
apt update && apt install -y chrony

# 3. Point to internal authoritative NTP servers (check `confdir` in /etc/chrony/chrony.conf)
install -d -m 755 /etc/chrony/conf.d
cat << 'EOF' > /etc/chrony/conf.d/99-corporate-ntp.conf
# Prefer internal NTP servers on management VLAN; replace with your authoritative sources
server <INTERNAL_NTP_1> iburst
server <INTERNAL_NTP_2> iburst
EOF

systemctl enable --now chrony
systemctl restart chrony
```

*(Note: If you use `systemd-timesyncd` instead of `chrony` on lightweight VMs, configure `NTP=<INTERNAL_NTP_1> <INTERNAL_NTP_2>` via `/etc/systemd/timesyncd.conf.d/99-ntp.conf` and verify with `timedatectl timesync-status`.)*

### 3.2 Local Logging & Retention (`journald` & Optional `rsyslog`)
Minimal Debian 12/13 and some Ubuntu images rely on **`systemd-journald`** by default without `rsyslog` installed. Use `journald` persistent retention universally, and install `rsyslog` only if local flat files (`/var/log/auth.log`, `/var/log/syslog`) or syslog forwarding appliances require it.

#### Persistent `journald` Configuration (Recommended Default)
```bash
install -d -m 755 /etc/systemd/journald.conf.d
cat << 'EOF' > /etc/systemd/journald.conf.d/99-retention.conf
[Journal]
Storage=persistent
Compress=yes
SystemMaxUse=2G
SystemKeepFree=1G
MaxRetentionSec=90day
EOF

systemctl restart systemd-journald
```

#### Optional `rsyslog` & `logrotate` (90-Day Local Retention)
If installing `rsyslog`, remember that `/etc/logrotate.d/rsyslog` overrides global `/etc/logrotate.conf` defaults (and `rotate 90` only equals 90 days when paired with `daily` rotation). File ownership differs by distro (`root:adm` on Debian vs. typically `syslog:adm` on Ubuntu — verify the distro default before overwriting `create` ownership so `rsyslog` keeps writing).

```bash
# Optional: install rsyslog only if flat logs are required
# apt install -y rsyslog && systemctl enable --now rsyslog

# Example /etc/logrotate.d/rsyslog snippet (90 days local; adjust owner to `syslog adm` on Ubuntu if applicable)
# /var/log/syslog
# /var/log/auth.log
# /var/log/kern.log
# /var/log/cron.log
# {
#     daily
#     rotate 90
#     missingok
#     notifempty
#     compress
#     delaycompress
#     sharedscripts
#     create 0640 root adm
#     postrotate
#         /usr/lib/rsyslog/rsyslog-rotate
#     endscript
# }
```

*(Retention note: Local 90-day retention is an operational baseline; long-term retention—typically 12+ months depending on sector/regulatory policy—belongs centrally in the Wazuh Indexer / cold archive defined in `POL-04` and [Wazuh Manager](../50-soc-monitoring/sec-soc-01-wazuh-manager.md).)*

### 3.3 Kernel Auditing (`auditd` — CIS v8.1 `8.5`)
`auditd` captures kernel-level file watches, privilege changes, and time-tampering attempts, and unlocks **`whodata="yes"`** user/process attribution inside Wazuh FIM.

```bash
# 1. Install auditd (and plugins if needed)
apt update && apt install -y auditd

# 2. Configure sane log rotation (avoid `halt` on production VMs unless strict policy requires it)
# Review /etc/audit/auditd.conf:
#   max_log_file = 50
#   num_logs = 10
#   max_log_file_action = rotate
#   space_left_action = syslog
#   admin_space_left_action = syslog

# 3. Deploy minimal, low-overhead CIS-aligned audit rules
cat << 'EOF' > /etc/audit/rules.d/99-sec-lnx-07.rules
# Identity & authentication files
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity

# Privilege escalation & SSH configuration
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
-w /etc/ssh/sshd_config -p wa -k sshd_config
-w /etc/ssh/sshd_config.d/ -p wa -k sshd_config
-w /var/log/sudo.log -p wa -k actions

# Clock tampering detection
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time_change
-w /etc/localtime -p wa -k time_change

# Audit configuration tampering
-w /etc/audit/ -p wa -k audit_config

# Optional: make rules immutable until next reboot (enable ONLY after validating rules in staging!)
# -e 2
EOF

# 4. Compile, load rules, and enable service
augenrules --load
systemctl enable --now auditd
```

### 3.4 Wazuh Agent 4.x Installation & Authenticated Enrollment
Register the official Wazuh APT repository using a scoped keyring (`/etc/apt/keyrings/`, consistent with [Linux OS Updates & Repos](sec-lnx-03-os-updates-repos.md) / `SEC-LNX-03`), pin the installed version to match your Manager, and authenticate enrollment via `/var/ossec/etc/authd.pass`.

```bash
# 1. Install dependencies and add scoped Wazuh GPG keyring
apt update && apt install -y curl gnupg apt-transport-https
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
  | gpg --dearmor -o /etc/apt/keyrings/wazuh.gpg
chmod a+r /etc/apt/keyrings/wazuh.gpg

# 2. Add Wazuh 4.x repository (DEB822 format)
cat << 'EOF' > /etc/apt/sources.list.d/wazuh.sources
Types: deb
URIs: https://packages.wazuh.com/4.x/apt/
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/wazuh.gpg
EOF

# 3. Install matching agent version (pin to Manager version via `apt-cache madison wazuh-agent`)
apt update
apt-cache madison wazuh-agent | head -n 5
# Replace <MANAGER_MATCHED_VERSION> with your Manager's exact 4.x.y-1 build
WAZUH_MANAGER="<WAZUH_MANAGER_IP>" apt install -y wazuh-agent=<MANAGER_MATCHED_VERSION>

# 4. Disable repo after install to prevent unintended auto-upgrade past Manager version
sed -i 's/^Types:/#Types:/; s/^URIs:/#URIs:/; s/^Suites:/#Suites:/; s/^Components:/#Components:/; s/^Signed-By:/#Signed-By:/' /etc/apt/sources.list.d/wazuh.sources

# 5. Store enrollment password securely (avoid shell history; paste interactively or deploy via Ansible Vault)
install -m 640 -o root -g wazuh /dev/null /var/ossec/etc/authd.pass
# Write the exact Manager authd.pass secret into /var/ossec/etc/authd.pass using a root editor or secret tool
```

### 3.5 Agent Configuration (`ossec.conf`: Enrollment, Logs, FIM & Rootcheck)
Review and update `/var/ossec/etc/ossec.conf` (back it up first via `cp -a /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak`). Merge the blocks below inside `<ossec_config>` rather than duplicating existing tags:

```xml
<ossec_config>
  <!-- 1. Encrypted Manager communication (1514/tcp) & password-authenticated enrollment (1515/tcp) -->
  <client>
    <server>
      <address>WAZUH_MANAGER_IP</address>
      <port>1514</port>
      <protocol>tcp</protocol>
    </server>
    <enrollment>
      <enabled>yes</enabled>
      <manager_address>WAZUH_MANAGER_IP</manager_address>
      <port>1515</port>
      <authorization_pass_path>/var/ossec/etc/authd.pass</authorization_pass_path>
      <groups>linux-servers</groups>
    </enrollment>
  </client>

  <!-- 2. Log collection: journald (Debian 12+/Ubuntu default) + dpkg + auditd -->
  <localfile>
    <log_format>journald</log_format>
    <location>journald</location>
  </localfile>

  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/dpkg.log</location>
  </localfile>

  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>

  <!-- If rsyslog flat files are enabled (and to avoid duplicating journald events),
       replace the journald block above with auth.log / syslog / sudo.log -->

  <!-- 3. File Integrity Monitoring (FIM / syscheck) -->
  <!-- Note: on usrmerged Debian/Ubuntu, /bin and /sbin symlink to /usr/bin and /usr/sbin -->
  <syscheck>
    <disabled>no</disabled>
    <frequency>43200</frequency>
    <scan_on_start>yes</scan_on_start>

    <!-- Use whodata="yes" (backed by auditd) for user/process attribution; otherwise realtime="yes" -->
    <directories check_all="yes" whodata="yes">/etc,/usr/bin,/usr/sbin</directories>

    <!-- Do NOT enable report_changes="yes" on secret files (shadow, keys, restic creds) -->
    <ignore>/etc/mtab</ignore>
    <ignore>/etc/hosts.deny</ignore>
    <ignore>/etc/adjtime</ignore>
    <ignore>/etc/random-seed</ignore>
    <ignore>/etc/cups/certs</ignore>
    <ignore>/etc/fake-hwclock.data</ignore>
    <ignore>/etc/ld.so.cache</ignore>
    <ignore type="sregex">.log$|.swp$</ignore>
  </syscheck>

  <!-- 4. Rootkit & Policy Checks (complements SCA & Syscollector) -->
  <rootcheck>
    <disabled>no</disabled>
    <frequency>43200</frequency>
  </rootcheck>

  <sca>
    <enabled>yes</enabled>
    <scan_on_start>yes</scan_on_start>
    <interval>12h</interval>
  </sca>
</ossec_config>
```

Enable and start the agent:

```bash
systemctl daemon-reload
systemctl enable --now wazuh-agent
```

*(Note on Active Response: Automated brute-force banning can be handled locally via Fail2Ban per [Linux Firewall & Fail2Ban](sec-lnx-05-firewall-fail2ban.md) (`SEC-LNX-05`) or centrally via Wazuh Active Response — always protect Management VLANs and bastion hosts with `<white_list>` on the Manager first.)*

---

## 4. Verification & Audit Evidence

Run these **read-only** commands (plus one temporary FIM test file removed immediately afterward) and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify UTC timezone & NTP synchronization (A.8.17)
timedatectl status
chronyc tracking 2>/dev/null || timedatectl timesync-status

# 2. Verify services are active
systemctl status wazuh-agent auditd chrony --no-pager

# 3. Inspect loaded auditd rules and status
auditctl -s
auditctl -l

# 4. Inspect journald usage & logrotate syntax (if rsyslog is used)
journalctl --disk-usage
[ -f /etc/logrotate.d/rsyslog ] && logrotate -d /etc/logrotate.d/rsyslog 2>&1 | head -n 40
ls -la /var/log/audit/audit.log /var/log/auth.log /var/log/syslog 2>/dev/null

# 5. Check authd.pass permissions (expect 640 root:wazuh) & agent log for connection confirmation
stat -c "%a %U:%G %n" /var/ossec/etc/authd.pass
tail -n 20 /var/ossec/logs/ossec.log

# 6. Run ON THE WAZUH MANAGER (Note: ID 000 is the Manager itself, NOT an agent!)
# /var/ossec/bin/agent_control -l
# /var/ossec/bin/agent_control -i <AGENT_ID>

# 7. Controlled FIM smoke test (confirm alert appears in Wazuh Dashboard, then remove immediately!)
# touch /etc/fim-audit-test && sleep 60 && rm -f /etc/fim-audit-test
```

* **Automated Read-Only Audit Script:** Run [`verify_linux_baseline.yml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/ansible/verify_linux_baseline.yml) from `ISO27001-open-toolkit` to automatically verify `wazuh-agent`, `zabbix-agent2`, and NTP synchronization across your Linux fleet.

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Time Sync (`A.8.17`)** | `UTC`, `System clock synchronized: yes`, low offset in `chronyc tracking` | Output of `timedatectl status` + `chronyc tracking` |
| **Wazuh Agent Connectivity** | Agent status `Active` on Manager (`agent_control -l`, ID `!= 000`) | Output of `agent_control -l` / Dashboard screenshot |
| **Log Retention** | `MaxRetentionSec=90day` (journald) and/or `daily` + `rotate 90` (`logrotate`) | Config snapshot + `journalctl --disk-usage` |
| **Kernel Auditing (`auditd`)** | `enabled 1` (or `2`), identity/sudoers/sshd/time rules loaded | Output of `auditctl -s` + `auditctl -l` |
| **FIM Smoke Test** | Alert logged in Wazuh (`syscheck`) within ~60 seconds, user attributed if `whodata` active | Screenshot/JSON export of test alert + cleanup note |

---

## 5. Monitoring & Alerting Integration

* **Wazuh Manager (Compliance Rules & Disconnected Agents):** Deploy [`local_rules_nis2_iso27001.xml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/wazuh/local_rules_nis2_iso27001.xml) on the Wazuh Manager to alert on disconnected agents (`100108`), ransomware FIM bursts (`100109` / `IS-2`), SSH/`sudo` sessions (`100101`), and `root` logins (`100102`).
* **Wazuh Indexer Retention:** Confirm Index State Management (ISM) policies retain cold/compressed logs for the duration specified by `POL-04` and applicable regulatory obligations.
* **Zabbix:** Apply [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml) to monitor `wazuh-agent.service`, `auditd`, NTP clock drift (`> 5s`), heartbeat (`IS-3`), and `/var/log` capacity (`85%`/`95%`).

---

## 6. Rollback & Troubleshooting

1. **Agent fails to enroll (`Invalid password` / `Connection refused`):**
   * Verify `1515/tcp` and `1514/tcp` reachability from the agent (`nc -zv <WAZUH_MANAGER_IP> 1515 1514`).
   * Confirm `/var/ossec/etc/authd.pass` contains the exact secret without trailing extra lines and is owned by `root:wazuh` (`640`), then check `/var/ossec/logs/ossec.log` and Manager `/var/ossec/logs/ossec.log`.
2. **FIM `whodata="yes"` fails to initialize or fills `inotify` watches:**
   * Verify `auditd` is running (`systemctl status auditd`). On hosts hitting watch limits, inspect `fs.inotify.max_user_watches` or fall back to `realtime="yes"` on non-critical paths while documenting the change.
3. **High alert volume / duplicate logs:**
   * Check whether **both** `journald` and `rsyslog` flat files (`/var/log/auth.log`, `/var/log/syslog`) are configured as `<localfile>` inputs simultaneously — keep one source for system/auth logs.
   * Add noisy ephemeral paths under `<ignore>` in `<syscheck>` without excluding security-critical configuration files.
4. **Locked `auditd` rules (`-e 2`):**
   * Rules set immutable cannot be modified live; update `/etc/audit/rules.d/99-sec-lnx-07.rules` and reboot during a maintenance window.

**Common Pitfalls:**
* Running `agent_control -i 000` to check a Linux host — ID `000` always refers to the **Wazuh Manager** itself; list real agent IDs with `agent_control -l`.
* Setting `rotate 90` in `/etc/logrotate.conf` while `/etc/logrotate.d/rsyslog` still uses `weekly` + `rotate 4` (keeps only ~28 days).
* Leaving `rsyslog` assumed installed on minimal Debian 12/13 images (causes missing `/var/log/auth.log` errors unless `journald` format is used).
* Passing `WAZUH_REGISTRATION_PASSWORD` on the command line or forgetting to disable the Wazuh APT repo after install (risking an agent upgrade ahead of the Manager).
* Monitoring `/bin`, `/sbin`, `/usr/bin`, and `/usr/sbin` together on usrmerged Debian/Ubuntu hosts (duplicate FIM overhead).
* Enabling `report_changes="yes"` on `/etc` (copies diffs of sensitive files like `/etc/shadow` or keys).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 8.4 / ISO `A.8.17`:** System timezone set to UTC (or documented exception) and `chrony` (or `systemd-timesyncd`) synchronized to approved NTP servers.
- [ ] **CIS v8.1 8.1 / 8.2 / 8.3:** Persistent `journald` (90-day local cap) and/or `rsyslog` + `logrotate` (`daily` + `rotate 90`, `0640`) active on dedicated `/var/log` storage (`SEC-LNX-01`).
- [ ] **CIS v8.1 8.5:** `auditd` active with identity, `sudoers`, `sshd_config`, time-change, and audit-config rules loaded (`auditctl -l`).
- [ ] **CIS v8.1 8.9:** Wazuh Agent 4.x installed via scoped keyring (repo disabled post-install), enrolled via `authd.pass` (`640 root:wazuh`), and reporting `Active` on Manager (`agent_control -l`).
- [ ] **CIS v8.1 8.11:** `syscheck` FIM (no `report_changes` on secrets), `rootcheck`, and `sca` enabled; FIM smoke test verified and cleaned up; `template_nis2_linux_compliance.yaml` active in Zabbix.
- [ ] Baseline validated in staging, `verify_linux_baseline.yml` passed, and host registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Linux Partitioning & File Systems](sec-lnx-01-partitioning-filesystems.md) · [Linux OS Updates & Repos](sec-lnx-03-os-updates-repos.md) · [Linux SSH Hardening](sec-lnx-04-ssh-hardening.md) · [Linux Firewall & Fail2Ban](sec-lnx-05-firewall-fail2ban.md) · [Wazuh Manager](../50-soc-monitoring/sec-soc-01-wazuh-manager.md) · [Windows Logging & Wazuh Agent](../20-windows-core/sec-win-05-logging-wazuh-agent.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/monitoring-wazuh-zabbix.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/monitoring-wazuh-zabbix.md) · [`local_rules_nis2_iso27001.xml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/wazuh/local_rules_nis2_iso27001.xml) · [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml)
* **Official Docs:** [Wazuh Documentation — Linux Agent Deployment & FIM](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html) · [CIS Distribution Independent Linux / Debian / Ubuntu Benchmarks](https://www.cisecurity.org/cis-benchmarks)

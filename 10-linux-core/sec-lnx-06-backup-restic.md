---
id: SEC-LNX-06
title: "Backup & Recovery (Restic Client) Hardening Baseline"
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
  - "Restic (modern releases supporting append-only targets & --read-data-subset)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03"]
isms_procedure: ["PROC-02"]
isms_bridge: ["TECH-BRIDGE-04"]
iso_27001_2022: ["A.5.29", "A.5.30", "A.8.13", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
acn_annex1: ["PR.DS-01", "PR.DS-11", "ID.IM-04", "RC.RP-01"]
gdpr: ["Art. 32.1.a", "Art. 32.1.c"]
cis_v8_1: ["11.1", "11.2", "11.3", "11.4", "11.5"]
nist_csf_2: ["PR.DS-01", "PR.DS-11", "ID.IM-04", "RC.RP-01"]
tags:
  - hardening
  - baseline
  - linux
  - backup
  - restic
  - ransomware-resilience
---

# Backup & Recovery — Restic Client (`SEC-LNX-06`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity); Procedure: `PROC-02` (Backup & Restore Testing); Technical Bridge: `TECH-BRIDGE-04`; ISO/IEC 27001:2022: `A.5.29`, `A.5.30`, `A.8.13`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.c/h/i`; ACN Annex 1: `PR.DS-01`, `PR.DS-11`, `ID.IM-04`, `RC.RP-01`.

## 1. Objective & Scope

This playbook defines the baseline for granular, file-level backups on Linux hosts using **Restic**. Restic provides client-side encrypted, deduplicated, and cryptographically verifiable backups. Unlike hypervisor image-level backups (e.g., Proxmox Backup Server or Veeam), Restic enables rapid recovery of specific application configurations, web roots, and database dumps even if the underlying virtualization cluster is unavailable.

* **In Scope:** Restic repository initialization, append-only ransomware-resistant access, secret storage (`/etc/restic/`), automated backup scripting (`systemd` timer + `flock`), pre-backup database dump hooks, separated retention/pruning, integrity verification (`restic check`), restore drills, and SIEM/monitoring alerting.
* **Out of Scope:** Hypervisor image backups (see [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md) / `SEC-HYP-03`) and Windows/M365 backups (see [Windows Backup (Veeam VBR)](../20-windows-core/sec-win-04-backup-veeam-vbr.md)).
* **Tested On:** Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Protect the repository password off-host & separate delete privileges.** Restic repositories are **unrecoverable** if `RESTIC_PASSWORD` is lost. Furthermore, if a production server stores backend credentials with delete permissions, a compromised host can erase its own backups. Store a copy of `RESTIC_PASSWORD` in a hardened password manager (e.g., Vaultwarden / KeePassXC) plus offline cold storage, and configure **append-only** credentials on client hosts.

* Root or `sudo` privileges on the target Linux host.
* Dedicated backup backend supporting immutability or append-only access (e.g., S3-compatible storage with **Object Lock / Versioning**, or **restic `rest-server --append-only`**).
* Outbound TLS connectivity from the client to the backup backend (no public inbound port required on the client).
* Staging disk path with sufficient free space for restore tests (do **not** rely on a small `tmpfs` `/tmp` configured per [Linux Partitioning & File Systems](sec-lnx-01-partitioning-filesystems.md)).

---

## 3. Implementation Steps

### 3.1 Secret Storage & Repository Initialization (Encryption)
Create restricted directories for credentials, cache, and status markers, and initialize the encrypted repository using a high-entropy passphrase.

```bash
# 1. Install Restic (use distro package or verified release binary)
apt update && apt install -y restic jq

# 2. Create restricted directories
install -d -m 700 -o root -g root /etc/restic /var/lib/restic /var/cache/restic

# 3. Generate a high-entropy repository password (store a copy off-host immediately!)
umask 077
openssl rand -base64 36 > /etc/restic/password
chmod 400 /etc/restic/password

# 4. Create backend environment file (adjust to your S3 or rest-server target)
cat << 'EOF' > /etc/restic/env.conf
RESTIC_REPOSITORY="s3:https://s3.example.com/company-restic-prod-host01"
RESTIC_PASSWORD_FILE="/etc/restic/password"
RESTIC_CACHE_DIR="/var/cache/restic"
AWS_ACCESS_KEY_ID="<APPEND_ONLY_ACCESS_KEY>"
AWS_SECRET_ACCESS_KEY="<APPEND_ONLY_SECRET_KEY>"
EOF
chmod 600 /etc/restic/env.conf

# 5. Initialize repository (run once from admin/management or client during onboarding)
set -a && source /etc/restic/env.conf && set +a
restic init
```

* **Excludes file (`/etc/restic/excludes.txt`):** Exclude volatile paths and pseudo-filesystems so snapshots stay lean and consistent (e.g., `/proc`, `/sys`, `/dev`, `/tmp`, `/run`, `/var/cache`, and raw live database data directories backed up via dumps instead).

### 3.2 Ransomware-Safe Architecture: Append-Only Client vs. Isolated Prune Host

> [!IMPORTANT]
> **NIS2 Resilience (`D.Lgs. 138/2024 Art. 24.2.c`, ACN `PR.DS-11`):** A production client generally should **not** hold credentials that allow deleting snapshots or raw pack files.

* **Client host (Write-Only / Append-Only):**
  * On **S3-compatible backends:** Grant the client IAM user permission to read/list/put objects, explicitly **deny** `s3:DeleteObject`, `s3:DeleteObjectVersion`, and `s3:BypassGovernanceRetention`, and enable **Bucket Versioning + Object Lock** (Compliance or Governance mode aligned with retention).
  * On **restic `rest-server`:** Run the server with `--append-only` (over TLS, with per-host htpasswd credentials and `--private-repos`) so clients can create new snapshots but cannot remove or overwrite existing ones.
* **Isolated management / backup-admin host (Prune & Full Check):**
  * Run `restic forget --prune` and `restic check` from a **separate, hardened management host** holding the elevated prune credentials (on a non-Object-Lock repository or after lock expiry).
  * Only run `forget --prune` directly on the client host in non-critical lab environments where ransomware isolation is out of scope.

### 3.3 Hardened Automated Backup Script & `systemd` Timer
Avoid backing up live raw database files (`postgresql`, `mssql`, `mysql`), as they are frequently inconsistent on restore. Dump databases first into a dedicated local staging directory (e.g., `/var/backups/db_dumps`, `chmod 700`), then run Restic with `flock` locking, syslog-compatible logging (`LC_ALL=C`), and a freshness marker file for monitoring.

```bash
cat << 'EOF' > /usr/local/sbin/restic-backup.sh
#!/usr/bin/env bash
set -Eeuo pipefail

ENV_FILE="/etc/restic/env.conf"
EXCLUDES_FILE="/etc/restic/excludes.txt"
LOG_FILE="/var/log/restic-backup.log"
STATUS_FILE="/var/lib/restic/last_success"
LOCK_FILE="/run/lock/restic-backup.lock"
HOST_SHORT="$(hostname -s)"

log_msg() {
  local ts
  ts="$(LC_ALL=C date '+%b %e %H:%M:%S')"
  printf '%s %s restic-backup: %s\n' "$ts" "$HOST_SHORT" "$1" >> "$LOG_FILE"
  command -v logger >/dev/null 2>&1 && logger -t restic-backup "$1" || true
}

on_error() {
  local rc=$?
  log_msg "STATUS=FAILED host=${HOST_SHORT} exit_code=${rc} line=${BASH_LINENO[0]}"
  exit "$rc"
}
trap on_error ERR

# Prevent overlapping runs
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  log_msg "STATUS=SKIPPED host=${HOST_SHORT} reason=already_running"
  exit 0
fi

set -a
# shellcheck source=/etc/restic/env.conf
source "$ENV_FILE"
set +a

# Optional: consistent pre-backup database dump hooks (fail loudly if dump fails)
# install -d -m 700 /var/backups/db_dumps
# su - postgres -c "pg_dumpall" > /var/backups/db_dumps/pg_all.sql

# Run encrypted incremental backup (--one-file-system avoids crossing pseudo/network mounts)
restic backup \
  --one-file-system \
  --exclude-file="$EXCLUDES_FILE" \
  --tag "host:${HOST_SHORT}" \
  --tag "scheduled" \
  /etc \
  /var/www \
  /var/backups/db_dumps

# Record epoch timestamp on success for Zabbix dead-man's-switch monitoring
date +%s > "$STATUS_FILE"
chmod 644 "$STATUS_FILE"
log_msg "STATUS=OK host=${HOST_SHORT}"
EOF

chmod 700 /usr/local/sbin/restic-backup.sh
touch /var/log/restic-backup.log && chmod 640 /var/log/restic-backup.log
```

Schedule execution via **`systemd` service + timer** (easier to inspect and audit than raw cron):

```ini
# /etc/systemd/system/restic-backup.service
[Unit]
Description=Restic Encrypted Backup Job (SEC-LNX-06)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/restic-backup.sh
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=6
```

```ini
# /etc/systemd/system/restic-backup.timer
[Unit]
Description=Daily Restic Backup Schedule

[Timer]
OnCalendar=*-*-* 02:15:00
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
systemctl daemon-reload
systemctl enable --now restic-backup.timer
```

### 3.4 Retention & Integrity Verification (Isolated Management Host)
Run pruning and integrity checks from the dedicated backup-admin host (note that downloading data subsets from metered cloud S3 incurs egress traffic costs — tune subset frequency accordingly):

```bash
# Retention Policy (adjust to match POL-03 / business RPO requirements)
restic forget \
  --keep-daily 7 \
  --keep-weekly 4 \
  --keep-monthly 6 \
  --keep-yearly 1 \
  --prune

# Structural metadata check (fast, low bandwidth)
restic check

# Periodic data-pack integrity check (rotates deterministically across 10 runs, or use 10%)
restic check --read-data-subset=1/10
```

### 3.5 Key Rotation & Restore Drill Procedure ("The Real Backup")
* **Key rotation:** Add a new password first (`restic key add`), update `/etc/restic/password` on hosts and off-host vault, verify backup access, and then remove the old key (`restic key remove <old-key-id>`).

> [!IMPORTANT]
> A backup is not proven recoverable until you complete a periodic **Restore Test** (`PROC-02`). Use a staging directory with sufficient disk space—avoid small `tmpfs` `/tmp` mounts ([Linux Partitioning & File Systems](sec-lnx-01-partitioning-filesystems.md)).

1. Prepare a restricted staging directory:
   ```bash
   RESTORE_DIR="/var/tmp/restic-restore-test-$(date +%F)"
   install -d -m 700 "$RESTORE_DIR"
   ```
2. Restore the latest snapshot (or a targeted path):
   ```bash
   set -a && source /etc/restic/env.conf && set +a
   restic restore latest --target "$RESTORE_DIR"
   ```
3. Verify file presence and checksums (`sha256sum`) against sample source files, and test importing any restored database dump into an isolated staging DB instance.
4. Record the test date, snapshot ID, duration (actual RTO), and result in `PROC-02` Audit Trail / `reg-01`.
5. Clean up the staging directory after validation:
   ```bash
   rm -rf "$RESTORE_DIR"
   ```

---

## 4. Verification & Audit Evidence

Run these **read-only** commands to validate encryption, secret permissions, backup freshness, and timer status, and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify /etc/restic directory and secret file permissions (expect 700, 600, 400)
stat -c "%a %U:%G %n" /etc/restic /etc/restic/env.conf /etc/restic/password

# 2. Confirm repository rejects an empty/missing password (proves encryption active)
(
  set -a && source /etc/restic/env.conf && set +a
  env -u RESTIC_PASSWORD -u RESTIC_PASSWORD_FILE \
    restic -r "$RESTIC_REPOSITORY" --password-file /dev/null --no-cache stats 2>&1 || true
)

# 3. Verify recent snapshots exist and check latest timestamp
(
  set -a && source /etc/restic/env.conf && set +a
  restic snapshots --latest 5
)

# 4. Verify systemd timer schedule and recent run logs
systemctl list-timers restic-backup.timer --no-pager
tail -n 20 /var/log/restic-backup.log

# 5. Check dead-man's-switch age in hours (expected: < 26h for daily backups)
echo "Last success epoch: $(cat /var/lib/restic/last_success 2>/dev/null || echo MISSING)"
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Secret Permissions** | `700` dir, `600` `env.conf`, `400` `password` (`root:root`) | Output of `stat` command |
| **Repository Encryption** | `wrong password or no key found` when tested with empty password | Output of Step 2 |
| **Backup Freshness** | Latest snapshot timestamp within RPO (e.g., < 26h) | Output of `restic snapshots --latest 5` |
| **Append-Only / Immutability** | Client credentials denied delete operations / Object Lock enabled | IAM policy export or `rest-server --append-only` unit config |
| **Integrity & Restore Test** | Periodic `restic check` `no errors` + documented restore test | Check log + `PROC-02` restore drill record |

---

## 5. Monitoring & Alerting Integration

> [!WARNING]
> Monitor **both explicit failures AND silent missed runs** (a disabled timer or hung script emits no `FAILED` log line).

* **Wazuh SIEM (Log Ingestion & Rules):** Collect `/var/log/restic-backup.log` on the agent (written in `LC_ALL=C` BSD syslog format so it parses reliably regardless of OS locale or `rsyslog` presence):

```xml
<!-- Wazuh Agent (/var/ossec/etc/ossec.conf) -->
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/restic-backup.log</location>
</localfile>
```

  Add custom rules on the **Wazuh Manager** (`/var/ossec/etc/rules/local_rules.xml`):

```xml
<group name="restic,backup,">
  <rule id="100210" level="3">
    <program_name>restic-backup</program_name>
    <match>STATUS=OK</match>
    <description>Restic backup completed successfully (SEC-LNX-06).</description>
  </rule>
  <rule id="100211" level="10">
    <program_name>restic-backup</program_name>
    <match>STATUS=FAILED</match>
    <description>Restic backup FAILED — investigate immediately (SEC-LNX-06).</description>
  </rule>
  <rule id="100212" level="6">
    <program_name>restic-backup</program_name>
    <match>STATUS=SKIPPED</match>
    <description>Restic backup skipped due to active lock (SEC-LNX-06).</description>
  </rule>
</group>
```

* **Wazuh FIM:** Monitor `/etc/restic/` and `/usr/local/sbin/restic-backup.sh` for unauthorized modifications.
* **Zabbix (Dead-Man's-Switch):** Poll `/var/lib/restic/last_success` (or file mtime via `vfs.file.time[/var/lib/restic/last_success,modify]`) and trigger a High alert if `(now - last_success) > 93600` seconds (~26 hours) for daily backup jobs.

---

## 6. Rollback & Troubleshooting

1. **Error: `unable to create lock in backend`:**
   * Inspect existing locks first: `restic list locks`.
   * Confirm no backup, prune, or check job is currently running on any host, then clear stale locks manually: `restic unlock`. (Avoid adding automatic `restic unlock` inside scheduled scripts, as it can interrupt an active prune job.)
2. **Error: `403 Forbidden` / `AccessDenied` during `forget` or `prune`:**
   * Expected on a hardened append-only client. Run `forget --prune` from the isolated backup-admin host with prune credentials.
3. **Backup fails with `No space left on device` in `/var/cache/restic` or restore target:**
   * Check `df -h`, clean orphaned cache (`restic cache --cleanup`), and target restore tests to a volume with sufficient space rather than `/tmp`.

**Common Pitfalls:**
* Granting S3 delete permissions to production servers and running `restic forget --prune` on the same host (exposes backups to ransomware deletion).
* Losing `RESTIC_PASSWORD` with no off-host copy.
* Backing up live raw database directories instead of consistent logical dumps (`pg_dumpall`, `sqlcmd`, etc.).
* Sourcing `/etc/restic/env.conf` without `set -a` (leaving variables unexported to child `restic` processes).
* Using `/var/ossec/bin/agent_control -m` on an agent script — `agent_control` is a Wazuh **Manager** utility and does not inject agent log messages.
* Restoring into a small `tmpfs` `/tmp` partition or monitoring only exit errors without a freshness dead-man's-switch.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 11.1 / 11.2:** Automated daily backups scheduled via `systemd` timer (`restic-backup.timer`) with pre-backup consistent database dump hooks where applicable.
- [ ] **CIS v8.1 11.3:** Client-side encryption enabled (`restic init`); `/etc/restic/env.conf` (`600`) and `/etc/restic/password` (`400`) protected; off-host password copy archived in vault + cold storage.
- [ ] **CIS v8.1 11.4:** Off-site backup target uses **append-only** credentials (`rest-server --append-only` or S3 Object Lock/delete-deny IAM); `forget --prune` runs from an isolated management host.
- [ ] **CIS v8.1 11.5:** Periodic `restic check` (structure + data subset) and documented Restore Test executed and logged in `PROC-02`.
- [ ] Baseline validated in staging, Wazuh rules `100210–100212` & FIM active, Zabbix dead-man's-switch configured, and asset registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Linux Partitioning & File Systems](sec-lnx-01-partitioning-filesystems.md) · [Linux LUKS2 Encryption](sec-lnx-02-luks-encryption.md) · [Linux Logging & Wazuh Agent](sec-lnx-07-logging-wazuh-agent.md) · [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md) · [Windows Backup (Veeam VBR)](../20-windows-core/sec-win-04-backup-veeam-vbr.md) · [PostgreSQL (Linux)](../30-services-applications/sec-svc-05-postgresql-linux.md) · [SQL Server on Docker](../30-services-applications/sec-svc-04-sql-server-docker.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/immutable-backup-proxmox-pbs.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/immutable-backup-proxmox-pbs.md)
* **Official Docs:** [Restic Documentation](https://restic.readthedocs.io/en/stable/) · [Restic REST Server (`--append-only`)](https://github.com/restic/rest-server) · [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks)

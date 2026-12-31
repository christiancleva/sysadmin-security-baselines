---
id: SEC-SVC-05
title: "PostgreSQL (Linux) Hardening Baseline"
domain: "30-services-applications"
priority: P1
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "PostgreSQL 15 / 16 / 17 (Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03", "POL-04", "POL-05"]
isms_procedure: ["PROC-02", "PROC-04", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-01"]
iso_27001_2022: ["A.5.15", "A.5.18", "A.8.2", "A.8.9", "A.8.13", "A.8.15", "A.8.20", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
acn_annex1: ["PR.AA-01", "PR.AA-05", "PR.DS-01", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-04"]
gdpr: ["Art. 32.1.a", "Art. 32.1.b"]
cis_v8_1: ["3.3", "3.10", "3.11", "4.1", "6.2", "8.2"]
nist_csf_2: ["PR.AA-01", "PR.AA-05", "PR.DS-01", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-01", "PR.PS-04"]
tags:
  - hardening
  - baseline
  - database
  - postgresql
  - linux
---

# PostgreSQL — Linux (`SEC-SVC-05`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-02`, `PROC-04`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`; ISO/IEC 27001:2022: `A.5.15`, `A.5.18`, `A.8.2`, `A.8.9`, `A.8.13`, `A.8.15`, `A.8.20`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.a/c/h/i`; ACN Annex 1: `PR.AA-01`, `PR.AA-05`, `PR.DS-01`, `PR.DS-02`, `PR.DS-11`, `PR.IR-01`, `PR.PS-04`.

## 1. Objective & Scope

PostgreSQL powers many open-source and internal business services (Zabbix, ERP modules, web backends). This playbook hardens Linux PostgreSQL instances by enforcing **TLS 1.2/1.3 (`hostssl`)**, **`scram-sha-256`** authentication, least-privilege roles and `pg_hba.conf` scoping, **`pgaudit`** session/DDL logging, **LUKS2 at-rest encryption**, and consistent logical backups via `pg_dumpall`/Restic.

* **In Scope:** `postgresql.conf` network/TLS/logging settings, `pg_hba.conf` strict CIDR & `hostssl` rules, `scram-sha-256` migration, role least privilege, `pgaudit`, data directory permissions, and Wazuh log ingestion.
* **Out of Scope:** Underlying Linux LUKS2 disk encryption (see [Linux LUKS2 Encryption](../10-linux-core/sec-lnx-02-luks-encryption.md)), Linux partition/tmpfs `/dev/shm` sizing (see [Linux Partitioning & File Systems](../10-linux-core/sec-lnx-01-partitioning-filesystems.md)), and Restic backup automation (see [Linux Backup (Restic)](../10-linux-core/sec-lnx-06-backup-restic.md)).
* **Tested On:** PostgreSQL 15 / 16 / 17 on Debian 12 / 13 and Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Audit client TLS & SCRAM support before switching `pg_hba.conf` to `hostssl` and `scram-sha-256`.** Existing password hashes stored as `md5` must be rotated (`\password <role>`) after setting `password_encryption = 'scram-sha-256'`, otherwise existing accounts will fail authentication once `pg_hba.conf` requires `scram-sha-256`. Back up `postgresql.conf` and `pg_hba.conf` before editing.

* Root / `postgres` privileges on the database server.
* `/var/lib/postgresql` located on a **LUKS2-encrypted** dedicated volume (PostgreSQL has no native built-in TDE; `PR.DS-01` / GDPR Art. 32 relies on volume encryption per `SEC-LNX-02`).
* Valid TLS certificate & private key (Internal CA, key `chmod 600` owned by `postgres:postgres`).

---

## 3. Implementation Steps

### 3.1 Network, TLS 1.2/1.3 & Logging Hardening (`postgresql.conf`)
Place local hardening overrides in `/etc/postgresql/<VER>/main/conf.d/99-hardening.conf` (keeps package upgrades clean):

```ini
# /etc/postgresql/<VER>/main/conf.d/99-hardening.conf

# --- Network Scoping ---
# Bind strictly to localhost (or localhost + dedicated DB VLAN IP — never '*' unless required)
listen_addresses = 'localhost, 10.10.25.10'
port = 5432

# --- TLS Encryption in Transit (PR.DS-02) ---
ssl = on
ssl_min_protocol_version = 'TLSv1.2'
ssl_cert_file = '/etc/postgresql/<VER>/main/ssl/server.crt'
ssl_key_file = '/etc/postgresql/<VER>/main/ssl/server.key'
ssl_ciphers = 'HIGH:!aNULL:!MD5:!3DES'

# --- Strong Password Hashing ---
password_encryption = 'scram-sha-256'

# --- Auditing & Logging (PR.PS-04, A.8.15) ---
logging_collector = on
log_connections = on
log_disconnections = on
log_checkpoints = on
log_lock_waits = on
log_line_prefix = '%m [%p] %q%u@%d/%a %h '
log_statement = 'ddl'
# Enable pgaudit after installing package: apt install -y postgresql-<VER>-pgaudit
# shared_preload_libraries = 'pgaudit'
# pgaudit.log = 'ddl, role, write'
```

### 3.2 Host-Based Authentication (`pg_hba.conf`)
Eliminate `trust`, `password` (plaintext), and `md5` methods; use **`hostssl`** with explicit database, role, and source IP/CIDR restrictions:

```conf
# /etc/postgresql/<VER>/main/pg_hba.conf
# TYPE   DATABASE      USER         ADDRESS            METHOD
local    all           postgres                        peer
local    all           all                             scram-sha-256
hostssl  app_db        app_user     10.10.20.15/32     scram-sha-256
# Reject all non-TLS TCP connections explicitly
hostnossl all          all          0.0.0.0/0          reject
hostnossl all          all          ::/0               reject
```

Reload (or restart if changing `listen_addresses` / `shared_preload_libraries`):

```bash
systemctl reload postgresql
```

### 3.3 Least-Privilege Roles & `PUBLIC` Schema Hygiene (`PR.AA-05`)
* Never connect applications as the `postgres` superuser. Create a dedicated role per application with `NOSUPERUSER NOCREATEDB NOCREATEROLE` and minimal schema/table grants.
* On PostgreSQL 15+, `CREATE` on the `public` schema is revoked from `PUBLIC` by default; on upgraded databases verify explicitly:
  ```sql
  REVOKE CREATE ON SCHEMA public FROM PUBLIC;
  ```
* Pair with consistent logical dumps (`pg_dumpall` or per-DB `pg_dump -Fc`) in [Linux Backup (Restic)](../10-linux-core/sec-lnx-06-backup-restic.md) (`SEC-LNX-06`) and host firewall scoping (`SEC-LNX-05`).

---

## 4. Verification & Audit Evidence

Run these **read-only** commands to validate TLS, SCRAM-SHA-256, `pg_hba.conf` hygiene, directory permissions, and superuser counts for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify SSL, minimum TLS version, and password_encryption settings
sudo -u postgres psql -c "SHOW ssl; SHOW ssl_min_protocol_version; SHOW password_encryption; SHOW listen_addresses;"

# 2. Audit pg_hba.conf for weak auth methods (expected: empty output)
grep -rnE "^\s*(local|host|hostssl).*\b(trust|md5|password)\b" /etc/postgresql/*/main/pg_hba.conf || echo "NO_WEAK_AUTH"

# 3. Audit all roles with Superuser privileges & check for remaining MD5 password hashes
sudo -u postgres psql -c "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolcanlogin = true;"
sudo -u postgres psql -c "SELECT rolname FROM pg_authid WHERE rolpassword LIKE 'md5%';"

# 4. Verify data directory permissions (must be 700, owned by postgres:postgres)
stat -c "%a %U:%G %n" /var/lib/postgresql/*/main

# 5. Verify live encrypted connections
sudo -u postgres psql -c "SELECT pid, usename, client_addr, ssl, version FROM pg_stat_ssl JOIN pg_stat_activity USING (pid);"
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **TLS & SCRAM Active** | `ssl = on`, `TLSv1.2+`, `password_encryption = scram-sha-256` | Timestamped output of `psql SHOW` |
| **Clean `pg_hba.conf`** | `NO_WEAK_AUTH`, `hostnossl` rejected, zero `md5%` hashes in `pg_authid` | Output of `grep` + `pg_authid` check |
| **Least Privilege (`PROC-04`)** | Only `postgres` (and named DBA role if required) has `rolsuper = t` | Quarterly `pg_roles` export |
| **Data Permissions & LUKS** | `700 postgres:postgres` on `/var/lib/postgresql/<ver>/main` on LUKS2 volume | Output of `stat` + `lsblk` (`SEC-LNX-02`) |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Ingest PostgreSQL logs on the host Wazuh Agent ([Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)); Wazuh includes **native PostgreSQL decoders and rules (`50500–50599`)** for authentication failures (`FATAL: password authentication failed`), unauthorized hosts (`no pg_hba.conf entry`), and DDL/error tracking (do **not** anchor custom rules to `if_sid 502`, which is the agent-start rule):

```xml
<!-- Wazuh Agent (/var/ossec/etc/ossec.conf) -->
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/postgresql/postgresql-*.log</location>
</localfile>
```

* **Zabbix:** Apply [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml) alongside the Zabbix PostgreSQL template to monitor service availability, connection saturation, WAL/data partition usage (`85%`/`95%`), and `/dev/shm` sizing.

---

## 6. Rollback & Troubleshooting

1. **Application fails with `no pg_hba.conf entry for host ... no encryption`:** Enable `sslmode=verify-full` (or `require`) in the application's connection string and trust the Internal CA certificate.
2. **User fails login after switching from `md5` to `scram-sha-256`:** Reset the user's password while `password_encryption = 'scram-sha-256'` is active (`ALTER ROLE <user> WITH PASSWORD '...';`) so PostgreSQL re-hashes it using SCRAM.
3. **PostgreSQL fails to reload after editing `pg_hba.conf`:** Inspect `journalctl -u postgresql -n 30` or `/var/log/postgresql/postgresql-*.log` for exact line numbers and restore `pg_hba.conf.bak`.

**Common Pitfalls:**
* Switching `pg_hba.conf` to `scram-sha-256` before rotating old `md5` password hashes in `pg_authid`.
* Forgetting `hostnossl ... reject`, allowing legacy fallback to unencrypted connections if a broad `host` rule remains in `pg_hba.conf`.
* Sizing `/dev/shm` too small (`SEC-LNX-01`), causing parallel query failures (`No space left on device`).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 4.1:** `listen_addresses` restricted to localhost / DB VLAN; host firewall (`SEC-LNX-05`) restricts `5432/tcp` strictly to authorized app IPs.
- [ ] **CIS v8.1 3.10 / 3.11:** `ssl = on` (`TLSv1.2+`), `hostssl` enforced (`hostnossl` rejected), and `/var/lib/postgresql` resides on LUKS2-encrypted storage (`SEC-LNX-02`) with `700` permissions.
- [ ] **CIS v8.1 6.2:** `scram-sha-256` active (zero `md5` hashes, zero `trust` rules), least-privilege app roles used, and `CREATE` on `public` revoked.
- [ ] **CIS v8.1 8.2:** Connection/disconnection/DDL logging (`pgaudit` where needed) forwarded to Wazuh SIEM (`rules 50500+`).
- [ ] **Backups & Monitoring:** Consistent `pg_dump`/`pg_dumpall` backups shipped via Restic (`SEC-LNX-06`) and tested per `PROC-02`; Zabbix alerts active.
- [ ] Baseline validated in staging and host registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Linux Partitioning & File Systems](../10-linux-core/sec-lnx-01-partitioning-filesystems.md) · [Linux LUKS2 Encryption](../10-linux-core/sec-lnx-02-luks-encryption.md) · [Linux Firewall & Fail2Ban](../10-linux-core/sec-lnx-05-firewall-fail2ban.md) · [Linux Backup (Restic)](../10-linux-core/sec-lnx-06-backup-restic.md) · [Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md)
* **Official Docs:** [PostgreSQL Documentation — Server Security & SSL](https://www.postgresql.org/docs/current/ssl-tcp.html) · [CIS PostgreSQL Benchmarks](https://www.cisecurity.org/cis-benchmarks)

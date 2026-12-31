---
id: SEC-SVC-04
title: "Microsoft SQL Server on Docker Hardening Baseline"
domain: "30-services-applications"
priority: P1
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Microsoft SQL Server 2022 Linux Container (mcr.microsoft.com/mssql/server:2022-latest)"
  - "Docker Engine 26+ on Debian 12 / 13 or Ubuntu 22.04 / 24.04 LTS"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03", "POL-05"]
isms_procedure: ["PROC-02", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-01"]
iso_27001_2022: ["A.8.2", "A.8.9", "A.8.13", "A.8.20", "A.8.24", "A.8.25"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.e"
  - "D.Lgs. 138/2024 Art. 24.2.h"
acn_annex1: ["PR.AA-01", "PR.DS-01", "PR.DS-02", "PR.IR-01", "PR.PS-02", "PR.PS-06"]
gdpr: ["Art. 32.1.a", "Art. 32.1.b"]
cis_v8_1: ["3.10", "3.11", "4.1", "16.1", "16.7"]
nist_csf_2: ["PR.AA-01", "PR.DS-01", "PR.DS-02", "PR.IR-01", "PR.PS-01", "PR.PS-06"]
tags:
  - hardening
  - baseline
  - database
  - sql-server
  - docker
  - linux
---

# Microsoft SQL Server on Docker (`SEC-SVC-04`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-02`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`; ISO/IEC 27001:2022: `A.8.2`, `A.8.9`, `A.8.13`, `A.8.20`, `A.8.24`, `A.8.25`; D.Lgs. 138/2024: `Art. 24.2.a/c/e/h`; ACN Annex 1: `PR.AA-01`, `PR.DS-01`, `PR.DS-02`, `PR.IR-01`, `PR.PS-02`, `PR.PS-06`.

## 1. Objective & Scope

Running SQL Server in Docker provides portability and fast deployments for microservices and internal apps, but requires combined container and database hardening. This playbook enforces **non-root execution (`UID 10001`)**, **Docker secrets / safe credential handling**, **LUKS2-encrypted persistent host storage**, **TLS encryption (`mssql.conf`)**, **network isolation**, and consistent logical backup hooks.

> **Architecture Decision:** If you require native Active Directory Kerberos SSO or legacy Windows ERP integrations (e.g., TeamSystem), deploy [SQL Server (Windows)](sec-svc-03-sql-server-windows.md) (`SEC-SVC-03`). Use SQL Server on Docker for isolated containerized applications with dedicated SQL logins and TLS.

* **In Scope:** Non-root MSSQL 2022 image pinning, secret management, LUKS2-backed volume mounts, `mssql.conf` TLS enforcement, private Docker networking, and `errorlog` ingestion into Wazuh.
* **Out of Scope:** Docker Engine daemon hardening (see [Docker Engine & Containers](sec-svc-06-docker-engine-containers.md)), LUKS2 volume creation (see [Linux LUKS2 Encryption](../10-linux-core/sec-lnx-02-luks-encryption.md)), and Restic off-host backup scheduling (see [Linux Backup (Restic)](../10-linux-core/sec-lnx-06-backup-restic.md)).
* **Tested On:** `mcr.microsoft.com/mssql/server:2022-CU*-ubuntu-22.04` on Debian 12 / 13 and Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Never expose port `1433` on `0.0.0.0` via Docker port publishing (`ports: "1433:1433"`).** Docker modifies iptables/nftables directly and bypasses UFW `INPUT` rules. Keep SQL Server on an internal Docker network (unreachable from outside the host) or bind strictly to `127.0.0.1` / a dedicated internal management interface.

* Hardened Docker Engine host (see [Docker Engine & Containers](sec-svc-06-docker-engine-containers.md)).
* Dedicated **LUKS2-encrypted** persistent host volume (see [Linux Partitioning & File Systems](../10-linux-core/sec-lnx-01-partitioning-filesystems.md) and [Linux LUKS2 Encryption](../10-linux-core/sec-lnx-02-luks-encryption.md)) owned by `10001:0` (`mssql`).
* Valid TLS certificate & private key (Internal CA, `chmod 600`, owned by `10001:0`).

---

## 3. Implementation Steps

### 3.1 Encrypted Persistent Storage & TLS Configuration (`mssql.conf`)
Prepare host directories on the LUKS2-encrypted partition with strict ownership (`UID 10001`, the non-root `mssql` container user) and enforce TLS 1.2/1.3 in `mssql.conf`:

```bash
# Create host directories on a LUKS2-encrypted volume
install -d -m 700 -o 10001 -g 0 /mnt/encrypted-data/mssql/data \
  /mnt/encrypted-data/mssql/log \
  /mnt/encrypted-data/mssql/secrets \
  /mnt/encrypted-data/mssql/certs

# Create hardened mssql.conf (mounted read-only into /var/opt/mssql/mssql.conf)
cat << 'EOF' > /mnt/encrypted-data/mssql/mssql.conf
[network]
tlscert = /etc/ssl/certs/mssql.pem
tlskey = /etc/ssl/private/mssql.key
tlsprotocols = 1.2,1.3
forceencryption = 1

[sqlagent]
enabled = false

[telemetry]
customerfeedback = false
EOF
chown 10001:0 /mnt/encrypted-data/mssql/mssql.conf
chmod 600 /mnt/encrypted-data/mssql/mssql.conf
```

### 3.2 Hardened `compose.yml` (Non-Root, Secrets, Internal Network & Limits)
Pin to an explicit Cumulative Update tag (avoid floating `:latest` in production), drop all unnecessary Linux capabilities, disable privilege escalation, and pass the initial `sa` password via a secret file (never committed to Git):

```yaml
services:
  mssql:
    image: mcr.microsoft.com/mssql/server:2022-CU16-ubuntu-22.04
    container_name: mssql-prod
    restart: unless-stopped
    user: "10001:0"
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    deploy:
      resources:
        limits:
          cpus: "2.0"
          memory: 4G
    environment:
      ACCEPT_EULA: "Y"
      MSSQL_PID: "Standard" # or Developer/Express depending on license
      MSSQL_SA_PASSWORD_FILE: "/run/secrets/mssql_sa_password"
    secrets:
      - mssql_sa_password
    volumes:
      - /mnt/encrypted-data/mssql/data:/var/opt/mssql/data
      - /mnt/encrypted-data/mssql/log:/var/opt/mssql/log
      - /mnt/encrypted-data/mssql/secrets:/var/opt/mssql/secrets
      - /mnt/encrypted-data/mssql/mssql.conf:/var/opt/mssql/mssql.conf:ro
      - /mnt/encrypted-data/mssql/certs/mssql.pem:/etc/ssl/certs/mssql.pem:ro
      - /mnt/encrypted-data/mssql/certs/mssql.key:/etc/ssl/private/mssql.key:ro
    networks:
      - app_internal
    # Do NOT expose 1433 publicly; use internal Docker network for app containers

secrets:
  mssql_sa_password:
    file: /etc/docker-secrets/mssql_sa_password # chmod 400, owned by 10001:0, 30+ chars

networks:
  app_internal:
    internal: true
```

### 3.3 Post-Initialization Database Hardening & Logical Backups
After first startup, create a dedicated named DBA login and least-privilege application logins, disable `sa` and `xp_cmdshell` (same T-SQL controls as [SQL Server (Windows)](sec-svc-03-sql-server-windows.md)), and run consistent `BACKUP DATABASE` dumps into a backup directory picked up by [Linux Backup (Restic)](../10-linux-core/sec-lnx-06-backup-restic.md) rather than backing up live `.mdf`/`.ldf` files.

---

## 4. Verification & Audit Evidence

Run these **read-only** commands on the Docker host to verify non-root execution, secret hygiene, TLS enforcement, and `xp_cmdshell` status for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Confirm process runs as non-root (expect uid=10001(mssql), NOT uid=0)
docker exec mssql-prod id

# 2. Confirm container is not privileged and no cleartext SA_PASSWORD appears in Env
docker inspect --format 'Privileged={{.HostConfig.Privileged}} Env={{.Config.Env}}' mssql-prod

# 3. Confirm volume mounts map to the LUKS2-encrypted host path
docker inspect --format '{{range .Mounts}}{{.Source}} -> {{.Destination}} (RW={{.RW}}){{"\n"}}{{end}}' mssql-prod

# 4. Verify TLS encryption and xp_cmdshell status inside SQL Server 2022 (mssql-tools18)
docker exec mssql-prod /opt/mssql-tools18/bin/sqlcmd -S localhost -U <dba_user> -N mandatory -C \
  -Q "SELECT encrypt_option FROM sys.dm_exec_connections WHERE session_id = @@SPID; SELECT name, value_in_use FROM sys.configurations WHERE name = 'xp_cmdshell';"
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Non-Root & Unprivileged** | `uid=10001(mssql)`, `Privileged=false` | Timestamped output of `docker exec id` & `docker inspect` |
| **Secret Hygiene** | No plaintext `MSSQL_SA_PASSWORD` in `Config.Env`; secret file `400` | Output of `docker inspect` + `stat /etc/docker-secrets/mssql_sa_password` |
| **Encrypted Storage (`PR.DS-01`)** | Mount sources reside on LUKS2 volume (`SEC-LNX-02`) | Output of `docker inspect` mounts + `lsblk` |
| **TLS & Surface Area (`PR.DS-02`)** | `encrypt_option = TRUE`, `xp_cmdshell = 0` | Output of `sqlcmd` check |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Ingest the host-mapped SQL Server error log (`/mnt/encrypted-data/mssql/log/errorlog`) via the host Wazuh Agent ([Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)) alongside the Wazuh `docker-listener` wodle (see [Docker Engine & Containers](sec-svc-06-docker-engine-containers.md)) to alert on failed SQL logins, unexpected container restarts, and interactive `docker exec` shells:

```xml
<!-- Wazuh Agent (/var/ossec/etc/ossec.conf) -->
<localfile>
  <log_format>syslog</log_format>
  <location>/mnt/encrypted-data/mssql/log/errorlog</location>
</localfile>
```

* **Zabbix:** Monitor container health/restart counts, `/mnt/encrypted-data` capacity (`85%`/`95%`), and daily backup dump freshness.

---

## 6. Rollback & Troubleshooting

1. **Container exits immediately with `Permission denied` on `/var/opt/mssql/data` or certs:** Confirm host bind-mount directories and certificate files are owned by `10001:0` (`chown -R 10001:0 /mnt/encrypted-data/mssql`).
2. **TLS handshake failure on startup:** Inspect `/mnt/encrypted-data/mssql/log/errorlog` for certificate format errors (PEM key must be unencrypted PKCS#8/RSA readable by `10001:0`).
3. **Update regression after CU image bump:** Stop the container, verify backup integrity, and roll back to the previous pinned image tag (note: major version downgrades are unsupported by SQL Server—always back up before upgrading!).

**Common Pitfalls:**
* Passing `MSSQL_SA_PASSWORD` directly as a plain environment variable in `compose.yml` (visible via `docker inspect` and `/proc/<pid>/environ`).
* Publishing `1433:1433` on `0.0.0.0` assuming UFW will block external access (Docker NAT rules bypass UFW).
* Querying `force_encryption` instead of `encrypt_option` in `sys.dm_exec_connections`, or calling removed `/opt/mssql-tools/` instead of `/opt/mssql-tools18/` on SQL Server 2022 images.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 16.1 / 16.7:** Pinned SQL Server 2022 CU image scanned with Trivy; running non-root (`10001:0`), `cap_drop: [ALL]`, `no-new-privileges:true`, CPU/RAM limits set.
- [ ] **CIS v8.1 4.1:** Secrets passed via `MSSQL_SA_PASSWORD_FILE` (not plaintext env); `sa` and `xp_cmdshell` disabled after initial bootstrap.
- [ ] **CIS v8.1 3.10 / 3.11:** `forceencryption = 1` (TLS 1.2/1.3) active in `mssql.conf`; persistent data/logs stored on LUKS2-encrypted volume (`SEC-LNX-02`).
- [ ] **Network Isolation:** Container attached strictly to internal Docker network (`internal: true`); port `1433` not exposed publicly.
- [ ] **Backups & Monitoring:** Consistent `BACKUP DATABASE` dumps shipped via Restic (`SEC-LNX-06`) and verified per `PROC-02`; `errorlog` and `docker-listener` active in Wazuh.
- [ ] Baseline validated in staging and host/service registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [SQL Server (Windows)](sec-svc-03-sql-server-windows.md) · [Docker Engine & Containers](sec-svc-06-docker-engine-containers.md) · [Linux LUKS2 Encryption](../10-linux-core/sec-lnx-02-luks-encryption.md) · [Linux Backup (Restic)](../10-linux-core/sec-lnx-06-backup-restic.md) · [Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md)
* **Vendor Docs:** [Microsoft Learn — Secure SQL Server Linux Containers](https://learn.microsoft.com/en-us/sql/linux/sql-server-linux-docker-container-security)

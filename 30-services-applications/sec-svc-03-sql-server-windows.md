---
id: SEC-SVC-03
title: "Microsoft SQL Server (Windows) Hardening Baseline"
domain: "30-services-applications"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Microsoft SQL Server 2019 / 2022 (Windows Server 2022 / 2025)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03", "POL-04", "POL-05"]
isms_procedure: ["PROC-02", "PROC-04", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-01", "TECH-BRIDGE-05"]
iso_27001_2022: ["A.5.15", "A.5.18", "A.8.2", "A.8.9", "A.8.13", "A.8.15", "A.8.20", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
acn_annex1: ["PR.AA-01", "PR.AA-05", "PR.DS-01", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-02", "PR.PS-04"]
gdpr: ["Art. 32.1.a", "Art. 32.1.b"]
cis_v8_1: ["3.3", "3.10", "3.11", "4.1", "5.4", "6.2"]
nist_csf_2: ["PR.AA-01", "PR.AA-05", "PR.DS-01", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-01", "PR.PS-04"]
tags:
  - hardening
  - baseline
  - database
  - sql-server
  - windows
---

# Microsoft SQL Server — Windows (`SEC-SVC-03`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-02`, `PROC-04`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`, `TECH-BRIDGE-05`; ISO/IEC 27001:2022: `A.5.15`, `A.5.18`, `A.8.2`, `A.8.9`, `A.8.13`, `A.8.15`, `A.8.20`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.a/c/h/i`; ACN Annex 1: `PR.AA-01`, `PR.AA-05`, `PR.DS-01`, `PR.DS-02`, `PR.DS-11`, `PR.IR-01`, `PR.PS-02`, `PR.PS-04`.

## 1. Objective & Scope

Microsoft SQL Server commonly hosts ERP, accounting, and regulated PII databases. This playbook hardens Windows-based SQL Server instances through **attack surface reduction**, **Windows Authentication & least-privilege RBAC**, **TLS 1.2/1.3 encryption in transit**, **at-rest protection (TDE / BitLocker)**, **network segmentation**, and **SQL Server Audit** forwarding to Wazuh.

* **In Scope:** Surface area reduction (`xp_cmdshell`, Ad Hoc queries, CLR), authentication mode & `sa` disabling, gMSA service account, Force Encryption (TLS), TDE/BitLocker at rest, firewall/port scoping, and SQL Audit logging.
* **Out of Scope:** SQL Server in containers (see [SQL Server on Docker](sec-svc-04-sql-server-docker.md)), Windows storage layout (see [Windows Partitioning & ReFS](../20-windows-core/sec-win-01-partitioning-refs.md)), and Veeam application-aware backup setup (see [Windows Backup (Veeam VBR)](../20-windows-core/sec-win-04-backup-veeam-vbr.md)).
* **Tested On:** Microsoft SQL Server 2019 / 2022 on Windows Server 2022 / 2025.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Validate ERP/application compatibility before enforcing Force Encryption or disabling Mixed Mode.** Legacy ERP connectors may fail until updated to modern ODBC Driver 18 / Microsoft.Data.SqlClient and configured to trust your Internal CA certificate. Take a full verified SQL/Veeam backup before modifying server-level permissions or enabling TDE.

* DBA (`sysadmin`) privileges during hardening window and a separate named Windows DBA account already granted `sysadmin` **before** disabling `sa` or removing `BUILTIN\Administrators`.
* Valid TLS certificate (Internal CA or trusted CA, matching the SQL Server FQDN) installed in the Windows Local Machine Personal certificate store, with Read permission granted to the SQL Server service account.

---

## 3. Implementation Steps

### 3.1 Surface Area Reduction (CIS SQL Server Benchmark Section 2)
Disable OS-escalation features and unused network discovery services:

```sql
-- Disable xp_cmdshell, Ad Hoc Distributed Queries, OLE Automation, and CLR unless explicitly required
EXEC sp_configure 'show advanced options', 1;
RECONFIGURE;

EXEC sp_configure 'xp_cmdshell', 0;
EXEC sp_configure 'Ad Hoc Distributed Queries', 0;
EXEC sp_configure 'Ole Automation Procedures', 0;
EXEC sp_configure 'clr enabled', 0;
EXEC sp_configure 'cross db ownership chaining', 0;
EXEC sp_configure 'remote admin connections', 0;
RECONFIGURE;

EXEC sp_configure 'show advanced options', 0;
RECONFIGURE;
```

* **SQL Browser Service:** Disable **SQL Server Browser** (`UDP 1434`) when running a single default instance on a known static port to prevent instance enumeration.

### 3.2 Authentication, Least Privilege & Service Account (`PR.AA-01`, `PR.AA-05`)
* **Prefer Windows Authentication Mode:** Avoid Mixed Mode unless an application explicitly cannot use Kerberos/Windows auth (if Mixed Mode is required, enforce `CHECK_POLICY = ON` and `CHECK_EXPIRATION = ON` on every SQL login).
* **Disable & Rename `sa`:** After verifying a named DBA AD group has `sysadmin`:
  ```sql
  ALTER LOGIN sa DISABLE;
  ALTER LOGIN sa WITH NAME = [disabled_sys_legacy];
  ```
* **Remove `BUILTIN\Administrators` from `sysadmin`:** Prevent every local Windows admin from automatically owning the database engine.
* **Service Account:** Run the SQL Server Engine under a dedicated **gMSA** (or low-privilege local virtual account `NT SERVICE\MSSQLSERVER`)—never `LocalSystem` or a Domain Admin account.

### 3.3 Encryption in Transit & at Rest (`PR.DS-01`, `PR.DS-02`, `A.8.24`)
* **Force Encryption (TLS 1.2/1.3):** In **SQL Server Configuration Manager > SQL Server Network Configuration > Protocols > Properties**, select the valid FQDN certificate under **Certificate**, set **Force Encryption = Yes**, and restart SQL Server during a maintenance window.
* **Data at Rest:**
  * **TDE (SQL Server Enterprise & Standard 2019+):** Enable Transparent Data Encryption on PII/ERP databases and back up the TDE Certificate + Private Key off-host immediately (without it, database backups cannot be restored!).
  * **BitLocker (`SEC-WIN-02`):** Always combine with volume-level **BitLocker XTS-AES-256** (especially essential on SQL Server Express or Standard editions where TDE is unavailable) and encrypted Veeam backups (`SEC-WIN-04`).

### 3.4 Network Isolation & SQL Server Audit (`PR.IR-01`, `PR.PS-04`)
* **Firewall Scoping:** Restrict the SQL TCP port (default `1433/tcp` or dedicated static port) via Windows Firewall and Proxmox/perimeter firewall **strictly** to the authorized Application/ERP Server IP(s) and DBA Jump-Host.
* **Enable Login Auditing & SQL Server Audit:** Set Login Auditing to **Both failed and successful logins** (logs **Event ID `18456`** failures to Windows Application Log) and create a Server Audit (`AUDIT_SPECIFICATION`) targeting `FAILED_LOGIN_GROUP`, `SUCCESSFUL_LOGIN_GROUP`, `SERVER_ROLE_MEMBER_CHANGE_GROUP`, and `DATABASE_OBJECT_CHANGE_GROUP` writing to the Windows **Application** or **Security** log.

---

## 4. Verification & Audit Evidence

Run these **read-only** T-SQL queries to verify hardening controls and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```sql
-- 1. Verify SQL Server version & latest Cumulative Update (PR.PS-02)
SELECT @@VERSION AS SqlVersion, SERVERPROPERTY('ProductLevel') AS ProductLevel, SERVERPROPERTY('ProductUpdateLevel') AS CU;

-- 2. Verify dangerous surface-area features are disabled (expect 0)
SELECT name, value_in_use
FROM sys.configurations
WHERE name IN ('xp_cmdshell', 'Ad Hoc Distributed Queries', 'Ole Automation Procedures', 'clr enabled', 'cross db ownership chaining');

-- 3. Verify sa is disabled/renamed and audit all sysadmin role members (PROC-04)
SELECT name, is_disabled FROM sys.server_principals WHERE sid = 0x01;
SELECT m.name AS SysAdminMember, m.type_desc, m.is_disabled
FROM sys.server_role_members rm
JOIN sys.server_principals r ON rm.role_principal_id = r.principal_id
JOIN sys.server_principals m ON rm.member_principal_id = m.principal_id
WHERE r.name = 'sysadmin';

-- 4. Verify TLS encryption is active on live connections (expect TRUE)
SELECT session_id, client_net_address, encrypt_option, auth_scheme
FROM sys.dm_exec_connections;

-- 5. Verify TDE status on user databases (if Enterprise/Standard 2019+)
SELECT d.name, e.encryption_state, e.key_algorithm, e.key_length
FROM sys.databases d
LEFT JOIN sys.dm_database_encryption_keys e ON d.database_id = e.database_id
WHERE d.database_id > 4;
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Surface Area Disabled** | `value_in_use = 0` for `xp_cmdshell`, Ad Hoc, OLE, CLR | Timestamped query output |
| **Least Privilege (`PROC-04`)** | `sa` disabled; minimal named DBA accounts in `sysadmin`; no `BUILTIN\Administrators` | Quarterly `sysadmin` membership export |
| **TLS Active (`PR.DS-02`)** | `encrypt_option = TRUE` across application sessions | Output of `sys.dm_exec_connections` |
| **At-Rest Encryption (`PR.DS-01`)** | TDE `encryption_state = 3` (Encrypted) and/or BitLocker `XtsAes256` active | TDE query + `Get-BitLockerVolume` |
| **Patch Level (`PR.PS-02`)** | Supported SQL Server CU installed within `POL-05` SLA | Output of `@@VERSION` |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Collected automatically via the Windows `Application` eventchannel configured in [Windows Logging & Wazuh Agent](../20-windows-core/sec-win-05-logging-wazuh-agent.md):
  * Monitor **Event ID `18456`** (SQL Server failed login — brute-force detection), **Event ID `33205`** (SQL Server Audit events: `sysadmin` role changes, `DROP`/`ALTER DATABASE`), and unexpected SQL service stops.
* **Zabbix:** Apply [`template_nis2_windows_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_windows_compliance.yaml) alongside SQL Server service/disk monitoring (`E:` Data, `L:` Logs at `85%`/`95%` capacity).

---

## 6. Rollback & Troubleshooting

1. **SQL Server fails to start after selecting TLS certificate:** Confirm the SQL Server service account (`NT SERVICE\MSSQLSERVER` or gMSA) has **Read** permission on the certificate's private key via `certlm.msc > Manage Private Keys`, and that the certificate uses RSA/ECDSA with Server Authentication EKU.
2. **Application fails to connect after enabling Force Encryption:** Install the Internal CA root certificate on the application server and update its connection string to `Encrypt=True;TrustServerCertificate=False;`.
3. **Locked out of `sysadmin`:** Start SQL Server in single-user mode (`-m"SQLCMD"`) from an elevated local console during a maintenance window and restore the designated DBA login.

**Common Pitfalls:**
* Enabling TDE without exporting and backing up the TDE Certificate + Private Key off-host (makes every database backup permanently unreadable on another server).
* Leaving `BUILTIN\Administrators` in `sysadmin` or running SQL Server as a Domain Admin account.
* Exposing port `1433/tcp` to user workstation VLANs instead of strictly the Application/ERP server IP.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 4.1:** `xp_cmdshell`, Ad Hoc Distributed Queries, OLE Automation, CLR, and SQL Browser disabled; latest Cumulative Update installed.
- [ ] **CIS v8.1 5.4 / 6.2:** `sa` disabled/renamed, `BUILTIN\Administrators` removed from `sysadmin`, Windows Auth preferred, and SQL running under gMSA / virtual service account.
- [ ] **CIS v8.1 3.10 / 3.11:** Force Encryption (TLS 1.2/1.3) enforced with trusted certificate; TDE (with off-host cert backup) and/or BitLocker XTS-AES-256 active.
- [ ] **CIS v8.1 3.3:** SQL TCP port firewalled strictly to Application/ERP Server and DBA Jump-Host; separate Data (`E:`) and Log (`L:`) volumes (`SEC-WIN-01`).
- [ ] **Auditing & Backups:** SQL Server Audit & Login Auditing (`18456`) forwarded to Wazuh SIEM; application-aware Veeam backups tested via `PROC-02`.
- [ ] Baseline validated in staging and SQL Server registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Windows Partitioning & ReFS](../20-windows-core/sec-win-01-partitioning-refs.md) · [Windows BitLocker & Security Policies](../20-windows-core/sec-win-02-bitlocker-policies.md) · [Windows Backup (Veeam VBR)](../20-windows-core/sec-win-04-backup-veeam-vbr.md) · [SQL Server on Docker](sec-svc-04-sql-server-docker.md) · [TeamSystem & ERP Security](sec-svc-08-teamsystem-erp.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md) · [`04-technical-bridge/immutable-backup-veeam-m365.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/immutable-backup-veeam-m365.md)
* **Vendor Docs:** [Microsoft Learn — Securing SQL Server](https://learn.microsoft.com/en-us/sql/relational-databases/security/securing-sql-server) · [CIS Microsoft SQL Server Benchmarks](https://www.cisecurity.org/cis-benchmarks)

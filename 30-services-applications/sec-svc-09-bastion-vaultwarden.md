---
id: SEC-SVC-09
title: "Admin Bastion (Guacamole) & Self-Hosted Password Manager (Vaultwarden) Baseline"
domain: "30-services-applications"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-30
applies_to:
  - "Apache Guacamole 1.5+ (Docker / Debian 12–13)"
  - "Vaultwarden 1.32+ (Docker / Debian 12–13)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03", "POL-06"]
isms_procedure: ["PROC-02", "PROC-03", "PROC-04"]
isms_bridge: ["TECH-BRIDGE-01", "TECH-BRIDGE-03"]
iso_27001_2022: ["A.5.15", "A.5.17", "A.5.19", "A.8.2", "A.8.5", "A.8.13", "A.8.15", "A.8.22", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.d"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
  - "D.Lgs. 138/2024 Art. 24.2.l"
acn_annex1: ["GV.SC-02", "PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-01", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-04"]
gdpr: ["Art. 32.1.a", "Art. 32.1.b"]
cis_v8_1: ["3.10", "3.11", "4.1", "5.2", "5.4", "6.5", "11.3"]
nist_csf_2: ["GV.SC-02", "PR.AA-01", "PR.AA-03", "PR.AA-05", "PR.DS-01", "PR.DS-02", "PR.DS-11", "PR.IR-01", "PR.PS-04"]
tags:
  - hardening
  - baseline
  - bastion
  - guacamole
  - vaultwarden
  - password-manager
  - mfa
  - pam
---

# Admin Bastion (Guacamole) & Password Manager (Vaultwarden) (`SEC-SVC-09`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-06` (Supply Chain & Cloud); Procedures: `PROC-02`, `PROC-03`, `PROC-04`; Technical Bridge: `TECH-BRIDGE-01`, `TECH-BRIDGE-03`; ISO/IEC 27001:2022: `A.5.15`, `A.5.17`, `A.5.19`, `A.8.2`, `A.8.5`, `A.8.13`, `A.8.15`, `A.8.22`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.c/d/h/i/l`; ACN Annex 1: `GV.SC-02`, `PR.AA-01`, `PR.AA-03`, `PR.AA-05`, `PR.DS-01`, `PR.DS-02`, `PR.DS-11`, `PR.IR-01`, `PR.PS-04`.

## 1. Objective & Scope

Across this baseline suite, two Tier-0 infrastructure services anchor daily secure operations: a **Management Bastion / Jump-Host (Apache Guacamole)**—which enforces MFA, centralizes RDP/SSH administration, and records third-party supplier sessions (`PROC-03`, `GV.SC-02`)—and a **Corporate Password Manager (Vaultwarden)**—which eliminates spreadsheet passwords and safeguards LUKS, BitLocker, PBS `.enc`, and break-glass secrets (`A.5.17`). Because compromising either service exposes keys to the entire infrastructure, both require strict `VLAN 10` hardening.

* **In Scope:** Apache Guacamole hardening (`VLAN 10`, mandatory TOTP/OIDC MFA, session recording, TLS reverse proxy, zero WAN exposure) and Vaultwarden hardening (disabled signups, disabled `/admin` in normal ops, mandatory 2FA, LUKS2 storage, encrypted off-host backups, emergency break-glass KeePassXC copy).
* **Out of Scope:** Docker Engine base hardening (see [Docker Engine & Containers](sec-svc-06-docker-engine-containers.md)), Nginx TLS config (see [Nginx Reverse Proxy & TLS](sec-svc-07-nginx-reverse-proxy-tls.md)), and VPN gateway setup (see [VPN WireGuard & OpenVPN](../40-network-connectivity/sec-net-02-vpn-wireguard-openvpn.md)).
* **Tested On:** Apache Guacamole 1.5+ and Vaultwarden 1.32+ on Docker Engine 26+ (Debian 12 / 13).

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Avoid the "Circular Dependency" Disaster Recovery Trap.** If Vaultwarden runs as a VM on Proxmox VE and holds the **only** copy of your Proxmox VE, PBS `.enc`, and LUKS recovery keys, a total cluster outage will lock you out permanently! Always maintain an **offline, encrypted break-glass KeePassXC database** (synced quarterly to an encrypted USB + printed master password in a physical safe) containing strictly Tier-0 bootstrap credentials.

* Hardened Linux host in **`VLAN 10 (MGMT-SOC)`** (LUKS2 encrypted per `SEC-LNX-02`, Docker hardened per `SEC-SVC-06`).
* Internal TLS reverse proxy ([Nginx Reverse Proxy & TLS](sec-svc-07-nginx-reverse-proxy-tls.md)) — **never expose Guacamole or Vaultwarden `/admin` directly to the public internet**; access remotely strictly via MFA VPN (`SEC-NET-02`).

---

## 3. Implementation Steps

### 3.1 Apache Guacamole Hardening (Privileged & Supplier Bastion)
Use Guacamole as the single audited entry point into `VLAN 10` (hypervisors/switches) and `VLAN 20` (for JIT vendor maintenance per `PROC-03`):

* **Mandatory MFA (`PR.AA-03`):** Enable the official **`guacamole-auth-totp`** extension (or OIDC/SAML SSO with MFA via Authentik/Keycloak/Entra ID) for 100% of human and supplier accounts; delete or disable the default `guacadmin` account after creating named admin accounts.
* **Session Recording (`A.8.15`, `GV.SC-02`):** Enable graphical/typescript session recording (`recording-path: /record/${HISTORY_UUID}`) onto a dedicated volume with restricted permissions (`chmod 700`) so every supplier maintenance session (`PROC-03`) and Tier-0 intervention is auditable.
* **Strict Connection Scoping:** Assign each supplier account (`ext.<vendor>`) **strictly** to its single authorized server connection, disable clipboard/file-transfer where unneeded, and disable the account immediately after the maintenance ticket closes.
* **Network & TLS:** Run `guacamole` and `guacd` on an internal Docker network behind Nginx TLS 1.2/1.3 (`127.0.0.1:8080`) with strict rate limiting (`login_limit` in `SEC-SVC-07`).

### 3.2 Vaultwarden Hardening (Corporate Secret Vault)
Harden Vaultwarden environment settings to eliminate self-registration, protect `/admin`, and prevent metadata leaks:

```ini
# /etc/vaultwarden/vaultwarden.env (chmod 600, root:root — never commit to Git!)
DOMAIN=https://vault.internal.example.com
SIGNUPS_ALLOWED=false
INVITATIONS_ALLOWED=true
SHOW_PASSWORD_HINT=false
EMERGENCY_ACCESS_ALLOWED=true
ORG_CREATION_USERS=adm.m.rossi@example.com
PASSWORD_ITERATIONS=600000

# Disable /admin panel completely during normal operations!
# Only set an Argon2id-hashed ADMIN_TOKEN temporarily during maintenance, then unset & restart.
# ADMIN_TOKEN='$argon2id$v=19$m=65540,t=3,p=4$...'

# Structured logging for Wazuh & Fail2Ban
LOG_FILE=/data/vaultwarden.log
LOG_LEVEL=warn
EXTENDED_LOGGING=true
USE_SYSLOG=true
```

* **Mandatory 2FA (`PR.AA-03`):** Enforce TOTP or WebAuthn/FIDO2 on every user account and create an **Organization Collection** structure enforcing least privilege (e.g., `Tier-0 Infra`, `Tier-1 Servers`, `Shared Dept` — never dump all passwords in one global collection).
* **Dedicated Encrypted Backups (`PROC-02`):** Run an atomic SQLite backup (`sqlite3 /data/db.sqlite3 ".backup '/var/backups/vaultwarden/db.sqlite3'"`) or `pg_dump` (if backed by PostgreSQL `SEC-SVC-05`) plus `/data/rsa_key*` and `/data/attachments` into [Linux Backup (Restic)](../10-linux-core/sec-lnx-06-backup-restic.md) (`SEC-LNX-06`) daily.
* **Offline Break-Glass Vault:** Maintain a separate, minimal **KeePassXC** (`.kdbx`, Argon2id) file stored offline (encrypted USB + physical safe) holding only Tier-0 bootstrap secrets (Proxmox `root@pam`, PBS `.enc`, Veeam Config password, LUKS recovery passphrases, Firewall root, Vaultwarden admin recovery).

---

## 4. Verification & Audit Evidence

Run these **read-only** commands on the `VLAN 10` host and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify Vaultwarden env permissions & confirm SIGNUPS_ALLOWED=false and ADMIN_TOKEN unset
stat -c "%a %U:%G %n" /etc/vaultwarden/vaultwarden.env
grep -E "^(SIGNUPS_ALLOWED|SHOW_PASSWORD_HINT|ADMIN_TOKEN|EXTENDED_LOGGING)" /etc/vaultwarden/vaultwarden.env

# 2. Verify /admin returns 404/disabled and public registration is blocked
curl -sk -o /dev/null -w "Vaultwarden /admin HTTP: %{http_code}\n" https://vault.internal.example.com/admin

# 3. Verify Guacamole TOTP extension is loaded & session recordings exist
docker exec guacamole ls -la /home/guacamole/.guacamole/extensions/
ls -lh /mnt/encrypted-data/guacamole-recordings/ 2>/dev/null | tail -n 10

# 4. Verify neither container runs privileged or exposes ports on 0.0.0.0
docker ps --format "table {{.Names}}\t{{.Ports}}" | grep -E "vaultwarden|guacamole"
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Vaultwarden Locked Down** | `SIGNUPS_ALLOWED=false`, `/admin` disabled (`HTTP 404`/not enabled), `600` env file | Timestamped output of `grep`, `stat`, and `curl` |
| **MFA Enforced (`PR.AA-03`)** | TOTP/WebAuthn active on 100% of Guacamole & Vaultwarden accounts | Admin user-list 2FA status export (`PROC-04`) |
| **Supplier Auditability (`PROC-03`)** | Guacamole session recordings archived; idle vendor accounts disabled | Recording directory list + quarterly user audit |
| **Break-Glass Verified (`PROC-02`)** | Offline KeePassXC break-glass vault tested during quarterly DR review | Signed `PROC-02` DR check note |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Ingest `/data/vaultwarden.log` (with `EXTENDED_LOGGING=true`) and Guacamole container/Nginx logs via the host Wazuh Agent (`SEC-LNX-07`) + Fail2Ban (`vaultwarden` / `guacamole` jails) to alert on repeated failed logins, `/admin` access attempts, and off-hours supplier bastion sessions.
* **Zabbix:** Monitor HTTPS availability, TLS cert expiry, container health, and Restic backup freshness (`last_success < 26h`).

---

## 6. Rollback & Troubleshooting

1. **Need to change a Vaultwarden admin setting:** Temporarily generate an Argon2id `ADMIN_TOKEN` (`vaultwarden hash`), add it to `vaultwarden.env`, restart Vaultwarden, make the change, **remove `ADMIN_TOKEN`**, and restart again so `/admin` stays disabled.
2. **User loses TOTP device for Guacamole or Vaultwarden:** Verify user identity out-of-band, reset TOTP via named admin console (or Vaultwarden emergency access / admin reset), require immediate re-enrollment, and log the event in your ticketing system.
3. **Vaultwarden SQLite database corrupted:** Restore the latest atomic `.backup` dump from Restic (`SEC-LNX-06`) — never copy a live open `db.sqlite3` without `sqlite3 .backup`.

**Common Pitfalls:**
* Exposing Vaultwarden or Guacamole directly on the public internet without VPN (frequent brute-force and zero-day exposure).
* Leaving `ADMIN_TOKEN` permanently active (especially as plaintext instead of Argon2id hash).
* Storing the *only* copy of Proxmox/PBS/LUKS recovery keys inside a Vaultwarden VM hosted on that very same Proxmox cluster.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 5.2 / 5.4 / 6.5:** Guacamole & Vaultwarden isolated in `VLAN 10` behind Nginx TLS (`SEC-SVC-07`); MFA enforced on 100% of users; default `guacadmin` disabled; `SIGNUPS_ALLOWED=false` & `/admin` disabled.
- [ ] **CIS v8.1 3.10 / 3.11:** Data volumes stored on LUKS2 (`SEC-LNX-02`); containers hardened (`SEC-SVC-06`, bound to `127.0.0.1`).
- [ ] **Supply Chain (`PROC-03`):** Guacamole session recording enabled for third-party maintenance; supplier accounts disabled when idle.
- [ ] **CIS v8.1 11.3 (`PROC-02`):** Atomic Vaultwarden backups automated via Restic (`SEC-LNX-06`) **and** offline KeePassXC break-glass vault stored in physical safe.
- [ ] **Monitoring & Inventory:** Logs forwarded to Wazuh + Fail2Ban; both services registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Docker Engine & Containers](sec-svc-06-docker-engine-containers.md) · [Nginx Reverse Proxy & TLS](sec-svc-07-nginx-reverse-proxy-tls.md) · [VPN WireGuard & OpenVPN](../40-network-connectivity/sec-net-02-vpn-wireguard-openvpn.md) · [Linux Backup (Restic)](../10-linux-core/sec-lnx-06-backup-restic.md) · [TeamSystem & ERP Security](sec-svc-08-teamsystem-erp.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md) · [`proc-03-supplier-security-onboarding.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/02-procedures/proc-03-supplier-security-onboarding.md)
* **Official Docs:** [Apache Guacamole Manual](https://guacamole.apache.org/doc/gug/) · [Vaultwarden Wiki — Hardening & Backup](https://github.com/dani-garcia/vaultwarden/wiki)

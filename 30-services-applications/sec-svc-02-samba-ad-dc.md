---
id: SEC-SVC-02
title: "Samba Active Directory Domain Controller (AD DC) Hardening Baseline"
domain: "30-services-applications"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Samba 4.19+ / 4.21+ AD DC (Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03", "POL-04", "POL-05"]
isms_procedure: ["PROC-02", "PROC-04", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-01"]
iso_27001_2022: ["A.5.15", "A.5.16", "A.5.17", "A.5.18", "A.8.2", "A.8.9", "A.8.13", "A.8.15", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
acn_annex1: ["PR.AA-01", "PR.AA-05", "PR.DS-02", "PR.DS-11", "PR.PS-04", "DE.CM-01"]
gdpr: ["Art. 32"]
cis_v8_1: ["5.1", "5.2", "5.4", "6.1", "6.2"]
nist_csf_2: ["PR.AA-01", "PR.AA-05", "PR.DS-02", "PR.DS-11", "PR.PS-01", "PR.PS-04", "DE.CM-01"]
tags:
  - hardening
  - baseline
  - identity
  - samba
  - active-directory
  - linux
---

# Samba Active Directory Domain Controller — AD DC (`SEC-SVC-02`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-02`, `PROC-04`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`; ISO/IEC 27001:2022: `A.5.15–A.5.18`, `A.8.2`, `A.8.9`, `A.8.13`, `A.8.15`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.c/h/i`; ACN Annex 1: `PR.AA-01`, `PR.AA-05`, `PR.DS-02`, `PR.DS-11`, `PR.PS-04`, `DE.CM-01`.

## 1. Objective & Scope

Samba AD DC provides an open-source Active Directory compatible identity and Kerberos authority on Linux. Because it serves as the Tier-0 authentication core, misconfigurations in `smb.conf` (NTLMv1, unsigned LDAP, SMBv1, anonymous binds) or inconsistent `ldb` database backups create severe security and recovery risks. This playbook hardens Samba AD protocols, DNS, password policies, online backups, and JSON audit logging into Wazuh.

* **In Scope:** `smb.conf` protocol hardening (NTLMv2-only, SMB2/3 + signing, LDAP strong auth/LDAPS), password & lockout policy, internal/BIND9_DLZ DNS security, `samba-tool domain backup online`, and `auth_json_audit` SIEM ingestion.
* **Out of Scope:** Underlying Linux OS hardening (see [Linux SSH Hardening](../10-linux-core/sec-lnx-04-ssh-hardening.md) and [Linux Firewall & Fail2Ban](../10-linux-core/sec-lnx-05-firewall-fail2ban.md)) and Microsoft AD DS (see [Active Directory DS](sec-svc-01-active-directory-ds.md)).
* **Tested On:** Samba 4.19+ / 4.21+ on Debian 12 / 13 and Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Never rely solely on raw file-level copies of `/var/lib/samba/private/*.ldb` while Samba is running.** Live copying LDB/TDB files can produce a corrupted, unrecoverable directory database. Always schedule `samba-tool domain backup online` before backing up the host via PBS/Restic, and test protocol tightening (LDAP strong auth, NTLMv2-only) against staging clients first.

* Root shell access on the Samba AD DC host (managed via hardened SSH with MFA per `SEC-LNX-04`).
* Valid TLS certificate (Internal CA or ACME) for LDAPS (`636/tcp`) and StartTLS (`389/tcp`).
* Synchronized `chrony` NTP (`A.8.17`) — Kerberos fails if clock skew exceeds 5 minutes.

---

## 3. Implementation Steps

### 3.1 Protocol & TLS Hardening (`/etc/samba/smb.conf`)
Disable legacy NTLMv1 and SMBv1, enforce mandatory SMB signing, require strong LDAP auth (TLS/SASL), and enable structured JSON authentication and directory-change auditing:

```ini
[global]
    # --- Protocol & Authentication Hardening ---
    server min protocol = SMB2_10
    client min protocol = SMB2_10
    server signing = mandatory
    smb encrypt = desired
    ntlm auth = ntlmv2-only
    server schannel = yes
    ldap server require strong auth = yes
    restrict anonymous = 2

    # --- TLS for LDAPS (636/tcp) & StartTLS ---
    tls enabled = yes
    tls keyfile = tls/key.pem
    tls certfile = tls/cert.pem
    tls cafile = tls/ca.pem
    tls priority = NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2

    # --- Structured JSON Auditing (for Wazuh SIEM) ---
    logging = file
    log level = 1 auth_json_audit:3 dsdb_json_audit:5
```

Validate syntax and restart cleanly during a maintenance window:

```bash
samba-tool testparm --suppress-prompt
systemctl restart samba-ad-dc
```

### 3.2 Domain Password, Lockout & Privileged Separation (`PR.AA-01`, `A.5.17`)
Enforce strong domain password and lockout settings aligned with `TECH-BRIDGE-01`, and eliminate daily use of the built-in `Administrator` account:

```bash
# Enforce 14-char minimum, complexity, history, and 5-attempt lockout (15 min)
samba-tool domain passwordsettings set \
  --complexity=on \
  --history-length=12 \
  --min-pwd-length=14 \
  --min-pwd-age=1 \
  --max-pwd-age=0 \
  --account-lockout-threshold=5 \
  --account-lockout-duration=15 \
  --reset-account-lockout-after=15
```

* Create dedicated named admin accounts (`adm.m.rossi`) in `Domain Admins` and restrict their logon scope via GPO (Tiered Model — never log into Tier-2 workstations).

### 3.3 DNS Hardening & Consistent Online Backups (`A.8.13`, `PR.DS-11`)
* **DNS Security:** Restrict recursion strictly to internal RFC1918 subnets and disable zone transfers (`allow-transfer { none; };` in BIND9_DLZ or via Samba internal DNS ACLs) to block internal topology enumeration.
* **Consistent Online Directory Backup:** Schedule a daily `systemd` timer running `samba-tool domain backup online` into an encrypted backup staging folder (`/var/backups/samba`, `chmod 700`) prior to Restic/PBS backup:

```bash
install -d -m 700 /var/backups/samba
# Run non-interactively using a dedicated backup service keytab or restricted credentials file
samba-tool domain backup online \
  --targetdir=/var/backups/samba \
  --server=localhost \
  -U <backup-operator>
```

---

## 4. Verification & Audit Evidence

Run these **read-only** commands on the Samba AD DC and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify effective Samba security directives
samba-tool testparm -v --suppress-prompt 2>/dev/null | grep -iE "ntlm auth|server min protocol|server signing|ldap server require strong auth|restrict anonymous|tls priority"

# 2. Verify domain password & lockout policy
samba-tool domain passwordsettings show

# 3. Audit Domain Admins membership (quarterly PROC-04 review)
samba-tool group listmembers "Domain Admins"

# 4. Verify anonymous LDAP bind fails or exposes no directory data
ldapsearch -x -H ldaps://localhost -b "" -s base 2>&1 || true

# 5. Verify domain & replication health (multi-DC setups)
samba-tool drs showrepl 2>/dev/null || samba-tool dbcheck --cross-ncs

# 6. Confirm recent online backup archive exists
ls -lh /var/backups/samba/
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Legacy Protocols Disabled** | `ntlmv2-only`, `SMB2_10+`, `server signing = mandatory`, `ldap server require strong auth = yes` | Timestamped output of `samba-tool testparm` |
| **Password & Lockout Policy** | `Minimum password length: 14`, `Account lockout threshold: 5` | Output of `samba-tool domain passwordsettings show` |
| **Privileged Accounts (`PROC-04`)** | Named admin accounts only; no stale accounts | Quarterly output of `samba-tool group listmembers` |
| **Consistent Online Backup** | Fresh `.tar.bz2` archive in `/var/backups/samba/` | Output of `ls -lh` + `PROC-02` restore drill record |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Ingest Samba's structured JSON audit log (`auth_json_audit` and `dsdb_json_audit`) via `/var/ossec/etc/ossec.conf` on the Samba AD DC host using `log_format: json` (do **not** match SSHD rule `5760` for Samba):

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/samba/log.samba</location>
</localfile>
```

  Create custom Wazuh Manager rules (matching `json.type: Authentication` with `json.Authentication.status: NT_STATUS_WRONG_PASSWORD` and `json.type: dsdbChange` on `Domain Admins`) to detect password spraying and unauthorized privilege escalation.
* **Zabbix:** Apply [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml) to monitor `samba-ad-dc.service`, `wazuh-agent.service`, `chrony` NTP drift (`> 5s`), and LDAPS certificate expiry (`636/tcp`).

---

## 6. Rollback & Troubleshooting

1. **Legacy MFP/scanner fails LDAP lookup after `ldap server require strong auth = yes`:** Reconfigure the device to use LDAPS (`636/tcp`) with the internal CA certificate. Avoid setting `allow_dns_updates` or weakening `ldap server require strong auth` globally.
2. **Samba fails to start after `smb.conf` edit:** Run `samba-tool testparm` to locate the syntax error, restore `/etc/samba/smb.conf.bak`, and restart `samba-ad-dc`.
3. **Kerberos ticket errors (`KRB5KRB_AP_ERR_SKEW`):** Verify `chronyc tracking` on both the Samba DC and client hosts.

**Common Pitfalls:**
* Backing up `/var/lib/samba/private/` via raw rsync/file copy instead of `samba-tool domain backup online`.
* Leaving `ntlm auth = yes` (allows NTLMv1 cracking and relay attacks).
* Exposing Samba AD DC ports (`389`, `636`, `445`, `88`) outside internal server/workstation VLANs.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 5.1 / 5.4:** Named admin accounts only in `Domain Admins`; built-in `Administrator` unused for daily ops; quarterly review scheduled (`PROC-04`).
- [ ] **CIS v8.1 5.2 / 6.1:** Domain password length `>= 14`, complexity enabled, lockout threshold `5` (15 min).
- [ ] **Protocol Hardening:** `ntlmv2-only`, `SMB2_10+`, mandatory SMB signing, `ldap server require strong auth = yes`, and TLS 1.2/1.3 active on LDAPS (`636/tcp`).
- [ ] **Backup & Resilience:** Automated `samba-tool domain backup online` running daily and validated via isolated restore test (`PROC-02`).
- [ ] **Monitoring:** Samba `auth_json_audit` / `dsdb_json_audit` forwarded to Wazuh SIEM and `samba-ad-dc.service` + NTP monitored in Zabbix.
- [ ] Baseline validated in staging and host registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Active Directory DS](sec-svc-01-active-directory-ds.md) · [Linux SSH Hardening](../10-linux-core/sec-lnx-04-ssh-hardening.md) · [Linux Backup (Restic)](../10-linux-core/sec-lnx-06-backup-restic.md) · [Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md)
* **Official Docs:** [Samba Wiki — Backing up and Restoring a Samba AD DC](https://wiki.samba.org/index.php/Back_up_and_Restoring_a_Samba_AD_DC) · [Samba Wiki — Setting up Audit Logging](https://wiki.samba.org/index.php/Setting_up_Audit_Logging)

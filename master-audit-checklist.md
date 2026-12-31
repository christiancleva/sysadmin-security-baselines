---
id: SEC-AUDIT-MASTER
title: "Master Infrastructure Hardening Audit Checklist"
version: "1.1.0"
status: stable
owner: "System Administrator / Internal Auditor"
review_cycle: quarterly
last_updated: 2026-12-31
---

# Master Infrastructure Hardening Audit Checklist

> [!NOTE]
> **Governance Link:** Use this consolidated checklist during quarterly technical reviews and ISO/IEC 27001:2022 (`Cl. 9.2`) / ACN NIS2 internal audits alongside [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) (`99-templates/template-internal-audit-report.md` and `03-registers/reg-05-non-conformities-capa.csv`). Never commit completed audit results containing real hostnames or IPs to a public repository.

* **Date of Audit:** `YYYY-MM-DD`
* **Auditor / SysAdmin:** `[Name / Role]`
* **Scope:** `[Production / Staging / Full Infrastructure — ref. reg-01-critical-assets.csv]`
* **Frameworks:** ISO/IEC 27001:2022, D.Lgs. 138/2024, ACN Det. 379907/2025 (Annex 1), GDPR Art. 32, CIS Controls v8.1, NIST CSF 2.0

---

## 1. Hypervisors & Virtualization Backup (`00-hypervisors/`)

* **Proxmox VE ([`SEC-HYP-01`](00-hypervisors/sec-hyp-01-proxmox-ve.md)):**
  - [ ] Management GUI (`8006/tcp`) isolated on `VLAN 10`, `pve-firewall status` reports `enabled/running` (default `DROP`), valid ACME/Internal CA TLS cert active.
  - [ ] MFA (TOTP/WebAuthn) enforced on `root@pam` and named RBAC admin accounts; SSH uses `00-pve-hardening.conf` (`PasswordAuthentication no`, legal banner).
  - [ ] Supported PVE 8.x/9.x release, CPU microcode installed, and Corosync cluster rings redundant (`corosync-cfgtool -s`).
* **Proxmox Networking & SDN ([`SEC-HYP-02`](00-hypervisors/sec-hyp-02-proxmox-ve-networking-sdn.md)):**
  - [ ] `net.bridge.bridge-nf-call-iptables = 1` active; sensitive VM NICs have `firewall=1`, MAC filter, IP filter, and DHCP guarding enabled; SDN zones separate DMZ/App/DB/Lab.
* **Proxmox Backup Server ([`SEC-HYP-03`](00-hypervisors/sec-hyp-03-proxmox-backup-server.md)):**
  - [ ] Client-side AES-256-GCM encryption enabled (`.enc` + Paper Key archived off-host); PVE backup tokens strictly limited to `DatastoreBackup` (`--privsep 1`); PBS not joined to AD.
  - [ ] Off-site Pull-Sync (`DatastoreReader` only) & weekly Verify jobs healthy (`0` corrupted chunks); [`verify_pbs_immutability.sh`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/backup/verify_pbs_immutability.sh) snapshot archived.

---

## 2. Linux Core Baseline (`10-linux-core/`)

* **Storage & Encryption ([`SEC-LNX-01`](10-linux-core/sec-lnx-01-partitioning-filesystems.md), [`SEC-LNX-02`](10-linux-core/sec-lnx-02-luks-encryption.md)):**
  - [ ] Separate `/var/log`, `/tmp`, `/var/tmp`, `/dev/shm` mounted with `nodev,nosuid,noexec`; zero unintended world-writable directories missing sticky bit (`+t`).
  - [ ] LUKS2 (`aes-xts-plain64`, 512-bit, `argon2id`) active on sensitive disks + encrypted `swap`; off-host LUKS header backups current; `/etc/crypttab` uses `UUID=`.
* **Patching & Supply Chain ([`SEC-LNX-03`](10-linux-core/sec-lnx-03-os-updates-repos.md)):**
  - [ ] `unattended-upgrades` + `20auto-upgrades` active for security origins; repositories use HTTPS + scoped `/etc/apt/keyrings/` (`Signed-By:`); no overdue reboots (`needrestart -b`).
* **SSH, Firewall & Backup ([`SEC-LNX-04`](10-linux-core/sec-lnx-04-ssh-hardening.md), [`SEC-LNX-05`](10-linux-core/sec-lnx-05-firewall-fail2ban.md), [`SEC-LNX-06`](10-linux-core/sec-lnx-06-backup-restic.md)):**
  - [ ] `sshd -T` confirms `permitrootlogin no`, `passwordauthentication no`, MFA (`PR.AA-03`), `allowgroups ssh-admins`; `/var/log/sudo.log` active; [`verify_linux_baseline.yml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/ansible/verify_linux_baseline.yml) passed.
  - [ ] UFW Default Deny active with SSH restricted to `VLAN 10`; Fail2Ban `sshd` jail active (`backend = systemd`); network `sysctl` hardened.
  - [ ] Restic client uses append-only credentials; `/etc/restic/password` (`400`) archived off-host; `last_success < 26h` and restore drill logged (`PROC-02`).
* **Logging & Time Sync ([`SEC-LNX-07`](10-linux-core/sec-lnx-07-logging-wazuh-agent.md)):**
  - [ ] UTC timezone + `chrony` synced (`A.8.17`); `auditd` rules loaded; Wazuh Agent 4.x `Active` on Manager (`agent_control -l`) with FIM active.

---

## 3. Storage, NAS/SAN & Media Sanitization (`15-storage-nas/`)

* **NAS & SAN Security ([`SEC-STG-01`](15-storage-nas/sec-stg-01-nas-san-security.md)):**
  - [ ] Management GUI/SSH on `VLAN 10` only with MFA; QuickConnect/myQNAPcloud/UPnP disabled; backup NAS not joined to AD.
  - [ ] SMB3 signing & encryption active (SMBv1 disabled); iSCSI isolated on non-routed Storage VLAN with IQN ACLs + **Mutual CHAP**; 14–30d WORM Snapshot Locking active.
* **Decommissioning & Wiping ([`SEC-STG-02`](15-storage-nas/sec-stg-02-secure-wiping-decommissioning.md)):**
  - [ ] All retired/reassigned disks sanitized per NIST SP 800-88 (`nvme sanitize`/`hdparm`/ShredOS/WEEE destruction), BMCs factory-reset, and signed certificates archived with `reg-07`.

---

## 4. Windows Core & Endpoints (`20-windows-core/`)

* **Storage, BitLocker & Patching ([`SEC-WIN-01`](20-windows-core/sec-win-01-partitioning-refs.md), [`SEC-WIN-02`](20-windows-core/sec-win-02-bitlocker-policies.md), [`SEC-WIN-03`](20-windows-core/sec-win-03-updates-patching.md)):**
  - [ ] GPT layout with OS (`C:`) separated from Data (`D:`) / SQL (`E:`, `L:`); 64 KB allocation units; 8.3 disabled; `D:\` root ACLs restricted.
  - [ ] BitLocker `XtsAes256` Protection `On` (keys escrowed in AD/offline vault); Lockout `5`, UAC Secure Desktop (`1`/`2`), Windows LAPS active, SMBv1/LLMNR/NetBIOS/NTLMv1 disabled, SMB Signing enforced.
  - [ ] Supported Windows release (`PR.PS-02`); latest Cumulative Updates within `POL-05` SLA; `DODownloadMode` restricted; zero stale `RebootRequired` flags.
* **Veeam Backup & Windows Telemetry ([`SEC-WIN-04`](20-windows-core/sec-win-04-backup-veeam-vbr.md), [`SEC-WIN-05`](20-windows-core/sec-win-05-logging-wazuh-agent.md)):**
  - [ ] VBR Server non-domain-joined (`PartOfDomain: False`) in `VLAN 30` with Console MFA; AES-256 encryption on 100% of jobs + Config Backup; Hardened Linux Repository XFS `chattr +i` active with `sshd` disabled; VB365 Modern Auth active.
  - [ ] `w32tm` synced; `Security` log `>= 1 GB`; `4688` command-line + PowerShell `4104` logging enabled; `Sysmon64`, `WazuhSvc`, and `WinDefend` all `Running`.
* **Windows 11 Endpoints & EDR ([`SEC-WIN-06`](20-windows-core/sec-win-06-endpoints-workstations-edr.md)):**
  - [ ] Zero daily users in local `Administrators`; 100% of laptops BitLocker encrypted (`reg-07`); screen lock `5–10 min`; USB mass storage restricted; Defender Real-Time + Tamper Protection + core ASR rules active.

---

## 5. Identity, Databases, Containers, Web, ERP & Bastion (`30-services-applications/`)

* **Identity — AD DS / Samba AD DC ([`SEC-SVC-01`](30-services-applications/sec-svc-01-active-directory-ds.md), [`SEC-SVC-02`](30-services-applications/sec-svc-02-samba-ad-dc.md)):**
  - [ ] Tiered Administration Model active; Tier-0 admins in `Protected Users` with MFA; `krbtgt` rotated `< 180d`; LDAP Signing & Channel Binding (`= 2`) / Samba `ldap server require strong auth = yes` active; AD Recycle Bin / `samba-tool domain backup online` active; quarterly [`audit_ad_baseline.ps1`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/windows/audit_ad_baseline.ps1) review completed (`PROC-04`).
* **Databases — SQL Server & PostgreSQL ([`SEC-SVC-03`](30-services-applications/sec-svc-03-sql-server-windows.md), [`SEC-SVC-04`](30-services-applications/sec-svc-04-sql-server-docker.md), [`SEC-SVC-05`](30-services-applications/sec-svc-05-postgresql-linux.md)):**
  - [ ] `sa` disabled/renamed, `xp_cmdshell = 0`, `BUILTIN\Administrators` removed from `sysadmin`, TLS `encrypt_option = TRUE`, TDE/BitLocker/LUKS2 active; SQL Docker runs non-root (`uid=10001`) with secret file and no public `1433`.
  - [ ] PostgreSQL enforces `ssl = on` (`TLSv1.2+`), `hostssl`, `scram-sha-256` (zero `md5`/`trust`), `/var/lib/postgresql/*/main` `700`, minimal superusers.
* **Containers & Reverse Proxy ([`SEC-SVC-06`](30-services-applications/sec-svc-06-docker-engine-containers.md), [`SEC-SVC-07`](30-services-applications/sec-svc-07-nginx-reverse-proxy-tls.md)):**
  - [ ] Docker `icc: false`, `no-new-privileges: true`, zero `--privileged` containers, zero `docker.sock` mounts, Trivy image scans clean, ports bound to `127.0.0.1`/internal networks, Wazuh `docker-listener` active.
  - [ ] Nginx TLS 1.2/1.3 only (`testssl.sh` Grade A/A+), `server_tokens off`, HSTS/CSP/X-Content-Type-Options active, rate limiting (`429`) tested.
* **ERP & Bastion/Vault ([`SEC-SVC-08`](30-services-applications/sec-svc-08-teamsystem-erp.md), [`SEC-SVC-09`](30-services-applications/sec-svc-09-bastion-vaultwarden.md)):**
  - [ ] TeamSystem runs under non-Domain-Admin service account in `VLAN 20`; zero persistent TeamViewer/AnyDesk agents; ghost-user audit completed (`PROC-04`); SQL + document shares backed up together.
  - [ ] Guacamole & Vaultwarden isolated in `VLAN 10` with MFA; Guacamole session recording active for vendors (`PROC-03`); Vaultwarden `SIGNUPS_ALLOWED=false` & `/admin` disabled; offline KeePassXC break-glass vault verified.

---

## 6. Network & Connectivity (`40-network-connectivity/`)

* **Perimeter Firewall & VPN ([`SEC-NET-01`](40-network-connectivity/sec-net-01-firewall-pfsense-opnsense.md), [`SEC-NET-02`](40-network-connectivity/sec-net-02-vpn-wireguard-openvpn.md)):**
  - [ ] 7-VLAN architecture (`VLAN 10`–`70`) active with Default-Deny rules and explicit `RFC1918_PRIVATE` block on DMZ/Guest; WebGUI bound to `VLAN 10` + MFA + console password; Suricata & CrowdSec/pfBlockerNG active; encrypted `config.xml` backed up.
  - [ ] OpenVPN (`AES-256-GCM`, `tls-crypt`, TOTP/RADIUS MFA, valid CRL) & WireGuard (per-peer PSK, bastion MFA) enforced; `client-to-client` disabled; idle supplier VPN accounts (`10.10.98.0/24`) disabled.
* **L2 Switches & Wi-Fi ([`SEC-NET-03`](40-network-connectivity/sec-net-03-network-switches-layer2.md), [`SEC-NET-04`](40-network-connectivity/sec-net-04-wifi-enterprise-guest.md)):**
  - [ ] Switch management on `VLAN 10` (SSHv2 + SNMPv3 `authPriv`; Telnet/HTTP/SNMPv1-2c off); unused ports `admin-down` in Blackhole `VLAN 999`; Port Security, BPDU Guard, DHCP Snooping & DAI active.
  - [ ] Corporate Wi-Fi enforces WPA3-Enterprise / WPA3-SAE (WPS/TKIP off); Guest SSID mapped to `VLAN 60` with L2 Client Isolation + `RFC1918` block verified.

---

## 7. SOC, SIEM, Vulnerability Mgmt & SLA (`50-soc-monitoring/`)

* **Wazuh SIEM & Incident Response ([`SEC-SOC-01`](50-soc-monitoring/sec-soc-01-wazuh-manager.md), [`SEC-SOC-02`](50-soc-monitoring/sec-soc-02-incident-response-siem.md)):**
  - [ ] 100% of `reg-01` assets reporting `Active` in `agent_control -l`; `local_rules_nis2_iso27001.xml` (`100101–100109`) loaded; OpenSearch ISM retains `>= 6–12m` (Garante AdS 27/11/2008) with immutable snapshots.
  - [ ] Real-time CSIRT alerting (`IS-1`/`IS-2`/`IS-3`) tested end-to-end; out-of-band contact sheet verified offline; annual IR tabletop drill documented (`PROC-01`).
* **OpenVAS & Zabbix SLA ([`SEC-SOC-03`](50-soc-monitoring/sec-soc-03-vulnerability-mgmt-openvas.md), [`SEC-SOC-04`](50-soc-monitoring/sec-soc-04-zabbix-monitoring-sla.md)):**
  - [ ] Greenbone feeds `Current` (`< 24h`); monthly External & Internal Authenticated scans archived (`safe_checks = yes`, OT excluded); P1/P2 vulnerabilities closed within `POL-05` SLA or formally accepted in `reg-02`.
  - [ ] Zabbix Agent 2 uses Active Checks (`10051/tcp`) with TLS/PSK (`DenyKey=system.run[*]`); both `template_nis2_*_compliance.yaml` deployed; Services/SLA tree (`DE.CM-01` / `IS-3`) & UPS SNMPv3 monitoring active.

---

## 8. Cloud, SaaS & Email Security (`60-cloud-saas/`)

* **Microsoft 365 & Entra ID ([`SEC-CLD-01`](60-cloud-saas/sec-cld-01-microsoft-365-entra-id.md)):**
  - [ ] 2–4 cloud-only Global Admins (no daily mailboxes) with phishing-resistant MFA + 2 tested Break-Glass accounts in physical safe.
  - [ ] Conditional Access (or Security Defaults) enforces MFA for 100% of users & blocks Legacy Auth; user OAuth consent restricted; automatic external email forwarding `Off`; anonymous SharePoint links disabled; Unified Audit Log ingested by Wazuh `<office365>`.
* **Email Anti-Spoofing ([`SEC-CLD-02`](60-cloud-saas/sec-cld-02-email-security-spf-dkim-dmarc.md)):**
  - [ ] Valid SPF (`-all`, `<= 10` lookups), 2048-bit DKIM, DMARC (`p=quarantine`/`p=reject` + `rua`), and MTA-STS/TLS-RPT verified across all active domains; parked domains locked (`MX 0 .`, `v=spf1 -all`, `p=reject`).

---

## Final Audit Sign-Off

* **Overall Status:** `[PASSED / CONDITIONALLY PASSED / FAILED]`
* **Open Non-Conformities / CAPA IDs (`reg-05-non-conformities-capa.csv`):** `[None / NC-YYYY-XX]`
* **Next Audit Due:** `YYYY-MM-DD`
* **Auditor / SysAdmin Signature:** `___________________________`

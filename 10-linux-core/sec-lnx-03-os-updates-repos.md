---
id: SEC-LNX-03
title: "OS Update & Repositories (Linux) Hardening Baseline"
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
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-05", "POL-06"]
isms_procedure: ["PROC-05"]
isms_bridge: ["TECH-BRIDGE-01", "TECH-BRIDGE-06"]
iso_27001_2022: ["A.8.8", "A.8.9", "A.8.19"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.d"
  - "D.Lgs. 138/2024 Art. 24.2.e"
acn_annex1: ["ID.RA-01", "ID.RA-08", "PR.PS-02"]
gdpr: ["Art. 32"]
cis_v8_1: ["7.1", "7.2", "7.4"]
nist_csf_2: ["ID.RA-01", "ID.RA-08", "PR.PS-02", "PR.PS-05"]
tags:
  - hardening
  - baseline
  - linux
  - patching
  - vulnerability-management
  - supply-chain
---

# OS Update & Repositories — Linux (`SEC-LNX-03`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-05` (Vulnerabilities & Network), `POL-06` (Supply Chain & Cloud); Procedure: `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`, `TECH-BRIDGE-06`; ISO/IEC 27001:2022: `A.8.8`, `A.8.9`, `A.8.19`; D.Lgs. 138/2024: `Art. 24.2.d/e`; ACN Annex 1: `ID.RA-01`, `ID.RA-08`, `PR.PS-02`.

## 1. Objective & Scope

Unpatched software and untrusted package sources are among the most common entry points for attackers. This playbook establishes automated security patching (`unattended-upgrades`), supply-chain repository hardening (HTTPS and per-repository GPG `signed-by` verification), kernel lifecycle hygiene, and continuous CVE tracking via Wazuh.

* **In Scope:** Debian/Ubuntu APT configuration, `unattended-upgrades` scheduling, third-party repository signing (DEB822 / `.list`), kernel cleanup and reboot tracking, and Wazuh Vulnerability Detection integration.
* **Out of Scope:** Active network vulnerability scanning (see [Vulnerability Management (OpenVAS)](../50-soc-monitoring/sec-soc-03-vulnerability-mgmt-openvas.md) / `SEC-SOC-03`), Windows patching (see [Windows Updates & Patching](../20-windows-core/sec-win-03-updates-patching.md)), and container base image rebuilding (see [Docker Engine & Containers](../30-services-applications/sec-svc-06-docker-engine-containers.md)).
* **Tested On:** Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Test updates in staging first.** Even security-only updates can restart services or introduce regressions in databases and ERP stacks. Keep `Automatic-Reboot` disabled on production hosts, schedule explicit maintenance windows, and take verified snapshots/backups (see [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md)) before kernel upgrades or major releases.

* Root or `sudo` privileges on the target host.
* Outbound connectivity (direct or via controlled internal proxy/mirror) to official OS security repositories.
* Documented patching SLA per `POL-05` (e.g., 72 hours for Critical/CISA KEV/CSIRT Italia advisories; up to 30 days for routine updates) and maintenance window (e.g., Sunday 03:00).

---

## 3. Implementation Steps

### 3.1 Automated Security Updates (`unattended-upgrades`)
Configure `unattended-upgrades` to install security updates automatically within 24–48 hours of release while keeping reboots manual/scheduled on critical servers.

```bash
# 1. Install unattended-upgrades and needrestart (for pending daemon/kernel detection)
apt update && apt install -y unattended-upgrades needrestart

# 2. Enable the daily periodic timer in /etc/apt/apt.conf.d/20auto-upgrades
cat << 'EOF' > /etc/apt/apt.conf.d/20auto-upgrades
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
```

*(Without `20auto-upgrades`, the `unattended-upgrades` package is installed but will typically not execute daily jobs automatically.)*

Edit `/etc/apt/apt.conf.d/50unattended-upgrades` (or place overrides in a dedicated drop-in such as `/etc/apt/apt.conf.d/52unattended-upgrades-local`) to restrict allowed origins strictly to security channels and configure cleanup/logging:

```text
// Match origins to your exact distro (verify labels via `apt-cache policy`)
Unattended-Upgrade::Allowed-Origins {
    // Debian 12 / 13:
    "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";

    // Ubuntu 22.04 / 24.04 LTS (uncomment on Ubuntu, comment Debian line):
    // "${distro_id}:${distro_codename}-security";
    // "${distro_id}ESMApps:${distro_codename}-apps-security";
    // "${distro_id}ESM:${distro_codename}-infra-security";
};

// Keep Automatic-Reboot disabled on critical servers (schedule reboots explicitly)
Unattended-Upgrade::Automatic-Reboot "false";

// Clean obsolete kernels and unused dependencies safely
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-New-Unused-Dependencies "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";

// Logging & optional email reporting (Mail requires a working local MTA/relay)
Unattended-Upgrade::SyslogEnable "true";
// Unattended-Upgrade::Mail "soc-alerts@example.com";
// Unattended-Upgrade::MailReport "on-change";
```

Validate the configuration without applying changes:

```bash
unattended-upgrade --dry-run --debug
```

### 3.2 Repository Integrity & Supply Chain Security
APT verifies package integrity via GPG signatures regardless of transport, but combining **HTTPS** with **per-repository GPG keyrings** reduces metadata interception risk and prevents a single third-party key from signing packages for every repository.

* **Avoid deprecated `apt-key`:** `apt-key` is deprecated in Debian 12 / Ubuntu 22.04+ and removed in newer APT releases (e.g., Debian 13+). Store third-party keys in `/etc/apt/keyrings/` (not `/etc/apt/trusted.gpg.d/`) and bind them explicitly with `Signed-By:` (DEB822 `.sources`) or `[signed-by=...]` (legacy `.list`).
* **Prefer HTTPS URIs:** Modern APT supports HTTPS natively (no separate `apt-transport-https` package needed on Debian 12+ / Ubuntu 22.04+). Switch `http://` entries to `https://` wherever the mirror supports it.
* **Third-party pinning:** Keep the number of external repositories minimal and document each approved source in `ISO27001-open-toolkit` (`03-registers/reg-03-suppliers-inventory.csv`).

```bash
# Example: safely register a third-party repository key (DEB822 format)
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://repo.example.com/signing-key.asc \
  | gpg --dearmor -o /etc/apt/keyrings/example-vendor.gpg
chmod a+r /etc/apt/keyrings/example-vendor.gpg

cat << 'EOF' > /etc/apt/sources.list.d/example-vendor.sources
Types: deb
URIs: https://repo.example.com/debian
Suites: bookworm
Components: main
Signed-By: /etc/apt/keyrings/example-vendor.gpg
EOF
```

> [!WARNING]
> **Proxmox VE & PBS Note:** Production hypervisor clusters should generally use the **`pve-enterprise`** repository (with valid subscription) rather than `pve-no-subscription`, which receives less-soaked updates. Also avoid blind `unattended-upgrades` for Proxmox cluster packages and kernels — run reviewed `apt full-upgrade` inside a staged node-by-node maintenance window (drain VMs first).

### 3.3 Kernel Management & Reboot Policy
* **Controlled cleanup:** APT's `autoremove --purge` typically retains both the **currently running kernel** and the latest installed kernel (plus a fallback kernel in APT's protected list), purging only older unsupported kernels to free `/boot` space and limit exposure to known vulnerable kernels.
  ```bash
  # Review what would be removed BEFORE confirming
  apt-get -s autoremove --purge
  # Apply during maintenance window
  apt autoremove --purge -y
  ```
* **Package holds & exceptions:** If a package must temporarily remain on an older version (`apt-mark hold <pkg>`), record the CVE risk, compensating control, and expiry date in `ISO27001-open-toolkit` (`03-registers/reg-02-risk-register.csv` / `reg-05-non-conformities-capa.csv`).
* **Reboot Policy:** Schedule reboots after kernel or `libc`/`systemd` updates during the approved maintenance window (e.g., Sunday 03:00), rebooting secondary/staging nodes first. Note that on minimal Debian hosts `/var/run/reboot-required` may not be generated for every update; pair it with `needrestart -b`.

---

## 4. Verification & Audit Evidence

Run these **read-only** commands to verify patch compliance, repository integrity, and pending reboots, and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify unattended-upgrades service, timers, and periodic config
systemctl status unattended-upgrades apt-daily.timer apt-daily-upgrade.timer --no-pager
cat /etc/apt/apt.conf.d/20auto-upgrades

# 2. Check recent unattended-upgrades execution log
tail -n 30 /var/log/unattended-upgrades/unattended-upgrades.log 2>/dev/null

# 3. Check pending upgradable packages (simulate upgrade; avoids apt CLI warning)
apt-get -s upgrade | grep -E "^Inst " || echo "NO_PENDING_UPGRADES"
apt-get -s upgrade | grep -i security || echo "NO_PENDING_SECURITY_UPGRADES"

# 4. Audit repository transport (flag remaining http:// entries)
grep -rnE "^[[:space:]]*(deb|URIs:)[[:space:]].*http://" /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null || echo "ALL_HTTPS"

# 5. Audit legacy .list files missing explicit signed-by= scoping
grep -rnE "^[[:space:]]*deb[[:space:]]" /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null | grep -v "signed-by=" || echo "ALL_SCOPED_KEYS"

# 6. Check held packages (documented exceptions only)
apt-mark showhold

# 7. Check reboot requirement, running kernel, and outdated running services
[ -f /var/run/reboot-required ] && cat /var/run/reboot-required || echo "NO_REBOOT_FLAG"
uname -r
needrestart -b 2>/dev/null | grep -E "NEEDRESTART-(KSTA|KCUR|KEXP|SVC):"
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **`unattended-upgrades` Active** | Service and `apt-daily-upgrade.timer` active; `20auto-upgrades` set to `"1"` | Output of `systemctl status` + `20auto-upgrades` |
| **Security Patch Status** | No overdue critical/high security upgrades beyond SLA | Output of `apt-get -s upgrade` + Wazuh Vulnerability Dashboard export |
| **Repository Supply Chain** | HTTPS URIs and `Signed-By:` / `signed-by=` on third-party repos | Output of `grep` checks + `ls -la /etc/apt/keyrings/` |
| **Held Packages** | Empty (or linked to documented exception in `reg-02`) | Output of `apt-mark showhold` |
| **Reboot & Kernel Hygiene** | `NO_REBOOT_FLAG` and `NEEDRESTART-KSTA: 1` (or scheduled window) | Output of `needrestart -b` and `uname -r` |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM — Vulnerability Detection (Wazuh 4.8+):** Enable the refactored `<vulnerability-detection>` module on the **Wazuh Manager** (`/var/ossec/etc/ossec.conf`), which pulls CVE feeds automatically via Wazuh CTI and correlates them against package inventories sent by agents' `syscollector` module (supporting **D.Lgs. 138/2024 Art. 24.2.e** and ACN `ID.RA-01` / `PR.PS-02`):

```xml
<!-- Wazuh Manager (/var/ossec/etc/ossec.conf) — Wazuh 4.8+ -->
<vulnerability-detection>
  <enabled>yes</enabled>
  <index-status>yes</index-status>
  <feed-update-interval>60m</feed-update-interval>
</vulnerability-detection>
```

  Ensure each **Wazuh Agent** has `syscollector` package inventory enabled in `/var/ossec/etc/ossec.conf`:

```xml
<wodle name="syscollector">
  <disabled>no</disabled>
  <interval>1h</interval>
  <os>yes</os>
  <packages>yes</packages>
</wodle>
```

  *(Legacy note: Wazuh installations older than 4.8 used `<vulnerability-detector>` with per-OS `<provider name="debian">` entries; migrate to 4.8+ or follow the corresponding legacy documentation.)*

* **Wazuh FIM:** Monitor `/etc/apt/sources.list`, `/etc/apt/sources.list.d/`, `/etc/apt/keyrings/`, and `/etc/apt/apt.conf.d/` for unauthorized repository or key modifications.
* **Zabbix:** Track the number of pending security updates, existence of `/var/run/reboot-required`, and `needrestart -b` kernel status (`NEEDRESTART-KSTA` not equal to `1` for more than 7 days).

---

## 6. Rollback & Troubleshooting

1. **Unattended upgrade breaks a service:**
   * Inspect `/var/log/unattended-upgrades/unattended-upgrades-dpkg.log` and `/var/log/apt/history.log` to identify the exact package version before and after the update.
   * Downgrade if available (`apt install <pkg>=<previous-version>`), temporarily place on hold (`apt-mark hold <pkg>`), open a ticket/exception in `reg-02`, and test the fix in staging before unholding.
2. **System fails to boot after a kernel update:**
   * At the GRUB menu (via Proxmox noVNC / IPMI console), select **Advanced options** and boot the previous fallback kernel retained on `/boot`.
   * Investigate the regression, keep the working kernel selected, and remove/hold the offending kernel package until patched upstream.
3. **`NO_PUBKEY` or GPG signature error during `apt update`:**
   * Verify the vendor officially rotated its signing key (out-of-band announcement/HTTPS checksum) before replacing the keyring file under `/etc/apt/keyrings/`. Do not bypass verification with `[trusted=yes]`.

**Common Pitfalls:**
* Installing `unattended-upgrades` without creating/enabling `/etc/apt/apt.conf.d/20auto-upgrades`, leaving automatic patching silently inactive.
* Using the wrong `Allowed-Origins` string for Debian vs Ubuntu (verify actual `o=`, `n=`, `l=` strings with `apt-cache policy`).
* Running `apt-key` on newer Debian/Ubuntu hosts or dropping third-party keys into `/etc/apt/trusted.gpg.d/` (which trusts that key globally across all repos).
* Enabling automatic unattended upgrades on Proxmox VE cluster nodes or unbacked-up database servers without maintenance windows.
* Leaving `APT::Periodic::Unattended-Upgrade` running silently while forgetting to check `/var/run/reboot-required` / `needrestart -b`, resulting in months running a vulnerable kernel.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 7.1 / 7.2:** Software/OS package inventory collected automatically by Wazuh `syscollector` and correlated in the **Vulnerability Detection** dashboard.
- [ ] **CIS v8.1 7.4:** `unattended-upgrades` and `20auto-upgrades` configured for security-only origins; `Automatic-Reboot` set to `"false"` on critical servers.
- [ ] **Supply Chain Integrity:** Repositories use HTTPS where supported and scope GPG keys explicitly via `Signed-By:` / `signed-by=` in `/etc/apt/keyrings/` (no `apt-key`).
- [ ] **Proxmox & Kernel Hygiene:** Production PVE/PBS nodes follow staged manual `apt full-upgrade` windows; obsolete kernels purged safely while retaining a fallback kernel; reboot status tracked via `needrestart -b`.
- [ ] Baseline validated in staging, any `apt-mark hold` exceptions logged in `ISO27001-open-toolkit` (`03-registers/reg-02-risk-register.csv`), and `/etc/apt/` monitored via Wazuh FIM.

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Linux Partitioning & File Systems](sec-lnx-01-partitioning-filesystems.md) · [Linux Logging & Wazuh Agent](sec-lnx-07-logging-wazuh-agent.md) · [Vulnerability Management (OpenVAS)](../50-soc-monitoring/sec-soc-03-vulnerability-mgmt-openvas.md) · [Proxmox VE](../00-hypervisors/sec-hyp-01-proxmox-ve.md) · [Windows Updates & Patching](../20-windows-core/sec-win-03-updates-patching.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/vulnerability-management-openvas.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/vulnerability-management-openvas.md) · [`04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md)
* **Official Docs:** [Debian Wiki — UnattendedUpgrades](https://wiki.debian.org/UnattendedUpgrades) · [Wazuh Documentation — Vulnerability Detection](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/index.html) · [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks)

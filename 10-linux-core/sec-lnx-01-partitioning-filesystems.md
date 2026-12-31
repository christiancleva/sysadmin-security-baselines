---
id: SEC-LNX-01
title: "Linux Partitioning & File Systems Hardening Baseline"
domain: "10-linux-core"
priority: P1
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Debian 12 / 13"
  - "Ubuntu 22.04 / 24.04 LTS"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-03", "POL-04", "POL-05"]
isms_procedure: ["PROC-05"]
isms_bridge: ["TECH-BRIDGE-01"]
iso_27001_2022: ["A.8.6", "A.8.9", "A.8.15", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.h"
acn_annex1: ["PR.DS-01", "PR.PS-04"]
gdpr: ["Art. 32"]
cis_v8_1: ["3.3", "3.11", "4.1"]
nist_csf_2: ["PR.DS-01", "PR.PS-01", "PR.PS-04"]
tags:
  - hardening
  - baseline
  - linux
  - storage
  - filesystem
---

# Linux Partitioning & File Systems Hardening Baseline (`SEC-LNX-01`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network); Procedure: `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`; ISO/IEC 27001:2022: `A.8.6`, `A.8.9`, `A.8.15`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.a/c/h`; ACN Annex 1: `PR.DS-01`, `PR.PS-04`.

## 1. Objective & Scope

A flat single-partition Linux filesystem increases both availability and privilege-escalation risks. If `/var/log` or `/tmp` fills up, the root filesystem (`/`) runs out of space and services can stall or crash (local DoS). If untrusted users or compromised services can execute binaries or use setuid files inside `/tmp`, `/var/tmp`, or `/dev/shm`, post-exploitation becomes significantly easier. This playbook defines pragmatic partitioning profiles, sizing guidelines, hardened mount options, workload-specific storage rules, and sticky-bit enforcement aligned with CIS Benchmarks.

* **In Scope:** Partition/LVM layout for new Debian/Ubuntu installations, `/etc/fstab` and systemd mount options, `/boot`, `/boot/efi`, `swap`, `/dev/shm`, `ext4` tuning, workload data volumes (Docker, RDBMS, Wazuh), ZFS/LXC equivalents on Proxmox, and world-writable directory permissions.
* **Out of Scope:** Detailed LUKS volume setup, key management, and TPM/Clevis unlocking (see [Linux LUKS2 Encryption](sec-lnx-02-luks-encryption.md) / `SEC-LNX-02`); hypervisor-level backup encryption (see [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md)).
* **Tested On:** Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Test in staging first.** Applying `noexec` on `/tmp` or editing `/etc/fstab` with syntax errors can cause boot failures or break package upgrades (`apt`/`dpkg`) and certain application runtimes (e.g., Java/Python libraries extracting executables to `/tmp`). Back up `/etc/fstab` before editing and keep a console session (Proxmox noVNC / IPMI / physical access) ready.

* Root or `sudo` privileges on the target host.
* Verified backup or VM snapshot taken before modifying mounts or filesystem flags.
* For existing servers with a single `/` partition, apply safe mount hardening where supported (e.g., `/dev/shm`, `/tmp` via `tmp.mount`) and schedule full partition separation during rebuilds or LVM expansion windows.

---

## 3. Implementation Steps

### 3.1 Partitioning Profiles (Audit-Pragmatic Layout)
To avoid creating constant formal exceptions on small utility VMs during ISO 27001 / NIS2 audits, adopt one of two explicit profiles:

* **Standard / Enterprise Profile (VMs ~50 GB+ or Bare Metal):** Separate `/boot`, `/boot/efi` (UEFI), `/`, `/var`, `/var/log`, `/var/log/audit` (when `auditd` is enabled), `/tmp`, `/var/tmp`, `/home`, `swap`, plus optional `/opt` or `/srv` for dedicated applications.
* **Compact Profile (Micro-VMs ~30 GB or less / Single-Purpose Appliances):** Keep at minimum `/`, `/var/log` (paired with remote forwarding to Wazuh), `/tmp` (`tmpfs` with explicit `size=` and `nodev,nosuid,noexec`), and hardened `/dev/shm`. Document the assigned profile in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

> [!TIP]
> **LVM Headroom Rule:** Avoid allocating the full disk immediately. Leave **~15–20% unallocated space** inside the LVM Volume Group so partitions can be expanded online (`lvextend -r`) as logs or data grow, avoiding offline `ext4` shrinks or hitting `xfs` non-shrinkable limits.

### 3.2 Indicative Sizing Reference (Generic ~60 GB Linux VM)
Adjust values based on workload, retention, and RAM. On encrypted systems, place `swap` inside the encrypted LVM volume (or use a `swapfile` on an encrypted root) and keep `/boot` unencrypted on a separate partition unless using GRUB-supported encrypted `/boot`.

| Mount Point | Indicative Size | FS / Typical Options | Notes |
| :--- | :--- | :--- | :--- |
| `/boot/efi` | `~512 MB` | `vfat`, `umask=0077` | UEFI systems only; prevents non-root reads of EFI files (`fmask=0077,dmask=0077` equivalent) |
| `/boot` | `~1 GB` | `ext4`, `nodev,nosuid` | Room for 3–4 kernels/`initramfs` images without blocking `apt` |
| `/` | `12–16 GB` | `ext4`, `defaults,errors=remount-ro` | OS binaries and `/etc` only |
| `/var` | `8–12 GB` | `ext4`, `nodev,nosuid` | Caches, `dpkg`, base `/var/lib` (keep `exec` enabled) |
| `/var/log` | `6–8 GB` | `ext4`, `nodev,nosuid,noexec` | Add `/var/log/audit` (`2–4 GB`) when running `auditd` |
| `/tmp` | `2–4 GB` | `ext4` or `tmpfs`, `nodev,nosuid,noexec` | If using `tmpfs`, set an explicit `size=` cap (not default 50% RAM) |
| `/var/tmp` | `~2 GB` | `ext4`, `nodev,nosuid,noexec` | Persistent temporary storage across reboots |
| `/home` | `2–4 GB` | `ext4`, `nodev,nosuid` | Minimal on headless admin-only servers |
| `swap` | `2–4 GB` | `swap` (encrypted if LUKS) | On DB/low-latency nodes, size conservatively (e.g., `vm.swappiness=1`) considering OOM behavior |
| *Unallocated VG* | `~10–15 GB` | — | Reserve headroom for online `lvextend -r` growth |

### 3.3 Hardened Mount Options (`/etc/fstab` & `systemd`)
Restrict special device nodes (`nodev`), setuid/setgid execution (`nosuid`), and binary execution (`noexec`) where workloads do not require them. Exact CIS Benchmark sub-item numbering varies slightly across Debian and Ubuntu releases; treat references below as indicative of CIS Section 1.1.

| Mount Point | Typical CIS Area | Hardened Options | Rationale |
| :--- | :--- | :--- | :--- |
| `/tmp` | `1.1.2.x` | `nodev,nosuid,noexec` | Blocks binary execution and special devices in temporary space |
| `/dev/shm` | `1.1.2.x` | `nodev,nosuid,noexec` | Hardens POSIX shared memory against exploitation |
| `/var/tmp` | `1.1.2.x` | `nodev,nosuid,noexec` | Matches `/tmp` restrictions for persistent temp storage |
| `/var/log` | `1.1.2.x` | `nodev,nosuid,noexec` | Preserves log storage and blocks execution from log paths |
| `/var/log/audit` | `1.1.2.x` | `nodev,nosuid,noexec` | Prevents `auditd` log growth from exhausting `/var/log` |
| `/var` | `1.1.2.x` | `nodev,nosuid` | Isolates variable data without breaking binaries under `/var/lib` |
| `/home` | `1.1.2.x` | `nodev,nosuid` | Prevents device files and setuid binaries while permitting user scripts |
| `/boot/efi` | `1.1.x` | `umask=0077` | Restricts EFI partition access to `root` |

```bash
# 1. Back up current fstab
cp -a /etc/fstab /etc/fstab.bak.$(date +%F)

# 2. Example /etc/fstab entries (adapt LVM paths / UUIDs and filesystem type to your host)
# UUID=<efi-uuid>         /boot/efi  vfat   umask=0077                                    0 1
# /dev/mapper/vg0-boot    /boot      ext4   defaults,nodev,nosuid,relatime                0 2
# /dev/mapper/vg0-tmp     /tmp       ext4   defaults,rw,nosuid,nodev,noexec,relatime      0 2
# /dev/mapper/vg0-var     /var       ext4   defaults,rw,nosuid,nodev,relatime             0 2
# /dev/mapper/vg0-varlog  /var/log   ext4   defaults,rw,nosuid,nodev,noexec,noatime       0 2
# /dev/mapper/vg0-vartmp  /var/tmp   ext4   defaults,rw,nosuid,nodev,noexec,relatime      0 2
# /dev/mapper/vg0-home    /home      ext4   defaults,rw,nosuid,nodev,relatime             0 2
# tmpfs                   /dev/shm   tmpfs  defaults,rw,nosuid,nodev,noexec,size=2G       0 0

# 3. Validate /etc/fstab syntax BEFORE rebooting or remounting
findmnt --verify --verbose

# 4. Remount adjusted targets (example)
mount -o remount /dev/shm
mount -o remount /tmp
```

> [!TIP]
> **Using `systemd` `tmp.mount`:** On newer Debian/Ubuntu deployments where `/tmp` is mounted as `tmpfs` by systemd instead of `/etc/fstab`, configure options and an explicit RAM cap via drop-in (`systemctl edit tmp.mount`):
> ```ini
> [Mount]
> Options=mode=1777,strictatime,nosuid,nodev,noexec,size=2G
> ```
> Then run `systemctl daemon-reload` and restart `tmp.mount` during a maintenance window.

### 3.4 `ext4` & `/etc/fstab` Fine-Tuning
* **Reserved blocks (`tune2fs -m`):** `ext4` defaults to reserving **5%** of blocks for `root`. Keep that default on `/` (so `root` can still log in and recover a full system). On large (>100 GB) dedicated data or log partitions, consider lowering it to **1%** to avoid wasting gigabytes of unusable space:
  ```bash
  tune2fs -m 1 /dev/mapper/vg0-data
  ```
* **Avoid `nofail` on security mounts:** `nofail` is appropriate for optional secondary data disks so a missing disk does not stall boot. Avoid putting `nofail` on `/var/log`, `/var/log/audit`, or `/tmp`: if mounting fails at boot, services can silently write into the underlying directory on `/` without `noexec,nosuid,nodev` and fill the root filesystem.
* **`fsck` pass order & access time:** Set pass `1` for `/` (and `/boot/efi` where Debian configures it), `2` for other persistent local filesystems, and `0` for `tmpfs` and `swap`. On write-heavy log or data volumes, `noatime` can be used instead of `relatime` to cut metadata writes, typically without affecting modern applications.

### 3.5 Workload-Specific Storage Notes
* **Docker Engine ([Docker Engine & Containers](../30-services-applications/sec-svc-06-docker-engine-containers.md)):** Place `/var/lib/docker` (or `/var/lib/containerd`) on a dedicated LV or virtual disk with `defaults,relatime` rather than inside `/var`. OverlayFS layers can exhaust `/var` quickly, and `nosuid`/`nodev` on `/var` can interfere with container runtimes that require internal device nodes or setuid binaries.
* **Databases ([PostgreSQL (Linux)](../30-services-applications/sec-svc-05-postgresql-linux.md), [SQL Server on Docker](../30-services-applications/sec-svc-04-sql-server-docker.md)):** Put database directories (`/var/lib/postgresql`, `/var/opt/mssql`) and, when applicable, WAL/transaction logs on dedicated volumes for I/O isolation and independent snapshotting. **PostgreSQL `/dev/shm` caution:** PostgreSQL uses POSIX shared memory for parallel queries — setting `size=` too low on `/dev/shm` can trigger `No space left on device` errors.
* **Wazuh Manager / Indexer ([Wazuh Manager](../50-soc-monitoring/sec-soc-01-wazuh-manager.md)):** Allocate dedicated volumes for `/var/lib/wazuh-indexer` and `/var/ossec/logs` so OpenSearch indices and alert archives do not saturate `/var/log` or `/`.
* **Proxmox LXC & ZFS ([Proxmox VE](../00-hypervisors/sec-hyp-01-proxmox-ve.md)):** Inside LXC containers, partition separation is managed on the host via mount points (`mp0`, etc.) rather than guest `fstab`. On ZFS-backed hosts or VMs, prefer separate datasets with `quota`/`reservation` and native properties (`exec=off`, `setuid=off`, `devices=off`), achieving equivalent isolation without rigid unused space.

### 3.6 Disk Encryption Reference (GDPR Art. 32)
Pair partition separation with data-at-rest encryption:
* **Physical hosts / sensitive VMs:** Enable **LUKS2** encryption per [Linux LUKS2 Encryption](sec-lnx-02-luks-encryption.md) (`SEC-LNX-02`), using TPM 2.0 (where appropriate) or manual passphrase unlocking at boot.
* **Virtualized workloads:** Combine guest partitioning with hypervisor/backup encryption (Proxmox VE/PBS or Veeam).

### 3.7 Sticky Bit on World-Writable Directories
Ensure only the file owner (or `root`) can rename or delete files inside shared world-writable directories. Run the audit query in Section 4 first; if any legitimate shared directory lacks the sticky bit, review it manually before applying:

```bash
# Apply only to verified shared directories (avoid blindly scripting across unknown paths)
chmod a+t /path/to/world-writable-dir
```

---

## 4. Verification & Audit Evidence

Run these **read-only** commands to verify partition separation, mount flags, LVM headroom, and sticky bits, and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Inspect key mount targets and effective options (avoids grep false positives)
for mp in /boot/efi /boot / /var /var/log /var/log/audit /tmp /var/tmp /home /dev/shm; do
  findmnt -rn -o TARGET,SOURCE,FSTYPE,OPTIONS "$mp" || echo "NOT_SEPARATE_MOUNT: $mp"
done

# 2. Check /etc/fstab syntax validity
findmnt --verify

# 3. Review disk usage, filesystem types, and LVM unallocated headroom
df -hT --local
vgs -o vg_name,vg_size,vg_free 2>/dev/null

# 4. (Optional) Inspect reserved block ratio on large ext4 data/log volumes
tune2fs -l /dev/mapper/<vg>-<lv> 2>/dev/null | grep -E "Reserved block count|Block count"

# 5. (Optional) Verify ZFS dataset hardening properties when using ZFS
zfs get -r exec,setuid,devices,quota,reservation <pool>/<dataset> 2>/dev/null

# 6. Find local world-writable directories missing the sticky bit (expected: empty output)
df --local -P | awk '{if (NR!=1) print $6}' | xargs -I '{}' find '{}' -xdev -type d \( -perm -0002 -a ! -perm -1000 \) 2>/dev/null

# 7. Quick check for active dm-crypt / LUKS mappings (details in SEC-LNX-02)
lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT | grep -E "crypt|luks"
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Separate Mounts** | Distinct `SOURCE` devices matching assigned profile (Standard/Compact) | Output of `findmnt` loop + `df -hT --local` |
| **Hardened Flags** | `nosuid,nodev,noexec` on `/tmp`, `/var/tmp`, `/var/log`, `/dev/shm`; `umask=0077` on `/boot/efi` | Output of `findmnt` loop |
| **LVM Headroom** | Free space visible in VG (~15–20% target for new builds) | Output of `vgs` |
| **Sticky Bit Compliance** | Empty output | Output of `df` + `find` command |
| **Encryption at Rest** | `crypt` mappings visible (or documented hypervisor encryption exception) | Output of `lsblk` / link to `SEC-LNX-02` evidence |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM (SCA & FIM):** Wazuh's built-in CIS SCA policies typically evaluate mount options and world-writable directories automatically. Ensure `/etc/fstab` is tracked with real-time File Integrity Monitoring in `/var/ossec/etc/ossec.conf`:

```xml
<syscheck>
  <directories realtime="yes">/etc/fstab</directories>
</syscheck>
```

  Add a custom rule in `/var/ossec/etc/rules/local_rules.xml` to elevate alerts when `/etc/fstab` changes:

```xml
<group name="syscheck,hardening,">
  <rule id="100200" level="7">
    <if_sid>550</if_sid>
    <field name="file">^/etc/fstab$</field>
    <description>Hardening: /etc/fstab modified — verify mount options (SEC-LNX-01).</description>
  </rule>
</group>
```

* **Zabbix:** Apply [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml) and monitor disk space utilization and inode exhaustion separately on `/`, `/boot`, `/var`, `/var/log`, `/tmp`, and any dedicated Docker/DB/Wazuh volume (Warning `85%`, Critical `95%`).

---

## 6. Rollback & Troubleshooting

1. **System fails to boot after `/etc/fstab` edit:** Access the emergency/rescue shell via console (Proxmox noVNC / IPMI), remount root read-write (`mount -o remount,rw /`), restore `/etc/fstab.bak.<date>`, verify with `findmnt --verify`, and reboot.
2. **Package upgrade or installer fails with `Permission denied` in `/tmp`:** Temporarily remount `/tmp` with exec during the maintenance task (`mount -o remount,exec /tmp`), complete the upgrade, and restore `noexec` immediately afterward (`mount -o remount,noexec /tmp`). For recurring `apt`/`debconf` failures, configure a dedicated temp directory in `/etc/apt/apt.conf.d/99-tmp-noexec`:
   ```text
   APT::ExtractTemplates::TempDir "/var/cache/apt/tmp";
   ```
   *(Ensure `/var/cache/apt/tmp` exists with suitable permissions, and note that some third-party installers still rely on `TMPDIR`.)*
3. **PostgreSQL parallel query fails with `No space left on device`:** Check `df -h /dev/shm` and raise the `size=` parameter for `/dev/shm` in `/etc/fstab` (or container `shm_size`), then remount.

**Common Pitfalls:**
* Applying `noexec` or `nosuid`/`nodev` on `/var` when Docker, web apps, or services execute binaries under `/var/lib`.
* Leaving `/tmp` managed by `systemd`'s `tmp.mount` while editing only `/etc/fstab`, causing options to be ignored or conflict after reboot.
* Omitting `size=` on `tmpfs` mounts (`/tmp`, `/dev/shm`), letting a runaway process consume up to 50% of host RAM.
* Adding `nofail` on `/var/log` or `/tmp`, hiding failed mounts until `/` fills up.
* Checking only `/` with `find / -xdev` during sticky-bit audits, which misses separate `/tmp`, `/var`, and `/home` partitions.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 4.1:** Standard or Compact partitioning profile assigned and documented in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).
- [ ] **CIS v8.1 4.1:** `/boot` (~1 GB) and `/boot/efi` (`umask=0077`, UEFI) configured; `swap` encrypted if host uses LUKS; ~15–20% unallocated LVM headroom preserved.
- [ ] **CIS v8.1 4.1:** `/tmp`, `/var/tmp`, `/var/log`, `/var/log/audit` (if present), and `/dev/shm` mounted with `nodev,nosuid,noexec` (explicit `size=` on `tmpfs`); `/home` and `/var` mounted with `nodev,nosuid`.
- [ ] **CIS v8.1 3.3:** No unintended local world-writable directories missing the sticky bit (`+t`); Docker, RDBMS, and Wazuh data directories placed on dedicated volumes where applicable.
- [ ] **CIS v8.1 3.11:** Disk encryption verified via [Linux LUKS2 Encryption](sec-lnx-02-luks-encryption.md) (`SEC-LNX-02`) or hypervisor encryption documented in `reg-01`.
- [ ] Baseline validated in staging, `/etc/fstab` monitored in Wazuh FIM (`rule 100200`), and partition space/inode alerts active in Zabbix.

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Linux LUKS2 Encryption](sec-lnx-02-luks-encryption.md) · [Linux OS Updates & Repos](sec-lnx-03-os-updates-repos.md) · [Linux Logging & Wazuh Agent](sec-lnx-07-logging-wazuh-agent.md) · [Docker Engine & Containers](../30-services-applications/sec-svc-06-docker-engine-containers.md) · [PostgreSQL (Linux)](../30-services-applications/sec-svc-05-postgresql-linux.md) · [SQL Server on Docker](../30-services-applications/sec-svc-04-sql-server-docker.md) · [Wazuh Manager](../50-soc-monitoring/sec-soc-01-wazuh-manager.md) · [Proxmox VE](../00-hypervisors/sec-hyp-01-proxmox-ve.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md)
* **Benchmark Docs:** [CIS Distribution Independent Linux / Debian / Ubuntu Benchmarks](https://www.cisecurity.org/cis-benchmarks)

---
id: SEC-LNX-02
title: "Data-at-Rest Encryption (Linux / LUKS2) Hardening Baseline"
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
isms_policy: ["POL-02", "POL-03", "POL-05"]
isms_procedure: ["PROC-02", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-01"]
iso_27001_2022: ["A.7.9", "A.8.13", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.c"
  - "D.Lgs. 138/2024 Art. 24.2.h"
acn_annex1: ["PR.DS-01", "PR.DS-11"]
gdpr: ["Art. 32.1.a"]
cis_v8_1: ["3.11"]
nist_csf_2: ["PR.DS-01", "PR.DS-10"]
tags:
  - hardening
  - baseline
  - linux
  - encryption
  - luks2
  - privacy
---

# Data-at-Rest Encryption — Linux / LUKS2 (`SEC-LNX-02`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-02` (Access Control), `POL-03` (Backup & Continuity), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-02` (Backup & Restore Testing), `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`; ISO/IEC 27001:2022: `A.7.9`, `A.8.13`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.c/h`; ACN Annex 1: `PR.DS-01`, `PR.DS-11`.

## 1. Objective & Scope

This playbook defines the standard for block-level data-at-rest encryption on Linux servers and laptops using **LUKS2**. If a physical disk is decommissioned, stolen, or returned for RMA—or if a virtual disk image is copied off the hypervisor—data on properly encrypted volumes remains cryptographically inaccessible without valid key material.

* **In Scope:** Root and data volume encryption (LUKS2), encrypted `swap`, automated unattended unlocking (TPM 2.0 / vTPM / Clevis-Tang), keyslot rotation, LUKS header backups, and `/etc/crypttab` hygiene.
* **Out of Scope:** Partition sizing and hardened mount flags (see [Linux Partitioning & File Systems](sec-lnx-01-partitioning-filesystems.md) / `SEC-LNX-01`), Windows BitLocker (see [Windows BitLocker & Policies](../20-windows-core/sec-win-02-bitlocker-policies.md)), and backup-target encryption (see [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md) and [Linux Backup (Restic)](sec-lnx-06-backup-restic.md)).
* **Tested On:** Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Protect recovery passphrases and LUKS headers off-host.** Data inside a LUKS2 container generally cannot be recovered if all passphrases/keyslots are lost or if the LUKS header is corrupted without a backup. Test unlocking workflows—including reboot after BIOS/UEFI or kernel updates—in a staging lab before deploying to production.

* Root or `sudo` privileges on the target host and console access (Proxmox noVNC / IPMI / physical) during boot-time tests.
* Hardened password manager (e.g., Vaultwarden / KeePassXC) plus offline backup storage for recovery passphrases and header backup images.
* Verified backup of all existing data before formatting or running `cryptsetup reencrypt`.
* Optional hardware requirement for automated unlocking: TPM 2.0 chip (physical host), vTPM device (Proxmox VE VM), or reachable Tang server(s) on a segregated management network.

---

## 3. Implementation Steps

### 3.1 The Encryption Stack ("Onion" Model)
To balance performance, flexibility, and manageability with [Linux Partitioning & File Systems](sec-lnx-01-partitioning-filesystems.md), layer storage as follows:

1. **Physical / Virtual Disk** (GPT partition table)
2. **LUKS2 Encrypted Partition** (`dm-crypt`)
3. **LVM (Optional, recommended)** — PV/VG hosting `/`, `/var`, `/var/log`, `/tmp`, `/home`, and `swap`
4. **Filesystem** (`ext4` / `xfs`)

* **Boot Partition Handling:** Keep `/boot/efi` unencrypted (`vfat`, `umask=0077`) and typically keep `/boot` (~1 GB, `ext4`) unencrypted on a separate partition for broad bootloader compatibility with TPM/Clevis. If encrypting `/boot` with GRUB, verify whether your installed GRUB release supports `argon2id`—many deployments require falling back to `pbkdf2` for the `/boot` container specifically.
* **Swap Hygiene:** Place `swap` inside the encrypted LVM volume (or use a `swapfile` on encrypted `/`) so sensitive memory pages and secrets are not written to disk in plaintext. For dedicated non-hibernating swap partitions outside LVM, use a random ephemeral key in `/etc/crypttab` (`swap /dev/sdX2 /dev/urandom swap,cipher=aes-xts-plain64,size=512`).

### 3.2 Host-Level Volume Encryption (LUKS2)
Use `cryptsetup` with **LUKS2**, **`aes-xts-plain64`**, a **512-bit key** (effective AES-256-XTS), and **`argon2id`** as the PBKDF.

```bash
# Check CPU AES-NI hardware acceleration (recommended for low overhead)
grep -m1 -o 'aes' /proc/cpuinfo

# Format a target partition (WARNING: destroys all data on /dev/sdX3)
cryptsetup luksFormat \
  --type luks2 \
  --cipher aes-xts-plain64 \
  --key-size 512 \
  --hash sha256 \
  --pbkdf argon2id \
  /dev/sdX3

# Open the encrypted container
cryptsetup open /dev/sdX3 cryptdata
```

* **SSD / Thin-Provisioned VM Note (`discard`):** Enabling `discard` in `/etc/crypttab` (or `--allow-discards` on open) allows TRIM and thin-provisioned space reclamation on SSDs and Proxmox storage, at the trade-off of exposing rough free-block patterns to someone analyzing the raw disk. Evaluate this trade-off against your threat model before enabling it.
* **Existing Unencrypted Partitions:** Encrypting in place is possible offline via `cryptsetup reencrypt --encrypt` from a live environment, but usually requires shrinking the filesystem slightly to leave room for the LUKS2 header and should only be performed after taking a verified full backup.

### 3.3 Automated Unlocking (Balancing Security & NIS2 Resilience)
Manual boot passphrases provide strong pre-boot protection but slow down recovery and break unattended reboots required for high availability. Bind an automated unlocking token **in addition to** a strong manual recovery passphrase stored off-host—do not delete the recovery passphrase slot.

#### Option A: Physical Hosts / VMs with TPM 2.0 or vTPM (Clevis)
On **Debian / Ubuntu** (which use `initramfs-tools` by default), install the initramfs integration package (`clevis-initramfs`). On **dracut-based** systems (or Debian hosts explicitly switched to `dracut`), install `clevis-dracut` instead.

```bash
# Debian / Ubuntu (default initramfs-tools)
apt update && apt install -y clevis clevis-luks clevis-tpm2 clevis-initramfs

# Bind a secondary keyslot to TPM 2.0 PCR 7 (Secure Boot state)
clevis luks bind -d /dev/sdX3 tpm2 '{"pcr_ids":"7"}'

# Rebuild initramfs so pre-boot unlocking works on next reboot
update-initramfs -u -k all
# (Use `dracut -f --regenerate-all` instead if your host uses dracut)
```

> [!WARNING]
> **PCR 7 & Proxmox vTPM Caveats:** Binding to PCR `7` typically invalidates the TPM seal after BIOS/UEFI firmware changes, Secure Boot toggle/certificate (`db`/`dbx`) updates, or certain boot chain modifications, dropping the server to the manual passphrase prompt until re-bound. On **Proxmox VE**, ensure VM backups/restores include both the **EFI disk** and **vTPM state disk** (`tpmstate0`), otherwise the restored VM can fail to unseal automatically. Always pair TPM auto-unlock with a BIOS/UEFI administrator password and Secure Boot enabled.

#### Option B: Network-Bound Disk Encryption (Clevis + Tang)
For VMs without vTPM—or to enforce "only unlock while inside the corporate datacenter network"—bind LUKS2 to an internal **Tang** server (or a redundant pair of Tang servers using Shamir's Secret Sharing `sss` with threshold `1` for high availability):

```bash
# Single Tang server example (interactive thumbprint verification recommended)
apt install -y clevis clevis-luks clevis-initramfs
clevis luks bind -d /dev/sdX3 tang '{"url":"http://<tang-server>:80"}'
update-initramfs -u -k all
```

*(Note: Tang uses its own asymmetric cryptographic key exchange over HTTP; verify the server key thumbprint during binding and restrict Tang access via firewall to internal server VLANs.)*

#### Alternative: `systemd-cryptenroll`
On newer deployments using a **systemd-based initramfs / `dracut` / Unified Kernel Images (UKI)**, `systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7 /dev/sdX3` offers a minimal-dependency alternative to Clevis. Standard Debian/Ubuntu `initramfs-tools` generally requires Clevis or a custom hook for automatic TPM unlocking.

### 3.4 Key Management, `/etc/crypttab` & Header Backups
Avoid storing plaintext passphrases or unencrypted keyfiles on the same disk as the encrypted volume.

```bash
# 1. Inspect the LUKS partition UUID (use UUIDs instead of /dev/sdX device names)
blkid /dev/sdX3

# 2. Example /etc/crypttab entry (root/primary volume using interactive/TPM/Clevis slot)
# cryptroot UUID=<luks-uuid> none luks,discard
# (Remove `,discard` if TRIM exposure is disallowed by your threat model)

# 3. Back up the LUKS2 header to temporary memory/secure path
cryptsetup luksHeaderBackup /dev/sdX3 --header-backup-file /dev/shm/luks-header-$(hostname)-$(date +%F).img
chmod 600 /dev/shm/luks-header-$(hostname)-$(date +%F).img
# Transfer immediately to encrypted off-host vault (Vaultwarden/KeePassXC or offline encrypted media),
# verify checksum, then securely remove the local copy:
shred -u /dev/shm/luks-header-$(hostname)-$(date +%F).img
```

* **Key Rotation & Compromised Header Rule:** When rotating passphrases, **add the new key first** (`cryptsetup luksAddKey /dev/sdX3`), verify it opens the container, and only then remove the old keyslot (`cryptsetup luksKillSlot /dev/sdX3 <slot>`). **Critical:** An old `luksHeaderBackup` file still contains revoked keyslots. Whenever you revoke or rotate a passphrase, take a fresh header backup and securely destroy previous backup copies.
* **Secondary Data Volumes:** If a non-root volume unlocks via keyfile automatically after `/` is mounted, keep that keyfile inside the **already-encrypted** root filesystem with `chmod 400` (`root:root`).

---

## 4. Verification & Audit Evidence

Run these **read-only** commands to validate encryption settings and archive timestamped outputs for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Check active dm-crypt / LUKS mappings in the storage stack
lsblk -o NAME,TYPE,FSTYPE,SIZE,MOUNTPOINT

# 2. Verify LUKS version, cipher, key size, and PBKDF algorithm
cryptsetup luksDump /dev/sdX3 | grep -iE "version:|cipher:|key:|pbkdf:|slot|keyslot"

# 3. Inspect active runtime mapping parameters
cryptsetup status cryptroot

# 4. Verify automated unlocking bindings (Clevis or systemd-cryptenroll)
clevis luks list -d /dev/sdX3 2>/dev/null
systemd-cryptenroll /dev/sdX3 2>/dev/null

# 5. Inspect /etc/crypttab for UUID references and confirm no plaintext key references
grep -vE '^\s*(#|$)' /etc/crypttab
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **LUKS2 Version & Cipher** | `Version: 2`, `cipher: aes-xts-plain64`, `512` bits key | Output of `cryptsetup luksDump` (metadata only—contains no key material) |
| **Strong PBKDF** | `PBKDF: argon2id` (except documented GRUB `/boot` exception) | Output of `cryptsetup luksDump` |
| **Unattended Unlock Binding** | Active `tpm2` or `tang` slot listed alongside recovery passphrase slot | Output of `clevis luks list` or `systemd-cryptenroll` |
| **Safe `/etc/crypttab`** | Entries use `UUID=` and field 3 is `none` (or encrypted-root keyfile path) | Output of `grep` on `/etc/crypttab` |
| **Off-Host Header & Key Backup** | Current `.img` header backup and recovery passphrase stored off-host | Attestation entry in asset/backup test record (`reg-01` / `PROC-02`) |

---

## 5. Monitoring & Alerting Integration

> [!NOTE]
> Pre-boot passphrase failures happen inside the initramfs before Linux userspace starts, so the Wazuh agent cannot observe failed boot-time password attempts directly. Focus SIEM monitoring on post-boot integrity, `/etc/crypttab` edits, and privileged `cryptsetup` usage.

* **Wazuh SIEM (SCA Policy):** Add custom checks to your Linux baseline policy (e.g., `/var/ossec/etc/shared/linux_luks_policy.yml`):

```yaml
policy:
  id: "linux_luks_baseline"
  file: "linux_luks_policy.yml"
  name: "Linux LUKS2 Encryption Baseline (SEC-LNX-02)"
  description: "Verifies /etc/crypttab configuration uses UUID references."

checks:
  - id: 11001
    title: "Verify at least one active LUKS entry exists in /etc/crypttab"
    condition: all
    rules:
      - 'f:/etc/crypttab -> r:^\s*[^#\s]+'

  - id: 11002
    title: "Verify /etc/crypttab entries reference devices by UUID"
    condition: all
    rules:
      - 'f:/etc/crypttab -> r:^\s*\S+\s+UUID='
```

* **Wazuh FIM & Rule:** Track `/etc/crypttab` in real time in `/var/ossec/etc/ossec.conf` and raise an alert when modified:

```xml
<syscheck>
  <directories realtime="yes">/etc/crypttab</directories>
</syscheck>
```

```xml
<group name="syscheck,hardening,">
  <rule id="100205" level="8">
    <if_sid>550</if_sid>
    <field name="file">^/etc/crypttab$</field>
    <description>Hardening: /etc/crypttab modified — verify LUKS2 configuration (SEC-LNX-02).</description>
  </rule>
</group>
```

* **Zabbix:** Monitor availability/latency of internal **Tang** server(s) (if using NBDE) and alert on missing encrypted mounts or read-only filesystem transitions.

---

## 6. Rollback & Troubleshooting

1. **TPM 2.0 auto-unlock fails after BIOS/UEFI or Secure Boot update:**
   * Enter the offline **recovery passphrase** at the console prompt to boot.
   * Identify and remove the stale Clevis slot (`clevis luks list -d /dev/sdX3`, then `clevis luks unbind -d /dev/sdX3 -s <slot>`).
   * Re-bind to the updated TPM state (`clevis luks bind -d /dev/sdX3 tpm2 '{"pcr_ids":"7"}'`) and run `update-initramfs -u -k all` (verify by rebooting once).
2. **Host skips Clevis and still prompts for passphrase on Debian/Ubuntu:**
   * Confirm `clevis-initramfs` is installed (not only `clevis-dracut`), then run `update-initramfs -u -k all` and inspect output for missing `clevis`/`tpm2` hooks.
3. **Corrupted LUKS2 header:**
   * Boot from a Linux rescue ISO, double-check the exact target block device (`lsblk`), and restore the verified off-host backup:
     ```bash
     cryptsetup luksHeaderRestore /dev/sdX3 --header-backup-file /path/to/luks-header.img
     ```
4. **Restored Proxmox VM fails vTPM unlock:**
   * Verify the restore included both `efidisk0` and `tpmstate0`. If missing, unlock manually with the recovery passphrase, unbind the old TPM slot, and re-bind to the new vTPM.

**Common Pitfalls:**
* Using `/dev/sdX` instead of `UUID=` in `/etc/crypttab`, which breaks booting if controller enumeration changes.
* Relying exclusively on TPM 2.0 or Tang without keeping a verified offline recovery passphrase slot.
* Keeping outdated `luksHeaderBackup` copies after revoking a compromised passphrase (old headers re-enable revoked slots).
* Leaving `swap` unencrypted outside the LUKS container.
* Installing `clevis-dracut` on a Debian/Ubuntu host that actually uses `initramfs-tools`.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 3.11:** Root/data volumes containing sensitive or regulated data encrypted with **LUKS2** (`aes-xts-plain64`, 512-bit key) or documented hypervisor encryption exception in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).
- [ ] **CIS v8.1 3.11:** `argon2id` confirmed via `cryptsetup luksDump` (unless documented GRUB encrypted-`/boot` exception applies) and `swap` encrypted.
- [ ] **Resilient Auto-Unlock:** TPM 2.0 / vTPM or Tang binding tested across reboot, paired with an offline manual recovery passphrase slot.
- [ ] **Safe `/etc/crypttab` & Header Backups:** All entries use `UUID=`, no plaintext passphrases on disk, and current LUKS header backups archived off-host (stale headers destroyed after rotation).
- [ ] Baseline validated in staging, `/etc/crypttab` monitored by Wazuh FIM (`rule 100205`) & SCA (`11001–11002`), and Tang reachability monitored in Zabbix (if applicable).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Linux Partitioning & File Systems](sec-lnx-01-partitioning-filesystems.md) · [Linux Backup (Restic)](sec-lnx-06-backup-restic.md) · [Linux Logging & Wazuh Agent](sec-lnx-07-logging-wazuh-agent.md) · [Windows BitLocker & Policies](../20-windows-core/sec-win-02-bitlocker-policies.md) · [Proxmox Backup Server](../00-hypervisors/sec-hyp-03-proxmox-backup-server.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md)
* **Official Docs:** [cryptsetup FAQ & Man Pages (GitLab)](https://gitlab.com/cryptsetup/cryptsetup) · [Clevis & Tang (Latchset)](https://github.com/latchset/clevis) · [CIS Distribution Independent Linux / Debian / Ubuntu Benchmarks](https://www.cisecurity.org/cis-benchmarks)

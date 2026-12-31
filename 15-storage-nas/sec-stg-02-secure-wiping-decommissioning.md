---
id: SEC-STG-02
title: "Secure Disk Wiping & Hardware Decommissioning (NIST SP 800-88) Baseline"
domain: "15-storage-nas"
priority: P1
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-30
applies_to:
  - "NVMe / SATA SSDs & HDDs (Servers, NAS, Corporate Laptops)"
  - "Debian / Ubuntu Rescue Media & ShredOS"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-01", "POL-02"]
isms_procedure: ["PROC-04"]
isms_bridge: ["TECH-BRIDGE-01"]
iso_27001_2022: ["A.5.9", "A.5.11", "A.7.10", "A.7.14", "A.8.10"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.g"
  - "D.Lgs. 138/2024 Art. 24.2.h"
  - "D.Lgs. 138/2024 Art. 24.2.i"
acn_annex1: ["ID.AM-01", "PR.DS-01"]
gdpr: ["Art. 5.1.e", "Art. 17", "Art. 32.1.a"]
cis_v8_1: ["3.5"]
nist_csf_2: ["ID.AM-01", "PR.DS-01", "PR.DS-10"]
tags:
  - hardening
  - baseline
  - storage
  - wiping
  - decommissioning
  - nist-800-88
  - gdpr
---

# Secure Disk Wiping & Hardware Decommissioning — NIST SP 800-88 (`SEC-STG-02`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-01` (Information Security), `POL-02` (Access Control); Procedure: `PROC-04`; Registers: `03-registers/reg-01-critical-assets.csv`, `03-registers/reg-07-endpoint-fleet-inventory.csv`; ISO/IEC 27001:2022: `A.5.9`, `A.5.11`, `A.7.10`, `A.7.14`, `A.8.10`; D.Lgs. 138/2024: `Art. 24.2.g/h/i`; ACN Annex 1: `ID.AM-01`, `PR.DS-01`.

## 1. Objective & Scope

Reusing, donating, returning under RMA, or disposing of servers, NAS drives, and corporate laptops without verifiable media sanitization causes severe **GDPR data breaches** and ISO 27001 (`A.7.14`, `A.8.10`) non-conformities. Simple OS formatting (`mkfs`, Windows Quick Format) or `shred` on modern SSDs/NVMe drives (due to wear-leveling and over-provisioned blocks) leaves recoverable plaintext data behind. This playbook standardizes **NIST SP 800-88 Rev. 1** sanitization (**Clear**, **Purge / Cryptographic Erase**, **Destroy**) and audit-ready disposal certificates.

* **In Scope:** Cryptographic Erase (LUKS2/BitLocker/NVMe SED), NVMe Format (`--ses=1/2`), SATA Secure Erase (`hdparm`), HDD full-pass overwrite (`ShredOS` / `nwipe`), physical destruction for failed/RMA-exempt drives, BIOS/TPM/IPMI reset, and asset inventory retirement (`reg-01` / `reg-07`).
* **Out of Scope:** Active volume encryption setup (see [Linux LUKS2 Encryption](../10-linux-core/sec-lnx-02-luks-encryption.md) and [Windows BitLocker & Security Policies](../20-windows-core/sec-win-02-bitlocker-policies.md)).
* **Tested On:** NVMe SSDs (`nvme-cli`), SATA SSDs/HDDs (`hdparm`), ShredOS (`nwipe`), Windows/Linux laptops and enterprise servers.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Sanitization is 100% irreversible.** Double-check the exact target block device path and serial number (`lsblk -o NAME,MODEL,SERIAL,SIZE`) before running any `nvme format`, `hdparm --security-erase`, `cryptsetup erase`, or `nwipe` command. Disconnect all non-target production drives or boot from a dedicated isolated wipe station/USB (`ShredOS`).

* Written decommissioning / reassignment ticket approved by the Asset Owner (confirming final backups are verified and no legal/forensic hold applies).
* Physical access to the device or out-of-band console (`IPMI/iDRAC/iLO` virtual media with ShredOS / Debian Live ISO).
* Serial numbers recorded prior to wiping for `reg-01-critical-assets.csv` / `reg-07-endpoint-fleet-inventory.csv`.

---

## 3. Implementation Steps

### 3.1 Choose the Correct NIST SP 800-88 Method by Media Type

| Media State / Type | Recommended NIST SP 800-88 Method | Technique |
| :--- | :--- | :--- |
| **Encrypted Disk (LUKS2 / BitLocker active from day 1)** | **Purge (Cryptographic Erase)** | Destroy all keyslots/header (`cryptsetup erase` + wipe header) or destroy BitLocker recovery keys + clear TPM, followed by NVMe/SATA Secure Erase if reusing |
| **NVMe SSD (Unencrypted or Reuse)** | **Purge (Controller Sanitize / Format)** | `nvme sanitize` or `nvme format --ses=2` (Crypto Erase) / `--ses=1` (User Data Erase) |
| **SATA SSD (Unencrypted or Reuse)** | **Purge (ATA Secure Erase)** | `hdparm --security-erase-enhanced` (reaches over-provisioned flash blocks that `shred` misses) |
| **Spinning HDD (Reuse / Donation)** | **Clear / Purge** | Single full-surface overwrite + verification pass via **ShredOS (`nwipe`)** (multi-pass Gutmann/DoD 7-pass is unnecessary on modern drives) |
| **Failed / Unreadable / Non-Wipeable Drive** | **Destroy (Physical)** | Certified WEEE/RAEE recycler with mechanical shredding/crushing + **Certificate of Destruction** listing every drive serial number |

### 3.2 NVMe SSD Sanitization (`nvme-cli` — Preferred for Modern Servers & Laptops)
Check whether the NVMe controller supports `Crypto Erase` (`--ses=2`) or `User Data Erase` (`--ses=1`) and execute from a live Linux environment:

```bash
# 1. Identify exact device & serial number!
nvme list

# 2. Check supported format/sanitize capabilities (look for fna / sanicap)
nvme id-ctrl /dev/nvme0 | grep -iE "sn|mn|fna|sanicap"

# 3A. Preferred: NVMe Cryptographic Erase (if supported) or Block Erase via sanitize
nvme sanitize /dev/nvme0 --sanact=4   # 4=Crypto Erase | 2=Block Erase
nvme sanitize-log /dev/nvme0          # Monitor until Sanitize Progress = 100%

# 3B. Alternative: NVMe Format with Secure Erase Setting (2=Crypto Erase, 1=User Data Erase)
# nvme format /dev/nvme0n1 --ses=1 --force
```

### 3.3 Cryptographic Erase of LUKS2 / BitLocker + Hardware Firmware Reset
* **LUKS2 Volumes (`SEC-LNX-02`):** Wipe all keyslots and overwrite the LUKS2 header (first 16 MiB), **AND** delete/shred any off-host `luksHeaderBackup` `.img` copies and vault passphrases:
  ```bash
  cryptsetup erase /dev/sdX3
  dd if=/dev/urandom of=/dev/sdX3 bs=1M count=16 conv=fsync status=progress
  ```
* **Windows Laptops (BitLocker):** Clear TPM ownership in UEFI/BIOS (`Clear-Tpm`), delete the escrowed BitLocker recovery key from AD/Entra ID & vault, and run NVMe/BIOS Secure Erase (most business laptops—Dell/HP/Lenovo—include a built-in UEFI **Secure Wipe** utility).
* **Don't Forget BMC / Switch / Hypervisor Metadata:** Before disposing of a physical server or network appliance, **factory-reset IPMI / iDRAC / iLO** (removes VLAN IPs, local admin hashes, TLS keys, and SNMPv3 secrets) and clear UEFI BIOS passwords/Secure Boot custom keys.

### 3.4 Spinning HDDs (`ShredOS` / `nwipe`) & Failed Drives
* Boot **ShredOS** on an isolated wipe bench, run `nwipe` with **1-pass Zero/PRNG overwrite + 100% verification** (`verify=all`), and export the automatically generated **PDF Sanitization Certificate** (includes drive model, serial number, timestamps, and verification result).
* If a drive has bad sectors, fails `SMART`, or refuses controller erase commands, **do not donate or resell it**: physically destroy it via an authorized WEEE/RAEE vendor (DIN 66399 H-4/E-3 or higher) and archive the signed **Destruction Certificate** referencing the exact serial number.

---

## 4. Verification & Audit Evidence

Run these **read-only** checks after wiping (and archive the sanitization log / PDF certificate) for ISO/IEC 27001:2022 (`A.7.14`, `A.8.10`) and GDPR audits.

```bash
# 1. Confirm zero partition tables or filesystem signatures remain
lsblk -f /dev/nvme0n1
wipefs /dev/nvme0n1

# 2. Sample-read beginning and middle sectors to verify wiped/zeroed/random state (no readable headers/strings)
hexdump -C -n 512 /dev/nvme0n1

# 3. For NVMe sanitize, archive sanitize-log completion status (SSTAT completed successfully)
nvme sanitize-log /dev/nvme0
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Sanitization Execution** | `nvme sanitize-log` completed / ShredOS PDF PASS / WEEE Destruction Certificate | Timestamped PDF/log containing **Device Serial Number**, method, operator, and date |
| **Zero Residual Signatures** | `wipefs` empty; `hexdump` shows uniform zeros or post-crypto-erase ciphertext | Verification command output |
| **Key & Inventory Retirement** | AD/Entra computer object removed; BitLocker/LUKS keys purged; `reg-01`/`reg-07` updated to `Decommissioned` | Updated `reg-07-endpoint-fleet-inventory.csv` + ticket closure |
| **BMC / BIOS Reset** | IPMI/iDRAC/iLO reset to factory defaults | Operator sign-off on decommissioning ticket |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM & Active Directory:** Verify that decommissioned hosts are cleanly removed from Active Directory, Wazuh Manager (`/var/ossec/bin/manage_agents -r <ID>`), Zabbix, and backup schedules so they do not generate phantom "Agent Disconnected" alerts (`100108`) or stale AD computer accounts (`PROC-04`).
* **Asset Inventory Reconciliation (`ID.AM-01`):** Reconcile decommissioned serial numbers during quarterly asset reviews against `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv` and `reg-07-endpoint-fleet-inventory.csv`).

---

## 6. Rollback & Troubleshooting

1. **SATA drive reports `frozen` during `hdparm --security-erase`:** The system BIOS freezes SATA security commands at boot to block malware. Put the wipe host into brief sleep/suspend (`systemctl suspend`) and wake it—the SATA controller unfreezes—or hot-plug the SATA data cable on an AHCI bench, then re-verify `hdparm -I /dev/sdX | grep frozen`.
2. **NVMe drive rejects `nvme sanitize` (`Invalid Command Opcode`):** Older consumer NVMe drives lack the `sanitize` command; fall back to `nvme format /dev/nvme0n1 --ses=1 --force` (or physical destruction if high-sensitivity data was stored unencrypted).

**Common Pitfalls:**
* Running `shred` or `dd if=/dev/zero` on an SSD/NVMe drive and assuming it is purged (wear-leveling hides over-provisioned blocks from OS-level overwrites).
* Wiping the server OS drives while forgetting **iDRAC/iLO/IPMI** credentials, RAID controller metadata, or **external backup USB drives** sitting in a desk drawer.
* Returning a failed unencrypted server/NAS disk under manufacturer RMA without verifying whether the drive contained PII (if encrypted from day 1 with LUKS2/BitLocker, RMA risk is neutralized!).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 3.5 (`A.7.14`):** Approved decommissioning ticket opened and final backup / no-legal-hold status confirmed before wiping.
- [ ] **NIST SP 800-88 Execution:** Correct method applied (`nvme sanitize`/`format`, `hdparm` Secure Erase, Cryptographic Erase + key purge, ShredOS verified pass, or certified physical destruction).
- [ ] **Firmware & Keys Cleared:** IPMI/iDRAC/iLO factory-reset, TPM cleared, and all archived LUKS/BitLocker recovery keys destroyed.
- [ ] **Audit Trail & Inventory (`ID.AM-01`):** Sanitization/Destruction certificate (with serial number) archived; device removed from AD/Wazuh/Zabbix and marked `Decommissioned` in `ISO27001-open-toolkit` (`reg-01` / `reg-07`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [NAS & SAN Security](sec-stg-01-nas-san-security.md) · [Linux LUKS2 Encryption](../10-linux-core/sec-lnx-02-luks-encryption.md) · [Windows BitLocker & Security Policies](../20-windows-core/sec-win-02-bitlocker-policies.md) · [Windows Endpoints & EDR](../20-windows-core/sec-win-06-endpoints-workstations-edr.md)
* **Governance Registers:** [`ISO27001-open-toolkit` — `03-registers/reg-07-endpoint-fleet-inventory.csv`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/03-registers/reg-07-endpoint-fleet-inventory.csv) · [`pol-01-information-security.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/01-policies/pol-01-information-security.md)
* **Official Standards:** [NIST SP 800-88 Rev. 1 — Guidelines for Media Sanitization](https://csrc.nist.gov/pubs/sp/800/88/r1/final) · [ShredOS](https://github.com/PartialVolume/shredos.x86_64)

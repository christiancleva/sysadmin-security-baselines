---
id: SEC-XXX-00
title: "<Component / Technology> Hardening Baseline"
domain: "<00-hypervisors | 10-linux-core | 15-storage-nas | 20-windows-core | 30-services-applications | 40-network-connectivity | 50-soc-monitoring | 60-cloud-saas>"
priority: P0 # P0 (Critical) | P1 (Defense-in-Depth) | P2 (Optional)
status: draft # draft | stable | deprecated
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: YYYY-MM-DD
applies_to:
  - "<OS / Software version, e.g. Debian 12 / 13>"
  - "<OS / Software version, e.g. Proxmox VE 8.x / 9.x>"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-02", "POL-05"]
isms_procedure: ["PROC-05"]
isms_bridge: ["TECH-BRIDGE-01"]
iso_27001_2022: ["A.8.9", "A.8.20"]
# D.Lgs. 138/2024 Art. 24.2: a=risk/sec, b=incidents, c=BC/backup, d=supply-chain,
# e=acq/maint/vuln, f=effectiveness, g=hygiene/training, h=crypto, i=HR/access/assets, l=MFA
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.e"
  - "D.Lgs. 138/2024 Art. 24.2.i"
  - "D.Lgs. 138/2024 Art. 24.2.l"
# ACN Det. 379907/2025 - Annex 1 only (37 measures, Important Entities).
# Excludes Annex 2 (Essential Entities only): ID.AM-03, PR.AT-02, PR.IR-03, PR.PS-01, PR.PS-03, RC.CO-03.
acn_annex1: ["PR.AA-03", "PR.PS-02", "PR.IR-01"]
gdpr: ["Art. 32"]
cis_v8_1: ["4.1", "5.1"]
# Full NIST CSF 2.0 codes (PR.AA, PR.PS, PR.IR, PR.DS, DE.CM, DE.AE-02+, RS.*, RC.*)
nist_csf_2: ["PR.PS-01", "PR.AA-03", "PR.IR-01"]
tags:
  - hardening
  - baseline
  - "<technology-tag>"
---

# <Component / Technology> Hardening Baseline (`SEC-XXX-00`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-XX`, Procedures: `PROC-XX`, Technical Bridge: `TECH-BRIDGE-XX`, ISO/IEC 27001:2022: `A.8.x`, D.Lgs. 138/2024: `Art. 24.2.x`, ACN Annex 1: `PR.XX-XX`.

## 1. Objective & Scope

Briefly state what risk this baseline mitigates and which systems it covers.

* **In Scope:** `<e.g., Production hypervisor nodes, management interfaces>`
* **Out of Scope:** `<e.g., Guest VM internal OS hardening — see>` [Related Playbook](<../domain/related-playbook.md>)
* **Tested On:** `<Exact OS / software versions tested>`

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Test in staging first.** Apply these changes in a lab environment and take a verified backup or snapshot before modifying production systems. Keep an out-of-band console (IPMI/iDRAC/iLO/Proxmox noVNC/physical access) available in case of lockout.

* Administrative privileges (`root` / `sudo` / Domain Admin).
* Verified configuration backup or VM/host snapshot.
* Maintenance window scheduled (if service restarts are required).

---

## 3. Implementation Steps

### 3.1 `<Step Group 1 — e.g., Access Control & Authentication>`
Explain **why** this setting matters in 1–2 lines, then provide copy-pasteable commands or config snippets.

```bash
# Example command or configuration snippet
```

### 3.2 `<Step Group 2 — e.g., Encryption / Network Hardening>`
Explain **why** this setting matters, then provide the exact configuration.

```ini
# /etc/example/service.conf
setting = hardened_value
```

### 3.3 `<Step Group 3 — e.g., Service Hardening & Least Privilege>`
Validate syntax, apply changes, and reload affected services cleanly.

```bash
# Validate syntax before reloading
# systemctl reload <service>
```

---

## 4. Verification & Audit Evidence

Run these **read-only** commands to confirm the baseline is active and collect timestamped evidence for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# Read-only verification command(s)
```

* **Automated Audit Script (optional):** Reference the matching read-only script in [`ISO27001-open-toolkit` — `04-technical-bridge/snippets/`](https://github.com/christiancleva/ISO27001-open-toolkit/tree/main/04-technical-bridge/snippets) if applicable.

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| `<Control 1>` | `<Expected hardened state>` | Timestamped command output / config export |
| `<Control 2>` | `<Expected hardened state>` | Screenshot or log excerpt |

---

## 5. Monitoring & Alerting Integration

Document how this component feeds into the SOC and availability stack ([Wazuh Manager](<../50-soc-monitoring/sec-soc-01-wazuh-manager.md>) & Zabbix) and maps to the rules/templates in `ISO27001-open-toolkit/04-technical-bridge/snippets/`.

* **Wazuh SIEM:** `<Log path monitored, FIM paths, custom rule IDs (e.g. 100101–100109), or SCA policy>`
* **Zabbix:** `<Template or key availability/integrity trigger (e.g. service status, NTP drift, disk capacity)>`

---

## 6. Rollback & Troubleshooting

Steps to revert cleanly if a change breaks an application or locks out access:

1. `<Restore backup config file / revert GPO / boot previous kernel>`
2. `<Restart service and verify connectivity>`

**Common Pitfalls:**
* `<Known issue 1 and quick fix>`

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

Quick operational sign-off before promoting a hardened host/service to production:

- [ ] **CIS v8.1 `<X.Y>`:** `<Concrete verifiable check 1>`
- [ ] **CIS v8.1 `<X.Y>`:** `<Concrete verifiable check 2>`
- [ ] **CIS v8.1 `<X.Y>`:** `<Concrete verifiable check 3>`
- [ ] Baseline validated in staging, monitoring verified, and asset registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Related Playbook 1](<../domain/related-playbook-1.md>) · [Related Playbook 2](<../domain/related-playbook-2.md>)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/`](https://github.com/christiancleva/ISO27001-open-toolkit/tree/main/04-technical-bridge)
* **Vendor / Benchmark Docs:** `<Official documentation or CIS Benchmark reference>`

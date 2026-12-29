---
id: SEC-XXX-00
title: "<Component / Technology> Hardening Baseline"
domain: "<00-hypervisors | 10-linux-core | 20-windows-core | 30-services-applications | 40-network-connectivity | 50-soc-monitoring>"
priority: P0 # P0 (Critical) | P1 (Defense-in-Depth) | P2 (Optional)
status: draft # draft | stable | deprecated
version: "1.1.0"
last_review: 2026-12-29
applies_to:
  - "<OS / Software version, e.g. Debian 12/13>"
  - "<OS / Software version, e.g. Proxmox VE 8.x>"
# --- Governance & Compliance Mapping ---
isms_policy: ["POL-02", "POL-05"]
isms_procedure: ["PROC-05"]
iso27001: ["A.8.9", "A.8.20"]
nis2: ["Art. 21.2.a", "Art. 21.2.c"]
acn_measure: ["PR.PS-01", "PR.AA-03"]
gdpr: ["Art. 32"]
cis_v8: ["4.1", "5.1"]
nist_csf_2: ["PR.PS-01", "PR.AC-03"]
tags:
  - hardening
  - baseline
  - "<technology-tag>"
---

# <Component / Technology> Hardening Baseline (`SEC-XXX-00`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-XX`, Procedures: `PROC-XX`, ISO 27001:2022 Annex A: `A.8.x`.

## 1. Objective & Scope

Briefly state what risk this baseline mitigates and which systems it covers.

* **In Scope:** `<e.g., Production hypervisor nodes, management interfaces>`
* **Out of Scope:** `<e.g., Guest VM internal OS hardening (see 10-linux-core / 20-windows-core)>`
* **Tested On:** `<Exact versions tested>`

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Test in staging first.** Apply these changes in a lab environment and take a verified backup or snapshot before modifying production systems. Keep an out-of-band console (IPMI/iDRAC/iLO/physical access) available in case of lockout.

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
Apply changes and reload affected services cleanly.

```bash
# Validate syntax before restarting
# systemctl reload <service>
```

---

## 4. Verification & Audit Evidence

Run these **read-only** commands to confirm the baseline is active and collect evidence for ISO 27001 / NIS2 audits.

```bash
# Read-only verification command(s)
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| `<Control 1>` | `<Expected hardened state>` | Command output / config export (timestamped) |
| `<Control 2>` | `<Expected hardened state>` | Screenshot or log excerpt |

---

## 5. Monitoring & Alerting Integration

Document how this component feeds into the SOC/monitoring stack (`50-soc-monitoring`).

* **Wazuh SIEM:** `<Log path monitored, relevant rule IDs, or SCA policy>`
* **Zabbix:** `<Template or key availability/integrity trigger>`

---

## 6. Rollback & Troubleshooting

Steps to revert cleanly if a change breaks an application or locks out access:

1. `<Restore backup config file / revert GPO / boot previous kernel>`
2. `<Restart service and verify connectivity>`

**Common Pitfalls:**
* `<Known issue 1 and quick fix>`

---

## 7. CIS-Based Verification Checklist

- [ ] **CIS `<v8 X.Y>`:** `<Concrete verifiable check 1>`
- [ ] **CIS `<v8 X.Y>`:** `<Concrete verifiable check 2>`
- [ ] **CIS `<v8 X.Y>`:** `<Concrete verifiable check 3>`
- [ ] Configuration validated in staging and documented in asset inventory (`reg-01`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** `[[related-playbook-1]]`, `[[related-playbook-2]]`
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/`](https://github.com/christiancleva/ISO27001-open-toolkit/tree/main/04-technical-bridge)
* **Vendor / Benchmark Docs:** `<Official documentation or CIS Benchmark reference>`

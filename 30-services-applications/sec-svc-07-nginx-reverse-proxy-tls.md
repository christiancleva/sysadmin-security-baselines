---
id: SEC-SVC-07
title: "Nginx Reverse Proxy & TLS Hardening Baseline"
domain: "30-services-applications"
priority: P0
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Nginx 1.24+ / 1.26+ (Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-04", "POL-05"]
isms_procedure: ["PROC-01", "PROC-05"]
isms_bridge: ["TECH-BRIDGE-03"]
iso_27001_2022: ["A.8.9", "A.8.15", "A.8.20", "A.8.21", "A.8.22", "A.8.24"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.e"
  - "D.Lgs. 138/2024 Art. 24.2.h"
acn_annex1: ["PR.DS-02", "PR.IR-01", "PR.PS-04", "DE.CM-01"]
gdpr: ["Art. 32.1.a"]
cis_v8_1: ["3.10", "4.1", "8.2", "12.2", "12.3"]
nist_csf_2: ["PR.DS-02", "PR.IR-01", "PR.PS-01", "PR.PS-04", "DE.CM-01"]
tags:
  - hardening
  - baseline
  - nginx
  - tls
  - reverse-proxy
  - edge-security
---

# Nginx Reverse Proxy & TLS Hardening Baseline (`SEC-SVC-07`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-04` (Detection & Incidents), `POL-05` (Vulnerabilities & Network); Procedures: `PROC-01`, `PROC-05`; Technical Bridge: `TECH-BRIDGE-03`; ISO/IEC 27001:2022: `A.8.9`, `A.8.15`, `A.8.20`, `A.8.21`, `A.8.22`, `A.8.24`; D.Lgs. 138/2024: `Art. 24.2.a/e/h`; ACN Annex 1: `PR.DS-02`, `PR.IR-01`, `PR.PS-04`, `DE.CM-01`.

## 1. Objective & Scope

Nginx acts as the hardened TLS termination and reverse-proxy edge inside the DMZ, ensuring internal applications (ERP web portals, Docker services, internal dashboards) are never directly exposed to untrusted networks. This playbook enforces **TLS 1.2/1.3 (Mozilla Intermediate/Modern)**, **HTTP security headers**, **rate limiting & request size caps**, **server metadata hiding**, and **Wazuh access/error log monitoring**.

* **In Scope:** TLS 1.2/1.3 cipher suite hardening, automated certificate renewal (ACME/Certbot), HTTP security headers (HSTS, CSP, X-Content-Type-Options, Referrer-Policy), rate limiting, proxy header hygiene, and Wazuh/Zabbix integration.
* **Out of Scope:** Perimeter firewalling and Suricata IDS/IPS (see [Firewall Rules (pfSense / OPNsense)](../40-network-connectivity/sec-net-01-firewall-pfsense-opnsense.md)) and host firewall/Fail2Ban (see [Linux Firewall & Fail2Ban](../10-linux-core/sec-lnx-05-firewall-fail2ban.md)).
* **Tested On:** Nginx 1.24+ / 1.26+ on Debian 12 / 13 and Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Test HSTS and CSP carefully before enabling `includeSubDomains` or `preload`.** Submitting a domain to the browser HSTS Preload list is effectively permanent and will break any internal or legacy subdomain that still uses plain HTTP. Start with a shorter `max-age` (e.g., `86400`), verify all subdomains use HTTPS, and only then extend `max-age=31536000`.

* Root or `sudo` privileges on the DMZ reverse-proxy host.
* Valid TLS certificates (Let's Encrypt via Certbot/ACME or Internal CA) with automated renewal tested (`certbot renew --dry-run`).
* Backup of `/etc/nginx/` before modifying snippets or virtual hosts.

---

## 3. Implementation Steps

### 3.1 Global Hardening & Rate Limiting (`/etc/nginx/conf.d/00-hardening.conf`)
Hide Nginx version disclosure, enforce strict request timeouts/body limits, and define shared rate-limiting zones to mitigate brute-force and Layer-7 DoS floods:

```nginx
# /etc/nginx/conf.d/00-hardening.conf
server_tokens off;

# Request size & timeout hardening (adjust client_max_body_size per app if file uploads are required)
client_max_body_size 10M;
client_body_timeout 15s;
client_header_timeout 15s;
keepalive_timeout 30s;
send_timeout 15s;

# Rate limiting zones (apply per-location in server blocks)
limit_req_zone $binary_remote_addr zone=general_limit:10m rate=10r/s;
limit_req_zone $binary_remote_addr zone=login_limit:10m rate=5r/m;
limit_conn_zone $binary_remote_addr zone=conn_limit:10m;
limit_req_status 429;
```

### 3.2 TLS 1.2 / 1.3 Baseline (`/etc/nginx/snippets/ssl-hardening.conf`)
Follow the **Mozilla SSL Configuration Generator (Intermediate)** using forward-secret ECDHE/TLS 1.3 suites (no SSLv3, TLS 1.0, TLS 1.1, RC4, 3DES, or static RSA):

```nginx
# /etc/nginx/snippets/ssl-hardening.conf
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;

ssl_session_timeout 1d;
ssl_session_cache shared:SSL:10m;
ssl_session_tickets off;
```

*(Note: Because only ECDHE suites are enabled for TLS 1.2 and TLS 1.3 negotiates standard groups automatically, legacy `ssl_dhparam` files are unnecessary unless DHE suites are explicitly added.)*

### 3.3 Security Headers & Reverse Proxy Site Baseline (`/etc/nginx/snippets/security-headers.conf`)
Note that in Nginx, any `add_header` directive inside a `location` block **replaces** parent `server`-level `add_header` directives—include this snippet consistently where needed:

```nginx
# /etc/nginx/snippets/security-headers.conf
# Increase max-age to 31536000 (1 year) after validating all subdomains support HTTPS
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;
# Tailor CSP per application (start with Content-Security-Policy-Report-Only in staging)
add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'self';" always;
```

Redirect all plain HTTP (`80/tcp`) permanently to HTTPS (`301`), apply rate limiting on login endpoints, and strip upstream framework headers (`proxy_hide_header X-Powered-By;`). Always validate before reloading:

```bash
nginx -t && systemctl reload nginx
```

---

## 4. Verification & Audit Evidence

Run these **read-only** commands to verify Nginx syntax, TLS protocols/score, header enforcement, and version hiding for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Validate Nginx configuration syntax & inspect effective TLS settings
nginx -t
nginx -T 2>/dev/null | grep -E "server_tokens|ssl_protocols|ssl_ciphers|limit_req_zone"

# 2. Verify HTTP -> HTTPS redirect, hidden Server version, and security headers
curl -sI https://app.example.com | grep -iE "^(HTTP/|server:|strict-transport-security:|x-frame-options:|x-content-type-options:|content-security-policy:|referrer-policy:)"

# 3. Verify TLS 1.0 and TLS 1.1 are rejected (both must fail handshake)
openssl s_client -connect app.example.com:443 -tls1   </dev/null 2>&1 | grep -iE "protocol|alert|error"
openssl s_client -connect app.example.com:443 -tls1_1 </dev/null 2>&1 | grep -iE "protocol|alert|error"

# 4. Run full TLS audit (target: Grade A / A+ on testssl.sh or SSL Labs for public endpoints)
# testssl.sh --severity MEDIUM https://app.example.com
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **TLS 1.2 / 1.3 Only (`PR.DS-02`)** | TLS 1.0/1.1 handshake rejected; Grade A/A+ in `testssl.sh` | Timestamped `testssl.sh` or `openssl s_client` output |
| **Security Headers & Metadata** | `Server: nginx` (no version), HSTS, `nosniff`, `SAMEORIGIN`, CSP present | Output of `curl -sI` |
| **Rate Limiting Active** | `limit_req_zone` active; burst floods return `HTTP 429` | Sanitized `nginx -T` snippet |
| **Certificate Auto-Renewal** | `certbot renew --dry-run` succeeds with `> 15d` remaining validity | Renewal log / Zabbix cert expiry item |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM:** Ingest `/var/log/nginx/access.log` and `/var/log/nginx/error.log` on the DMZ host ([Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)). Wazuh includes native web attack rules under `31100–31199` (SQL injection **`31103`**, XSS **`31105`**, directory traversal **`31104`**, scanner bursts **`31151`**) and integrates cleanly with **Fail2Ban** (`nginx-limit-req`, `nginx-botsearch`) or **ModSecurity WAF** if deployed:

```xml
<!-- Wazuh Agent (/var/ossec/etc/ossec.conf) -->
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/nginx/access.log</location>
</localfile>
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/nginx/error.log</location>
</localfile>
```

* **Zabbix:** Monitor `nginx.service`, HTTPS endpoint availability (`IS-3` SLA tracking), TLS certificate days-to-expiry (Warning `< 21d`, Critical `< 7d`), and 5xx error spikes alongside [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml).

---

## 6. Rollback & Troubleshooting

1. **Application UI breaks (scripts/styles blocked) after enabling CSP:** Switch `Content-Security-Policy` temporarily to `Content-Security-Policy-Report-Only`, inspect browser console violations, and refine allowed origins without using wildcards (`*`).
2. **Legitimate users hit `HTTP 429 Too Many Requests`:** Raise `burst=` (e.g., `burst=30 nodelay`) on static asset locations while keeping strict `login_limit` (`5r/m`) exclusively on `/login` or `/api/auth` endpoints.
3. **Reload fails after editing a virtual host:** Run `nginx -t` to identify the exact file and line number, restore the backup file, and reload.

**Common Pitfalls:**
* Adding a single `add_header` inside a `location` block, which silently wipes all `server`-level security headers (`HSTS`, `X-Content-Type-Options`, etc.).
* Enabling HSTS `preload` before verifying every subdomain supports HTTPS.
* Terminating TLS at Nginx while proxying over plain HTTP across an untrusted shared LAN instead of a segregated DMZ-to-App VLAN (or mTLS/HTTPS to backend).

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 3.10:** TLS 1.2 & 1.3 only (`testssl.sh` Grade A/A+); HTTP `80/tcp` redirects `301` to HTTPS; automated certificate renewal verified.
- [ ] **CIS v8.1 4.1:** `server_tokens off`, request size/timeout limits set, and security headers (`HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `CSP`) verified via `curl -sI`.
- [ ] **CIS v8.1 12.2 / 12.3:** Reverse proxy isolated in DMZ VLAN; rate limiting active on login/API routes (`HTTP 429`).
- [ ] **CIS v8.1 8.2:** Nginx `access.log` and `error.log` ingested by Wazuh SIEM (`rules 31100+`); Zabbix monitoring HTTPS uptime & TLS certificate expiry.
- [ ] Baseline validated in staging and proxy registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [Docker Engine & Containers](sec-svc-06-docker-engine-containers.md) · [Firewall Rules (pfSense / OPNsense)](../40-network-connectivity/sec-net-01-firewall-pfsense-opnsense.md) · [Linux Firewall & Fail2Ban](../10-linux-core/sec-lnx-05-firewall-fail2ban.md) · [Linux Logging & Wazuh Agent](../10-linux-core/sec-lnx-07-logging-wazuh-agent.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/network-segmentation-firewall.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/network-segmentation-firewall.md)
* **Official Docs:** [Mozilla SSL Configuration Generator](https://ssl-config.mozilla.org/) · [CIS NGINX Benchmark](https://www.cisecurity.org/benchmark/nginx)

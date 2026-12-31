---
id: SEC-SVC-06
title: "Docker Engine & Container Security Hardening Baseline"
domain: "30-services-applications"
priority: P1
status: stable
version: "1.1.0"
owner: "System Administrator"
review_cycle: annual
last_updated: 2026-12-29
applies_to:
  - "Docker Engine 26+ / Docker Compose v2 (Debian 12 / 13, Ubuntu 22.04 / 24.04 LTS)"
# --- Governance & Compliance Mapping (aligned with ISO27001-open-toolkit) ---
isms_policy: ["POL-05", "POL-06"]
isms_procedure: ["PROC-05"]
isms_bridge: ["TECH-BRIDGE-01", "TECH-BRIDGE-06"]
iso_27001_2022: ["A.8.2", "A.8.8", "A.8.9", "A.8.20", "A.8.22", "A.8.25", "A.8.28"]
nis2_ref:
  - "D.Lgs. 138/2024 Art. 24.2.a"
  - "D.Lgs. 138/2024 Art. 24.2.d"
  - "D.Lgs. 138/2024 Art. 24.2.e"
acn_annex1: ["ID.RA-01", "PR.AA-05", "PR.IR-01", "PR.PS-02", "PR.PS-04", "PR.PS-06", "DE.CM-01"]
gdpr: ["Art. 32"]
cis_v8_1: ["4.1", "7.1", "16.1", "16.7"]
nist_csf_2: ["ID.RA-01", "PR.AA-05", "PR.IR-01", "PR.PS-01", "PR.PS-02", "PR.PS-04", "PR.PS-06", "DE.CM-01"]
tags:
  - hardening
  - baseline
  - docker
  - containers
  - supply-chain
  - linux
---

# Docker Engine & Container Security Hardening Baseline (`SEC-SVC-06`)

> [!NOTE]
> **Governance Link:** This playbook implements technical controls defined in [`ISO27001-open-toolkit`](https://github.com/christiancleva/ISO27001-open-toolkit) — Policies: `POL-05` (Vulnerabilities & Network), `POL-06` (Supply Chain & Cloud); Procedure: `PROC-05`; Technical Bridge: `TECH-BRIDGE-01`, `TECH-BRIDGE-06`; ISO/IEC 27001:2022: `A.8.2`, `A.8.8`, `A.8.9`, `A.8.20`, `A.8.22`, `A.8.25`, `A.8.28`; D.Lgs. 138/2024: `Art. 24.2.a/d/e`; ACN Annex 1: `ID.RA-01`, `PR.AA-05`, `PR.IR-01`, `PR.PS-02`, `PR.PS-04`, `PR.PS-06`, `DE.CM-01`.

## 1. Objective & Scope

Containers share the host Linux kernel; a privileged container, exposed Docker socket (`/var/run/docker.sock`), or unpatched base image can rapidly escalate into full host compromise. This playbook hardens the **Docker Daemon (`daemon.json`)**, enforces **least-privilege container runtimes** (non-root, `cap_drop: ALL`, `no-new-privileges`, `read_only`, resource limits), secures the **container image supply chain** (Trivy CVE scanning + digest pinning/Cosign), and integrates Docker event monitoring into **Wazuh (`docker-listener`)**.

* **In Scope:** `/etc/docker/daemon.json` hardening, Rootless / userns-remap options, UFW/port-binding safety, runtime flags, Trivy vulnerability scanning, and Wazuh `docker-listener` telemetry.
* **Out of Scope:** Dedicated `/var/lib/docker` partitioning (see [Linux Partitioning & File Systems](../10-linux-core/sec-lnx-01-partitioning-filesystems.md)), host firewall & Fail2Ban (see [Linux Firewall & Fail2Ban](../10-linux-core/sec-lnx-05-firewall-fail2ban.md)), and SQL Server container specifics (see [SQL Server on Docker](sec-svc-04-sql-server-docker.md)).
* **Tested On:** Docker Engine 26+ on Debian 12 / 13 and Ubuntu 22.04 / 24.04 LTS.

---

## 2. Prerequisites & Risk Warning

> [!CAUTION]
> **Beware the Docker + UFW bypass.** Publishing a port as `-p 8080:80` binds `0.0.0.0:8080` and inserts NAT rules that **bypass UFW `INPUT` rules**. Always bind internal services to loopback (`127.0.0.1:8080:80`) behind [Nginx Reverse Proxy & TLS](sec-svc-07-nginx-reverse-proxy-tls.md) or keep containers on internal Docker networks.
> **Never grant `/var/run/docker.sock` to untrusted containers or standard users** — access to the Docker socket is equivalent to host `root`.

* Root or `sudo` privileges on the Docker host.
* Dedicated volume mounted at `/var/lib/docker` (`SEC-LNX-01`).
* Verified backup of `/etc/docker/daemon.json` before restarting `docker.service`.

---

## 3. Implementation Steps

### 3.1 Docker Daemon Hardening (`/etc/docker/daemon.json`)
Disable default bridge Inter-Container Communication (`icc: false`), enforce `no-new-privileges`, enable `live-restore`, and cap JSON log rotation to prevent disk exhaustion:

```bash
cat << 'EOF' > /etc/docker/daemon.json
{
  "icc": false,
  "no-new-privileges": true,
  "live-restore": true,
  "userland-proxy": false,
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "20m",
    "max-file": "5"
  }
}
EOF

systemctl restart docker
```

* **Rootless Mode / User Namespace Remapping:** Where workload compatibility allows, run **Docker Rootless** (`dockerd-rootless-setuptool.sh install`) or enable `"userns-remap": "default"` so container UID 0 maps to an unprivileged host UID.
* **Docker Socket Hygiene:** Ensure `/var/run/docker.sock` is `0660 root:docker` and keep the `docker` group empty (or strictly restricted to named admins via `sudo`, reviewed quarterly per `PROC-04`). Never expose the Docker TCP API (`2375/tcp`) unencrypted.

### 3.2 Hardened Container Runtime Defaults (`compose.yml`)
Apply defense-in-depth to every production service: non-root `USER`, read-only root filesystem, dropped Linux capabilities, explicit CPU/memory/PID limits (local DoS mitigation), and loopback-only port bindings:

```yaml
services:
  app:
    image: registry.example.com/org/app@sha256:<pinned-digest>
    user: "10001:10001"
    read_only: true
    tmpfs:
      - /tmp:noexec,nosuid,size=64m
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    # Add back ONLY strictly required capabilities (e.g. NET_BIND_SERVICE if binding <1024)
    pids_limit: 128
    deploy:
      resources:
        limits:
          cpus: "1.0"
          memory: 512M
    ports:
      - "127.0.0.1:8080:8080"
```

### 3.3 Image Supply Chain Security (`PR.PS-02`, `PR.PS-06`, `ID.RA-01`)
* **Minimal Base Images & Digest Pinning:** Prefer official minimal/distroless or Alpine images and pin explicit version tags or immutable `@sha256:` digests rather than mutable `:latest`.
* **Pre-Deployment CVE Scanning (`Trivy`):** Scan images before deploying to production and fail/block deployments containing unpatched Critical/High CVEs beyond `POL-05` SLAs:
  ```bash
  trivy image --severity HIGH,CRITICAL --ignore-unfixed <image>:<tag>
  ```
* **Signature Verification (`Cosign`):** For signed upstream/internal OCI images, verify signatures with **Sigstore Cosign** (`cosign verify`) rather than deprecated legacy Docker Content Trust (Notary v1).

---

## 4. Verification & Audit Evidence

Run these **read-only** commands to audit daemon configuration, privileged containers, socket mounts, and exposed ports for ISO/IEC 27001:2022 and ACN/NIS2 audits.

```bash
# 1. Verify daemon.json & default bridge ICC disabled (expect com.docker.network.bridge.enable_icc=false)
cat /etc/docker/daemon.json
docker network inspect bridge --format '{{json .Options}}'

# 2. Check all containers for Privileged=true, host root user, or exposed docker.sock
docker ps -q | xargs -r docker inspect --format \
  '{{.Name}} | User={{.Config.User}} | Privileged={{.HostConfig.Privileged}} | ReadOnly={{.HostConfig.ReadonlyRootfs}} | CapDrop={{.HostConfig.CapDrop}}'

# 3. Audit containers mounting /var/run/docker.sock (expected: empty output)
docker ps -q | xargs -r docker inspect --format '{{.Name}}: {{range .Mounts}}{{.Source}} {{end}}' | grep "docker.sock" || echo "NO_DOCKER_SOCK_MOUNTS"

# 4. Audit published ports (confirm no unintended 0.0.0.0 exposures)
docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Ports}}"

# 5. Audit Docker group membership (PROC-04)
getent group docker
```

| Check | Expected Output | Audit Evidence to Archive |
| :--- | :--- | :--- |
| **Daemon Hardening** | `icc: false`, `no-new-privileges: true`, log limits configured | Sanitized `/etc/docker/daemon.json` + `docker network inspect bridge` |
| **Unprivileged Containers** | `Privileged=false`, non-root `User`, `CapDrop=[ALL]` | Timestamped output of `docker inspect` loop |
| **No Socket Exposure** | `NO_DOCKER_SOCK_MOUNTS` | Output of Step 3 |
| **Image CVE Scanning (`ID.RA-01`)** | Zero overdue Critical/High CVEs | Latest `trivy image` JSON/table report |

---

## 5. Monitoring & Alerting Integration

* **Wazuh SIEM (`docker-listener` Wodle):** Enable Wazuh's official **`docker-listener`** wodle on the Docker host (`/var/ossec/etc/ossec.conf`, requires `python3-docker` on the host) to monitor container lifecycle events, privileged starts, and interactive `docker exec` shells (Wazuh native rules `87900+` / `87924` / `87932`):

```xml
<!-- Wazuh Agent (/var/ossec/etc/ossec.conf) -->
<wodle name="docker-listener">
  <disabled>no</disabled>
  <interval>10m</interval>
  <attempts>5</attempts>
  <run_on_start>yes</run_on_start>
</wodle>
```

  Also monitor `/etc/docker/daemon.json` and `/usr/lib/systemd/system/docker.service` via Wazuh FIM (`<syscheck>`).
* **Zabbix:** Apply [`template_nis2_linux_compliance.yaml`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/snippets/zabbix/template_nis2_linux_compliance.yaml) alongside the Zabbix Docker Agent 2 template to monitor `docker.service`, container restart loops, and `/var/lib/docker` capacity (`85%`/`95%`).

---

## 6. Rollback & Troubleshooting

1. **Container fails to write temporary files with `read_only: true`:** Add targeted `tmpfs` mounts (e.g., `/tmp`, `/run`, `/var/cache/nginx`) rather than removing `read_only: true`.
2. **Legacy app fails after `cap_drop: [ALL]`:** Identify the exact missing capability (e.g., `CHOWN`, `SETUID`, `NET_BIND_SERVICE`) from container logs and grant only that specific capability via `cap_add`.
3. **Docker fails to start after editing `/etc/docker/daemon.json`:** Validate JSON syntax (`jq . /etc/docker/daemon.json`), restore the backup, and run `systemctl restart docker`.

**Common Pitfalls:**
* Using invalid `<docker-logs>` tags in Wazuh `ossec.conf` instead of `<wodle name="docker-listener">`.
* Mounting `/var/run/docker.sock` inside dashboard/management containers (e.g., Portainer/Watchtower) without strict network isolation and MFA.
* Forgetting to prune unused images/volumes (`docker system prune`) or cap `json-file` log size, filling `/var/lib/docker`.

---

## 7. Pre-Production Sign-Off Checklist (CIS v8.1)

- [ ] **CIS v8.1 4.1:** `/etc/docker/daemon.json` enforces `icc: false`, `no-new-privileges: true`, and `json-file` log size limits; `docker` group restricted.
- [ ] **CIS v8.1 16.7:** Production containers run non-root, unprivileged (`Privileged=false`), `cap_drop: ALL`, `read_only: true` (where supported), with CPU/RAM/PID limits and no `docker.sock` mounts.
- [ ] **CIS v8.1 7.1 / 16.1:** Images pinned to explicit versions/digests and scanned with **Trivy** prior to deployment (no overdue Critical/High CVEs).
- [ ] **Network Isolation:** Internal container ports bound to `127.0.0.1` or internal Docker networks (no accidental `0.0.0.0` bypass of UFW).
- [ ] **Monitoring:** Wazuh `docker-listener` wodle + FIM active; Zabbix monitoring `docker.service` and `/var/lib/docker` capacity.
- [ ] Baseline validated in staging and host registered in `ISO27001-open-toolkit` (`03-registers/reg-01-critical-assets.csv`).

---

## 8. References & Related Playbooks

* **Related Playbooks:** [SQL Server on Docker](sec-svc-04-sql-server-docker.md) · [Nginx Reverse Proxy & TLS](sec-svc-07-nginx-reverse-proxy-tls.md) · [Linux Partitioning & File Systems](../10-linux-core/sec-lnx-01-partitioning-filesystems.md) · [Linux Firewall & Fail2Ban](../10-linux-core/sec-lnx-05-firewall-fail2ban.md) · [Vulnerability Management (OpenVAS)](../50-soc-monitoring/sec-soc-03-vulnerability-mgmt-openvas.md)
* **Governance Bridge:** [`ISO27001-open-toolkit` — `04-technical-bridge/hardening-linux-and-ad.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/hardening-linux-and-ad.md) · [`04-technical-bridge/vulnerability-management-openvas.md`](https://github.com/christiancleva/ISO27001-open-toolkit/blob/main/04-technical-bridge/vulnerability-management-openvas.md)
* **Official Docs:** [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker) · [Wazuh Documentation — Monitoring Docker](https://documentation.wazuh.com/current/user-manual/capabilities/container-security/monitoring-docker.html) · [Aqua Trivy Documentation](https://trivy.dev/)

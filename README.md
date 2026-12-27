# Lorikeet Security Exporter

[![CI](https://github.com/Lorikeet-Security/lorikeet-security-exporter/actions/workflows/ci.yml/badge.svg)](https://github.com/Lorikeet-Security/lorikeet-security-exporter/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-0.2.0a2-blueviolet)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Status](https://img.shields.io/badge/status-alpha-orange)
![License](https://img.shields.io/badge/license-MIT-green)

A lightweight, scope-gated host posture exporter for the **Lorikeet Security** platform.

Deploy `lk-exporter` on internal hosts to continuously collect patch state, installed software, open ports/services, and npm supply-chain exposure, normalize findings into a single schema, and ship them over an outbound-only TLS channel—or expose them over MCP stdio to **Lory AI** / Claude Desktop.

---

## Features

- **Scope-gated by default** — Every target is checked against an explicit IP/CIDR/hostname allowlist before any collector runs.
- **Modular collectors**:
  - `discovery` — Local listening ports, service fingerprinting, port churn, plus npm manifest crawl (`OSV` CVE lookup + version-aware malicious-package detection).
  - `patch` — OS name, package manager, pending updates, and CVE mapping, routed to `/v1/patch` (with automatic fallback to `/v1/findings` on `404`).
  - `inventory` — Installed packages, running services, and OS/configuration drift.
  - `posture` — Patch-compliance rollup built on `patch` and `inventory` findings from the same cycle.
- **Remediation tracking** — Fingerprinted findings are tracked in `state_dir` (`LK_STATE_DIR`, `<config_dir>/.lk_state`, or `~/.lk_state`) and auto-closed after `auto_close_grace_cycles` absent cycles.
- **MCP stdio server** — Exposes 8 collection, scope, and mesh tools over stdio JSON-RPC (`lk-exporter mcp` or `lk-exporter run --agent-mode`).
- **Multi-agent mesh** — Optional `ThreadingHTTPServer` coordinator (`coordinator_port`) with `peer_secret` bearer auth and `https://` peer pulling (`peer_tls_verify` supported).
- **HMAC-signed webhooks & standalone JSON** — Fire per-cycle alerts above `severity_threshold`, or omit `platform_url` to stream NDJSON to stdout.

---

## Installation

**Requirements:** Python 3.11+

```bash
git clone https://github.com/Lorikeet-Security/lorikeet-security-exporter.git
cd lorikeet-security-exporter

python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .
```

For development (tests + lint):

```bash
pip install -e ".[dev]"
pytest -v
ruff check .
```

---

## Quick Start

Create `config.yaml`:

```yaml
scope:
  - 10.0.0.0/16
  - 192.168.50.0/24

platform_url: https://lorikeetsecurity.com/talon/ingest
license_key: ${LK_LICENSE_KEY}
agent_token: ${LK_AGENT_TOKEN}

interval: 6h
modules:
  - discovery
  - patch
  - inventory
  - posture
concurrency: 16
log_level: info

# Optional: state directory (defaults to LK_STATE_DIR -> <config_dir>/.lk_state -> ~/.lk_state)
# state_dir: /var/lib/lk-exporter

# Optional: multi-agent mesh (HTTPS required for peers)
# coordinator_port: 8765
# peer_secret: ${LK_PEER_SECRET}
# peer_tls_verify: true
# peers:
#   - https://10.1.0.5:8765

# Remediation tracking
auto_close_enabled: true
auto_close_grace_cycles: 2

# Optional: HMAC-signed webhooks
# webhooks:
#   - url: https://hooks.example.com/security
#     severity_threshold: high
#     secret: ${LK_WEBHOOK_SECRET}
```

Validate config, scope, and platform connectivity, then run:

```bash
lk-exporter validate --config config.yaml
lk-exporter run --once --config config.yaml
```

---

## CLI Commands

| Command | Description |
| ------- | ----------- |
| `lk-exporter run` | Start continuous scheduled collection (quiet one-line cycle summaries) |
| `lk-exporter run --once` | Run a single collection cycle and exit |
| `lk-exporter run --verbose` | Print full `INFO` logs and a per-cycle findings table |
| `lk-exporter run --agent-mode` | Run scheduled collection alongside the MCP stdio server |
| `lk-exporter mcp` | Run the MCP stdio server only (no background schedule) |
| `lk-exporter validate` | Validate config, scope, and platform license/reachability |
| `lk-exporter --test-config` | Quick validation check for default `config.yaml` |
| `lk-exporter --version` | Show version and licensing info |

Omit `platform_url` for standalone mode, which prints newline-delimited JSON findings to `stdout`:

```bash
lk-exporter run --once | jq .
```

---

## Configuration Reference

Environment variables override values in `config.yaml`.

| Setting | Env Var | Default | Description |
| ------- | ------- | ------- | ----------- |
| `scope` | — | *(required)* | Authorized IP addresses, CIDRs, or hostnames |
| `agent_id` | — | auto UUID | Stable agent identifier (persisted in `state_dir/agent.json`) |
| `state_dir` | `LK_STATE_DIR` | `<config_dir>/.lk_state` | Directory for finding state and `agent.json` |
| `platform_url` | `LK_PLATFORM_URL` | `""` | Base ingest URL (`/v1/patch` and `/v1/findings`); omit for stdout JSON |
| `license_key` | `LK_LICENSE_KEY` | `""` | Platform license key (`lk_lic_...`, required when `platform_url` is set) |
| `agent_token` | `LK_AGENT_TOKEN` | `""` | Platform agent token (`lk_agent_...`, required when `platform_url` is set) |
| `interval` | `LK_INTERVAL` | `6h` | Cadence (`continuous`, `30m`, `6h`, `24h`, etc.) |
| `modules` | — | all 4 | Enabled collectors: `discovery`, `patch`, `inventory`, `posture` |
| `concurrency` | `LK_CONCURRENCY` | `16` | Max parallel operations per cycle |
| `log_level` | `LK_LOG_LEVEL` | `info` | `info`, `debug`, `warn`, `error` |
| `coordinator_port` | `LK_COORDINATOR_PORT` | disabled | Bind port for peer coordinator HTTP API |
| `peer_secret` | `LK_PEER_SECRET` | `""` | Shared Bearer token for coordinator/peer auth |
| `peer_tls_verify` | — | `true` | Verify TLS certificates when pulling from `https://` peers |
| `peers` | — | `[]` | List of `https://` peer coordinator URLs |
| `auto_close_enabled` | — | `true` | Auto-close findings absent for `auto_close_grace_cycles` |
| `auto_close_grace_cycles` | — | `2` | Absent cycles required before auto-close |
| `webhooks` | — | `[]` | List of `{url, severity_threshold, secret}` alert targets |

---

## MCP Tools

When running `lk-exporter mcp` or `lk-exporter run --agent-mode`, 8 tools are exposed over stdio:

| Tool | Description |
| ---- | ----------- |
| `trigger_collection` | Run an on-demand collection cycle (all enabled modules or a named subset) |
| `get_findings` | Return findings from the latest cycle, optionally filtered by severity or module |
| `get_closed_findings` | Return findings auto-closed by remediation tracking |
| `get_status` | Agent health, scope summary, enabled modules, last cycle time, and severity counts |
| `validate_scope` | Check whether a host or IP is inside the configured allowlist |
| `list_scope` | List configured scope entries and estimated IP count |
| `list_peers` | Health and status of configured peer agents |
| `get_peer_findings` | Pull findings from one or all configured peer agents |

### Claude Desktop / Lory AI

```json
{
  "mcpServers": {
    "lk-exporter": {
      "command": "/path/to/lorikeet-security-exporter/.venv/bin/lk-exporter",
      "args": ["mcp", "--config", "/etc/lorikeet/config.yaml"]
    }
  }
}
```

---

## Architecture

```mermaid
flowchart LR
    SCHED["Scheduler"] --> SCOPE["Scope Enforcer"]
    SCOPE --> DISC["Discovery + Supply Chain"]
    SCOPE --> PATCH["Patch"]
    SCOPE --> INV["Inventory"]
    DISC --> POSTURE["Posture"]
    PATCH --> POSTURE
    INV --> POSTURE
    POSTURE --> SS["State Store (.lk_state)"]
    SS -->|"outbound TLS"| PLATFORM["Lorikeet Platform (/v1/patch, /v1/findings)"]
    SS -->|"HMAC POST"| WH["Webhooks"]
    SCHED <-->|"MCP stdio"| AI["Lory AI / Claude Desktop"]
    SCHED <-->|"HTTPS mesh"| PEERS["Peer Exporters"]
```

---

## Deployment

### Systemd

```ini
[Unit]
Description=Lorikeet Security Exporter
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=lk-exporter
WorkingDirectory=/opt/lk-exporter
EnvironmentFile=/opt/lk-exporter/.env
ExecStart=/opt/lk-exporter/.venv/bin/lk-exporter run --config /opt/lk-exporter/config.yaml
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
```

### Docker

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY . .
RUN pip install -e . --no-cache-dir
VOLUME ["/app/.lk_state"]
ENTRYPOINT ["lk-exporter"]
CMD ["run", "--config", "/app/config.yaml"]
```

---

## Security & Authorization

> **Authorized use only.** Deploy `lk-exporter` only on networks you own or are contractually authorized to assess.

- **Hard scope gate** — Out-of-scope targets are rejected before collection.
- **Outbound-only** — The exporter initiates all platform connections over TLS; the platform never connects inbound.
- **Secrets via env** — Pass `LK_LICENSE_KEY`, `LK_AGENT_TOKEN`, `LK_PEER_SECRET`, and `LK_WEBHOOK_SECRET` via environment variables or a secret manager rather than committing them to config files.

---

## License

MIT License — Copyright (c) Lorikeet Corp (operating as Lorikeet Security). See [LICENSE](LICENSE). Hosted platform ingest and license keys (`lk_lic_...`) are separate commercial offerings.

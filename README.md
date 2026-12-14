# shadow-ai-scanner

[![CI](https://github.com/SalmanAhmed148/shadow-ai-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/SalmanAhmed148/shadow-ai-scanner/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Passive, offline-first network log scanner that discovers unsanctioned AI services and internal shadow LLM servers from DNS, TLS SNI, HTTP proxy, and flow telemetry.

## Why It Exists

Employees routinely paste source code, customer records, and internal documents into consumer chatbots, AI coding assistants, and self-hosted LLM servers without IT visibility. `shadow-ai-scanner` inspects existing network logs—requiring zero endpoint agents, zero ML/GPU dependencies, and zero cloud API calls—to produce a risk-ranked AI inventory and governance report.

## Live Demo

![Shadow-AI Scanner CLI Demo](assets/demo.gif)

## Features

* **Multi-Source Log Support:** Parses Zeek (`dns.log`, `ssl.log`, `http.log`, `conn.log`), Suricata (`eve.json`), Pi-hole/`dnsmasq`, Unbound, and Squid `access.log` (including rotated `.gz` archives).
* **Curated Fingerprint Database (`data/fingerprints.yaml`):** Covers 50 external AI services (consumer chat, coding assistants, model APIs, media generators, enterprise AI) and 11 internal RFC1918 LLM runtimes (Ollama, vLLM, LM Studio, LiteLLM, Open WebUI, ComfyUI).
* **Custom Governance Policy (`examples/policy.yaml`):** Classify discovered services into `approved`, `restricted`, `prohibited`, or `unapproved` to reflect real corporate AI policies.
* **Stateful `--diff` Mode:** SQLite state tracking (`first_seen`, `last_seen`, per-host history) so scheduled `cron` or `systemd` runs alert only when new AI services or new source hosts appear.
* **Multiple Output Formats:** Rich terminal tables, structured JSON (`--json-out`), Markdown (`--md-out`), and standalone HTML (`--html-out`).

## Quickstart

```bash
git clone https://github.com/SalmanAhmed148/shadow-ai-scanner.git
cd shadow-ai-scanner
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

# Run the built-in synthetic enterprise demo
shadow-ai-scanner demo
```

## HTML Governance Report Preview

![HTML Governance Report](assets/html-report.png)

## Usage Examples

### 1. Audit Network Logs with a Governance Policy

```bash
shadow-ai-scanner scan \
  --zeek-dir /opt/zeek/logs/current \
  --suricata /var/log/suricata/eve.json \
  --policy examples/policy.yaml \
  --md-out report.md \
  --html-out report.html
```

### 2. Stateful Scheduled Monitoring (`--diff`)

Run via `cron` or a `systemd` timer to alert only when a previously unseen AI service or internal shadow LLM server appears:

```bash
shadow-ai-scanner scan \
  --zeek-dir /opt/zeek/logs/current \
  --dns-log /var/log/pihole/pihole.log \
  --state-db /var/lib/shadow-ai/state.db \
  --diff \
  --json-out alerts.json
```

### 3. Save Synthetic Demo Logs & Reports Locally

```bash
shadow-ai-scanner demo --out-dir ./demo_output
```

## Architecture & Detection Logic

1. **Streaming Parsers:** Reads Zeek TSV/JSON logs, Suricata EVE JSON, DNS query logs, and Squid proxy logs line-by-line into a unified `NetworkObservation` schema.
2. **False-Positive Guardrails:**
   * External AI services are matched strictly on **DNS query names**, **TLS ClientHello SNI**, and **HTTP `Host` headers**—never on external IP addresses, which frequently sit behind shared CDNs.
   * Internal shadow LLMs are matched only on **RFC1918 private destinations** using scored `(port + HTTP API path)` signatures so standard internal web apps on ports `3000`, `5000`, `8000`, or `8080` are not falsely flagged.
3. **Policy & State Evaluation:** Applies optional organization policy rules and updates SQLite state history before rendering reports.

## Telemetry Coverage & Known Limitations

* **Encrypted DNS & ECH:** Passive DNS and TLS SNI inspection cannot observe DNS-over-HTTPS (DoH), DNS-over-TLS (DoT), or TLS Encrypted Client Hello (ECH) unless a TLS-inspecting web proxy is deployed.
* **Loopback Inference:** Local models bound strictly to `127.0.0.1` do not traverse network taps; internal LLM detection identifies servers reachable across RFC1918 private subnets.

## Project Structure

```text
shadow-ai-scanner/
├── .github/workflows/
│   └── ci.yml                   # Automated pytest CI on push & pull requests
├── assets/
│   ├── demo.gif                 # Terminal walkthrough of demo & --diff mode
│   └── html-report.png          # Standalone HTML governance report preview
├── data/
│   └── fingerprints.yaml        # 50 external AI services + 11 internal LLM signatures
├── examples/
│   └── policy.yaml              # Sample approved/restricted/prohibited policy
├── src/shadow_ai_scanner/
│   ├── cli.py                   # CLI entrypoints (scan, demo)
│   ├── demo.py                  # Synthetic multi-source enterprise log generator
│   ├── engine.py                # Fingerprint matcher, policy evaluator, RFC1918 scorer
│   ├── models.py                # Core dataclasses
│   ├── report.py                # Markdown and standalone HTML report renderers
│   ├── state.py                 # SQLite state persistence for --diff mode
│   └── parsers/
│       ├── zeek.py              # Zeek dns, ssl, http, conn parser (TSV & JSON)
│       ├── suricata.py          # Suricata eve.json parser
│       └── dns_proxy.py         # Pi-hole/dnsmasq, Unbound, and Squid parser
└── tests/
    └── test_scanner.py          # Pytest verification & edge-case test suite
```

## Contributing

Contributions to `data/fingerprints.yaml` (new AI providers, updated API/SNI endpoints, or local LLM runtime paths) are welcome. Please avoid broad root domains or shared CDN hosts that could introduce false positives.

## License

MIT
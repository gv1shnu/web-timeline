# web-timeline

![Python](https://img.shields.io/badge/python-3-3776AB)
![Flask](https://img.shields.io/badge/flask-3-3BABC3)
![Scanning](https://img.shields.io/badge/scanning-ProjectDiscovery%20suite-8250DF)
![Testing](https://img.shields.io/badge/testing-sqlmap%20%2B%20dalfox-B22222)
![Reports](https://img.shields.io/badge/reports-Jinja2-B41717)

A staged web security testing pipeline for authorised lab use. Given one or more target domains, it runs external recon, scanning, and exploitation tools in order and outputs a normalized `results.json` and an HTML report (`report.html`). You can run it from the CLI (`recon.py`) or a local Flask dashboard (`serve.py`).

> **Authorised use only.** Only run `web-timeline` against systems you own or have explicit written permission to test (such as a local lab or an authorised engagement). Active and offensive modes send real scan and attack traffic. You are responsible for staying in scope and complying with applicable laws.

![web-timeline dashboard](docs/screenshot.png)

## How it works

The pipeline runs 16 stages grouped into three permission tiers:

1. **Passive** (default): subdomain discovery (`subfinder`, `assetfinder`, `amass`, `crt.sh`), DNS resolution (`dnsx`), HTTP probing (`httpx`), crawling (`katana`, `waybackurls`, `gau`), screenshots (`gowitness`), public CVE/PoC lookup (`searchsploit`, `trickest/cve`), and cross-stage correlation (`correlate`).
2. **Active** (`--active`): port and service scanning (`naabu`, `nmap`), template vulnerability scanning (`nuclei`), SQLi detection (`sqlmap --batch --smart`), and XSS detection (`dalfox`).
3. **Offensive** (`--exploit`, implies `--active`): SQLi data extraction (`sqlmap --dump`), XSS confirmation (`dalfox`), online login testing (`hydra`), vetted CVE nuclei templates + staged PoC/Metasploit manifests (`exploit_run`), and hash cracking (`john`).

Each stage is gated by the selected tier ceiling and skips automatically if its tier is not enabled or its external binary is missing. Configuration options live in [`config.yaml`](config.yaml). See [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md) for stage details.

## Setup

```bash
# 1. Install external CLI tools (macOS Homebrew + Go)
bash scripts/install_tools.sh

# 2. Install Python dependencies (PyYAML, Jinja2, Flask)
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt

# 3. Check which external tools are available
./.venv/bin/python recon.py --list-tools
```

## How to run it

CLI:

```bash
# Passive recon (default)
./.venv/bin/python recon.py example.com

# Active scanning (requires confirmation or --yes)
./.venv/bin/python recon.py example.com --active

# Offensive tier (requires confirmation or --yes)
./.venv/bin/python recon.py -f domains.txt -c config.yaml -o output --exploit --yes
```

Web dashboard:

```bash
./.venv/bin/python serve.py            # http://127.0.0.1:8765
```

Results are written to `output/<target>/<timestamp>/` (`results.json`, `report.html`, and per-stage logs).

## Known limits

- **No automated test suite** is included yet; parser and stage behaviour is verified manually.
- **Tool-dependent**: output parsing relies on the current CLI/JSON output of external tools (`nuclei`, `sqlmap`, `dalfox`, `httpx`, etc.); missing tools cause their stage to be skipped.
- **No network-side scope enforcement**: subdomains are filtered against the target domain list, but the tool does not block you from entering an out-of-scope target.
- **Sequential execution**: stages run one after another rather than concurrently.
- **Dashboard is a local dev server**: `serve.py` binds to `127.0.0.1` using Flask's built-in server and should not be exposed to untrusted networks.
- **Heuristic auth & unranked crawl URLs**: `auth_attack` only auto-detects HTTP Basic (401) and WordPress logins without a custom `auth_form`, and `crawl` URLs are not ranked before applying `sqli_max_urls` / `xss_max_urls` caps.

## Licence

[MIT](LICENSE)

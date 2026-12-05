# Web Reconnaissance Tool

An asynchronous Python reconnaissance tool for gathering DNS records, passive subdomains, live HTTP/HTTPS hosts, technology fingerprints, and HTTP security header audits on authorized target domains.

## Features

- **DNS Enumeration:** Fetches `A`, `MX`, `NS`, and `TXT` records.
- **Passive Subdomain Discovery:** Queries Certificate Transparency logs (`crt.sh`).
- **Async Live Host Probing:** Fast concurrent HTTP/HTTPS probing with `aiohttp`.
- **Technology Fingerprinting:** Wappalyzer-style detection via headers, HTML patterns, and cookies.
- **Security Headers Audit:** Identifies present and missing HTTP security headers.
- **JSON Export:** Saves structured scan output to `<target>_recon.json`.

## Installation

```bash
git clone https://github.com/asamullahesafzai/web-recon-tool.git
cd web-recon-tool
pip install -r requirements.txt
```

## Usage

```bash
python recon.py
```
Enter the target domain when prompted (e.g., `example.com`).

## Legal Disclaimer

This tool is intended strictly for authorized security testing, research, and educational purposes. Only scan domains you own or have explicit written permission to test.

## Author

Asamullah ([@asamullahesafzai](https://github.com/asamullahesafzai))


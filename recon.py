import asyncio
import json
from datetime import datetime
import aiohttp
import dns.resolver
from analyzer import TechAndHeaderAnalyzer


class ReconTool:
    def __init__(self, domain: str, concurrency: int = 20):
        self.domain = domain
        self.semaphore = asyncio.Semaphore(concurrency)
        self.analyzer = TechAndHeaderAnalyzer()
        self.results = {
            "target": domain,
            "timestamp": datetime.now().isoformat(),
            "dns_records": {},
            "subdomains": [],
            "live_hosts": [],
        }

    def get_dns_records(self):
        for rtype in ["A", "MX", "NS", "TXT"]:
            try:
                answers = dns.resolver.resolve(self.domain, rtype)
                self.results["dns_records"][rtype] = [rdata.to_text() for rdata in answers]
            except Exception:
                self.results["dns_records"][rtype] = []

    async def fetch_passive_subdomains(self, session: aiohttp.ClientSession):
        url = f"https://crt.sh/?q=%.{self.domain}&output=json"
        try:
            async with session.get(url, timeout=15) as response:
                if response.status == 200:
                    data = await response.json(content_type=None)
                    subs = set()
                    for entry in data:
                        name = entry.get("name_value", "")
                        for sub in name.split("\n"):
                            sub = sub.strip().lower()
                            if "*" not in sub and sub.endswith(self.domain):
                                subs.add(sub)
                    self.results["subdomains"] = sorted(subs)
        except Exception as e:
            print(f"[!] Subdomain fetch error: {e}")

    async def probe_host(self, session: aiohttp.ClientSession, host: str):
        async with self.semaphore:
            for protocol in ["https", "http"]:
                url = f"{protocol}://{host}"
                try:
                    async with session.get(url, timeout=8, allow_redirects=True) as resp:
                        html = await resp.text(errors="ignore")
                        cookies = [
                            f"{c.key}={c.value}" for c in resp.cookies.values()
                        ]
                        headers_dict = dict(resp.headers)

                        technologies = self.analyzer.detect_technologies(
                            headers=headers_dict,
                            html=html[:200000],
                            cookies=cookies,
                        )
                        security_headers = self.analyzer.analyze_security_headers(
                            headers=headers_dict
                        )

                        self.results["live_hosts"].append({
                            "url": str(resp.url),
                            "status": resp.status,
                            "server": headers_dict.get("Server", "Unknown"),
                            "technologies": technologies,
                            "security_headers": security_headers,
                        })
                        break
                except Exception:
                    continue

    async def run(self):
        print(f"[*] Starting Recon on: {self.domain}")
        self.get_dns_records()

        connector = aiohttp.TCPConnector(limit=20)
        async with aiohttp.ClientSession(connector=connector) as session:
            await self.fetch_passive_subdomains(session)
            # Always include the apex domain so it gets probed even if crt.sh omits it.
            hosts = sorted(set(self.results["subdomains"]) | {self.domain})
            self.results["subdomains"] = hosts
            print(f"[+] Found {len(hosts)} hosts to probe (including apex domain).")

            tasks = [self.probe_host(session, host) for host in hosts]
            await asyncio.gather(*tasks)

        filename = f"{self.domain}_recon.json"
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(self.results, f, indent=4)
        print(f"[+] Recon complete! Saved to {filename}")


if __name__ == "__main__":
    try:
        target = input("Enter target domain: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
        raise SystemExit(1)
    if not target:
        print("No domain provided.")
        raise SystemExit(1)
    try:
        asyncio.run(ReconTool(target).run())
    except KeyboardInterrupt:
        print("\nCancelled.")
        raise SystemExit(1)

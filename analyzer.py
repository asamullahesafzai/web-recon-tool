import re


class TechAndHeaderAnalyzer:
    TECH_SIGNATURES = {
        "Cloudflare": {
            "headers": {"server": r"cloudflare", "cf-ray": r".+"},
            "html": [],
            "cookies": [r"__cf_bm", r"cf_clearance"],
        },
        "Nginx": {
            "headers": {"server": r"nginx"},
            "html": [],
            "cookies": [],
        },
        "Apache": {
            "headers": {"server": r"apache"},
            "html": [],
            "cookies": [],
        },
        "PHP": {
            "headers": {"x-powered-by": r"php"},
            "html": [],
            "cookies": [r"PHPSESSID"],
        },
        "Express / Node.js": {
            "headers": {"x-powered-by": r"express"},
            "html": [],
            "cookies": [r"connect\.sid"],
        },
        "WordPress": {
            "headers": {"x-pingback": r"xmlrpc\.php"},
            "html": [r"/wp-content/", r"/wp-includes/"],
            "cookies": [r"wordpress_logged_in_"],
        },
        "React": {
            "headers": {},
            "html": [r"data-reactroot", r"__REACT_DEVTOOLS_GLOBAL_HOOK__", r"react\.production\.min\.js"],
            "cookies": [],
        },
        "Next.js": {
            "headers": {"x-powered-by": r"next\.js"},
            "html": [r"/_next/static/", r"__NEXT_DATA__"],
            "cookies": [],
        },
        "Laravel": {
            "headers": {},
            "html": [],
            "cookies": [r"laravel_session", r"XSRF-TOKEN"],
        },
    }

    SECURITY_HEADERS = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ]

    def detect_technologies(self, headers: dict, html: str, cookies: list[str]) -> list[str]:
        lower_headers = {k.lower(): v for k, v in headers.items()}
        cookie_str = "; ".join(cookies)
        detected = set()

        for tech, rules in self.TECH_SIGNATURES.items():
            matched = False

            for h_name, pattern in rules.get("headers", {}).items():
                val = lower_headers.get(h_name, "")
                if re.search(pattern, val, re.IGNORECASE):
                    matched = True
                    break

            if not matched:
                for pattern in rules.get("html", []):
                    if re.search(pattern, html, re.IGNORECASE):
                        matched = True
                        break

            if not matched:
                for pattern in rules.get("cookies", []):
                    if re.search(pattern, cookie_str, re.IGNORECASE):
                        matched = True
                        break

            if matched:
                detected.add(tech)

        return sorted(detected)

    def analyze_security_headers(self, headers: dict) -> dict:
        lower_headers = {k.lower(): v for k, v in headers.items()}
        present = {}
        missing = []

        for sec_header in self.SECURITY_HEADERS:
            key = sec_header.lower()
            if key in lower_headers:
                present[sec_header] = lower_headers[key]
            else:
                missing.append(sec_header)

        return {
            "present": present,
            "missing": missing,
        }

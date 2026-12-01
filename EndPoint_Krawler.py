
#!/usr/bin/env python3
"""
CRAWLER v1 — URL ENDPOINT Scanner
BY DATIX

Features:
1. Crawl same-host URLs containing any query parameter (query string includes =).
2. Resolve and display target IP addresses.
3. Discover common public paths with color-coded HTTP statuses.
4. Save the parameter URL wordlist and crawler report separately.
5. Select individual URLs for SQLmap testing.
6. Customize SQLmap database selection and test options.
7. Save SQLmap output in output/sqlmap_logs/.
"""

import os
import re
import sys
import time
import socket
import threading
import shutil
import subprocess
import warnings
from pathlib import Path
from collections import deque
from urllib.parse import urljoin, urlparse, urldefrag, urlunparse

try:
    import requests
    from bs4 import BeautifulSoup
    from bs4 import XMLParsedAsHTMLWarning

    warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)

except ImportError:
    print("\033[1;91m[!] Missing dependencies.\033[0m")
    print("    Activate your virtual environment and run:")
    print("    python -m pip install requests beautifulsoup4")
    sys.exit(1)


# ================================================================
# BANNER
# ================================================================

BANNER = r"""
 ██████╗██████╗  █████╗ ██╗    ██╗██╗     ███████╗██████╗
██╔════╝██╔══██╗██╔══██╗██║    ██║██║     ██╔════╝██╔══██╗
██║     ██████╔╝███████║██║ █╗ ██║██║     █████╗  ██████╔╝
██║     ██╔══██╗██╔══██║██║███╗██║██║     ██╔══╝  ██╔══██╗
╚██████╗██║  ██║██║  ██║╚███╔███╔╝███████╗███████╗██║  ██║
 ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚══════╝╚══════╝╚═╝  ╚═╝

        ╔════════════════════════════════════════════════════════════════════════════╗
        ║    C R A W L E R  ·  U R L   S C A N N E R.   AUTHORIZED TARGETS ONLY.     ║
        ║                                  by DATIX                                  ║
        ╚════════════════════════════════════════════════════════════════════════════╝
"""

C = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[1;91m",
    "green": "\033[1;92m",
    "yellow": "\033[1;93m",
    "blue": "\033[1;94m",
    "magenta": "\033[1;95m",
    "cyan": "\033[1;96m",
    "white": "\033[1;97m",
}

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (compatible; Crawler-Datix/11.0)"
    ),
    "Accept": (
        "text/html,application/xhtml+xml,application/xml,"
        "text/plain;q=0.9,*/*;q=0.8"
    ),
    "Accept-Language": "en-US,en;q=0.9",
}

TIMEOUT = 10
DELAY = 0.3
MAX_BODY = 2_000_000

OUTPUT_DIR = Path("output")
WORDLIST_FILE = OUTPUT_DIR / "parameter_urls.txt"
REPORT_FILE = OUTPUT_DIR / "crawler_report.txt"
SQLMAP_LOG_DIR = OUTPUT_DIR / "sqlmap_logs"

SENSITIVE_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/sitemap_index.xml",
    "/login",
    "/login/",
    "/login.php",
    "/login.html",
    "/signin",
    "/sign-in",
    "/user/login",
    "/account/login",
    "/admin",
    "/admin/",
    "/admin/login",
    "/admin/login.php",
    "/administrator",
    "/administrator/",
    "/wp-login.php",
    "/wp-admin/",
    "/dashboard",
    "/manage",
    "/management",
    "/portal",
    "/controlpanel",
    "/cpanel",
    "/phpmyadmin/",
    "/server-status",
    "/api/",
    "/api/docs",
    "/swagger/",
    "/swagger-ui/",
    "/openapi.json",
    "/.well-known/security.txt",
    "/security.txt",
    "/humans.txt",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
    "/favicon.ico",
]


# ================================================================
# DISPLAY HELPERS
# ================================================================

def c(text, colour):
    return f"{C.get(colour, '')}{text}{C['reset']}"


def hr(ch="─", n=72, col="magenta"):
    print(c(ch * n, col))


def clear():
    os.system("cls" if os.name == "nt" else "clear")


def banner():
    clear()
    print(c(BANNER, "cyan"))
    hr("═", 72, "magenta")
    print(c(
        "  Use ONLY on domains you own or have written permission to test.",
        "yellow"
    ))
    hr("═", 72, "magenta")


def ask(label, default=None):
    suffix = f" [{default}]" if default is not None else ""
    value = input(c(f"  {label}{suffix}: ", "cyan")).strip()
    return value or (default if default is not None else "")


def pause():
    input(c("\n  Press Enter to continue...", "dim"))


def status_colour(status):
    if status == "ERR" or status is None:
        return "red"

    if isinstance(status, int):
        if 200 <= status < 300:
            return "green"
        if status in (301, 302, 303, 307, 308):
            return "yellow"
        if 300 <= status < 400:
            return "yellow"
        if status in (401, 403):
            return "yellow"
        if status == 404 or status >= 500:
            return "red"
        if 400 <= status < 500:
            return "red"

    return "white"


def status_label(status):
    if status == "ERR":
        return "UNREACHABLE"
    if status == 200:
        return "200 OK"
    if isinstance(status, int) and 300 <= status < 400:
        return f"{status} REDIRECT"
    if status == 404:
        return "404 NOT FOUND"
    if status == 403:
        return "403 FORBIDDEN"
    if status == 401:
        return "401 UNAUTHORIZED"
    if isinstance(status, int):
        return f"{status} HTTP"
    return str(status)


# ================================================================
# URL VALIDATION AND TARGET DETAILS
# ================================================================

def prepare_target(target):
    target = target.strip()

    if not target:
        raise ValueError("No domain or URL entered.")

    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    parsed = urlparse(target)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid HTTP or HTTPS domain/URL.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not allowed.")

    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid port in target URL.")

    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid port.")

    normalized = urlunparse((
        parsed.scheme.lower(),
        parsed.netloc.lower(),
        parsed.path or "/",
        "",
        parsed.query,
        ""
    ))

    return normalized, parsed.netloc.lower()


def resolve_target_ips(url):
    hostname = urlparse(url).hostname

    if not hostname:
        return []

    try:
        results = socket.getaddrinfo(
            hostname, None, type=socket.SOCK_STREAM
        )
        return sorted({item[4][0] for item in results})
    except (socket.gaierror, OSError):
        return []


def normalize(raw, base):
    if not raw:
        return None

    raw = raw.strip().strip("'\"<>()[]{}")

    if raw.lower().startswith((
        "javascript:", "mailto:", "tel:", "data:", "#", "about:"
    )):
        return None

    try:
        full = urljoin(base, raw)
        full, _ = urldefrag(full)
        parsed = urlparse(full)

        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return None

        if parsed.username or parsed.password:
            return None

        path = re.sub(
            r" ",
            "%20",
            parsed.path
        )

        return urlunparse((
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            path,
            parsed.params,
            parsed.query,
            ""
        ))

    except (ValueError, UnicodeError):
        return None


def same_domain(url, target_netloc):
    try:
        return urlparse(url).netloc.lower() == target_netloc.lower()
    except ValueError:
        return False


# ================================================================
# HTTP AND HTML LINK EXTRACTION
# ================================================================

def fetch(url, allow_redirects=True):
    try:
        return requests.get(
            url,
            headers=HEADERS,
            timeout=TIMEOUT,
            allow_redirects=allow_redirects,
            stream=True
        )
    except requests.RequestException:
        return None


def get_content(response):
    chunks = []
    total = 0

    try:
        for chunk in response.iter_content(chunk_size=16384):
            if not chunk:
                continue

            remaining = MAX_BODY - total
            if remaining <= 0:
                break

            chunk = chunk[:remaining]
            chunks.append(chunk)
            total += len(chunk)

        encoding = response.encoding or "utf-8"
        return b"".join(chunks).decode(encoding, errors="replace")

    except (requests.RequestException, UnicodeError):
        return ""


# Match any URL whose query string contains an equals sign.
# Examples: ?id=1, ?cat=books, ?page=2, ?product_id=5, ?action=view
def has_query_parameter(url):
    try:
        return "=" in urlparse(url).query
    except (ValueError, TypeError):
        return False


def links_from(html, base):
    found = set()

    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return found

    for tag in soup.find_all(True):
        for attr in (
            "href", "src", "action", "data-href", "data-url",
            "data-src", "formaction", "poster", "cite"
        ):
            value = tag.get(attr)

            if value:
                url = normalize(value, base)
                if url:
                    found.add(url)

        onclick = tag.get("onclick", "")

        for match in re.findall(
            r"""['"]((?:https?://|/)[^'"<> ]*)['"]""",
            onclick,
            re.IGNORECASE
        ):
            url = normalize(match, base)
            if url:
                found.add(url)

    for tag in soup.find_all("meta"):
        if (tag.get("http-equiv") or "").lower() == "refresh":
            match = re.search(
                r"""url\s*=\s*['"]?([^'";]+)""",
                tag.get("content", ""),
                re.IGNORECASE
            )
            if match:
                url = normalize(match.group(1), base)
                if url:
                    found.add(url)

    for match in re.findall(
        r"<loc>\s*(.*?)\s*</loc>",
        html,
        re.IGNORECASE | re.DOTALL
    ):
        url = normalize(match, base)
        if url:
            found.add(url)

    for match in re.findall(
        r"""https?://[^\s"'<>]+""",
        html,
        re.IGNORECASE
    ):
        url = normalize(match.rstrip(".,);]"), base)
        if url:
            found.add(url)

    return found


# ================================================================
# SECTION 1 — CRAWL FOR URLS WITH QUERY PARAMETERS (=)
# ================================================================

def scan_parameter_urls(start, target_netloc, cap=100):
    seen = set()
    queued = {start}
    queue = deque([start])
    found_parameters = set()

    parsed = urlparse(start)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    target_ips = resolve_target_ips(start)
    ip_text = ", ".join(target_ips) if target_ips else "Could not resolve"

    for path in ("/robots.txt", "/sitemap.xml", "/sitemap_index.xml"):
        url = origin + path
        if url not in queued:
            queued.add(url)
            queue.append(url)

    print()
    hr("─", 72, "cyan")
    print(c(f"  Target        : {start}", "white"))
    print(c(f"  Domain        : {target_netloc}", "white"))
    print(c(f"  Default pages : {cap}", "white"))
    print(c(f"  Target IP     : {ip_text}", "white"))
    hr("─", 72, "cyan")
    print(c("  Crawling same-host links and collecting every discovered query URL containing (=)...", "cyan"))

    while queue and len(seen) < cap:
        url = queue.popleft()

        if url in seen or not same_domain(url, target_netloc):
            continue

        seen.add(url)

        # Record every discovered same-host URL containing '=' before fetching.
        # This keeps parameter URLs even when they return 3xx, 4xx, 5xx, or fail.
        if has_query_parameter(url):
            found_parameters.add(url)

        response = fetch(url, allow_redirects=True)

        if response is None:
            print(
                c(f"  [{len(seen):>4}/{cap}] ", "dim")
                + c("[UNREACHABLE] ", "red")
                + c(url, "white")
            )
            time.sleep(DELAY)
            continue

        try:
            code = response.status_code
            final_url = normalize(response.url, url) or url
            content_type = response.headers.get("Content-Type", "").lower()
            body = ""

            if code == 200 and any(
                kind in content_type for kind in ("html", "xml", "text")
            ):
                body = get_content(response)

        finally:
            response.close()

        candidate = (
            url if has_query_parameter(url)
            else final_url if has_query_parameter(final_url)
            else None
        )

        if candidate:
            found_parameters.add(candidate)

        if code == 200 and body and any(
            kind in content_type for kind in ("html", "xml", "text")
        ):
            for link in links_from(body, final_url):
                if link in queued:
                    continue
                if not same_domain(link, target_netloc):
                    continue

                queued.add(link)
                queue.append(link)

        print(
            c(f"  [{len(seen):>4}/{cap}] ", "dim")
            + c(f"[{code}] ", status_colour(code))
            + c(url, "white")
        )

        time.sleep(DELAY)

    print(c("  Crawl completed.", "green"))
    return found_parameters, seen


# ================================================================
# SECTION 2 — COMMON PUBLIC PATH DISCOVERY
# ================================================================

def discover_sensitive_urls(start, target_netloc):
    parsed = urlparse(start)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    results = {}

    print(c("  Checking common public paths...", "cyan"))

    for path in SENSITIVE_PATHS:
        url = origin + path

        if not same_domain(url, target_netloc):
            continue

        response = fetch(url, allow_redirects=False)

        if response is None:
            results[url] = "ERR"
        else:
            try:
                results[url] = response.status_code
            finally:
                response.close()

        time.sleep(DELAY)

    return results


# ================================================================
# OUTPUT DIRECTORY AND WORDLIST
# ================================================================

def ensure_output_dirs():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    SQLMAP_LOG_DIR.mkdir(parents=True, exist_ok=True)


def save_parameter_wordlist(parameter_urls):
    try:
        ensure_output_dirs()

        with WORDLIST_FILE.open("w", encoding="utf-8") as file:
            for url in sorted(set(parameter_urls)):
                file.write(url + "\n")

        print(c(
            f"[+] Saved {len(set(parameter_urls))} URLs to {WORDLIST_FILE}",
            "green"
        ))
        return True

    except OSError as exc:
        print(c(f"[!] Could not save wordlist: {exc}", "red"))
        return False


# ================================================================
# COMBINED RESULTS
# ================================================================

def display_results(parameter_urls, sensitive_results, seen):
    print()
    hr("═", 72, "green")
    print(c("  DISCOVERED URLS WITH QUERY PARAMETERS (=)", "green"))
    hr("═", 72, "green")

    if parameter_urls:
        for url in sorted(parameter_urls):
            print(f"  {c('[DISCOVERED]', 'green')} {url}")
    else:
        print(c("  No parameterized URLs were discovered during this crawl.", "dim"))

    print()
    hr("═", 72, "yellow")
    print(c("  SENSITIVE URL DISCOVERY — STATUS CODES", "yellow"))
    hr("═", 72, "yellow")

    if sensitive_results:
        for url, status in sorted(sensitive_results.items()):
            print(f"  {c('[' + status_label(status) + ']', status_colour(status))} {url}")
    else:
        print(c("  No results returned.", "dim"))

    print()
    hr("─", 72, "magenta")
    print(c(f"  Pages crawled       : {len(seen)}", "white"))
    print(c(f"  Discovered parameter URLs: {len(parameter_urls)}", "green"))
    print(c(f"  Common paths checked: {len(sensitive_results)}", "yellow"))
    print(c(f"  Wordlist             : {WORDLIST_FILE}", "white"))
    hr("─", 72, "magenta")


# ================================================================
# REPORT SAVING
# ================================================================

def save_report(path, parameter_urls, sensitive_results, seen,
                target="", target_ips=None):
    report_path = Path(path)
    report_path.parent.mkdir(parents=True, exist_ok=True)

    with report_path.open("w", encoding="utf-8") as file:
        file.write("CRAWLER v11 — Combined URL Discovery Report\n\n")
        file.write(f"Target: {target}\n")
        file.write(
            "Target IP: "
            + (", ".join(target_ips or []) or "Could not resolve")
            + "\n"
        )
        file.write(f"Pages crawled: {len(seen)}\n\n")

        file.write("=== Discovered URLs with query parameters (=) ===\n")
        for url in sorted(parameter_urls):
            file.write(f"[DISCOVERED] {url}\n")

        file.write("\n=== Common paths and HTTP status codes ===\n")
        for url, status in sorted(sensitive_results.items()):
            file.write(f"[{status_label(status)}] {url}\n")

        file.write("\n=== Summary ===\n")
        file.write(f"Discovered parameter URLs: {len(parameter_urls)}\n")
        file.write(f"Common paths checked: {len(sensitive_results)}\n")
        file.write(f"Wordlist: {WORDLIST_FILE}\n")

    print(c(f"[+] Saved to {report_path}", "green"))


# ================================================================
# SQLMAP — DATABASE TYPES AND CUSTOM OPTIONS
# ================================================================

DBMS_OPTIONS = {
    "1": ("Auto-detect", None),
    "2": ("MySQL", "MySQL"),
    "3": ("PostgreSQL", "PostgreSQL"),
    "4": ("Oracle", "Oracle"),
    "5": ("Microsoft SQL Server", "Microsoft SQL Server"),
    "6": ("SQLite", "SQLite"),
    "7": ("Microsoft Access", "Microsoft Access"),
    "8": ("IBM DB2", "IBM DB2"),
    "9": ("Firebird", "Firebird"),
    "10": ("SAP MaxDB", "SAP MaxDB"),
    "11": ("Sybase", "Sybase"),
    "12": ("HSQLDB", "HSQLDB"),
    "13": ("H2", "H2"),
    "14": ("Informix", "Informix"),
    "15": ("MariaDB", "MySQL"),
    "16": ("Other / enter manually", "MANUAL"),
}


def load_wordlist():
    try:
        if not WORDLIST_FILE.exists():
            print(c(f"[!] Wordlist not found: {WORDLIST_FILE}", "red"))
            return []

        urls = []
        for line in WORDLIST_FILE.read_text(encoding="utf-8").splitlines():
            url = line.strip()
            if url and not url.startswith("#") and has_query_parameter(url):
                urls.append(url)

        return list(dict.fromkeys(urls))

    except OSError as exc:
        print(c(f"[!] Could not read wordlist: {exc}", "red"))
        return []


def select_dbms():
    print()
    hr("─", 72, "yellow")
    print(c("  DATABASE TYPE", "yellow"))
    hr("─", 72, "yellow")

    for key, (label, _) in DBMS_OPTIONS.items():
        print(c(f"  {key:>2}) {label}", "white"))

    choice = ask("Select database type", "1")

    if choice not in DBMS_OPTIONS:
        print(c("[!] Invalid database selection; using Auto-detect.", "yellow"))
        return None

    label, value = DBMS_OPTIONS[choice]

    if value == "MANUAL":
        manual = ask(
            "Enter a SQLmap-supported DBMS name (or blank for auto-detect)"
        )
        return manual.strip() or None

    if value is None:
        return None

    return value


def detect_waf(url):
    """Actively fingerprint a WAF using low-impact, benign HTTP requests.

    Sends a baseline GET and a GET with a harmless marker parameter, then
    reports response details, evidence, suspected product, and confidence.
    """
    signatures = {
        "Cloudflare": ("cloudflare", "cf-ray", "__cf_bm", "cf_clearance"),
        "AWS WAF": ("x-amzn-waf", "aws-waf", "aws waf"),
        "Akamai": ("akamai", "ak_bmsc", "akamai-ghost"),
        "Imperva/Incapsula": ("incap_ses", "visid_incap", "imperva", "incapsula"),
        "Sucuri": ("sucuri", "x-sucuri-id", "sucuri_cloudproxy"),
        "F5 BIG-IP": ("bigipserver", "x-wa-info", "big-ip"),
        "Barracuda": ("barracuda", "barra_counter_session"),
        "FortiWeb": ("fortiweb", "fortigate"),
        "ModSecurity": ("mod_security", "modsecurity"),
    }

    progress_steps = []

    def progress(step, message):
        progress_steps.append(f"[{step}/3] {message}")

    def response_details(response):
        headers = " ".join(f"{k}: {v}" for k, v in response.headers.items()).lower()
        cookies = " ".join(
            f"{cookie.name}: {cookie.value}" for cookie in response.cookies
        ).lower()
        body = response.text[:12000].lower()
        return {"headers": headers, "cookies": cookies, "body": body}

    def evidence_for(label, details):
        evidence = []
        for waf_name, tokens in signatures.items():
            for token in tokens:
                for source in ("headers", "cookies", "body"):
                    if token in details[source]:
                        evidence.append(
                            f"{waf_name} signature '{token}' in {label} {source}"
                        )
                        break
                else:
                    continue
                break
        return evidence

    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return {
                "waf_type": "Detection skipped",
                "evidence": ["Invalid HTTP(S) URL"],
                "baseline": "Not available",
                "marker": "Not available",
                "confidence": "Not assessed",
                "steps": ["Detection skipped because the target URL is invalid."],
            }

        session = requests.Session()
        session.headers.update(HEADERS)

        progress(1, "Sending baseline request...")
        baseline = session.get(url, timeout=TIMEOUT, allow_redirects=True)
        baseline_details = response_details(baseline)
        baseline_summary = (
            f"HTTP {baseline.status_code}; final URL: {baseline.url}; "
            f"server: {baseline.headers.get('Server', 'not disclosed')}"
        )
        progress(2, "Sending harmless marker request...")
        marker_url = (
            url + ("&" if parsed.query else "?")
            + "__datix_waf_probe=benign_check"
        )
        time.sleep(0.4)
        marker = session.get(
            marker_url, timeout=TIMEOUT, allow_redirects=True
        )
        marker_details = response_details(marker)
        marker_summary = (
            f"HTTP {marker.status_code}; final URL: {marker.url}; "
            f"server: {marker.headers.get('Server', 'not disclosed')}"
        )
        progress(3, "Comparing headers, cookies, and response signatures...")
        evidence = evidence_for("baseline", baseline_details)
        evidence.extend(evidence_for("marker", marker_details))
        baseline_text = " ".join(baseline_details.values())
        marker_text = " ".join(marker_details.values())

        block_phrases = (
            "access denied", "request blocked", "web application firewall",
            "security check", "checking your browser", "incident id",
            "your request has been blocked", "unusual traffic"
        )
        for phrase in block_phrases:
            if phrase in marker_text and phrase not in baseline_text:
                evidence.append(f"Security block/challenge text appeared only in marker response: '{phrase}'")

        if marker.status_code != baseline.status_code:
            evidence.append(
                f"HTTP status changed from {baseline.status_code} to {marker.status_code}"
            )

        vendor_names = []
        for name in signatures:
            if any(item.startswith(name + " signature:") for item in evidence):
                vendor_names.append(name)

        behavioral_evidence = any(
            item.startswith("Security block/challenge")
            or item.startswith("HTTP status changed")
            for item in evidence
        )

        if vendor_names:
            waf_type = ", ".join(vendor_names)
            signature_count = len(evidence_for("baseline", baseline_details)) + len(
                evidence_for("marker", marker_details)
            )
            confidence = "High" if signature_count >= 2 else "Medium"
        elif behavioral_evidence:
            waf_type = "Suspected WAF / security filtering (vendor not identified)"
            confidence = "Medium" if any(
                item.startswith("Security block/challenge") for item in evidence
            ) else "Low"
        else:
            waf_type = "No WAF indicators identified"
            confidence = "Low"
            evidence.append("No recognized WAF signature or marker-specific blocking evidence found")

        return {
            "waf_type": waf_type,
            "evidence": evidence,
            "baseline": baseline_summary,
            "marker": marker_summary,
            "confidence": confidence,
            "steps": progress_steps,
        }

    except requests.RequestException as exc:
        return {
            "waf_type": "Detection incomplete",
            "evidence": [f"HTTP request failed: {exc.__class__.__name__}"],
            "baseline": "Unavailable",
            "marker": "Unavailable",
            "confidence": "Not assessed",
            "steps": progress_steps,
        }

    except Exception as exc:
        return {
            "waf_type": "Detection incomplete",
            "evidence": [f"Unexpected detection error: {exc.__class__.__name__}"],
            "baseline": "Unavailable",
            "marker": "Unavailable",
            "confidence": "Not assessed",
            "steps": progress_steps,
        }


def display_waf_report(result):
    """Print a clearly grouped, evidence-based WAF detection report."""
    print()
    hr("═", 72, "yellow")
    print(c("  ACTIVE FIREWALL / WAF DETECTION REPORT", "yellow"))
    hr("═", 72, "yellow")

    print(c("  1. DETECTION RESULT", "cyan"))
    print(c(f"     WAF classification : {result.get('waf_type', 'Unknown')}", "white"))
    print(c(f"     Confidence         : {result.get('confidence', 'Not assessed')}", "white"))

    print(c("  2. HTTP RESPONSE COMPARISON", "cyan"))
    print(c(f"     Baseline : {result.get('baseline', 'Unavailable')}", "white"))
    print(c(f"     Marker   : {result.get('marker', 'Unavailable')}", "white"))

    print(c("  3. EVIDENCE", "cyan"))
    evidence = result.get("evidence", [])
    if evidence:
        for number, item in enumerate(evidence, 1):
            print(c(f"     {number:>2}. {item}", "white"))
    else:
        print(c("     No evidence details were returned.", "dim"))

    print(c("  4. CHECKS PERFORMED", "cyan"))
    steps = result.get("steps", [])
    if steps:
        for item in steps:
            print(c(f"     - {item}", "dim"))
    else:
        print(c("     Detection did not complete all checks.", "dim"))

    hr("═", 72, "yellow")


def launch_sqlmap(url, customize=False):
    executable = shutil.which("sqlmap")

    if not executable:
        print(c("[!] SQLmap was not found in PATH.", "red"))
        print(c("    Check installation with: command -v sqlmap", "yellow"))
        return

    print()
    hr("─", 72, "yellow")
    print(c("  SQLMAP — SELECTED URL", "yellow"))
    hr("─", 72, "yellow")
    print(c(f"  URL: {url}", "cyan"))
    print(c(f"  Logs: {SQLMAP_LOG_DIR}/", "white"))

    confirm = ask(
        "Confirm this is your system or an explicitly authorized target? (y/N)",
        "n"
    ).lower()

    if confirm != "y":
        print(c("  [!] SQLmap launch cancelled.", "yellow"))
        return

    command = [
        executable,
        "-u", url,
        "--output-dir", str(SQLMAP_LOG_DIR.resolve())
    ]

    if customize:
        print()
        print(c("  CUSTOM SQLMAP OPTIONS", "yellow"))
        print(c("  --batch: use default answers without interactive prompts.", "white"))
        print(c("  --dbms: specify the database type.", "white"))
        if ask("Enable --batch? (y/N)", "n").lower() == "y":
            command.append("--batch")

        dbms = select_dbms()
        if dbms:
            command.extend(["--dbms", dbms])

        print()
        hr("─", 72, "yellow")
        print(c("  ACTIVE FIREWALL / WAF DETECTION", "yellow"))
        hr("─", 72, "yellow")
        print(c("  Target: " + url, "white"))
        print(c("  [*] WAF detection started in the background.", "cyan"))
        print(c("      It will run while you configure the SQLmap options.", "dim"))

        waf_state = {}

        def waf_worker():
            waf_state["result"] = detect_waf(url)

        waf_thread = threading.Thread(
            target=waf_worker,
            name="waf-detection",
            daemon=True
        )
        waf_thread.start()

        print()
        print(c("  Test configuration (press Enter for defaults):", "white"))

        level = ask("Test level (1-5)", "1")
        risk = ask("Test risk (1-3)", "1")
        threads = ask("Concurrent threads (1-5)", "1")
        timeout = ask("Request timeout in seconds (1-30)", "10")
        retries = ask("Retries (0-3)", "1")

        try:
            level_num = int(level)
            risk_num = int(risk)
            threads_num = int(threads)
            timeout_num = int(timeout)
            retries_num = int(retries)

            if not 1 <= level_num <= 5:
                raise ValueError("Level must be between 1 and 5.")
            if not 1 <= risk_num <= 3:
                raise ValueError("Risk must be between 1 and 3.")
            if not 1 <= threads_num <= 5:
                raise ValueError("Threads must be between 1 and 5.")
            if not 1 <= timeout_num <= 30:
                raise ValueError("Timeout must be between 1 and 30.")
            if not 0 <= retries_num <= 3:
                raise ValueError("Retries must be between 0 and 3.")

        except ValueError as exc:
            print(c(f"[!] Invalid setting: {exc}", "red"))
            print(c("  [*] Finishing the background WAF check...", "dim"))
            waf_thread.join()
            if "result" in waf_state:
                display_waf_report(waf_state["result"])
            return

        command.extend([
            "--level", str(level_num),
            "--risk", str(risk_num),
            "--threads", str(threads_num),
            "--timeout", str(timeout_num),
            "--retries", str(retries_num)
        ])

        if ask("Use a randomized User-Agent? (y/N)", "n").lower() == "y":
            command.append("--random-agent")

        technique = ask(
            "SQL injection techniques (BEUSTQ; blank to skip)"
        ).upper()

        if technique:
            if not re.fullmatch(r"[BEUSTQ]+", technique):
                print(c("[!] Invalid technique string.", "red"))
                waf_thread.join()
                if "result" in waf_state:
                    display_waf_report(waf_state["result"])
                return
            command.extend(["--technique", technique])

        print(c("\n  [*] Waiting for the background WAF check to finish...", "dim"))
        waf_thread.join()
        display_waf_report(waf_state.get("result", {
            "waf_type": "Detection incomplete",
            "evidence": ["Background detection did not return a result."],
            "baseline": "Unavailable",
            "marker": "Unavailable",
            "confidence": "Not assessed",
            "steps": [],
        }))

    print(c("\n  [*] Launching SQLmap...\n", "cyan"))
    print(c("  SQLmap output will be stored separately from the crawler report.", "dim"))

    try:
        result = subprocess.run(command, check=False)
        print(c(
            f"\n  [*] SQLmap exited with status {result.returncode}.",
            "dim"
        ))
    except KeyboardInterrupt:
        print(c("\n  [!] SQLmap session interrupted.", "red"))
    except OSError as exc:
        print(c(f"[!] Could not launch SQLmap: {exc}", "red"))


def sqlmap_menu():
    urls = load_wordlist()

    if not urls:
        print(c("  No parameter URLs are available in the saved wordlist.", "yellow"))
        pause()
        return

    while True:
        print()
        hr("─", 72, "yellow")
        print(c("  SQLMAP — SELECT A URL", "yellow"))
        hr("─", 72, "yellow")

        for index, url in enumerate(urls, 1):
            print(c(f"  {index:>3}) ", "green") + c(url, "white"))

        print(c("    0) Return to main menu", "cyan"))
        hr("─", 72, "yellow")

        choice = ask("Select one URL").strip()

        if choice == "0":
            return

        try:
            index = int(choice)
            if not 1 <= index <= len(urls):
                raise ValueError
        except ValueError:
            print(c("  [!] Enter a listed number.", "red"))
            continue

        selected_url = urls[index - 1]

        print()
        print(c("  1) SQLmap normal mode", "white"))
        print(c("  2) Customize SQLmap options", "white"))
        print(c("  0) Back", "cyan"))

        mode = ask("Choose mode", "1")

        if mode == "1":
            launch_sqlmap(selected_url, customize=False)
            pause()
        elif mode == "2":
            launch_sqlmap(selected_url, customize=True)
            pause()
        elif mode == "0":
            continue
        else:
            print(c("  [!] Invalid choice.", "red"))


def offer_sqlmap():
    print()
    hr("─", 72, "yellow")
    print(c("  NEXT STEP — SQLMAP", "yellow"))
    hr("─", 72, "yellow")
    print(c(f"  Saved wordlist: {WORDLIST_FILE}", "white"))
    print(c("  Select one URL at a time.", "white"))

    if ask("Open SQLmap URL selection menu? (y/N)", "n").lower() == "y":
        sqlmap_menu()


# ================================================================
# INTERACTIVE MENU — ORIGINAL LAYOUT
# ================================================================

def menu():
    while True:
        print()
        hr("─", 72, "magenta")
        print(c("  MAIN MENU", "magenta"))
        hr("─", 72, "magenta")

        print(f"  {c('1)', 'green')}  {c('Enter a domain / URL', 'white')}")
        print(f"  {c('2)', 'green')}  {c('Disclaimer', 'white')}")
        print(f"  {c('3)', 'green')}  {c('Exit', 'white')}")

        hr("─", 72, "magenta")
        choice = ask("Choose").strip().lower()

        if choice == "1":
            target = ask("Enter a domain/url (e.g. https://example.com)")

            try:
                start, target_netloc = prepare_target(target)
            except ValueError as exc:
                print(c(f"  [!] {exc}", "red"))
                pause()
                continue

            print(c(
                "\n  [!] Only scan systems you own or are authorized to test.",
                "yellow"
            ))

            confirmation = ask("Confirm authorization? (y/N)", "n").lower()

            if confirmation != "y":
                print(c("  [!] Scan cancelled.", "yellow"))
                pause()
                continue

            cap_raw = ask("Default pages", "100")

            try:
                cap = int(cap_raw)
                if not 1 <= cap <= 10000:
                    raise ValueError
            except ValueError:
                print(c("  [!] Enter a number from 1 to 10000.", "red"))
                pause()
                continue

            try:
                print(c("\n  [*] Starting combined scan...\n", "cyan"))

                target_ips = resolve_target_ips(start)

                parameter_urls, seen = scan_parameter_urls(
                    start,
                    target_netloc,
                    cap
                )

                save_parameter_wordlist(parameter_urls)

                sensitive_results = discover_sensitive_urls(
                    start,
                    target_netloc
                )

                display_results(parameter_urls, sensitive_results, seen)

                if ask("Save report? (y/N)", "n").lower() == "y":
                    filename = ask("Filename", str(REPORT_FILE))

                    try:
                        save_report(
                            filename,
                            parameter_urls,
                            sensitive_results,
                            seen,
                            target=start,
                            target_ips=target_ips
                        )
                    except OSError as exc:
                        print(c(f"[!] Could not save report: {exc}", "red"))

                offer_sqlmap()

            except KeyboardInterrupt:
                print(c("\n  [!] Scan interrupted.", "red"))

            pause()

        elif choice == "2":
            print()
            hr("─", 72, "yellow")
            print(c("  DISCLAIMER", "yellow"))
            hr("─", 72, "yellow")

            print(c("""\
CRAWLER is intended for authorized security testing.

Only scan websites you own or have explicit permission to test.

Section 1 discovers same-host URLs whose query string contains an equals sign (=).
Discovered parameter URLs are saved regardless of their HTTP status.
This does not confirm SQL injection.

This version uses ordinary HTTP requests and HTML parsing. It does not
execute JavaScript or render browser-based pages.

Section 2 checks common public paths and reports HTTP status codes.
A status code does not prove that a resource is vulnerable.

SQLmap runs against an individually selected URL after confirmation.
Use database-specific settings only when appropriate for your
authorized test scope.

The --batch option automatically answers SQLmap prompts using defaults.
The --dbms option specifies a database type.

You are responsible for complying with applicable laws and permissions.
""", "white"))

            pause()

        elif choice in ("3", "q", "quit", "exit"):
            print(c("\n  Goodbye.\n", "cyan"))
            return

        else:
            print(c("  [!] Invalid choice.", "red"))
            pause()


# ================================================================
# MAIN
# ================================================================

def main():
    ensure_output_dirs()
    banner()
    print(c("[*] Launching menu...\n", "dim"))
    time.sleep(1)
    menu()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(c("\n[!] Interrupted. Bye.", "red"))
        sys.exit(1)

from __future__ import annotations

import asyncio
import re
from collections import deque
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, urlunparse, parse_qs, urlencode

import httpx
from bs4 import BeautifulSoup

from .models import ScanIssue


@dataclass
class PageRecord:
    url: str
    status_code: int
    headers: Dict[str, str]
    content_type: str
    html: Optional[str]


async def fetch(client: httpx.AsyncClient, url: str) -> Optional[PageRecord]:
    try:
        resp = await client.get(url, follow_redirects=True)
        content_type = resp.headers.get("content-type", "").lower()
        html = resp.text if "text/html" in content_type else None
        return PageRecord(
            url=str(resp.url),
            status_code=resp.status_code,
            headers=dict(resp.headers),
            content_type=content_type,
            html=html,
        )
    except Exception:
        return None


def same_origin(a: str, b: str) -> bool:
    pa, pb = urlparse(a), urlparse(b)
    return (pa.scheme, pa.hostname, pa.port or default_port(pa.scheme)) == (
        pb.scheme,
        pb.hostname,
        pb.port or default_port(pb.scheme),
    )


def default_port(scheme: Optional[str]) -> Optional[int]:
    return 443 if scheme == "https" else 80 if scheme == "http" else None


async def crawl_and_scan(
    target_url: str,
    max_pages: int = 15,
    max_depth: int = 2,
    request_timeout_seconds: float = 10.0,
    port_scan: bool = False,
    ports: Optional[str] = None,
    port_connect_timeout_seconds: float = 0.8,
    port_concurrency: int = 200,
) -> Tuple[List[ScanIssue], int, Dict[str, str]]:
    """Crawl within same origin and run heuristic checks (and optional port scan)."""
    normalized = normalize_url(target_url)
    visited: Set[str] = set()
    queue: deque[Tuple[str, int]] = deque([(normalized, 0)])
    pages: List[PageRecord] = []

    headers = {
        "User-Agent": "AI-Pentest-Agent/1.1 (+non-invasive scan)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    async with httpx.AsyncClient(timeout=request_timeout_seconds, headers=headers) as client:
        while queue and len(pages) < max_pages:
            url, depth = queue.popleft()
            if url in visited or depth > max_depth:
                continue
            visited.add(url)

            record = await fetch(client, url)
            if record is None:
                continue
            pages.append(record)

            if record.html:
                soup = BeautifulSoup(record.html, "lxml")
                for a in soup.find_all("a", href=True):
                    link = urljoin(record.url, a.get("href"))
                    if same_origin(normalized, link):
                        clean = strip_fragment(link)
                        if clean not in visited:
                            queue.append((clean, depth + 1))

    issues: List[ScanIssue] = []
    for page in pages:
        issues.extend(run_page_checks(page))

    # Additional probes beyond plain crawling
    issues.extend(await probe_common_sensitive_paths(normalized, request_timeout_seconds))
    issues.extend(await probe_reflected_xss([p.url for p in pages[:8]], request_timeout_seconds))
    issues.extend(await probe_error_based_sqli([p.url for p in pages[:8]], request_timeout_seconds))
    issues.extend(check_logging_monitoring_hints(pages))

    # Optional: TCP port scan of target host
    if port_scan:
        host = urlparse(normalized).hostname or ""
        if host:
            open_ports = await async_port_scan(
                host=host,
                ports=parse_ports(ports),
                connect_timeout=port_connect_timeout_seconds,
                concurrency=port_concurrency,
            )
            for port in open_ports:
                issues.append(
                    ScanIssue(
                        category="Network Exposure",
                        title=f"TCP port {port} open",
                        severity="info" if port in {80, 443} else "medium",
                        description=f"{host}:{port} accepts TCP connections (SYN/ACK).",
                        remediation="Close unused ports, restrict by firewall, or require authentication/tls where applicable.",
                        evidence=f"Open TCP port {port} on {host}",
                        reference="https://owasp.org/www-project-network_protocol_security_baseline/",
                        url=f"{host}:{port}",
                    )
                )

    meta = {"start_url": normalized, "unique_pages": str(len(pages))}

    return issues, len(pages), meta


def run_page_checks(page: PageRecord) -> List[ScanIssue]:
    issues: List[ScanIssue] = []
    soup = BeautifulSoup(page.html, "lxml") if page.html else None

    issues.extend(check_https_and_hsts(page))
    issues.extend(check_security_headers(page))
    issues.extend(check_cors_header(page))
    issues.extend(check_cookie_flags(page))
    issues.extend(check_csp_header(page))
    issues.extend(check_server_banner(page))
    issues.extend(check_sensitive_endpoints(page))
    issues.extend(check_query_params_for_redirects_and_ssrf(page))

    if soup:
        scheme = urlparse(page.url).scheme
        issues.extend(check_login_form_security(soup, scheme, page.url))
        issues.extend(check_jquery_version(soup, page.url))
        issues.extend(check_bootstrap_version(soup, page.url))
        issues.extend(check_sri_on_third_party_scripts(soup, page.url))
        issues.extend(check_mixed_content(soup, page.url))
        issues.extend(check_directory_listing(soup, page))
        issues.extend(check_insecure_design_on_forms(soup, page.url))

    return issues


def normalize_url(url: str) -> str:
    parsed = urlparse(url)
    scheme = parsed.scheme or "https"
    netloc = parsed.netloc or parsed.path
    path = parsed.path if parsed.netloc else ""
    rebuilt = urlunparse((scheme, netloc, path or "/", "", "", ""))
    return rebuilt


def strip_fragment(url: str) -> str:
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, p.path, p.params, p.query, ""))


def check_https_and_hsts(page: PageRecord) -> List[ScanIssue]:
    issues: List[ScanIssue] = []
    scheme = urlparse(page.url).scheme
    if scheme != "https":
        issues.append(
            ScanIssue(
                category="A02: Cryptographic Failures",
                title="Page served over HTTP",
                severity="high",
                description="The page is served over HTTP, exposing traffic to interception and tampering.",
                remediation="Redirect HTTP to HTTPS, issue a TLS certificate, and serve all content securely.",
                evidence=f"URL: {page.url}",
                reference="https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
                url=page.url,
            )
        )
    hsts = page.headers.get("strict-transport-security")
    if not hsts and scheme == "https":
        issues.append(
            ScanIssue(
                category="A05: Security Misconfiguration",
                title="HSTS not configured",
                severity="medium",
                description="Missing Strict-Transport-Security header may allow protocol downgrades.",
                remediation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload (validate before preload).",
                evidence="No Strict-Transport-Security header",
                reference="https://owasp.org/www-project-secure-headers/",
                url=page.url,
            )
        )
    return issues


def check_security_headers(page: PageRecord) -> List[ScanIssue]:
    headers = {k.lower(): v for k, v in page.headers.items()}
    missing = []
    for required in [
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
    ]:
        if required not in headers:
            missing.append(required)
    issues: List[ScanIssue] = []
    if missing:
        issues.append(
            ScanIssue(
                category="A05: Security Misconfiguration",
                title="Missing security headers",
                severity="medium",
                description=f"Missing recommended security headers: {', '.join(missing)}.",
                remediation="Set X-Content-Type-Options=nosniff, X-Frame-Options=DENY or SAMEORIGIN, Referrer-Policy=no-referrer or strict-origin-when-cross-origin, and Permissions-Policy to limit powerful features.",
                evidence=f"Headers present: {', '.join(headers.keys())}",
                reference="https://owasp.org/www-project-secure-headers/",
                url=page.url,
            )
        )
    return issues


def check_csp_header(page: PageRecord) -> List[ScanIssue]:
    csp = page.headers.get("content-security-policy") or page.headers.get("Content-Security-Policy")
    if not csp:
        return [
            ScanIssue(
                category="A05: Security Misconfiguration",
                title="Missing Content-Security-Policy",
                severity="medium",
                description="CSP helps mitigate XSS and data injection attacks.",
                remediation="Define a CSP with default-src 'self'; script-src 'self' 'nonce-...'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'.",
                reference="https://owasp.org/www-project-secure-headers/",
                url=page.url,
            )
        ]
    return []


def check_cors_header(page: PageRecord) -> List[ScanIssue]:
    acao = page.headers.get("access-control-allow-origin")
    acac = page.headers.get("access-control-allow-credentials")
    issues: List[ScanIssue] = []
    if acao and acao.strip() == "*":
        issues.append(
            ScanIssue(
                category="A05: Security Misconfiguration",
                title="Overly permissive CORS",
                severity="medium",
                description="Access-Control-Allow-Origin set to * allows any origin to read responses.",
                remediation="Set a specific origin or echo the Origin header safely on trusted routes only; avoid * with credentials.",
                reference="https://owasp.org/www-project-cors/",
                url=page.url,
            )
        )
    if acac and acac.lower() == "true" and acao and acao.strip() == "*":
        issues.append(
            ScanIssue(
                category="A05: Security Misconfiguration",
                title="CORS allows credentials with wildcard",
                severity="high",
                description="Using Access-Control-Allow-Credentials: true with Access-Control-Allow-Origin: * is insecure.",
                remediation="Do not use wildcard origins when credentials are enabled; restrict to specific trusted origins.",
                reference="https://developer.mozilla.org/docs/Web/HTTP/Headers/Access-Control-Allow-Credentials",
                url=page.url,
            )
        )
    return issues


def check_cookie_flags(page: PageRecord) -> List[ScanIssue]:
    set_cookies = [v for k, v in page.headers.items() if k.lower() == "set-cookie"]
    issues: List[ScanIssue] = []
    for sc in set_cookies:
        cookie = sc.lower()
        if "secure" not in cookie:
            issues.append(
                ScanIssue(
                    category="A02: Cryptographic Failures",
                    title="Cookie without Secure flag",
                    severity="medium",
                    description="Cookies without Secure may be sent over HTTP.",
                    remediation="Set the Secure attribute on session and sensitive cookies.",
                    evidence=sc,
                    reference="https://owasp.org/www-community/controls/SecureCookieAttribute/",
                    url=page.url,
                )
            )
        if "httponly" not in cookie:
            issues.append(
                ScanIssue(
                    category="A05: Security Misconfiguration",
                    title="Cookie without HttpOnly flag",
                    severity="low",
                    description="HttpOnly helps mitigate XSS by restricting JS access to cookies.",
                    remediation="Set HttpOnly on cookies that need not be accessed by client-side scripts.",
                    evidence=sc,
                    reference="https://owasp.org/www-community/HttpOnly",
                    url=page.url,
                )
            )
        if "samesite" not in cookie:
            issues.append(
                ScanIssue(
                    category="A01: Broken Access Control",
                    title="Cookie without SameSite flag",
                    severity="low",
                    description="SameSite can help reduce CSRF risk.",
                    remediation="Set SameSite=Lax (or Strict for highly sensitive cookies). If SameSite=None, also set Secure.",
                    evidence=sc,
                    reference="https://owasp.org/www-community/SameSite",
                    url=page.url,
                )
            )
        if "samesite=none" in cookie and "secure" not in cookie:
            issues.append(
                ScanIssue(
                    category="A02: Cryptographic Failures",
                    title="SameSite=None without Secure",
                    severity="high",
                    description="Cookies marked SameSite=None must be Secure to be sent only over HTTPS.",
                    remediation="Add the Secure attribute together with SameSite=None.",
                    evidence=sc,
                    reference="https://developer.chrome.com/docs/privacy-sandbox/samesite-cookies/",
                    url=page.url,
                )
            )
    return issues


def check_server_banner(page: PageRecord) -> List[ScanIssue]:
    server = page.headers.get("server")
    if server:
        return [
            ScanIssue(
                category="A05: Security Misconfiguration",
                title="Server banner exposed",
                severity="info",
                description=f"Server header discloses software/version: {server}",
                remediation="Hide or normalize Server header via proxy/config where possible.",
                evidence=f"Server: {server}",
                reference="https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
                url=page.url,
            )
        ]
    return []


def check_sensitive_endpoints(page: PageRecord) -> List[ScanIssue]:
    parsed = urlparse(page.url)
    path = parsed.path.lower()
    suspicious = [
        "/admin",
        "/admin/",
        "/console",
        "/debug",
        "/actuator",
        "/graphql",
        "/phpmyadmin",
    ]
    issues: List[ScanIssue] = []
    for s in suspicious:
        if path == s:
            issues.append(
                ScanIssue(
                    category="A01: Broken Access Control",
                    title="Potentially sensitive endpoint accessible",
                    severity="medium",
                    description=f"Endpoint {s} appears accessible without authentication (heuristic).",
                    remediation="Require authentication/authorization and restrict by network if appropriate.",
                    evidence=page.url,
                    reference="https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
                    url=page.url,
                )
            )
    return issues


def check_query_params_for_redirects_and_ssrf(page: PageRecord) -> List[ScanIssue]:
    parsed = urlparse(page.url)
    params = parse_qs(parsed.query)
    params_lower = {k.lower(): v for k, v in params.items()}
    redirect_params = {"next", "dest", "redirect", "redir", "return", "url"}
    ssrf_params = {"url", "uri", "target", "endpoint"}
    issues: List[ScanIssue] = []
    for name in params_lower.keys():
        if name in redirect_params:
            issues.append(
                ScanIssue(
                    category="A01: Broken Access Control",
                    title="Potential open redirect parameter",
                    severity="low",
                    description=f"Query parameter '{name}' could redirect users to untrusted sites.",
                    remediation="Validate and restrict redirect destinations to same-origin allowlist.",
                    evidence=page.url,
                    reference="https://owasp.org/www-community/attacks/Unvalidated_Redirects_and_Forwards/",
                    url=page.url,
                )
            )
        if name in ssrf_params:
            issues.append(
                ScanIssue(
                    category="A10: SSRF",
                    title="Potential SSRF parameter",
                    severity="info",
                    description=f"Query parameter '{name}' may be used to fetch server-side URLs (heuristic).",
                    remediation="Allowlist internal fetch destinations or proxy with strict validation; disallow private ranges.",
                    evidence=page.url,
                    reference="https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_(SSRF)/",
                    url=page.url,
                )
            )
    return issues


def check_login_form_security(soup: BeautifulSoup, scheme: str, page_url: str) -> List[ScanIssue]:
    issues: List[ScanIssue] = []
    forms = soup.find_all("form")
    for form in forms:
        inputs = form.find_all("input")
        if any(i.get("type", "").lower() == "password" for i in inputs):
            if scheme != "https":
                issues.append(
                    ScanIssue(
                        category="A02: Cryptographic Failures",
                        title="Login form served without HTTPS",
                        severity="high",
                        description="Login form transmitted over non-HTTPS page.",
                        remediation="Serve login pages over HTTPS and enforce HSTS.",
                        evidence=page_url,
                        reference="https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
                        url=page_url,
                    )
                )
            token_like = any(
                ("csrf" in (i.get("name", "") + i.get("id", "")).lower())
                for i in inputs
            )
            if not token_like:
                issues.append(
                    ScanIssue(
                        category="A01: Broken Access Control",
                        title="Login form may lack CSRF token (heuristic)",
                        severity="low",
                        description="Could not detect CSRF token in form inputs.",
                        remediation="Include a server-generated CSRF token and validate it on submission.",
                        evidence=page_url,
                        reference="https://owasp.org/www-community/attacks/csrf",
                        url=page_url,
                    )
                )
    return issues


def check_insecure_design_on_forms(soup: BeautifulSoup, page_url: str) -> List[ScanIssue]:
    issues: List[ScanIssue] = []
    for form in soup.find_all("form"):
        method = (form.get("method") or "get").lower()
        inputs = form.find_all("input")
        if any(i.get("type", "").lower() == "password" for i in inputs) and method == "get":
            issues.append(
                ScanIssue(
                    category="A04: Insecure Design",
                    title="Password form uses GET method",
                    severity="medium",
                    description="Credentials may be logged or cached when submitted via GET.",
                    remediation="Use method=POST for forms transmitting credentials and disable caching.",
                    url=page_url,
                )
            )
        for inp in inputs:
            if (inp.get("type") or "").lower() == "password":
                ac = (inp.get("autocomplete") or "").lower()
                if not ac:
                    issues.append(
                        ScanIssue(
                            category="A07: Identification and Authentication Failures",
                            title="Password input missing autocomplete hint",
                            severity="info",
                            description="Password field lacks explicit autocomplete hint.",
                            remediation="Set autocomplete=\"current-password\" or \"new-password\" as appropriate.",
                            url=page_url,
                        )
                    )
                minlength = inp.get("minlength")
                try:
                    if minlength is not None and int(minlength) < 8:
                        issues.append(
                            ScanIssue(
                                category="A07: Identification and Authentication Failures",
                                title="Password field allows very short values",
                                severity="low",
                                description="Client-side minlength below 8 detected.",
                                remediation="Set minlength>=8 and enforce strong policy server-side.",
                                url=page_url,
                            )
                        )
                except Exception:
                    pass
    return issues


JQUERY_REGEX = re.compile(r"jquery[.-]((\d+)\.(\d+)(?:\.(\d+))?)", re.I)
BOOTSTRAP_REGEX = re.compile(r"bootstrap[.-]((\d+)\.(\d+)(?:\.(\d+))?)", re.I)


def check_jquery_version(soup: BeautifulSoup, page_url: str) -> List[ScanIssue]:
    issues: List[ScanIssue] = []
    for script in soup.find_all("script", src=True):
        src = script.get("src") or ""
        m = JQUERY_REGEX.search(src)
        if m:
            version = m.group(1)
            try:
                major, minor = int(m.group(2)), int(m.group(3))
                vulnerable = major < 3 or (major == 3 and minor < 5)
            except Exception:
                vulnerable = False
            if vulnerable:
                issues.append(
                    ScanIssue(
                        category="A06: Vulnerable and Outdated Components",
                        title=f"Outdated jQuery detected ({version})",
                        severity="medium",
                        description="Older jQuery versions contain known vulnerabilities.",
                        remediation="Upgrade jQuery to >= 3.5 and test for breaking changes.",
                        evidence=src,
                        reference="https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/",
                        url=page_url,
                    )
                )
    return issues


def check_bootstrap_version(soup: BeautifulSoup, page_url: str) -> List[ScanIssue]:
    issues: List[ScanIssue] = []
    for link in soup.find_all("link", href=True):
        href = link.get("href") or ""
        m = BOOTSTRAP_REGEX.search(href)
        if m:
            version = m.group(1)
            try:
                major, minor = int(m.group(2)), int(m.group(3))
                vulnerable = major < 4 or (major == 4 and minor < 6)
            except Exception:
                vulnerable = False
            if vulnerable:
                issues.append(
                    ScanIssue(
                        category="A06: Vulnerable and Outdated Components",
                        title=f"Outdated Bootstrap detected ({version})",
                        severity="low",
                        description="Older Bootstrap releases have known XSS and other issues.",
                        remediation="Upgrade to a maintained Bootstrap version and re-test UI.",
                        evidence=href,
                        reference="https://github.com/twbs/bootstrap/releases",
                        url=page_url,
                    )
                )
    return issues


def check_sri_on_third_party_scripts(soup: BeautifulSoup, page_url: str) -> List[ScanIssue]:
    issues: List[ScanIssue] = []
    for script in soup.find_all("script", src=True):
        src = (script.get("src") or "").strip()
        if not src:
            continue
        if bool(urlparse(src).netloc) and not same_origin(page_url, src):
            if not script.get("integrity"):
                issues.append(
                    ScanIssue(
                        category="A08: Software and Data Integrity Failures",
                        title="Third-party script without SRI",
                        severity="low",
                        description="Third-party CDN script without Subresource Integrity.",
                        remediation="Add integrity and crossorigin attributes for CDN scripts or self-host.",
                        evidence=src,
                        reference="https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity",
                        url=page_url,
                    )
                )
    return issues


def check_mixed_content(soup: BeautifulSoup, page_url: str) -> List[ScanIssue]:
    if urlparse(page_url).scheme != "https":
        return []
    issues: List[ScanIssue] = []
    for tag, attr in [("img", "src"), ("script", "src"), ("link", "href")]:
        for el in soup.find_all(tag):
            src = (el.get(attr) or "").strip()
            if src.startswith("http://"):
                issues.append(
                    ScanIssue(
                        category="A02: Cryptographic Failures",
                        title="Mixed content asset over HTTP",
                        severity="medium",
                        description=f"{tag} loads over http on an https page.",
                        remediation="Serve all assets over HTTPS or via relative/https URLs.",
                        evidence=src,
                        reference="https://developer.mozilla.org/docs/Web/Security/Mixed_content",
                        url=page_url,
                    )
                )
    return issues


def check_directory_listing(soup: BeautifulSoup, page: PageRecord) -> List[ScanIssue]:
    if not page.html:
        return []
    text = soup.get_text(" ")[:2000].lower()
    if "index of /" in text and ("apache" in text or "nginx" in text or "directory" in text):
        return [
            ScanIssue(
                category="A05: Security Misconfiguration",
                title="Directory listing enabled",
                severity="medium",
                description="The server appears to expose directory listings.",
                remediation="Disable autoindex/directory listing in web server configuration.",
                evidence=page.url,
                reference="https://owasp.org/www-community/controls/Configuration_File_Access_Control",
                url=page.url,
            )
        ]
    return []


async def probe_common_sensitive_paths(base_url: str, timeout: float) -> List[ScanIssue]:
    targets = ["/.env", "/.git/HEAD", "/server-status", "/config.php.bak", "/.well-known/security.txt"]
    results: List[ScanIssue] = []
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        for path in targets:
            try:
                url = urljoin(base_url, path)
                resp = await client.get(url)
                if path == "/.well-known/security.txt" and resp.status_code == 404:
                    results.append(
                        ScanIssue(
                            category="A09: Security Logging and Monitoring Failures",
                            title="No security.txt found",
                            severity="info",
                            description="A security.txt file helps researchers report vulnerabilities.",
                            remediation="Add /.well-known/security.txt with contact details.",
                            evidence=f"HTTP 404 at {url}",
                            reference="https://securitytxt.org/",
                            url=url,
                        )
                    )
                if resp.status_code == 200 and len(resp.text) > 0 and path != "/.well-known/security.txt":
                    results.append(
                        ScanIssue(
                            category="A05: Security Misconfiguration",
                            title=f"Potentially exposed file {path}",
                            severity="high" if path in {"/.env", "/.git/HEAD"} else "medium",
                            description=f"Sensitive or diagnostic file appears accessible at {path}.",
                            remediation="Block public access to internal files via server rules and ensure no secrets are stored in web root.",
                            evidence=f"HTTP {resp.status_code} at {url}",
                            reference="https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/README",
                            url=url,
                        )
                    )
            except Exception:
                continue
    return results


async def probe_reflected_xss(urls: List[str], timeout: float) -> List[ScanIssue]:
    token = "apxss_probe_token_" + "12345"
    results: List[ScanIssue] = []
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        for u in urls:
            try:
                p = urlparse(u)
                q = parse_qs(p.query)
                q["apx"] = [token]
                new_q = urlencode({k: v[0] if isinstance(v, list) and v else v for k, v in q.items()})
                mutated = urlunparse((p.scheme, p.netloc, p.path, p.params, new_q, p.fragment))
                resp = await client.get(mutated)
                if "text/html" in resp.headers.get("content-type", "").lower():
                    if token in resp.text and "<script" not in resp.text.lower():  # simple reflection hint
                        results.append(
                            ScanIssue(
                                category="A03: Injection",
                                title="Possible reflected input in response",
                                severity="low",
                                description="A benign token was reflected in the HTML response. This may indicate insufficient output encoding and potential for reflected XSS.",
                                remediation="HTML-encode untrusted data by context and consider CSP to reduce XSS impact.",
                                evidence=mutated,
                                reference="https://owasp.org/Top10/A03_2021-Injection/",
                                url=str(resp.url),
                            )
                        )
            except Exception:
                continue
    return results


SQLI_ERROR_REGEX = re.compile(
    r"(sql syntax|mysql|postgres|sqlite|ora-\d+|odbc|unclosed quotation mark|syntax error)",
    re.I,
)


async def probe_error_based_sqli(urls: List[str], timeout: float) -> List[ScanIssue]:
    results: List[ScanIssue] = []
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        for u in urls:
            try:
                p = urlparse(u)
                params = parse_qs(p.query)
                if not params:
                    continue
                limited = list(params.items())[:3]
                for name, values in limited:
                    base_value = values[0] if values else "1"
                    for payload in ["'", '"']:
                        new_params = dict(params)
                        new_params[name] = [base_value + payload]
                        new_q = urlencode({k: v[0] if isinstance(v, list) and v else v for k, v in new_params.items()})
                        mutated = urlunparse((p.scheme, p.netloc, p.path, p.params, new_q, p.fragment))
                        resp = await client.get(mutated)
                        body = resp.text[:5000]
                        if SQLI_ERROR_REGEX.search(body):
                            results.append(
                                ScanIssue(
                                    category="A03: Injection",
                                    title="Possible SQL error-based injection",
                                    severity="medium",
                                    description="Injecting a quote into a parameter appears to trigger a database error signature.",
                                    remediation="Use parameterized queries/ORM, validate inputs, and disable verbose DB errors in production.",
                                    evidence=f"Param {name} on {mutated}",
                                    reference="https://owasp.org/Top10/A03_2021-Injection/",
                                    url=str(resp.url),
                                )
                            )
                            break
            except Exception:
                continue
    return results


def check_logging_monitoring_hints(pages: List[PageRecord]) -> List[ScanIssue]:
    issues: List[ScanIssue] = []
    # Hint: encourage request id header for tracing
    for p in pages[:5]:
        headers_lower = {k.lower(): v for k, v in p.headers.items()}
        if "x-request-id" not in headers_lower and "x-correlation-id" not in headers_lower:
            issues.append(
                ScanIssue(
                    category="A09: Security Logging and Monitoring Failures",
                    title="No request ID header observed",
                    severity="info",
                    description="Responses do not include a correlation/request ID header to aid incident investigations.",
                    remediation="Add an immutable request ID (e.g., X-Request-ID) to responses and propagate through logs.",
                    url=p.url,
                )
            )
            break
    return issues


async def async_port_scan(host: str, ports: List[int], connect_timeout: float = 0.8, concurrency: int = 200) -> List[int]:
    sem = asyncio.Semaphore(concurrency)
    open_ports: List[int] = []

    async def probe(port: int):
        try:
            async with sem:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=connect_timeout)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                open_ports.append(port)
        except Exception:
            return

    await asyncio.gather(*(probe(p) for p in ports))
    return sorted(open_ports)


def parse_ports(spec: Optional[str]) -> List[int]:
    if not spec:
        # Common ports
        defaults = [21,22,25,53,80,110,123,143,161,389,443,465,587,631,993,995,1433,1521,2049,2379,2380,27017,3000,3306,3389,5000,5432,5601,6379,8000,8080,8443,9000,9200]
        return defaults
    parts = [p.strip() for p in spec.split(',') if p.strip()]
    result: Set[int] = set()
    for part in parts:
        if '-' in part:
            try:
                a, b = part.split('-', 1)
                a_i, b_i = int(a), int(b)
                if a_i <= b_i:
                    for x in range(a_i, b_i + 1):
                        if 1 <= x <= 65535:
                            result.add(x)
            except Exception:
                continue
        else:
            try:
                x = int(part)
                if 1 <= x <= 65535:
                    result.add(x)
            except Exception:
                continue
    return sorted(result)

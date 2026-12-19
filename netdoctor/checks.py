"""NetDoctor checks: DNS, email security, TLS, HTTP and headers.

Only the domain the user provides is checked. No port scanning, no
intrusive probing, short timeouts, one request at a time.
"""
from __future__ import annotations

import datetime
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "NetDoctor/1.0 (+https://github.com/solohackerzorg/netdoctor)"
DOH_URL = "https://dns.google/resolve"
RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME")
SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", "Forces browsers to use HTTPS only.", "Browser ko sirf HTTPS use karne par majboor karta hai."),
    "content-security-policy": ("Content-Security-Policy", "Limits where scripts and resources may load from.", "Scripts kahan se load ho sakte hain, is par pabandi lagata hai."),
    "x-frame-options": ("X-Frame-Options", "Stops other sites framing your pages (clickjacking).", "Dusri sites ko aap ka page frame me lagane se rokta hai."),
    "x-content-type-options": ("X-Content-Type-Options", "Stops browsers guessing file types.", "Browser ko file type ka andaza lagane se rokta hai."),
    "referrer-policy": ("Referrer-Policy", "Controls how much referrer data leaves your site.", "Aap ki site se bahar kitni maloomat jaye, ye control karta hai."),
    "permissions-policy": ("Permissions-Policy", "Controls camera, microphone and location access.", "Camera, microphone aur location ki ijazat control karta hai."),
}


def normalize_domain(raw: str) -> str:
    value = (raw or "").strip().lower()
    if "://" in value:
        value = urllib.parse.urlparse(value).hostname or ""
    value = value.split("/")[0].split(":")[0].strip(".")
    if value.startswith("www."):
        value = value[4:]
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", value or ""):
        raise ValueError(f"Invalid domain: {raw!r}. Example: example.com")
    return value


def doh_query(domain: str, record_type: str, timeout: float = 8.0, opener=None) -> list[str]:
    url = f"{DOH_URL}?name={urllib.parse.quote(domain)}&type={record_type}"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT})
    open_fn = opener or urllib.request.urlopen
    with open_fn(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    answers = []
    for ans in payload.get("Answer", []) or []:
        data = str(ans.get("data", "")).strip().strip('"')
        if data:
            answers.append(data)
    return answers


def dns_checks(domain: str, timeout: float = 8.0, query_fn=None) -> dict:
    query = query_fn or (lambda d, t: doh_query(d, t, timeout=timeout))
    records: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    for rtype in RECORD_TYPES:
        try:
            records[rtype] = query(domain, rtype)
        except Exception as exc:  # network hiccup should not kill the report
            records[rtype] = []
            errors[rtype] = str(exc)
    try:
        dmarc_txt = query(f"_dmarc.{domain}", "TXT")
    except Exception as exc:
        dmarc_txt = []
        errors["DMARC"] = str(exc)
    spf = next((t for t in records.get("TXT", []) if "v=spf1" in t.lower()), None)
    dmarc = next((t for t in dmarc_txt if "v=dmarc1" in t.lower()), None)
    dmarc_policy = None
    if dmarc:
        match = re.search(r"\bp\s*=\s*(none|quarantine|reject)\b", dmarc, re.I)
        dmarc_policy = match.group(1).lower() if match else None
    return {
        "records": records,
        "errors": errors,
        "spf": spf,
        "dmarc": dmarc,
        "dmarc_policy": dmarc_policy,
    }


def tls_check(domain: str, timeout: float = 8.0, connector=None) -> dict:
    result = {"ok": False, "protocol": None, "cipher": None, "issuer": None,
              "subject": None, "expires": None, "days_left": None, "error": None}
    try:
        if connector is not None:
            cert, protocol, cipher = connector(domain, timeout)
        else:
            ctx = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                    cert = tls.getpeercert()
                    protocol = tls.version()
                    cipher = (tls.cipher() or [None])[0]
        result["protocol"] = protocol
        result["cipher"] = cipher
        result["issuer"] = _name(cert.get("issuer"))
        result["subject"] = _name(cert.get("subject"))
        not_after = cert.get("notAfter")
        if not_after:
            expires = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=datetime.timezone.utc)
            result["expires"] = expires.date().isoformat()
            result["days_left"] = (expires - datetime.datetime.now(datetime.timezone.utc)).days
        result["ok"] = True
    except Exception as exc:
        result["error"] = str(exc)
    return result


def _name(parts) -> str | None:
    if not parts:
        return None
    flat = {k: v for group in parts for k, v in group}
    return flat.get("commonName") or flat.get("organizationName") or str(flat)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _fetch_once(url: str, timeout: float, opener=None):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    open_fn = opener or urllib.request.build_opener(_NoRedirect).open
    try:
        with open_fn(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read(2048)
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), b""


def http_check(domain: str, timeout: float = 8.0, fetch_fn=None) -> dict:
    fetch = fetch_fn or (lambda u: _fetch_once(u, timeout))
    result = {"ok": False, "status": None, "final_url": None, "redirects": [],
              "headers": {}, "response_ms": None, "http_redirects_to_https": None,
              "error": None}
    started = time.monotonic()
    url = f"https://{domain}/"
    try:
        for _ in range(6):
            status, headers, _body = fetch(url)
            location = headers.get("Location") or headers.get("location")
            if status in (301, 302, 303, 307, 308) and location:
                nxt = urllib.parse.urljoin(url, location)
                result["redirects"].append({"from": url, "to": nxt, "status": status})
                url = nxt
                continue
            result["status"] = status
            result["final_url"] = url
            result["headers"] = {k.lower(): v for k, v in headers.items()}
            result["ok"] = 200 <= status < 400
            break
    except Exception as exc:
        result["error"] = str(exc)
    result["response_ms"] = round((time.monotonic() - started) * 1000)
    try:
        status, headers, _ = fetch(f"http://{domain}/")
        location = headers.get("Location") or headers.get("location") or ""
        result["http_redirects_to_https"] = bool(
            status in (301, 302, 303, 307, 308) and location.startswith("https://"))
    except Exception:
        result["http_redirects_to_https"] = None
    return result


def _finding(fid, severity, points, title_en, title_ur, fix_en, fix_ur):
    return {"id": fid, "severity": severity, "points": points,
            "title_en": title_en, "title_ur": title_ur,
            "fix_en": fix_en, "fix_ur": fix_ur}


def score_report(domain: str, dns: dict, tls: dict, http: dict) -> dict:
    findings = []
    records = dns["records"]
    if not records.get("A") and not records.get("AAAA"):
        findings.append(_finding("no-address", "critical", 25,
            "No A or AAAA record found", "A ya AAAA record nahi mila",
            "Add an A record pointing to your server IP.", "A record add karein jo server IP ki taraf ishara kare."))
    if not records.get("NS"):
        findings.append(_finding("no-ns", "high", 10,
            "No NS records returned", "NS records nahi mile",
            "Check nameserver delegation at your registrar.", "Registrar par nameserver delegation check karein."))
    if records.get("MX") and not dns.get("spf"):
        findings.append(_finding("no-spf", "high", 10,
            "Email is set up but SPF is missing", "Email hai lekin SPF missing hai",
            "Add a TXT record: v=spf1 include:_spf.google.com ~all (adjust for your provider).",
            "TXT record add karein: v=spf1 include:_spf.google.com ~all (provider ke hisaab se badlein)."))
    if records.get("MX") and not dns.get("dmarc"):
        findings.append(_finding("no-dmarc", "high", 10,
            "DMARC record is missing", "DMARC record missing hai",
            "Add _dmarc TXT: v=DMARC1; p=none; rua=mailto:you@example.com, then tighten to quarantine/reject.",
            "_dmarc TXT add karein: v=DMARC1; p=none; rua=mailto:you@example.com, phir quarantine/reject par le jayein."))
    elif dns.get("dmarc_policy") == "none":
        findings.append(_finding("dmarc-none", "medium", 4,
            "DMARC policy is p=none (monitor only)", "DMARC policy p=none hai (sirf monitoring)",
            "After checking reports, move to p=quarantine then p=reject.",
            "Reports dekhne ke baad p=quarantine phir p=reject par jayein."))
    if not tls.get("ok"):
        findings.append(_finding("tls-fail", "critical", 25,
            "TLS/HTTPS connection failed", "TLS/HTTPS connection fail hua",
            "Install a valid certificate (free via Let's Encrypt) and enable HTTPS.",
            "Valid certificate lagayein (Let's Encrypt free hai) aur HTTPS on karein."))
    else:
        days = tls.get("days_left")
        if days is not None and days < 0:
            findings.append(_finding("tls-expired", "critical", 25,
                "TLS certificate has expired", "TLS certificate expire ho gaya hai",
                "Renew the certificate immediately.", "Certificate foran renew karein."))
        elif days is not None and days < 14:
            findings.append(_finding("tls-expiring", "high", 10,
                f"TLS certificate expires in {days} days", f"TLS certificate {days} din me expire hoga",
                "Renew now and enable auto-renewal.", "Abhi renew karein aur auto-renewal on karein."))
        elif days is not None and days < 30:
            findings.append(_finding("tls-expiring-soon", "medium", 4,
                f"TLS certificate expires in {days} days", f"TLS certificate {days} din me expire hoga",
                "Plan renewal this week.", "Is haftay renewal plan karein."))
        if tls.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append(_finding("tls-old", "high", 10,
                f"Old TLS protocol negotiated: {tls['protocol']}", f"Purana TLS protocol use hua: {tls['protocol']}",
                "Disable TLS below 1.2 on the server.", "Server par TLS 1.2 se neeche band karein."))
    if not http.get("ok"):
        findings.append(_finding("http-fail", "high", 15,
            "Website did not return a healthy status", "Website ne healthy status nahi diya",
            "Check the site loads over HTTPS in a browser.", "Browser me check karein site HTTPS par khulti hai."))
    if http.get("http_redirects_to_https") is False:
        findings.append(_finding("no-https-redirect", "medium", 6,
            "HTTP does not redirect to HTTPS", "HTTP, HTTPS par redirect nahi hota",
            "Add a permanent 301 redirect from HTTP to HTTPS.", "HTTP se HTTPS par 301 redirect lagayein."))
    if len(http.get("redirects", [])) > 2:
        findings.append(_finding("redirect-chain", "low", 3,
            "Long redirect chain", "Redirect chain lambi hai",
            "Reduce redirects to one hop where possible.", "Redirects ko ek hop tak kam karein."))
    headers = http.get("headers", {})
    for key, (label, why_en, why_ur) in SECURITY_HEADERS.items():
        if key not in headers:
            points = 5 if key in ("strict-transport-security", "content-security-policy") else 3
            findings.append(_finding(f"header-{key}", "medium" if points == 5 else "low", points,
                f"Missing {label} header. {why_en}", f"{label} header missing hai. {why_ur}",
                f"Add the {label} response header on your server or CDN.",
                f"Server ya CDN par {label} response header add karein."))
    ms = http.get("response_ms")
    if ms is not None and ms > 3000:
        findings.append(_finding("slow", "medium", 5,
            f"Slow first response ({ms} ms)", f"Pehla response slow hai ({ms} ms)",
            "Check hosting, caching and page weight.", "Hosting, caching aur page weight check karein."))
    score = max(0, 100 - sum(f["points"] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return {"domain": domain, "score": score, "grade": grade,
            "dns": dns, "tls": tls, "http": http, "findings": findings}


def diagnose(domain: str, timeout: float = 8.0) -> dict:
    domain = normalize_domain(domain)
    dns = dns_checks(domain, timeout=timeout)
    tls = tls_check(domain, timeout=timeout)
    http = http_check(domain, timeout=timeout)
    return score_report(domain, dns, tls, http)

"""NetDoctor checks v2: DNS, email security, TLS, HTTP and headers.

Only the domain the user provides is checked. No port scanning, no
intrusive probing, short timeouts, one request at a time. English only.
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "NetDoctor/2.0.1 (+https://github.com/solohackerzorg/netdoctor)"
DOH_URL = "https://dns.google/resolve"
RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "CAA")
DKIM_SELECTORS = ("google", "default", "selector1", "selector2", "k1", "mail",
                  "dkim", "s1", "s2", "zoho", "protonmail", "fm1")
COMMON_SUBDOMAINS = ("www", "mail", "api", "dev", "staging", "admin", "vpn",
                     "blog", "shop", "app", "portal", "webmail", "remote", "test")
SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", "Forces browsers to use HTTPS only."),
    "content-security-policy": ("Content-Security-Policy", "Limits where scripts and resources may load from."),
    "x-frame-options": ("X-Frame-Options", "Stops other sites framing your pages (clickjacking)."),
    "x-content-type-options": ("X-Content-Type-Options", "Stops browsers guessing file types."),
    "referrer-policy": ("Referrer-Policy", "Controls how much referrer data leaves your site."),
    "permissions-policy": ("Permissions-Policy", "Controls camera, microphone and location access."),
}
HEADER_SNIPPETS = {
    "strict-transport-security": "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
    "content-security-policy": "Content-Security-Policy: default-src 'self'; frame-ancestors 'self'",
    "x-frame-options": "X-Frame-Options: SAMEORIGIN",
    "x-content-type-options": "X-Content-Type-Options: nosniff",
    "referrer-policy": "Referrer-Policy: strict-origin-when-cross-origin",
    "permissions-policy": "Permissions-Policy: camera=(), microphone=(), geolocation=()",
}
CATEGORY_WEIGHTS = {"dns": 25, "email": 30, "tls": 25, "headers": 20}
WEAK_CIPHER = re.compile(r"RC4|3DES|DES-CBC|NULL|EXPORT|MD5|ADH|AECDH", re.I)


def normalize_domain(raw: str) -> str:
    value = (raw or "").strip().lower()
    if "://" in value:
        value = urllib.parse.urlparse(value).hostname or ""
    value = value.split("/")[0].split(":")[0].strip(".")
    if value.startswith("www."):
        value = value[4:]
    labels = value.split(".")
    valid = (len(value) <= 253 and len(labels) >= 2
             and all(1 <= len(label) <= 63
                     and re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?", label)
                     for label in labels)
             and (re.fullmatch(r"[a-z]{2,}", labels[-1])
                  or re.fullmatch(r"xn--[a-z0-9-]+", labels[-1])))
    if not valid:
        raise ValueError(f"Invalid domain: {raw!r}. Example: example.com")
    return value


def doh_raw(domain: str, record_type: str, timeout: float = 8.0, opener=None) -> dict:
    url = f"{DOH_URL}?name={urllib.parse.quote(domain)}&type={record_type}"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT})
    open_fn = opener or urllib.request.urlopen
    with open_fn(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _answers(payload: dict) -> list[str]:
    out = []
    for ans in payload.get("Answer", []) or []:
        data = str(ans.get("data", "")).strip()
        if data.startswith('"'):
            # TXT records arrive as quoted character-strings; join the chunks.
            # Other types (CAA: 0 issue "ca.example") keep their full form.
            chunks = re.findall(r'"([^"]*)"', data)
            data = "".join(chunks) if chunks else data.strip('"')
        if data:
            out.append(data)
    return out


def doh_query(domain: str, record_type: str, timeout: float = 8.0, opener=None) -> list[str]:
    return _answers(doh_raw(domain, record_type, timeout=timeout, opener=opener))


def _txt(query, name):
    try:
        return query(name, "TXT")
    except Exception:
        return []


def _first(txts, marker):
    return next((t for t in txts if marker in t.lower()), None)


def spf_analysis(spf: str | None) -> dict:
    if not spf:
        return {"present": False}
    terms = spf.lower().split()
    lookups = 0
    all_term = None
    for term in terms[1:]:  # skip the v=spf1 version term
        mechanism = term.lstrip("+-~?")
        name = re.split(r"[:=/]", mechanism, maxsplit=1)[0]
        if name in ("include", "a", "mx", "ptr", "exists", "redirect"):
            lookups += 1
        if mechanism == "all":
            all_term = term if term[0] in "+-~?" else "+all"
    return {"present": True, "all": all_term,
            "lookups": lookups, "over_lookup_limit": lookups > 10}


def dns_checks(domain: str, timeout: float = 8.0, query_fn=None, raw_fn=None,
               deep: bool = True) -> dict:
    query = query_fn or (lambda d, t: doh_query(d, t, timeout=timeout))
    records: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    for rtype in RECORD_TYPES:
        try:
            records[rtype] = query(domain, rtype)
        except Exception as exc:
            records[rtype] = []
            errors[rtype] = str(exc)
    dmarc_txt = _txt(query, f"_dmarc.{domain}")
    spf = _first(records.get("TXT", []), "v=spf1")
    dmarc = _first(dmarc_txt, "v=dmarc1")
    dmarc_policy = None
    if dmarc:
        m = re.search(r"\bp\s*=\s*(none|quarantine|reject)\b", dmarc, re.I)
        dmarc_policy = m.group(1).lower() if m else None
    dkim = []
    for sel in DKIM_SELECTORS:
        for txt in _txt(query, f"{sel}._domainkey.{domain}"):
            if "v=dkim1" in txt.lower() or re.search(r"\bp\s*=\s*[A-Za-z0-9+/=]{20,}", txt):
                dkim.append({"selector": sel, "record": txt,
                             "revoked": bool(re.search(r"\bp\s*=\s*(;|$)", txt))})
                break
    bimi = _first(_txt(query, f"default._bimi.{domain}"), "v=bimi1")
    mta_sts_txt = _first(_txt(query, f"_mta-sts.{domain}"), "v=stsv1")
    tls_rpt = _first(_txt(query, f"_smtp._tls.{domain}"), "v=tlsrptv1")
    try:
        ds = query(domain, "DS")
    except Exception:
        ds = []
    ad_flag = None
    if raw_fn is not None:
        try:
            ad_flag = bool(raw_fn(domain, "A").get("AD"))
        except Exception:
            ad_flag = None
    elif query_fn is None:
        try:
            ad_flag = bool(doh_raw(domain, "A", timeout=timeout).get("AD"))
        except Exception:
            ad_flag = None
    subdomains, dangling = [], []
    if deep:
        for sub in COMMON_SUBDOMAINS:
            host = f"{sub}.{domain}"
            try:
                a = query(host, "A")
                cname = query(host, "CNAME")
            except Exception:
                continue
            if a or cname:
                subdomains.append({"host": host, "a": a, "cname": cname})
                for target in cname:
                    t = target.rstrip(".")
                    try:
                        if (not query(t, "A") and not query(t, "AAAA")
                                and not query(t, "CNAME")):
                            dangling.append({"host": host, "target": t})
                    except Exception:
                        pass  # unknown is not proof of a dangling record
    return {"records": records, "errors": errors, "spf": spf, "spf_info": spf_analysis(spf),
            "dmarc": dmarc, "dmarc_policy": dmarc_policy, "dkim": dkim, "bimi": bimi,
            "mta_sts": mta_sts_txt, "tls_rpt": tls_rpt, "caa": records.get("CAA", []),
            "dnssec": {"ds": ds, "ad_flag": ad_flag, "signed": bool(ds) or bool(ad_flag)},
            "subdomains": subdomains, "dangling": dangling}


def mta_sts_policy(domain: str, timeout: float = 8.0, fetch_fn=None) -> dict:
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    try:
        status, _h, body = fetch_fn(url) if fetch_fn else _fetch_once(url, timeout)
        text = body.decode("utf-8", "ignore") if isinstance(body, bytes) else str(body)
        fields = {}
        for line in text.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                fields.setdefault(k.strip().lower(), v.strip().lower())
        mode = fields.get("mode") if fields.get("mode") in ("enforce", "testing", "none") else None
        ok = status == 200 and fields.get("version") == "stsv1" and mode in ("enforce", "testing")
        return {"url": url, "status": status, "mode": mode, "ok": ok}
    except Exception as exc:
        return {"url": url, "status": None, "mode": None, "ok": False, "error": str(exc)}


def ct_log(domain: str, timeout: float = 10.0, opener=None) -> dict:
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(req, timeout=timeout) as resp:
            rows = json.loads(resp.read().decode("utf-8", "ignore") or "[]")
        names = sorted({n.strip().lower() for r in rows
                        for n in str(r.get("name_value", "")).splitlines() if n.strip()})
        issuers = sorted({str(r.get("issuer_name", "")) for r in rows if r.get("issuer_name")})
        return {"ok": True, "certificates": len(rows), "names": names[:50],
                "name_count": len(names), "issuers": issuers[:10]}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "certificates": None, "names": [], "name_count": None}


def blacklist_check(domain: str, ips: list[str], timeout: float = 8.0, query_fn=None) -> dict:
    query = query_fn or (lambda d, t: doh_query(d, t, timeout=timeout))
    listed, blocked, checked = [], [], []
    for ip in ips or []:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.version != 4:
            continue
        checked.append(ip)
        rev = ".".join(reversed(ip.split(".")))
        try:
            ans = query(f"{rev}.zen.spamhaus.org", "A")
        except Exception:
            blocked.append(ip)
            continue
        real = [a for a in ans if a.startswith("127.0.0.")]
        if real:
            listed.append({"ip": ip, "codes": real})
        elif any(a.startswith("127.255.255.") for a in ans):
            # Spamhaus refused the query (e.g. via a public resolver):
            # the result is unknown, never report it as clean.
            blocked.append(ip)
    return {"checked": checked, "listed": listed, "blocked": blocked}


def tls_check(domain: str, timeout: float = 8.0, connector=None) -> dict:
    result = {"ok": False, "protocol": None, "cipher": None, "cipher_bits": None,
              "issuer": None, "subject": None, "san": [], "san_matches": None,
              "not_before": None, "expires": None, "days_left": None,
              "weak_cipher": None, "error": None}
    try:
        if connector is not None:
            out = connector(domain, timeout)
            cert, protocol, cipher = out[0], out[1], out[2]
            bits = out[3] if len(out) > 3 else None
        else:
            ctx = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                    cert = tls.getpeercert()
                    protocol = tls.version()
                    c = tls.cipher() or (None, None, None)
                    cipher, bits = c[0], c[2]
        result.update(protocol=protocol, cipher=cipher, cipher_bits=bits,
                      issuer=_name(cert.get("issuer")), subject=_name(cert.get("subject")),
                      weak_cipher=bool(cipher and WEAK_CIPHER.search(cipher)))
        san = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        result["san"] = san
        result["san_matches"] = any(
            s == domain or (s.startswith("*.") and domain.endswith(s[1:])
                            and domain.count(".") == s.count(".")) for s in san) if san else None
        for key, field in (("notAfter", "expires"), ("notBefore", "not_before")):
            if cert.get(key):
                dt = datetime.datetime.strptime(cert[key], "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=datetime.timezone.utc)
                result[field] = dt.date().isoformat()
                if field == "expires":
                    result["days_left"] = (dt - datetime.datetime.now(datetime.timezone.utc)).days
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
            return resp.status, dict(resp.headers), resp.read(8192)
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), b""


def fingerprint(headers: dict) -> dict:
    h = {k.lower(): v for k, v in (headers or {}).items()}
    cdn = None
    if "cf-ray" in h or "cloudflare" in h.get("server", "").lower():
        cdn = "Cloudflare"
    elif "x-amz-cf-id" in h:
        cdn = "Amazon CloudFront"
    elif "x-served-by" in h or "fastly" in h.get("via", "").lower():
        cdn = "Fastly"
    elif "x-azure-ref" in h:
        cdn = "Azure Front Door"
    elif "akamai" in str(h).lower():
        cdn = "Akamai"
    tech = []
    if "x-powered-by" in h:
        tech.append(h["x-powered-by"])
    if "x-generator" in h:
        tech.append(h["x-generator"])
    if "x-drupal-cache" in h:
        tech.append("Drupal")
    if "x-shopify-stage" in h or "shopify" in h.get("server", "").lower():
        tech.append("Shopify")
    return {"server": h.get("server"), "cdn_waf": cdn, "technology": tech,
            "http_version_hint": h.get("alt-svc")}


def http_check(domain: str, timeout: float = 8.0, fetch_fn=None) -> dict:
    fetch = fetch_fn or (lambda u: _fetch_once(u, timeout))
    result = {"ok": False, "status": None, "final_url": None, "redirects": [],
              "headers": {}, "response_ms": None, "http_redirects_to_https": None,
              "fingerprint": {}, "error": None}
    started = time.monotonic()
    url = f"https://{domain}/"
    try:
        for _ in range(6):
            status, headers, _body = fetch(url)
            location = headers.get("Location") or headers.get("location")
            if status in (301, 302, 303, 307, 308) and location:
                nxt = urllib.parse.urljoin(url, location)
                if urllib.parse.urlparse(nxt).scheme.lower() not in ("http", "https"):
                    # A checked domain must not make NetDoctor open local
                    # files or other schemes via a crafted redirect.
                    result["status"] = status
                    result["final_url"] = url
                    result["error"] = f"Refused redirect to non-HTTP URL: {nxt}"
                    break
                result["redirects"].append({"from": url, "to": nxt, "status": status})
                url = nxt
                continue
            result["status"] = status
            result["final_url"] = url
            result["headers"] = {k.lower(): v for k, v in headers.items()}
            result["fingerprint"] = fingerprint(headers)
            result["ok"] = 200 <= status < 400
            break
    except Exception as exc:
        result["error"] = str(exc)
    result["response_ms"] = round((time.monotonic() - started) * 1000)
    try:
        status, headers, _ = fetch(f"http://{domain}/")
        location = headers.get("Location") or headers.get("location") or ""
        result["http_redirects_to_https"] = bool(
            status in (301, 302, 303, 307, 308)
            and urllib.parse.urlparse(location).scheme.lower() == "https")
    except Exception:
        result["http_redirects_to_https"] = None
    return result


def analyze_email_headers(text: str) -> dict:
    unfolded = re.sub(r"\r?\n[ \t]+", " ", text or "")
    fields: dict[str, list[str]] = {}
    for line in unfolded.splitlines():
        if not line.strip():
            break  # header block ends; the body must not spoof results
        if ":" in line:
            k, v = line.split(":", 1)
            fields.setdefault(k.strip().lower(), []).append(v.strip())
    auth = " ".join(fields.get("authentication-results", [])).lower()

    def result_of(name):
        m = re.search(rf"\b{name}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)", auth)
        return m.group(1) if m else None

    def domain_of(field):
        v = (fields.get(field) or [""])[0]
        m = re.search(r"@([a-z0-9.-]+\.[a-z]{2,})", v.lower())
        return m.group(1) if m else None

    from_d, rp_d = domain_of("from"), domain_of("return-path")
    return {"spf": result_of("spf"), "dkim": result_of("dkim"), "dmarc": result_of("dmarc"),
            "from_domain": from_d, "return_path_domain": rp_d,
            "aligned": bool(from_d and rp_d and (from_d == rp_d or from_d.endswith("." + rp_d)
                                                 or rp_d.endswith("." + from_d))),
            "received_hops": len(fields.get("received", [])),
            "message_id": (fields.get("message-id") or [None])[0]}


def _finding(fid, category, severity, points, title, fix, record=None):
    return {"id": fid, "category": category, "severity": severity, "points": points,
            "title": title, "fix": fix, "fix_record": record}


def score_report(domain: str, dns: dict, tls: dict, http: dict,
                 extra: dict | None = None) -> dict:
    extra = extra or {}
    findings = []
    records = dns["records"]
    has_mail = bool(records.get("MX"))
    if not records.get("A") and not records.get("AAAA"):
        findings.append(_finding("no-address", "dns", "critical", 40,
            "No A or AAAA record found", "Add an A record pointing to your server IP.",
            f"{domain}. 3600 IN A <your-server-ip>"))
    if not records.get("NS"):
        findings.append(_finding("no-ns", "dns", "high", 20,
            "No NS records returned", "Check nameserver delegation at your registrar."))
    if not dns.get("caa"):
        findings.append(_finding("no-caa", "dns", "low", 8,
            "No CAA record: any certificate authority may issue for this domain",
            "Restrict issuance to your CA with a CAA record.",
            f'{domain}. 3600 IN CAA 0 issue "letsencrypt.org"'))
    if not dns.get("dnssec", {}).get("signed"):
        findings.append(_finding("no-dnssec", "dns", "low", 8,
            "DNSSEC is not enabled (no DS record / AD flag)",
            "Enable DNSSEC signing at your DNS host, then publish the DS record at the registrar."))
    for d in dns.get("dangling", []):
        findings.append(_finding("dangling-cname", "dns", "high", 20,
            f"Dangling CNAME: {d['host']} points to {d['target']}, which does not resolve. "
            "This is a subdomain takeover risk.",
            "Remove the record or reclaim the target service immediately."))
    for item in (extra.get("blacklist") or {}).get("listed", []):
        findings.append(_finding("blacklisted", "dns", "high", 20,
            f"IP {item['ip']} is listed on Spamhaus ZEN ({', '.join(item['codes'])})",
            "Find and stop the spam source, then request delisting at spamhaus.org."))
    spf_info = dns.get("spf_info") or spf_analysis(dns.get("spf"))
    if has_mail and not dns.get("spf"):
        findings.append(_finding("no-spf", "email", "high", 20,
            "Email is set up but SPF is missing",
            "Publish an SPF TXT record naming your sending provider.",
            f'{domain}. 3600 IN TXT "v=spf1 include:_spf.google.com -all"  (adjust the include for your provider)'))
    elif spf_info.get("all") == "+all":
        findings.append(_finding("spf-plus-all", "email", "critical", 25,
            "SPF ends in +all: anyone may send as this domain",
            "Change +all to -all after listing your real senders.",
            f'{domain}. 3600 IN TXT "v=spf1 include:_spf.google.com -all"'))
    elif spf_info.get("all") in ("~all", "?all"):
        findings.append(_finding("spf-soft", "email", "medium", 8,
            f"SPF ends in {spf_info['all']} (soft/neutral fail)",
            "Once senders are confirmed, tighten to -all."))
    if spf_info.get("over_lookup_limit"):
        findings.append(_finding("spf-lookups", "email", "medium", 10,
            f"SPF uses about {spf_info['lookups']} DNS lookups; the limit is 10 and receivers may permerror",
            "Flatten or remove unused includes."))
    valid_dkim = [d for d in dns.get("dkim", []) if not d.get("revoked")]
    revoked_dkim = [d for d in dns.get("dkim", []) if d.get("revoked")]
    if has_mail and not valid_dkim:
        findings.append(_finding("no-dkim", "email", "high", 18,
            ("DKIM key is revoked (empty p=) on selector(s) "
             + ", ".join(d["selector"] for d in revoked_dkim)
             if revoked_dkim else
             "No DKIM key found on common selectors (" + ", ".join(DKIM_SELECTORS[:6]) + ", ...)"),
            "Enable DKIM signing in your mail provider and publish the selector TXT record it gives you.",
            f'google._domainkey.{domain}. 3600 IN TXT "v=DKIM1; k=rsa; p=<public-key-from-provider>"'))
    if has_mail and not dns.get("dmarc"):
        findings.append(_finding("no-dmarc", "email", "high", 20,
            "DMARC record is missing",
            "Publish a DMARC policy, monitor reports, then tighten to reject.",
            f'_dmarc.{domain}. 3600 IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@{domain}"'))
    elif dns.get("dmarc_policy") == "none":
        findings.append(_finding("dmarc-none", "email", "medium", 8,
            "DMARC policy is p=none (monitor only)",
            "After checking reports, move to p=quarantine then p=reject.",
            f'_dmarc.{domain}. 3600 IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@{domain}"'))
    if not has_mail and (not dns.get("spf") or not dns.get("dmarc")):
        findings.append(_finding("no-mail-antispoof", "email", "low", 10,
            "Domain has no MX record but lacks anti-spoofing records: "
            "anyone can forge mail from it more easily",
            "If this domain never sends mail, publish a null SPF and a DMARC "
            "reject policy. If it does send, list the real senders instead.",
            f'{domain}. 3600 IN TXT "v=spf1 -all"  +  '
            f'_dmarc.{domain}. 3600 IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@{domain}"'))
    if has_mail and not dns.get("mta_sts"):
        findings.append(_finding("no-mta-sts", "email", "low", 6,
            "No MTA-STS policy: inbound mail may fall back to plaintext",
            "Publish the _mta-sts TXT record and host the policy file over HTTPS.",
            f'_mta-sts.{domain}. 3600 IN TXT "v=STSv1; id=20260101000000"  +  https://mta-sts.{domain}/.well-known/mta-sts.txt'))
    policy = extra.get("mta_sts_policy") or {}
    if dns.get("mta_sts") and policy.get("ok") and policy.get("mode") == "testing":
        findings.append(_finding("mta-sts-testing", "email", "low", 4,
            "MTA-STS policy is in testing mode (not enforced)",
            "After checking TLS-RPT reports, switch mode to enforce."))
    if dns.get("mta_sts") and policy and not policy.get("ok"):
        findings.append(_finding("mta-sts-policy", "email", "medium", 8,
            "MTA-STS TXT exists but the HTTPS policy file is missing or invalid",
            f"Host a valid policy at {policy.get('url')} with version: STSv1 and mode: enforce."))
    if has_mail and not dns.get("tls_rpt"):
        findings.append(_finding("no-tls-rpt", "email", "low", 4,
            "No TLS-RPT record: you get no reports when mail TLS fails",
            "Publish a TLS reporting address.",
            f'_smtp._tls.{domain}. 3600 IN TXT "v=TLSRPTv1; rua=mailto:tlsrpt@{domain}"'))
    if has_mail and not dns.get("bimi"):
        findings.append(_finding("no-bimi", "email", "low", 3,
            "No BIMI record: your logo cannot show in supporting inboxes",
            "After DMARC p=quarantine/reject, publish a BIMI record pointing to your SVG logo.",
            f'default._bimi.{domain}. 3600 IN TXT "v=BIMI1; l=https://{domain}/logo.svg"'))
    if not tls.get("ok"):
        findings.append(_finding("tls-fail", "tls", "critical", 60,
            "TLS/HTTPS connection failed",
            "Install a valid certificate (free via Let's Encrypt) and enable HTTPS."))
    else:
        days = tls.get("days_left")
        if days is not None and days < 0:
            findings.append(_finding("tls-expired", "tls", "critical", 60,
                "TLS certificate has expired", "Renew the certificate immediately."))
        elif days is not None and days < 14:
            findings.append(_finding("tls-expiring", "tls", "high", 25,
                f"TLS certificate expires in {days} days", "Renew now and enable auto-renewal."))
        elif days is not None and days < 30:
            findings.append(_finding("tls-expiring-soon", "tls", "medium", 10,
                f"TLS certificate expires in {days} days", "Plan renewal this week."))
        if tls.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append(_finding("tls-old", "tls", "high", 25,
                f"Old TLS protocol negotiated: {tls['protocol']}",
                "Disable TLS below 1.2 on the server."))
        elif tls.get("protocol") == "TLSv1.2":
            findings.append(_finding("tls-no-13", "tls", "low", 5,
                "TLS 1.3 was not negotiated", "Enable TLS 1.3 on the server or CDN."))
        if tls.get("weak_cipher"):
            findings.append(_finding("tls-weak-cipher", "tls", "high", 25,
                f"Weak cipher negotiated: {tls.get('cipher')}",
                "Disable RC4/3DES/NULL/EXPORT ciphers; prefer ECDHE+AESGCM or CHACHA20."))
        if tls.get("san_matches") is False:
            findings.append(_finding("tls-san", "tls", "high", 25,
                f"Certificate SANs do not cover {domain}",
                "Reissue the certificate including this hostname."))
    if not http.get("ok"):
        findings.append(_finding("http-fail", "headers", "high", 30,
            "Website did not return a healthy status",
            "Check the site loads over HTTPS in a browser."))
    if http.get("http_redirects_to_https") is False:
        findings.append(_finding("no-https-redirect", "headers", "medium", 12,
            "HTTP does not redirect to HTTPS",
            "Add a permanent 301 redirect from HTTP to HTTPS."))
    if len(http.get("redirects", [])) > 2:
        findings.append(_finding("redirect-chain", "headers", "low", 6,
            "Long redirect chain", "Reduce redirects to one hop where possible."))
    headers = http.get("headers", {})
    headers_known = http.get("status") is not None
    for key, (label, why) in SECURITY_HEADERS.items() if headers_known else []:
        if key not in headers:
            points = 14 if key in ("strict-transport-security", "content-security-policy") else 7
            findings.append(_finding(f"header-{key}", "headers",
                "medium" if points == 14 else "low", points,
                f"Missing {label} header. {why}",
                "Add this response header on your server or CDN:", HEADER_SNIPPETS[key]))
    hsts = headers.get("strict-transport-security", "") if headers_known else ""
    if hsts:
        m = re.search(r"max-age=(\d+)", hsts)
        if not m or int(m.group(1)) < 31536000:
            findings.append(_finding("hsts-short", "headers", "low", 6,
                "HSTS max-age is under one year",
                "Raise max-age to at least 31536000.", HEADER_SNIPPETS["strict-transport-security"]))
        if "includesubdomains" not in hsts.lower():
            findings.append(_finding("hsts-no-sub", "headers", "low", 4,
                "HSTS does not include subdomains",
                "Add includeSubDomains once every subdomain serves HTTPS."))
    csp = headers.get("content-security-policy", "") if headers_known else ""
    if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp):
        findings.append(_finding("csp-unsafe", "headers", "medium", 10,
            "CSP allows unsafe-inline/unsafe-eval, weakening XSS protection",
            "Move to nonces or hashes and drop the unsafe keywords."))
    ms = http.get("response_ms")
    if ms is not None and ms > 3000:
        findings.append(_finding("slow", "headers", "medium", 8,
            f"Slow first response ({ms} ms)", "Check hosting, caching and page weight."))
    categories = {}
    for cat, weight in CATEGORY_WEIGHTS.items():
        deducted = sum(f["points"] for f in findings if f["category"] == cat)
        categories[cat] = {"score": max(0, 100 - deducted), "weight": weight}
    score = round(sum(c["score"] * c["weight"] for c in categories.values()) / 100)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f["severity"]], -f["points"]))
    return {"domain": domain, "score": score, "grade": grade, "categories": categories,
            "dns": dns, "tls": tls, "http": http, "extra": extra, "findings": findings}


def diagnose(domain: str, timeout: float = 8.0, deep: bool = True) -> dict:
    domain = normalize_domain(domain)
    dns = dns_checks(domain, timeout=timeout, deep=deep)
    tls = tls_check(domain, timeout=timeout)
    http = http_check(domain, timeout=timeout)
    extra = {"mta_sts_policy": mta_sts_policy(domain, timeout=timeout) if dns.get("mta_sts") else None,
             "ct_log": ct_log(domain, timeout=timeout) if deep else None,
             "blacklist": blacklist_check(domain, dns["records"].get("A", []), timeout=timeout) if deep else None}
    return score_report(domain, dns, tls, http, extra)

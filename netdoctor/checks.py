"""NetDoctor checks: DNS, email security, TLS, HTTP and headers.

Only the domain the user provides is checked. No port scanning, no
intrusive probing, short timeouts, one request at a time. English only.
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
import os
import socket
import ssl
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "NetDoctor/3.2.0 (+https://github.com/solohackerzorg/netdoctor)"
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
    value = value.split("/")[0].split(":")[0]
    if value.endswith("."):
        value = value[:-1]  # one trailing root dot is fine, leading dots are not
    if value.startswith("www."):
        value = value[4:]
    # Internationalised domains (e.g. münchen.de) become punycode, the form
    # DNS actually uses, instead of being rejected.
    try:
        value = ".".join(label.encode("idna").decode("ascii")
                         for label in value.split("."))
    except (UnicodeError, ValueError):
        raise ValueError(f"Invalid domain: {raw!r}. Example: example.com") from None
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
        payload = json.loads(resp.read(1_000_000).decode("utf-8"))
    # Google DoH answers HTTP 200 even for SERVFAIL (2) / REFUSED (5),
    # with no Answer section. Treating that as "record missing" would
    # break the rule that a failed lookup is unknown, not missing.
    # Status 3 (NXDOMAIN) is a legitimate empty answer.
    status = payload.get("Status") if isinstance(payload, dict) else None
    if status not in (0, 3, None):
        raise OSError(f"DNS lookup for {domain} {record_type} failed "
                      f"with status {status}")
    return payload


# DNS record type codes, for filtering DoH answers: an A query for an alias
# also returns the CNAME hop, which must not be reported as an A record.
TYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16,
              "AAAA": 28, "DS": 43, "CAA": 257}


def _answers(payload: dict, record_type: str | None = None) -> list[str]:
    out = []
    want = TYPE_CODES.get(record_type or "")
    for ans in payload.get("Answer", []) or []:
        if want is not None and ans.get("type") is not None and ans["type"] != want:
            continue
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
    return _answers(doh_raw(domain, record_type, timeout=timeout, opener=opener),
                    record_type)


def _txt(query, name, errors: list | None = None):
    try:
        return query(name, "TXT")
    except Exception:
        if errors is not None:
            errors.append(name)
        return []


def _find_records(txts, marker):
    """TXT records that ARE the named policy, not ones merely mentioning it.

    The version tag must start the record (v=spf1 / v=DMARC1; ...), so a
    verification string containing the marker cannot spoof a policy.
    """
    pattern = re.compile(rf"^\s*{re.escape(marker)}(?=[\s;]|$)", re.I)
    return [t for t in txts if pattern.search(t)]


def _first(txts, marker):
    found = _find_records(txts, marker)
    return found[0] if found else None


def _tags(record: str) -> dict:
    """Parse a DKIM/DMARC-style tag list (k=v; k=v) into a dict."""
    out = {}
    for part in (record or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out.setdefault(k.strip().lower(), v.strip())
    return out


def _tag_list(record: str) -> tuple[dict, list[str]]:
    """Parse a tag list, reporting duplicate tags instead of hiding them."""
    out, duplicates = {}, []
    for part in (record or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            k = k.strip().lower()
            if k in out and k not in duplicates:
                duplicates.append(k)
            out.setdefault(k, v.strip())
    return out, duplicates


def dmarc_analysis(record: str | None) -> dict:
    """Validate a DMARC record the way receivers do.

    A record like ``v=DMARC1; p=rejectt`` or one with no ``p=`` at all
    is ignored by receivers, so it must never score as a healthy
    policy just for existing."""
    if not record:
        return {"present": False, "valid": False, "policy": None,
                "problems": []}
    tags, duplicates = _tag_list(record)
    problems = [f"duplicate {k}= tag" for k in duplicates]
    policy = tags.get("p", "").lower()
    if policy not in ("none", "quarantine", "reject"):
        problems.append("p= must be none, quarantine or reject"
                        if policy else "p= tag is missing")
        policy = None
    if "sp" in tags and tags["sp"].lower() not in ("none", "quarantine", "reject"):
        problems.append("sp= must be none, quarantine or reject")
    if "pct" in tags and not (tags["pct"].isdigit()
                              and 0 <= int(tags["pct"]) <= 100):
        problems.append("pct= must be a whole number from 0 to 100")
    for key in ("adkim", "aspf"):
        if key in tags and tags[key].lower() not in ("r", "s"):
            problems.append(f"{key}= must be r or s")
    for key in ("rua", "ruf"):
        if key in tags:
            uris = [u.strip() for u in tags[key].split(",") if u.strip()]
            if not uris or any(not u.lower().startswith("mailto:")
                               or "@" not in u for u in uris):
                problems.append(f"{key}= must list mailto: report addresses")
    if "fo" in tags and tags["fo"] not in ("0", "1", "d", "s"):
        problems.append("fo= must be 0, 1, d or s")
    if "ri" in tags and not tags["ri"].isdigit():
        problems.append("ri= must be a whole number of seconds")
    return {"present": True, "valid": not problems, "policy": policy,
            "problems": problems}


def _policy_problems(kind: str, record: str | None) -> list[str]:
    """Content checks for presence-only email policies (BIMI, TLS-RPT,
    MTA-STS): a record that exists but says nothing useful is not a
    working policy."""
    if not record:
        return []
    tags, duplicates = _tag_list(record)
    problems = [f"duplicate {k}= tag" for k in duplicates]
    if kind == "bimi":
        logo = tags.get("l", "")
        if not logo.lower().startswith("https://"):
            problems.append("l= must point to your SVG logo over HTTPS")
        if tags.get("a") and not tags["a"].lower().startswith("https://"):
            problems.append("a= must be an HTTPS certificate URL")
    elif kind == "tls_rpt":
        rua = tags.get("rua", "")
        if not (rua.lower().startswith("mailto:") and "@" in rua
                or rua.lower().startswith("https://")):
            problems.append("rua= must be a mailto: or https:// report address")
    elif kind == "mta_sts":
        if not re.fullmatch(r"[A-Za-z0-9]{1,32}", tags.get("id", "")):
            problems.append("id= is missing or not alphanumeric")
    return problems


def caa_restricts(caa_records) -> bool:
    """True when a CAA record actually restricts issuance. An iodef-only
    record only asks for failure reports; any CA may still issue."""
    return any(re.match(r"\s*\d+\s+(issue|issuewild)\s+", str(r), re.I)
               for r in caa_records or [])


def validate_dkim_selector(selector: str) -> str:
    """Normalise a user-supplied DKIM selector or raise ValueError."""
    value = (selector or "").strip().lower().rstrip(".")
    label = r"[a-z0-9]([a-z0-9_-]*[a-z0-9])?"
    if len(value) > 100 or not re.fullmatch(rf"{label}(\.{label})*", value):
        raise ValueError(
            f"Invalid DKIM selector: {selector!r}. "
            "Example: --dkim-selector google")
    return value


_SPF_MECHANISMS = ("all", "include", "a", "mx", "ptr", "exists", "ip4", "ip6")
_SPF_MODIFIERS = ("redirect", "exp")


def _spf_domain_ok(value: str) -> bool:
    """SPF domain-spec: labels of letters/digits/hyphen/underscore
    (``_spf.google.com`` is normal), macros %{...} allowed through."""
    if not value or len(value) > 253:
        return False
    if "%{" in value:
        return not re.search(r"[^A-Za-z0-9._%{}+\-]", value)
    return all(re.fullmatch(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?", label)
               for label in value.split("."))


def spf_analysis(spf: str | None) -> dict:
    if not spf:
        return {"present": False}
    terms = spf.lower().split()
    lookups = 0
    all_term = None
    all_count = 0
    invalid_terms = []
    modifiers_seen = set()
    has_redirect = False
    for term in terms[1:]:  # skip the v=spf1 version term
        mechanism = term.lstrip("+-~?")
        name = re.split(r"[:=/]", mechanism, maxsplit=1)[0]
        if name in ("include", "a", "mx", "ptr", "exists", "redirect"):
            lookups += 1
        if mechanism == "all":
            all_count += 1
            # Receivers evaluate left to right and stop at the first
            # match, so the FIRST all term decides: "v=spf1 +all -all"
            # authorises everyone, it is not a clean -all record.
            if all_term is None:
                all_term = term if term[0] in "+-~?" else "+all"
        elif name == "all":
            # "all:foo" / "all/24": all takes no value; receivers
            # permerror instead of applying it.
            invalid_terms.append(term)
        elif name in _SPF_MECHANISMS:
            rest = mechanism[len(name):]
            if name in ("ip4", "ip6"):
                value = rest[1:] if rest.startswith(":") else ""
                try:
                    network = ipaddress.ip_network(value, strict=False)
                    if network.version != (4 if name == "ip4" else 6):
                        raise ValueError("address family mismatch")
                except ValueError:
                    invalid_terms.append(term)
            elif name in ("include", "exists"):
                value = rest[1:] if rest.startswith(":") else ""
                if not _spf_domain_ok(value):
                    invalid_terms.append(term)
            else:  # a / mx / ptr: optional :domain and /cidr parts
                domain_part, _, cidr = rest.partition("/")
                bad = bool(domain_part) and not (
                    domain_part.startswith(":")
                    and _spf_domain_ok(domain_part[1:]))
                if cidr:
                    # /24, or dual-stack /24//64
                    parts = [part for part in cidr.split("/") if part != ""]
                    bad = bad or not parts or not all(
                        part.isdigit() and int(part) <= 128 for part in parts)
                if bad:
                    invalid_terms.append(term)
        elif name in _SPF_MODIFIERS and "=" in mechanism \
                and term[0] not in "+-~?":
            value = mechanism.split("=", 1)[1]
            if name in modifiers_seen or not _spf_domain_ok(value):
                invalid_terms.append(term)
            modifiers_seen.add(name)
            if name == "redirect":
                has_redirect = True
        else:
            # Unknown mechanism or malformed term: receivers permerror,
            # so the record must not score as clean.
            invalid_terms.append(term)
    return {"present": True, "all": all_term,
            "multiple_all": all_count > 1,
            "invalid_terms": invalid_terms,
            # redirect= is only evaluated when no all term matches;
            # publishing both means the redirect is dead weight and
            # usually a sign the record was assembled wrong.
            "redirect_with_all": bool(has_redirect and all_count),
            "lookups": lookups, "over_lookup_limit": lookups > 10}


def dns_checks(domain: str, timeout: float = 8.0, query_fn=None, raw_fn=None,
               deep: bool = True, dkim_selectors=None) -> dict:
    query = query_fn or (lambda d, t: doh_query(d, t, timeout=timeout))
    records: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    for rtype in RECORD_TYPES:
        try:
            records[rtype] = query(domain, rtype)
        except Exception as exc:
            records[rtype] = []
            errors[rtype] = str(exc)
    lookup_errors: list[str] = []
    dmarc_txt = _txt(query, f"_dmarc.{domain}", lookup_errors)
    spf_records = _find_records(records.get("TXT", []), "v=spf1")
    spf = spf_records[0] if spf_records else None
    dmarc_records = _find_records(dmarc_txt, "v=dmarc1")
    dmarc = dmarc_records[0] if dmarc_records else None
    dmarc_info = dmarc_analysis(dmarc)
    dmarc_policy = dmarc_info["policy"] if dmarc_info["valid"] else None
    # Common selectors plus any custom ones the user named (their mail
    # provider's real selector), deduped, custom ones validated.
    selectors = list(DKIM_SELECTORS)
    for raw_selector in dkim_selectors or []:
        selector = validate_dkim_selector(raw_selector)
        if selector not in selectors:
            selectors.append(selector)
    dkim = []
    for sel in selectors:
        for txt in _txt(query, f"{sel}._domainkey.{domain}", lookup_errors):
            tags = _tags(txt)
            if tags.get("v", "").lower() == "dkim1" or (
                    "p" in tags and re.fullmatch(r"[A-Za-z0-9+/=\s]{20,}", tags["p"])):
                dkim.append({"selector": sel, "record": txt,
                             "revoked": not tags.get("p", "").strip(),
                             "testing": "y" in tags.get("t", "").lower().split(":")})
                break
    bimi = _first(_txt(query, f"default._bimi.{domain}", lookup_errors), "v=bimi1")
    mta_sts_txt = _first(_txt(query, f"_mta-sts.{domain}", lookup_errors), "v=stsv1")
    tls_rpt = _first(_txt(query, f"_smtp._tls.{domain}", lookup_errors), "v=tlsrptv1")
    # A null MX ("0 .", RFC 7505) declares the domain accepts no mail at all;
    # it must not trigger the mail-setup findings.
    mx_targets = [r.split()[-1].rstrip(".") for r in records.get("MX", []) if r.split()]
    null_mx = bool(mx_targets) and all(t in ("", ".") for t in mx_targets)
    has_mail = any(t not in ("", ".") for t in mx_targets)
    try:
        ds = query(domain, "DS")
        ds_error = False
    except Exception:
        ds, ds_error = [], True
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
    subdomains, dangling, cname_loops = [], [], []
    wildcard = False
    if deep:
        # A wildcard record (*.domain) makes every common name resolve, so
        # A-only hits prove nothing. Explicit CNAMEs still override the
        # wildcard and remain real, dangling-checkable records.
        probe = f"netdoctor-wildcard-check-7f3a9.{domain}"
        try:
            wildcard = bool(query(probe, "A") or query(probe, "AAAA")
                            or query(probe, "CNAME"))
        except Exception:
            wildcard = False
        for sub in COMMON_SUBDOMAINS:
            host = f"{sub}.{domain}"
            try:
                a = query(host, "A")
                aaaa = query(host, "AAAA")
                cname = query(host, "CNAME")
            except Exception:
                continue
            if cname or ((a or aaaa) and not wildcard):
                subdomains.append({"host": host, "a": a, "aaaa": aaaa,
                                   "cname": cname})
                for target in cname:
                    t = target.rstrip(".")
                    # A CNAME pointing at itself, or a chain that
                    # circles back, never resolves: flag it instead
                    # of treating the CNAME answer as healthy.
                    seen, current, loop = {host}, t, False
                    for _hop in range(8):
                        if current in seen:
                            loop = True
                            break
                        seen.add(current)
                        try:
                            nxt = query(current, "CNAME")
                        except Exception:
                            break
                        if not nxt:
                            break
                        current = nxt[0].rstrip(".")
                    if loop:
                        cname_loops.append({"host": host, "target": t})
                        continue
                    try:
                        if (not query(t, "A") and not query(t, "AAAA")
                                and not query(t, "CNAME")):
                            dangling.append({"host": host, "target": t})
                    except Exception:
                        pass  # unknown is not proof of a dangling record
    return {"records": records, "errors": errors, "lookup_errors": lookup_errors,
            "spf": spf, "spf_records": spf_records, "spf_info": spf_analysis(spf),
            "dmarc": dmarc, "dmarc_records": dmarc_records,
            "dmarc_policy": dmarc_policy, "dmarc_info": dmarc_info,
            "dkim": dkim, "dkim_selectors_checked": selectors,
            "bimi": bimi,
            "mta_sts": mta_sts_txt, "tls_rpt": tls_rpt, "caa": records.get("CAA", []),
            "has_mail": has_mail, "null_mx": null_mx, "wildcard": wildcard,
            "dnssec": {"ds": ds, "ad_flag": ad_flag, "ds_error": ds_error,
                       "signed": bool(ds) or bool(ad_flag)},
            "subdomains": subdomains, "dangling": dangling,
            "cname_loops": cname_loops}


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
            rows = json.loads(resp.read(4_000_000).decode("utf-8", "ignore") or "[]")
        if not isinstance(rows, list):
            raise ValueError("unexpected CT log response")
        names = sorted({n.strip().lower() for r in rows
                        for n in str(r.get("name_value", "")).splitlines() if n.strip()})
        issuers = sorted({str(r.get("issuer_name", "")) for r in rows if r.get("issuer_name")})
        return {"ok": True, "certificates": len(rows), "names": names[:50],
                "name_count": len(names), "issuers": issuers[:10]}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "certificates": None, "names": [], "name_count": None}


def blacklist_check(domain: str, ips: list[str], timeout: float = 8.0, query_fn=None) -> dict:
    query = query_fn or (lambda d, t: doh_query(d, t, timeout=timeout))
    listed, blocked, checked, skipped = [], [], [], []
    for ip in dict.fromkeys(ips or []):  # dedupe, keep order
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.version != 4:
            continue
        if not addr.is_global:
            # Private/reserved addresses are not listable; querying them
            # would only produce a meaningless "clean".
            skipped.append(ip)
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
    return {"checked": checked, "listed": listed, "blocked": blocked,
            "skipped": skipped}


def mx_ips(dns: dict, timeout: float = 8.0, query_fn=None) -> list[str]:
    """IPv4 addresses of the domain's MX hosts, for blacklist checks.

    A listed mail server hurts deliverability even when the website IP is
    clean, so the blacklist check covers both.
    """
    query = query_fn or (lambda d, t: doh_query(d, t, timeout=timeout))
    out = []
    for record in dns.get("records", {}).get("MX", []):
        parts = record.split()
        if not parts:
            continue
        host = parts[-1].rstrip(".")
        if not host:
            continue  # null MX
        try:
            out.extend(query(host, "A"))
        except Exception:
            continue
    return out


def _decode_der_cert(der: bytes) -> dict:
    """Decode a DER certificate into getpeercert()-style dict, stdlib only."""
    decode = getattr(ssl._ssl, "_test_decode_cert", None)
    if not der or decode is None:
        return {}
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(der))
        return decode(path)
    except Exception:
        return {}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _fill_cert(result: dict, cert: dict, domain: str, protocol, cipher, bits):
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


def tls_check(domain: str, timeout: float = 8.0, connector=None) -> dict:
    result = {"ok": False, "verified": None, "protocol": None, "cipher": None,
              "cipher_bits": None, "issuer": None, "subject": None, "san": [],
              "san_matches": None, "not_before": None, "expires": None,
              "days_left": None, "weak_cipher": None, "error": None}
    try:
        if connector is not None:
            out = connector(domain, timeout)
            cert, protocol, cipher = out[0], out[1], out[2]
            bits = out[3] if len(out) > 3 else None
            _fill_cert(result, cert, domain, protocol, cipher, bits)
            result["ok"] = True
            result["verified"] = True
            return result
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                c = tls.cipher() or (None, None, None)
                _fill_cert(result, tls.getpeercert(), domain, tls.version(), c[0], c[2])
        result["ok"] = True
        result["verified"] = True
    except ssl.SSLCertVerificationError as exc:
        # Verification failed (expired, self-signed, wrong host, ...). Retry
        # without verification purely to READ the certificate, so the report
        # can say exactly what is wrong instead of a generic failure. Nothing
        # is sent over this connection and it is never trusted.
        result["verified"] = False
        result["error"] = str(exc)
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((domain, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                    c = tls.cipher() or (None, None, None)
                    cert = _decode_der_cert(tls.getpeercert(binary_form=True))
                    _fill_cert(result, cert, domain, tls.version(), c[0], c[2])
        except Exception:
            pass  # keep the verification error; details stay unknown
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
    elif any(k.startswith("x-akamai") for k in h) or "akamai" in h.get("server", "").lower():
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


_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".intranet",
                   ".home.arpa", ".lan", ".corp", ".home")


def _redirect_blocked(url: str) -> str | None:
    """Why a redirect target must not be fetched, or None if it may.

    The domain the user typed is their choice, but a redirect is chosen
    by that domain's server. Following one into loopback, private,
    link-local (cloud metadata) or otherwise non-global addresses would
    turn a bulk scan of untrusted lists into an SSRF-shaped probe of the
    scanner's own network, so those targets are refused. Hostnames that
    merely resolve to private addresses cannot be checked without a
    DNS-rebinding race and stay out of scope for a local CLI (see
    SECURITY.md)."""
    parts = urllib.parse.urlparse(url)
    if parts.username or parts.password:
        return "it carries embedded credentials"
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        return "it has no host"
    if host == "localhost" or host.endswith(_LOCAL_SUFFIXES):
        return f"{host} is a local/internal name"
    addr = None
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        # inet_aton forms (2130706433, 0x7f000001, 0177.0.0.1) resolve
        # as IPs in socket code even though they are not dotted quads.
        if re.fullmatch(r"(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+)){0,3}",
                        host):
            try:
                addr = ipaddress.ip_address(socket.inet_aton(host))
            except OSError:
                return f"{host} is a malformed IP address"
    if addr is not None:
        mapped = getattr(addr, "ipv4_mapped", None)
        if mapped is not None:
            addr = mapped
        if not addr.is_global:
            return f"{host} is a private/reserved address"
    return None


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
                blocked = _redirect_blocked(nxt)
                if blocked:
                    result["status"] = status
                    result["final_url"] = url
                    result["error"] = (f"Refused redirect to {nxt}: "
                                       f"{blocked}")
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
        else:
            # Still redirecting after the hop limit: a loop, not a healthy
            # site, and no final response whose headers could be judged.
            result["final_url"] = url
            result["error"] = "Too many redirects (possible redirect loop)"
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
    # Only the topmost Authentication-Results header was added by the
    # receiving server; lower ones may have been forged by the sender.
    auth = (fields.get("authentication-results") or [""])[0].lower()

    def result_of(name):
        # Trailing boundary: "spf=passing" must not read as "pass".
        m = re.search(rf"\b{name}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)(?![a-z])", auth)
        return m.group(1) if m else None

    def dkim_domain():
        m = re.search(r"header\.d\s*=\s*([a-z0-9.-]+\.[a-z]{2,})", auth)
        if m:
            return m.group(1)
        m = re.search(r"header\.i\s*=\s*@?([a-z0-9.-]+\.[a-z]{2,})", auth)
        return m.group(1) if m else None

    def domain_of(field):
        v = (fields.get(field) or [""])[0]
        # The address in <...> is the real one; a display name like
        # "x@evil.example" <a@example.com> must not spoof the domain.
        angle = re.search(r"<([^>]*)>", v)
        if angle:
            v = angle.group(1)
        m = re.search(r"@([a-z0-9.-]+\.[a-z]{2,})", v.lower())
        return m.group(1) if m else None

    from_d, rp_d = domain_of("from"), domain_of("return-path")
    dkim_d = dkim_domain()
    return {"spf": result_of("spf"), "dkim": result_of("dkim"), "dmarc": result_of("dmarc"),
            "from_domain": from_d, "return_path_domain": rp_d,
            "dkim_domain": dkim_d,
            "dkim_aligned": bool(from_d and dkim_d and (
                from_d == dkim_d or from_d.endswith("." + dkim_d)
                or dkim_d.endswith("." + from_d))),
            "aligned": bool(from_d and rp_d and (from_d == rp_d or from_d.endswith("." + rp_d)
                                                 or rp_d.endswith("." + from_d))),
            "received_hops": len(fields.get("received", [])),
            "message_id": (fields.get("message-id") or [None])[0]}


def _finding(fid, category, severity, points, title, fix, record=None):
    return {"id": fid, "category": category, "severity": severity, "points": points,
            "title": title, "fix": fix, "fix_record": record}


_CSP_DIRECTIVES = {
    "default-src", "script-src", "script-src-elem", "script-src-attr",
    "style-src", "style-src-elem", "style-src-attr", "img-src", "font-src",
    "connect-src", "media-src", "object-src", "frame-src", "child-src",
    "worker-src", "manifest-src", "prefetch-src", "frame-ancestors",
    "base-uri", "form-action", "sandbox", "report-uri", "report-to",
    "upgrade-insecure-requests", "block-all-mixed-content",
    "require-trusted-types-for", "trusted-types", "navigate-to",
}
_REFERRER_POLICIES = {
    "no-referrer", "no-referrer-when-downgrade", "origin",
    "origin-when-cross-origin", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin", "unsafe-url",
}


def _header_value_valid(key: str, value, csp_directives: dict) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    if key == "strict-transport-security":
        return bool(re.search(r"max-age\s*=\s*\"?[0-9]+", text, re.I))
    if key == "content-security-policy":
        return any(name in _CSP_DIRECTIVES for name in csp_directives)
    if key == "x-frame-options":
        upper = text.upper()
        return upper in ("DENY", "SAMEORIGIN") or upper.startswith("ALLOW-FROM ")
    if key == "x-content-type-options":
        return text.lower() == "nosniff"
    if key == "referrer-policy":
        tokens = [t.strip().lower() for t in text.split(",") if t.strip()]
        return bool(tokens) and all(t in _REFERRER_POLICIES for t in tokens)
    if key == "permissions-policy":
        parts = [part.strip() for part in text.split(",") if part.strip()]
        return bool(parts) and all(
            re.fullmatch(r"[a-z][a-z0-9-]*\s*=\s*(\([^)]*\)|\*|self|none)",
                         part) for part in parts)
    return True


def score_report(domain: str, dns: dict, tls: dict, http: dict,
                 extra: dict | None = None) -> dict:
    extra = extra or {}
    findings = []
    records = dns["records"]
    # Null MX domains accept no mail; hand-built dicts without has_mail fall
    # back to "any MX target that is not the null target".
    has_mail = dns.get("has_mail", any(
        r.split() and r.split()[-1].rstrip(".") for r in records.get("MX", [])))
    errors = dns.get("errors") or {}
    lookup_errors = set(dns.get("lookup_errors") or [])
    if errors:
        findings.append(_finding("dns-lookup-failed", "dns", "low", 5,
            "Some DNS lookups failed (" + ", ".join(sorted(errors)) +
            "), so those results are unknown, not missing",
            "Re-run the check; if it persists, check your network or DNS resolver."))
    if not records.get("A") and not records.get("AAAA") \
            and "A" not in errors and "AAAA" not in errors:
        findings.append(_finding("no-address", "dns", "critical", 40,
            "No A or AAAA record found", "Add an A record pointing to your server IP.",
            f"{domain}. 3600 IN A <your-server-ip>"))
    if not records.get("NS") and "NS" not in errors:
        findings.append(_finding("no-ns", "dns", "high", 20,
            "No NS records returned", "Check nameserver delegation at your registrar."))
    if not dns.get("caa") and "CAA" not in errors:
        findings.append(_finding("no-caa", "dns", "low", 8,
            "No CAA record: any certificate authority may issue for this domain",
            "Restrict issuance to your CA with a CAA record.",
            f'{domain}. 3600 IN CAA 0 issue "letsencrypt.org"'))
    elif dns.get("caa") and not caa_restricts(dns["caa"]):
        findings.append(_finding("caa-no-issue", "dns", "low", 8,
            "CAA record exists but has no issue/issuewild tag, so any "
            "certificate authority may still issue for this domain",
            "Add an issue tag naming your CA.",
            f'{domain}. 3600 IN CAA 0 issue "letsencrypt.org"'))
    if not dns.get("dnssec", {}).get("signed") \
            and not dns.get("dnssec", {}).get("ds_error"):
        findings.append(_finding("no-dnssec", "dns", "low", 8,
            "DNSSEC is not enabled (no DS record / AD flag)",
            "Enable DNSSEC signing at your DNS host, then publish the DS record at the registrar."))
    for d in dns.get("dangling", []):
        findings.append(_finding("dangling-cname", "dns", "high", 20,
            f"Dangling CNAME: {d['host']} points to {d['target']}, which does not resolve. "
            "This is a subdomain takeover risk.",
            "Remove the record or reclaim the target service immediately."))
    for loop in dns.get("cname_loops", []):
        findings.append(_finding("cname-loop", "dns", "high", 20,
            f"CNAME loop: {loop['host']} points to {loop['target']}, "
            "which circles back instead of resolving",
            "Point the record at a real target or remove it."))
    for item in (extra.get("blacklist") or {}).get("listed", []):
        findings.append(_finding("blacklisted", "dns", "high", 20,
            f"IP {item['ip']} is listed on Spamhaus ZEN ({', '.join(item['codes'])})",
            "Find and stop the spam source, then request delisting at spamhaus.org."))
    spf_info = dns.get("spf_info") or spf_analysis(dns.get("spf"))
    if len(dns.get("spf_records") or []) > 1:
        findings.append(_finding("spf-multiple", "email", "high", 20,
            f"{len(dns['spf_records'])} SPF records found: receivers treat "
            "multiple SPF records as a permerror and may reject the mail",
            "Merge them into one v=spf1 TXT record and delete the rest."))
    if len(dns.get("dmarc_records") or []) > 1:
        findings.append(_finding("dmarc-multiple", "email", "high", 15,
            f"{len(dns['dmarc_records'])} DMARC records found: receivers "
            "ignore DMARC entirely when more than one policy exists",
            "Keep exactly one v=DMARC1 TXT record at _dmarc and delete the rest."))
    if has_mail and not dns.get("spf") and "TXT" not in errors:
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
    if spf_info.get("multiple_all") or spf_info.get("invalid_terms") \
            or spf_info.get("redirect_with_all"):
        problems = []
        if spf_info.get("multiple_all"):
            problems.append("more than one all term (only the first is "
                            "evaluated, the rest are dead weight)")
        if spf_info.get("redirect_with_all"):
            problems.append("redirect= combined with an all term "
                            "(receivers ignore the redirect)")
        if spf_info.get("invalid_terms"):
            problems.append("unrecognised term(s): "
                            + ", ".join(spf_info["invalid_terms"][:5]))
        findings.append(_finding("spf-invalid", "email", "high", 15,
            "SPF record is invalid: " + "; ".join(problems) +
            ". Receivers may permerror and reject the mail.",
            "Keep one valid mechanism list ending in a single -all."))
    if spf_info.get("over_lookup_limit"):
        findings.append(_finding("spf-lookups", "email", "medium", 10,
            f"SPF uses about {spf_info['lookups']} DNS lookups; the limit is 10 and receivers may permerror",
            "Flatten or remove unused includes."))
    valid_dkim = [d for d in dns.get("dkim", [])
                  if not d.get("revoked") and not d.get("testing")]
    revoked_dkim = [d for d in dns.get("dkim", []) if d.get("revoked")]
    testing_dkim = [d for d in dns.get("dkim", [])
                    if d.get("testing") and not d.get("revoked")]
    selectors_checked = dns.get("dkim_selectors_checked") or DKIM_SELECTORS
    dkim_unknown = len([e for e in lookup_errors if "._domainkey." in e]) >= len(selectors_checked)
    if has_mail and not valid_dkim and not dkim_unknown:
        findings.append(_finding("no-dkim", "email", "high", 18,
            ("DKIM key is revoked (empty p=) on selector(s) "
             + ", ".join(d["selector"] for d in revoked_dkim)
             if revoked_dkim else
             "DKIM is in testing mode (t=y) on selector(s) "
             + ", ".join(d["selector"] for d in testing_dkim) +
             ": receivers ignore failures, so it gives no protection yet"
             if testing_dkim else
             "No DKIM key found on the selectors checked (" + ", ".join(selectors_checked[:6]) + ", ...). "
             "If your provider uses a custom selector, re-run with --dkim-selector NAME"),
            "Enable DKIM signing in your mail provider and publish the selector TXT record it gives you.",
            f'google._domainkey.{domain}. 3600 IN TXT "v=DKIM1; k=rsa; p=<public-key-from-provider>"'))
    dmarc_info = dmarc_analysis(dns.get("dmarc"))
    if has_mail and not dns.get("dmarc") and f"_dmarc.{domain}" not in lookup_errors:
        findings.append(_finding("no-dmarc", "email", "high", 20,
            "DMARC record is missing",
            "Publish a DMARC policy, monitor reports, then tighten to reject.",
            f'_dmarc.{domain}. 3600 IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@{domain}"'))
    elif dns.get("dmarc") and not dmarc_info.get("valid"):
        findings.append(_finding("dmarc-invalid", "email", "high", 15,
            "DMARC record is invalid (" + "; ".join(dmarc_info.get("problems", []))
            + "): receivers ignore it, so the domain has no DMARC protection",
            "Fix the record so it is one valid v=DMARC1 policy.",
            f'_dmarc.{domain}. 3600 IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@{domain}"'))
    elif dns.get("dmarc_policy") == "none":
        findings.append(_finding("dmarc-none", "email", "medium", 8,
            "DMARC policy is p=none (monitor only)",
            "After checking reports, move to p=quarantine then p=reject.",
            f'_dmarc.{domain}. 3600 IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@{domain}"'))
    if not has_mail and "MX" not in errors and "TXT" not in errors \
            and f"_dmarc.{domain}" not in lookup_errors \
            and (not dns.get("spf") or not dns.get("dmarc")
                 or not dmarc_info.get("valid")):
        findings.append(_finding("no-mail-antispoof", "email", "low", 10,
            "Domain has no MX record but lacks anti-spoofing records: "
            "anyone can forge mail from it more easily",
            "If this domain never sends mail, publish a null SPF and a DMARC "
            "reject policy. If it does send, list the real senders instead.",
            f'{domain}. 3600 IN TXT "v=spf1 -all"  +  '
            f'_dmarc.{domain}. 3600 IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@{domain}"'))
    if has_mail and not dns.get("mta_sts") and f"_mta-sts.{domain}" not in lookup_errors:
        findings.append(_finding("no-mta-sts", "email", "low", 6,
            "No MTA-STS policy: inbound mail may fall back to plaintext",
            "Publish the _mta-sts TXT record and host the policy file over HTTPS.",
            f'_mta-sts.{domain}. 3600 IN TXT "v=STSv1; id=20260101000000"  +  https://mta-sts.{domain}/.well-known/mta-sts.txt'))
    elif has_mail and _policy_problems("mta_sts", dns.get("mta_sts")):
        findings.append(_finding("mta-sts-invalid", "email", "low", 6,
            "MTA-STS TXT record is invalid ("
            + "; ".join(_policy_problems("mta_sts", dns.get("mta_sts")))
            + "): senders ignore it",
            "Publish a valid _mta-sts TXT record with a fresh id.",
            f'_mta-sts.{domain}. 3600 IN TXT "v=STSv1; id=20260101000000"'))
    policy = extra.get("mta_sts_policy") or {}
    if dns.get("mta_sts") and policy.get("ok") and policy.get("mode") == "testing":
        findings.append(_finding("mta-sts-testing", "email", "low", 4,
            "MTA-STS policy is in testing mode (not enforced)",
            "After checking TLS-RPT reports, switch mode to enforce."))
    # A fetch that raised (network error) is unknown, not invalid:
    # only a received bad response earns the finding.
    if dns.get("mta_sts") and policy and not policy.get("ok") \
            and not policy.get("error"):
        findings.append(_finding("mta-sts-policy", "email", "medium", 8,
            "MTA-STS TXT exists but the HTTPS policy file is missing or invalid",
            f"Host a valid policy at {policy.get('url')} with version: STSv1 and mode: enforce."))
    if has_mail and not dns.get("tls_rpt") and f"_smtp._tls.{domain}" not in lookup_errors:
        findings.append(_finding("no-tls-rpt", "email", "low", 4,
            "No TLS-RPT record: you get no reports when mail TLS fails",
            "Publish a TLS reporting address.",
            f'_smtp._tls.{domain}. 3600 IN TXT "v=TLSRPTv1; rua=mailto:tlsrpt@{domain}"'))
    elif has_mail and _policy_problems("tls_rpt", dns.get("tls_rpt")):
        findings.append(_finding("tls-rpt-invalid", "email", "low", 4,
            "TLS-RPT record is invalid ("
            + "; ".join(_policy_problems("tls_rpt", dns.get("tls_rpt")))
            + "): you get no reports when mail TLS fails",
            "Publish a valid TLS reporting address.",
            f'_smtp._tls.{domain}. 3600 IN TXT "v=TLSRPTv1; rua=mailto:tlsrpt@{domain}"'))
    if has_mail and not dns.get("bimi") and f"default._bimi.{domain}" not in lookup_errors:
        findings.append(_finding("no-bimi", "email", "low", 3,
            "No BIMI record: your logo cannot show in supporting inboxes",
            "After DMARC p=quarantine/reject, publish a BIMI record pointing to your SVG logo.",
            f'default._bimi.{domain}. 3600 IN TXT "v=BIMI1; l=https://{domain}/logo.svg"'))
    elif has_mail and _policy_problems("bimi", dns.get("bimi")):
        findings.append(_finding("bimi-invalid", "email", "low", 3,
            "BIMI record is invalid ("
            + "; ".join(_policy_problems("bimi", dns.get("bimi")))
            + "): your logo cannot show in supporting inboxes",
            "Point l= at your SVG logo over HTTPS.",
            f'default._bimi.{domain}. 3600 IN TXT "v=BIMI1; l=https://{domain}/logo.svg"'))
    if not tls.get("ok") and tls.get("verified") is False:
        reason = re.sub(r"^\[SSL: [^]]+\]\s*", "", tls.get("error") or "")
        reason = re.sub(r"\s*\(_ssl\.c:\d+\)$", "", reason)
        findings.append(_finding("tls-verify-failed", "tls", "critical", 50,
            f"TLS certificate verification failed: {reason or 'untrusted certificate'}",
            "Install a certificate from a public CA that covers this hostname "
            "(free via Let's Encrypt) and serve the full chain."))
        days = tls.get("days_left")
        if days is not None and days < 0:
            findings.append(_finding("tls-expired", "tls", "critical", 30,
                f"TLS certificate expired on {tls.get('expires')}",
                "Renew the certificate immediately and enable auto-renewal."))
        if tls.get("san_matches") is False:
            findings.append(_finding("tls-san", "tls", "high", 20,
                f"Certificate SANs do not cover {domain} "
                f"(covers: {', '.join(tls.get('san', [])[:5]) or 'none'})",
                "Reissue the certificate including this hostname."))
    elif not tls.get("ok"):
        findings.append(_finding("tls-fail", "tls", "critical", 60,
            "TLS/HTTPS connection failed" +
            (f": {tls['error']}" if tls.get("error") else ""),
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
        if tls.get("not_before") and tls["not_before"] > datetime.date.today().isoformat():
            findings.append(_finding("tls-not-yet-valid", "tls", "high", 25,
                f"TLS certificate is not valid before {tls['not_before']}",
                "Check the server clock and reissue with correct dates."))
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
            "Website did not return a healthy status" +
            (f": {http['error']}" if http.get("error") else ""),
            "Check the site loads over HTTPS in a browser."))
    if any(urllib.parse.urlparse(r.get("from", "")).scheme == "https"
           and urllib.parse.urlparse(r.get("to", "")).scheme == "http"
           for r in http.get("redirects", [])):
        findings.append(_finding("https-downgrade", "headers", "medium", 12,
            "HTTPS redirects down to plain HTTP, dropping encryption",
            "Keep every redirect hop on HTTPS."))
    if http.get("http_redirects_to_https") is False:
        findings.append(_finding("no-https-redirect", "headers", "medium", 12,
            "HTTP does not redirect to HTTPS",
            "Add a permanent 301 redirect from HTTP to HTTPS."))
    if len(http.get("redirects", [])) > 2:
        findings.append(_finding("redirect-chain", "headers", "low", 6,
            "Long redirect chain", "Reduce redirects to one hop where possible."))
    headers = http.get("headers", {})
    headers_known = http.get("status") is not None
    csp_directives = {}
    for part in headers.get("content-security-policy", "").split(";"):
        bits = part.strip().split()
        if bits:
            csp_directives.setdefault(bits[0].lower(), [b.lower() for b in bits[1:]])
    final_scheme = urllib.parse.urlparse(http.get("final_url") or "").scheme.lower()
    for key, (label, why) in SECURITY_HEADERS.items() if headers_known else []:
        if key == "x-frame-options" and "frame-ancestors" in csp_directives:
            continue  # CSP frame-ancestors is the modern replacement
        if key == "strict-transport-security" and final_scheme != "https":
            # Browsers ignore HSTS received over plain HTTP, so its
            # presence there protects nobody.
            findings.append(_finding(f"header-{key}", "headers", "medium", 14,
                "HSTS cannot protect this site: the final URL is plain "
                "HTTP and browsers ignore HSTS received over HTTP. " + why,
                "Serve the site over HTTPS, then add this response header:",
                HEADER_SNIPPETS[key]))
            continue
        if key not in headers:
            points = 14 if key in ("strict-transport-security", "content-security-policy") else 7
            findings.append(_finding(f"header-{key}", "headers",
                "medium" if points == 14 else "low", points,
                f"Missing {label} header. {why}",
                "Add this response header on your server or CDN:", HEADER_SNIPPETS[key]))
        elif not _header_value_valid(key, headers[key], csp_directives):
            # Present but unparseable is not protection: browsers
            # ignore a header value they do not recognise.
            points = 10 if key in ("strict-transport-security", "content-security-policy") else 7
            findings.append(_finding("header-invalid", "headers",
                "medium" if points == 10 else "low", points,
                f"{label} header is present but its value is invalid "
                f"({str(headers[key])[:60]}), so browsers ignore it. {why}",
                "Replace it with a valid value:", HEADER_SNIPPETS[key]))
    hsts = headers.get("strict-transport-security", "") \
        if headers_known and final_scheme == "https" else ""
    if hsts and _header_value_valid("strict-transport-security", hsts, csp_directives):
        m = re.search(r"max-age\s*=\s*\"?([0-9]+)", hsts)
        if int(m.group(1)) < 31536000:
            findings.append(_finding("hsts-short", "headers", "low", 6,
                "HSTS max-age is under one year",
                "Raise max-age to at least 31536000.", HEADER_SNIPPETS["strict-transport-security"]))
        if "includesubdomains" not in hsts.lower():
            findings.append(_finding("hsts-no-sub", "headers", "low", 4,
                "HSTS does not include subdomains",
                "Add includeSubDomains once every subdomain serves HTTPS."))
    if headers_known and csp_directives:
        # unsafe-inline in style-src is common and far less dangerous; only
        # script execution scope weakens XSS protection materially.
        # script-src-elem/attr override script-src for their scopes.
        script_scopes = [csp_directives[name] for name in
                         ("script-src-elem", "script-src-attr", "script-src")
                         if name in csp_directives] \
            or [csp_directives.get("default-src", [])]
        if any("'unsafe-inline'" in scope or "'unsafe-eval'" in scope
               for scope in script_scopes):
            findings.append(_finding("csp-unsafe", "headers", "medium", 10,
                "CSP allows unsafe-inline/unsafe-eval for scripts, weakening XSS protection",
                "Move to nonces or hashes and drop the unsafe keywords."))
        if any("*" in scope for scope in script_scopes):
            findings.append(_finding("csp-wildcard", "headers", "medium", 10,
                "CSP allows scripts from any origin (wildcard *), so it "
                "does not meaningfully limit script injection",
                "List the exact script origins you trust instead of *."))
        if "*" in csp_directives.get("frame-ancestors", []):
            findings.append(_finding("csp-frame-ancestors-wildcard", "headers", "medium", 10,
                "CSP frame-ancestors allows any site to frame your pages (clickjacking)",
                "Restrict frame-ancestors to 'self' or the exact sites that must embed you."))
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


def diagnose(domain: str, timeout: float = 8.0, deep: bool = True,
             dkim_selectors=None) -> dict:
    domain = normalize_domain(domain)
    dns = dns_checks(domain, timeout=timeout, deep=deep,
                     dkim_selectors=dkim_selectors)
    tls = tls_check(domain, timeout=timeout)
    http = http_check(domain, timeout=timeout)
    extra = {"mta_sts_policy": mta_sts_policy(domain, timeout=timeout) if dns.get("mta_sts") else None,
             "ct_log": ct_log(domain, timeout=timeout) if deep else None,
             "blacklist": blacklist_check(
                 domain, dns["records"].get("A", []) + mx_ips(dns, timeout=timeout),
                 timeout=timeout) if deep else None}
    return score_report(domain, dns, tls, http, extra)

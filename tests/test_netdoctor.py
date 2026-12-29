import datetime

import pytest

from netdoctor.checks import (analyze_email_headers, blacklist_check, ct_log, dns_checks,
                              fingerprint, http_check, normalize_domain, score_report,
                              spf_analysis, tls_check)
from netdoctor.cli import main, render


def test_normalize_domain_variants():
    assert normalize_domain("https://www.Example.com/path") == "example.com"
    assert normalize_domain("example.com:443") == "example.com"
    with pytest.raises(ValueError):
        normalize_domain("not a domain")


def fake_query(domain, rtype):
    data = {
        ("example.com", "A"): ["93.184.216.34"],
        ("example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
        ("example.com", "MX"): ["10 mail.example.com."],
        ("example.com", "TXT"): ["v=spf1 -all"],
        ("example.com", "NS"): ["ns1.example.com."],
        ("example.com", "CNAME"): [],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
        ("example.com", "DS"): ["12345 13 2 ABCDEF"],
        ("google._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=" + "A"*64],
        ("default._bimi.example.com", "TXT"): ["v=BIMI1; l=https://example.com/logo.svg"],
        ("_mta-sts.example.com", "TXT"): ["v=STSv1; id=1"],
        ("_smtp._tls.example.com", "TXT"): ["v=TLSRPTv1; rua=mailto:tlsrpt@example.com"],
    }
    return data.get((domain, rtype), [])


def test_dns_checks_spf_dmarc():
    dns = dns_checks("example.com", query_fn=fake_query)
    assert dns["spf"] == "v=spf1 -all"
    assert dns["dmarc_policy"] == "reject"
    assert dns["records"]["A"]


def test_dns_missing_email_security():
    dns = dns_checks("example.com", query_fn=lambda d, t: ["10 mail.example.com."] if t == "MX" else ["1.2.3.4"] if t == "A" else ["ns1.example.com."] if t == "NS" else [])
    assert dns["spf"] is None and dns["dmarc"] is None


def future_cert(days=90):
    expires = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)
    return {
        "issuer": ((("commonName", "Test CA"),),),
        "subject": ((("commonName", "example.com"),),),
        "notAfter": expires.strftime("%b %d %H:%M:%S %Y GMT"),
    }


def test_tls_check_ok_and_expiring():
    tls = tls_check("example.com", connector=lambda d, t: (future_cert(90), "TLSv1.3", "TLS_AES_256_GCM_SHA384"))
    assert tls["ok"] and tls["protocol"] == "TLSv1.3" and tls["days_left"] >= 89
    soon = tls_check("example.com", connector=lambda d, t: (future_cert(5), "TLSv1.2", "ECDHE"))
    assert soon["days_left"] <= 5


def test_tls_check_failure_is_reported_not_raised():
    def boom(domain, timeout):
        raise OSError("connection refused")
    tls = tls_check("example.com", connector=boom)
    assert not tls["ok"] and "refused" in tls["error"]


def test_http_redirect_chain_and_headers():
    def fetch(url):
        if url == "https://example.com/":
            return 301, {"Location": "https://www.example.com/"}, b""
        if url.startswith("http://"):
            return 301, {"Location": "https://example.com/"}, b""
        return 200, {"Strict-Transport-Security": "max-age=63072000",
                     "Content-Security-Policy": "default-src 'self'"}, b"ok"
    http = http_check("example.com", fetch_fn=fetch)
    assert http["ok"] and http["status"] == 200
    assert len(http["redirects"]) == 1
    assert http["http_redirects_to_https"] is True
    assert "strict-transport-security" in http["headers"]


def healthy_inputs():
    dns = dns_checks("example.com", query_fn=fake_query)
    tls = tls_check("example.com", connector=lambda d, t: (future_cert(90), "TLSv1.3", "TLS_AES"))
    headers = {"strict-transport-security": "max-age=63072000; includeSubDomains; preload",
               "content-security-policy": "default-src 'self'",
               "x-frame-options": "SAMEORIGIN", "x-content-type-options": "nosniff",
               "referrer-policy": "strict-origin-when-cross-origin",
               "permissions-policy": "camera=()"}
    http = {"ok": True, "status": 200, "final_url": "https://example.com/",
            "redirects": [], "headers": headers, "response_ms": 120,
            "http_redirects_to_https": True, "error": None}
    return dns, tls, http


def test_score_healthy_domain_is_a():
    report = score_report("example.com", *healthy_inputs())
    assert report["score"] == 100 and report["grade"] == "A"
    assert report["findings"] == []


def test_score_broken_domain_deducts_and_explains():
    dns = {"records": {t: [] for t in ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "CAA")},
           "errors": {}, "spf": None, "dmarc": None, "dmarc_policy": None,
           "dkim": [], "caa": [], "dnssec": {"signed": False}, "dangling": []}
    tls = {"ok": False, "protocol": None, "cipher": None, "issuer": None,
           "subject": None, "expires": None, "days_left": None, "error": "refused"}
    http = {"ok": False, "status": None, "final_url": None, "redirects": [],
            "headers": {}, "response_ms": 10, "http_redirects_to_https": False, "error": "down"}
    report = score_report("broken.example", dns, tls, http)
    assert report["score"] < 50 and report["grade"] in ("D", "F")
    ids = {f["id"] for f in report["findings"]}
    assert {"no-address", "tls-fail", "header-strict-transport-security"} <= ids
    assert all(f["title"] and f["fix"] and f["category"] in report["categories"]
               for f in report["findings"])


def test_render_contains_banner_score_and_categories():
    report = score_report("example.com", *healthy_inputs())
    text = render(report, color=False)
    assert "Muhammad Naseer" in text
    assert "Score" in text and "100/100" in text
    assert "healthy" in text and "Email" in text


def test_cli_invalid_domain_exit_2(capsys):
    assert main(["not a domain"]) == 2
    assert "Invalid domain" in capsys.readouterr().err


def test_v2_email_and_dns_extras():
    dns = dns_checks("example.com", query_fn=fake_query)
    assert dns["dkim"] and dns["dkim"][0]["selector"] == "google"
    assert dns["bimi"] and dns["mta_sts"] and dns["tls_rpt"]
    assert dns["caa"] and dns["dnssec"]["signed"]
    assert spf_analysis("v=spf1 +all")["all"] == "+all"
    assert spf_analysis("v=spf1 " + "include:x.example " * 11 + "-all")["over_lookup_limit"]


def test_dangling_cname_and_blacklist():
    def q(d, t):
        if (d, t) == ("dev.example.com", "CNAME"):
            return ["gone.herokuapp.com."]
        if d.endswith("zen.spamhaus.org") and t == "A":
            return ["127.0.0.2"]
        return fake_query(d, t)
    dns = dns_checks("example.com", query_fn=q)
    assert dns["dangling"] == [{"host": "dev.example.com", "target": "gone.herokuapp.com"}]
    bl = blacklist_check("example.com", ["1.2.3.4"], query_fn=q)
    assert bl["listed"] and bl["listed"][0]["ip"] == "1.2.3.4"


def test_email_header_analyzer_and_fingerprint():
    raw = ("From: A <a@example.com>\nReturn-Path: <bounce@example.com>\n"
           "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n"
           "Received: from a by b\nReceived: from c by d\nMessage-ID: <1@example.com>\n")
    r = analyze_email_headers(raw)
    assert r["spf"] == r["dkim"] == r["dmarc"] == "pass"
    assert r["aligned"] and r["received_hops"] == 2
    fp = fingerprint({"Server": "cloudflare", "CF-Ray": "x", "X-Powered-By": "PHP/8.3"})
    assert fp["cdn_waf"] == "Cloudflare" and "PHP/8.3" in fp["technology"]


def test_ct_log_parses_rows():
    import io, json
    rows = [{"name_value": "example.com\nwww.example.com", "issuer_name": "Test CA"}]
    class Resp(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): return False
    ct = ct_log("example.com", opener=lambda req, timeout=0: Resp(json.dumps(rows).encode()))
    assert ct["ok"] and ct["name_count"] == 2

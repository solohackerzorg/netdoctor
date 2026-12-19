import datetime

import pytest

from netdoctor.checks import dns_checks, http_check, normalize_domain, score_report, tls_check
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
    headers = {k: "x" for k in [
        "strict-transport-security", "content-security-policy", "x-frame-options",
        "x-content-type-options", "referrer-policy", "permissions-policy"]}
    http = {"ok": True, "status": 200, "final_url": "https://example.com/",
            "redirects": [], "headers": headers, "response_ms": 120,
            "http_redirects_to_https": True, "error": None}
    return dns, tls, http


def test_score_healthy_domain_is_a():
    report = score_report("example.com", *healthy_inputs())
    assert report["score"] == 100 and report["grade"] == "A"
    assert report["findings"] == []


def test_score_broken_domain_deducts_and_explains_bilingual():
    dns = {"records": {t: [] for t in ("A", "AAAA", "MX", "TXT", "NS", "CNAME")},
           "errors": {}, "spf": None, "dmarc": None, "dmarc_policy": None}
    tls = {"ok": False, "protocol": None, "cipher": None, "issuer": None,
           "subject": None, "expires": None, "days_left": None, "error": "refused"}
    http = {"ok": False, "status": None, "final_url": None, "redirects": [],
            "headers": {}, "response_ms": 10, "http_redirects_to_https": False, "error": "down"}
    report = score_report("broken.example", dns, tls, http)
    assert report["score"] < 50 and report["grade"] in ("D", "F")
    ids = {f["id"] for f in report["findings"]}
    assert {"no-address", "tls-fail", "header-strict-transport-security"} <= ids
    assert all(f["title_ur"] and f["fix_ur"] for f in report["findings"])


def test_render_contains_banner_score_and_roman_urdu():
    report = score_report("example.com", *healthy_inputs())
    text = render(report, color=False)
    assert "Muhammad Naseer" in text
    assert "Score" in text and "100/100" in text
    assert "sehatmand" in text


def test_cli_invalid_domain_exit_2(capsys):
    assert main(["not a domain"]) == 2
    assert "Invalid domain" in capsys.readouterr().err

import datetime

import pytest

from netdoctor.checks import (_answers, analyze_email_headers, blacklist_check, ct_log,
                              dns_checks, fingerprint, http_check, mta_sts_policy,
                              normalize_domain, score_report, spf_analysis, tls_check)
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
    http = {"ok": False, "status": 503, "final_url": "https://broken.example/", "redirects": [],
            "headers": {}, "response_ms": 10, "http_redirects_to_https": False, "error": None}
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


def test_caa_answers_keep_flags_and_tag():
    payload = {"Answer": [{"data": '0 issue "letsencrypt.org"'},
                          {"data": '"v=spf1 include:_spf.google.com" " -all"'}]}
    assert _answers(payload) == ['0 issue "letsencrypt.org"',
                                 "v=spf1 include:_spf.google.com -all"]


def test_spf_analysis_counts_each_mechanism_once():
    info = spf_analysis("v=spf1 include:mx.example.com include:a.example.com -all")
    assert info["lookups"] == 2 and info["all"] == "-all"
    # "-all" inside an include domain must not hide the real +all term
    assert spf_analysis("v=spf1 include:foo-all.example.com +all")["all"] == "+all"
    assert spf_analysis("v=spf1 all")["all"] == "+all"
    assert spf_analysis("v=spf1 +a -mx ~ptr ?exists:x.example redirect=y.example -all")["lookups"] == 5


def test_normalize_domain_rejects_bad_labels():
    for bad in ("a..com", "-example.com", "example-.com", "a" * 64 + ".com"):
        with pytest.raises(ValueError):
            normalize_domain(bad)
    assert normalize_domain("example.xn--p1ai") == "example.xn--p1ai"


def test_revoked_dkim_is_not_valid():
    def q(d, t):
        return {("example.com", "MX"): ["10 mail.example.com."],
                ("example.com", "A"): ["1.2.3.4"], ("example.com", "NS"): ["ns1.example.com."],
                ("google._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p="],
                ("example.com", "TXT"): ["v=spf1 -all"],
                ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"]}.get((d, t), [])
    dns = dns_checks("example.com", query_fn=q, deep=False)
    _dns, tls, http = healthy_inputs()
    report = score_report("example.com", dns, tls, http)
    finding = next(f for f in report["findings"] if f["id"] == "no-dkim")
    assert "revoked" in finding["title"]
    assert "revoked: google" in render(report, color=False)


def test_dangling_aaaa_only_target_and_lookup_errors():
    def q(d, t):
        return {("dev.example.com", "CNAME"): ["v6.example.net."],
                ("v6.example.net", "AAAA"): ["2606:2800::1"]}.get((d, t), [])
    assert dns_checks("example.com", query_fn=q)["dangling"] == []

    def q_err(d, t):
        if (d, t) == ("dev.example.com", "CNAME"):
            return ["target.example.net."]
        if d == "target.example.net":
            raise OSError("DoH timeout")
        return []
    assert dns_checks("example.com", query_fn=q_err)["dangling"] == []


def test_blacklist_blocked_query_is_unknown_not_clean():
    bl = blacklist_check("example.com", ["1.2.3.4", "not-an-ip"],
                         query_fn=lambda d, t: ["127.255.255.254"])
    assert bl["checked"] == ["1.2.3.4"] and bl["listed"] == []
    assert bl["blocked"] == ["1.2.3.4"]


def test_http_redirect_to_non_http_scheme_refused():
    seen = []
    def fetch(url):
        seen.append(url)
        if url == "https://example.com/":
            return 302, {"Location": "file:///etc/passwd"}, b""
        return 301, {"Location": "HTTPS://example.com/"}, b""
    http = http_check("example.com", fetch_fn=fetch)
    assert "file:///etc/passwd" not in seen
    assert http["error"] and "non-HTTP" in http["error"]
    assert http["http_redirects_to_https"] is True


def test_email_header_body_cannot_spoof_results():
    raw = ("From: a@example.com\nAuthentication-Results: mx; spf=pass\n\n"
           "Authentication-Results: fake; dkim=fail; dmarc=fail\nFrom: evil@attacker.example\n")
    r = analyze_email_headers(raw)
    assert r["spf"] == "pass" and r["dkim"] is None and r["dmarc"] is None
    assert r["from_domain"] == "example.com"


def test_mta_sts_policy_requires_version_and_enforced_mode():
    none = mta_sts_policy("example.com", fetch_fn=lambda u: (200, {}, "version: STSv1\nmode: none\n"))
    assert none["mode"] == "none" and not none["ok"]
    garbage = mta_sts_policy("example.com", fetch_fn=lambda u: (200, {}, "hello mode: enforce"))
    assert not garbage["ok"]
    good = mta_sts_policy("example.com", fetch_fn=lambda u: (
        200, {}, "version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 86400"))
    assert good["ok"] and good["mode"] == "enforce"


def test_no_mail_domain_gets_antispoof_finding():
    def q(d, t):
        return {("example.com", "A"): ["1.2.3.4"],
                ("example.com", "NS"): ["ns1.example.com."]}.get((d, t), [])
    dns = dns_checks("example.com", query_fn=q, deep=False)
    _dns, tls, http = healthy_inputs()
    report = score_report("example.com", dns, tls, http)
    assert "no-mail-antispoof" in {f["id"] for f in report["findings"]}
    assert report["categories"]["email"]["score"] < 100


def test_headers_not_claimed_missing_without_response():
    dns, tls, http = healthy_inputs()
    http = dict(http, ok=False, status=None, headers={}, http_redirects_to_https=None)
    report = score_report("example.com", dns, tls, http)
    ids = {f["id"] for f in report["findings"]}
    assert "http-fail" in ids
    assert not any(i.startswith("header-") for i in ids)


def test_cli_email_headers_missing_file_and_bad_timeout(capsys):
    assert main(["--email-headers", "/nonexistent-headers.txt"]) == 2
    assert "Cannot read" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        main(["example.com", "--timeout", "0"])
    assert exc.value.code == 2

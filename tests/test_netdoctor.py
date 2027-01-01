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


def test_multiple_spf_and_dmarc_records_flagged():
    def q(d, t):
        return {("example.com", "TXT"): ["v=spf1 -all", "v=spf1 +all"],
                ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject", "v=DMARC1; p=none"],
                ("example.com", "MX"): ["10 mail.example.com."],
                ("example.com", "A"): ["1.2.3.4"],
                ("example.com", "NS"): ["ns1.example.com."]}.get((d, t), [])
    dns = dns_checks("example.com", query_fn=q, deep=False)
    _dns, tls, http = healthy_inputs()
    ids = {f["id"] for f in score_report("example.com", dns, tls, http)["findings"]}
    assert {"spf-multiple", "dmarc-multiple"} <= ids


def test_policy_marker_must_start_the_record():
    def q(d, t):
        return {("example.com", "TXT"): ["verification v=spf1 +all"],
                ("_dmarc.example.com", "TXT"): ["note v=DMARC1; p=reject"]}.get((d, t), [])
    dns = dns_checks("example.com", query_fn=q, deep=False)
    assert dns["spf"] is None and dns["dmarc"] is None


def test_null_mx_is_no_mail_not_broken_mail():
    def q(d, t):
        return {("example.com", "MX"): ["0 ."], ("example.com", "A"): ["1.2.3.4"],
                ("example.com", "NS"): ["ns1.example.com."],
                ("example.com", "TXT"): ["v=spf1 -all"],
                ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"]}.get((d, t), [])
    dns = dns_checks("example.com", query_fn=q, deep=False)
    assert dns["null_mx"] and not dns["has_mail"]
    _dns, tls, http = healthy_inputs()
    ids = {f["id"] for f in score_report("example.com", dns, tls, http)["findings"]}
    assert not ({"no-spf", "no-dkim", "no-dmarc", "no-mta-sts"} & ids)


def test_wildcard_dns_does_not_fake_subdomains():
    def q(d, t):
        if d == "dev.example.com" and t == "CNAME":
            return ["gone.example.net."]
        if d.endswith(".example.com") and t == "A":
            return ["1.2.3.4"]
        return {("example.com", "A"): ["1.2.3.4"],
                ("example.com", "NS"): ["ns1.example.com."]}.get((d, t), [])
    dns = dns_checks("example.com", query_fn=q)
    assert dns["wildcard"]
    assert [s["host"] for s in dns["subdomains"]] == ["dev.example.com"]
    assert dns["dangling"] == [{"host": "dev.example.com", "target": "gone.example.net"}]


def test_answers_filtered_by_record_type():
    payload = {"Answer": [{"type": 5, "data": "target.example.net."},
                          {"type": 1, "data": "1.2.3.4"}]}
    assert _answers(payload, "A") == ["1.2.3.4"]
    assert _answers(payload, "CNAME") == ["target.example.net."]


def test_failed_dns_lookups_are_unknown_not_missing():
    def boom(d, t):
        raise OSError("DoH down")
    dns = dns_checks("example.com", query_fn=boom, deep=False)
    _dns, tls, http = healthy_inputs()
    ids = {f["id"] for f in score_report("example.com", dns, tls, http)["findings"]}
    assert ids == {"dns-lookup-failed"}


def test_csp_frame_ancestors_replaces_x_frame_options():
    dns, tls, http = healthy_inputs()
    headers = dict(http["headers"])
    del headers["x-frame-options"]
    headers["content-security-policy"] = (
        "default-src 'self'; frame-ancestors 'none'; style-src 'unsafe-inline'")
    ids = {f["id"] for f in score_report(
        "example.com", dns, tls, dict(http, headers=headers))["findings"]}
    assert "header-x-frame-options" not in ids and "csp-unsafe" not in ids
    headers["content-security-policy"] = "script-src 'unsafe-inline'; frame-ancestors *"
    ids = {f["id"] for f in score_report(
        "example.com", dns, tls, dict(http, headers=headers))["findings"]}
    assert {"csp-unsafe", "csp-frame-ancestors-wildcard"} <= ids


def test_redirect_loop_and_https_downgrade():
    loop = http_check("example.com", fetch_fn=lambda u: (
        (302, {"Location": "https://example.com/loop"}, b"") if u.startswith("https")
        else (301, {"Location": "https://example.com/"}, b"")))
    assert loop["status"] is None and "loop" in loop["error"]
    dns, tls, http = healthy_inputs()
    down = dict(http, redirects=[{"from": "https://example.com/",
                                  "to": "http://example.com/", "status": 302}])
    ids = {f["id"] for f in score_report("example.com", dns, tls, down)["findings"]}
    assert "https-downgrade" in ids


def test_blacklist_skips_private_and_duplicate_ips():
    seen = []
    bl = blacklist_check("example.com", ["192.168.1.1", "8.8.8.8", "8.8.8.8"],
                         query_fn=lambda d, t: seen.append(d) or [])
    assert bl["checked"] == ["8.8.8.8"] and bl["skipped"] == ["192.168.1.1"]
    assert len(seen) == 1


def test_mx_host_ips_collected_for_blacklist():
    from netdoctor.checks import mx_ips
    dns = {"records": {"MX": ["10 mail.example.com.", "0 ."]}}
    ips = mx_ips(dns, query_fn=lambda d, t: ["5.6.7.8"] if d == "mail.example.com" else [])
    assert ips == ["5.6.7.8"]


def test_idn_domain_becomes_punycode():
    assert normalize_domain("münchen.de") == "xn--mnchen-3ya.de"
    assert normalize_domain("https://www.münchen.de/path") == "xn--mnchen-3ya.de"
    with pytest.raises(ValueError):
        normalize_domain("..example.com")


def test_dkim_testing_mode_is_not_protection():
    def q(d, t):
        return {("example.com", "MX"): ["10 mail.example.com."],
                ("example.com", "A"): ["1.2.3.4"], ("example.com", "NS"): ["ns1.example.com."],
                ("google._domainkey.example.com", "TXT"): ["v=DKIM1; t=y; p=" + "A" * 64],
                ("example.com", "TXT"): ["v=spf1 -all"],
                ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"]}.get((d, t), [])
    dns = dns_checks("example.com", query_fn=q, deep=False)
    _dns, tls, http = healthy_inputs()
    report = score_report("example.com", dns, tls, http)
    finding = next(f for f in report["findings"] if f["id"] == "no-dkim")
    assert "testing mode" in finding["title"]


def test_email_header_display_name_cannot_spoof_from():
    raw = ('From: "x@evil.example" <a@example.com>\n'
           'Return-Path: <b@example.com>\n'
           'Authentication-Results: mx; spf=pass\n'
           'Authentication-Results: forged; spf=fail; dkim=fail\n\n')
    r = analyze_email_headers(raw)
    assert r["from_domain"] == "example.com" and r["aligned"]
    assert r["spf"] == "pass" and r["dkim"] is None


def test_tls_verify_failure_reports_certificate_details():
    dns, _tls, http = healthy_inputs()
    tls = {"ok": False, "verified": False, "protocol": "TLSv1.3",
           "cipher": "TLS_AES_256_GCM_SHA384", "issuer": "Test CA",
           "san": ["other.example"], "san_matches": False,
           "expires": "2020-01-01", "days_left": -10, "weak_cipher": False,
           "error": "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
                    "self-signed certificate (_ssl.c:1000)"}
    report = score_report("example.com", dns, tls, http)
    ids = {f["id"] for f in report["findings"]}
    assert {"tls-verify-failed", "tls-expired", "tls-san"} <= ids
    title = next(f["title"] for f in report["findings"] if f["id"] == "tls-verify-failed")
    assert "self-signed" in title and "_ssl.c" not in title
    text = render(report, color=False)
    assert "Verification FAILED" in text and "other.example" in text


def test_cli_rejects_nan_timeout():
    with pytest.raises(SystemExit) as exc:
        main(["example.com", "--timeout", "nan"])
    assert exc.value.code == 2


# --- 3.1.0: hostile-domain hardening ---------------------------------------

def test_spf_first_all_wins_and_multiple_all_is_invalid():
    info = spf_analysis("v=spf1 +all -all")
    assert info["all"] == "+all"  # first match wins; +all is not hidden
    assert info["multiple_all"] is True
    dns, tls, http = healthy_inputs()
    dns["spf"] = "v=spf1 +all -all"
    dns["spf_info"] = info
    ids = {f["id"] for f in score_report("example.com", dns, tls, http)["findings"]}
    assert "spf-plus-all" in ids and "spf-invalid" in ids


def test_spf_unknown_mechanism_is_invalid_not_clean():
    info = spf_analysis("v=spf1 garbage -all")
    assert info["invalid_terms"] == ["garbage"]
    dns, tls, http = healthy_inputs()
    dns["spf"] = "v=spf1 garbage -all"
    dns["spf_info"] = info
    ids = {f["id"] for f in score_report("example.com", dns, tls, http)["findings"]}
    assert "spf-invalid" in ids
    ok = spf_analysis("v=spf1 ip4:93.184.216.0/24 ip6:2606:2800::/32 "
                      "include:_spf.google.com exp=why.example.com -all")
    assert ok["invalid_terms"] == [] and ok["all"] == "-all"


def test_http_redirect_to_private_or_local_hosts_refused():
    targets = ["http://169.254.169.254/latest/meta-data/",
               "http://127.0.0.1:8080/admin", "http://[::1]/",
               "http://[::ffff:127.0.0.1]/", "http://10.0.0.5/",
               "http://192.168.1.1/", "http://localhost:9000/",
               "http://db.internal/", "http://2130706433/",
               "http://0x7f000001/", "https://user:pass@example.org/"]
    for target in targets:
        seen = []

        def fetch(url, target=target):
            seen.append(url)
            if url == "https://example.com/":
                return 302, {"Location": target}, b""
            return 301, {"Location": "https://example.com/"}, b""

        http = http_check("example.com", fetch_fn=fetch)
        assert target not in seen, target
        assert http["error"] and "Refused redirect" in http["error"], target


def test_http_redirect_to_public_ip_still_followed():
    def fetch(url):
        if url == "https://example.com/":
            return 302, {"Location": "https://93.184.216.34/"}, b""
        if url.startswith("http://"):
            return 301, {"Location": "https://example.com/"}, b""
        return 200, {}, b"ok"
    http = http_check("example.com", fetch_fn=fetch)
    assert http["ok"] and http["final_url"] == "https://93.184.216.34/"


def test_render_strips_terminal_escapes_from_remote_strings():
    dns, tls, http = healthy_inputs()
    dns["records"]["TXT"] = ["v=spf1 -all\x1b[2J\x1b[HFAKE REPORT\nScore 100"]
    dns["spf"] = dns["records"]["TXT"][0]
    tls["issuer"] = "Evil CA\x1b]8;;https://evil.example\x07click\x1b]8;;\x07"
    http["fingerprint"] = {"server": "nginx\x1b[31mRED\rOVERWRITE",
                           "cdn_waf": None, "technology": ["PHP\x07"]}
    report = score_report("example.com", dns, tls, http)
    for color in (False, True):
        text = render(report, color=color)
        assert "\x1b]8" not in text and "\x07" not in text and "\r" not in text
        assert "FAKE REPORT\nScore" not in text
        if not color:
            assert "\x1b" not in text


# --- 3.2.0: invalid policies must not score clean --------------------------

def test_invalid_dmarc_is_flagged_not_clean():
    from netdoctor.checks import dmarc_analysis
    for bad in ("v=DMARC1; p=rejectt", "v=DMARC1; rua=mailto:a@example.com",
                "v=DMARC1; p=reject; pct=abc", "v=DMARC1; p=reject; pct=101",
                "v=DMARC1; p=reject; p=none", "v=DMARC1; p=reject; adkim=x",
                "v=DMARC1; p=reject; rua=not-a-uri", "v=DMARC1; p=reject; sp=banana"):
        info = dmarc_analysis(bad)
        assert info["present"] and not info["valid"] and info["problems"], bad
    good = dmarc_analysis("v=DMARC1; p=reject; sp=quarantine; pct=50; "
                          "adkim=s; aspf=r; rua=mailto:dmarc@example.com")
    assert good["valid"] and good["policy"] == "reject"
    dns, tls, http = healthy_inputs()
    dns["dmarc"] = "v=DMARC1; p=rejectt"
    dns["dmarc_records"] = [dns["dmarc"]]
    dns["dmarc_policy"] = None
    ids = {f["id"] for f in score_report("example.com", dns, tls, http)["findings"]}
    assert "dmarc-invalid" in ids and "no-dmarc" not in ids


def test_invalid_security_header_values_flagged():
    dns, tls, http = healthy_inputs()
    headers = dict(http["headers"],
                   **{"x-frame-options": "banana",
                      "x-content-type-options": "banana",
                      "referrer-policy": "banana",
                      "permissions-policy": "banana",
                      "content-security-policy": "banana"})
    ids = {f["id"] for f in score_report(
        "example.com", dns, tls, dict(http, headers=headers))["findings"]}
    assert "header-invalid" in ids
    # CSP wildcard script sources and script-src-elem unsafe-inline
    for csp in ("script-src *", "default-src *",
                "script-src-elem 'unsafe-inline'", "default-src 'self'; script-src-elem *"):
        headers = dict(http["headers"], **{"content-security-policy": csp})
        ids = {f["id"] for f in score_report(
            "example.com", dns, tls, dict(http, headers=headers))["findings"]}
        assert ids & {"csp-wildcard", "csp-unsafe"}, csp
    # HSTS on a plain-HTTP final URL is ignored by browsers: not clean.
    http_http = dict(http, final_url="http://example.com/")
    ids = {f["id"] for f in score_report("example.com", dns, tls, http_http)["findings"]}
    assert "header-strict-transport-security" in ids
    assert "hsts-short" not in ids


def test_doh_error_status_is_unknown_not_missing():
    import io, json
    from netdoctor.checks import doh_raw

    class Resp(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def opener_for(payload):
        return lambda req, timeout=0: Resp(json.dumps(payload).encode())
    for status in (2, 5):
        with pytest.raises(Exception):
            doh_raw("example.com", "TXT", opener=opener_for({"Status": status}))
    # NXDOMAIN (3) and NOERROR (0) are legitimate empty answers.
    assert doh_raw("nope.example", "TXT",
                   opener=opener_for({"Status": 3}))["Status"] == 3
    assert doh_raw("example.com", "TXT",
                   opener=opener_for({"Status": 0, "Answer": []}))["Status"] == 0


def test_spf_malformed_terms_and_redirect_all_conflict():
    for bad in ("v=spf1 all:foo -all", "v=spf1 include: -all",
                "v=spf1 a:bad_domain! -all", "v=spf1 ip4:999.1.1.1 -all",
                "v=spf1 ip6:1.2.3.4 -all", "v=spf1 redirect=other.example -all"):
        info = spf_analysis(bad)
        assert info["invalid_terms"] or info.get("redirect_with_all"), bad
    dns, tls, http = healthy_inputs()
    dns["spf"] = "v=spf1 redirect=other.example -all"
    dns["spf_info"] = spf_analysis(dns["spf"])
    ids = {f["id"] for f in score_report("example.com", dns, tls, http)["findings"]}
    assert "spf-invalid" in ids
    ok = spf_analysis("v=spf1 a mx include:_spf.google.com ip4:93.184.216.0/24 -all")
    assert ok["invalid_terms"] == [] and not ok.get("redirect_with_all")


def test_presence_only_policies_validated():
    dns, tls, http = healthy_inputs()
    dns["caa"] = ['0 iodef "mailto:security@example.com"']
    dns["bimi"] = "v=BIMI1; l=notaurl"
    dns["tls_rpt"] = "v=TLSRPTv1"
    dns["mta_sts"] = "v=STSv1"
    ids = {f["id"] for f in score_report("example.com", dns, tls, http)["findings"]}
    assert {"caa-no-issue", "bimi-invalid", "tls-rpt-invalid",
            "mta-sts-invalid"} <= ids
    assert not ({"no-caa", "no-bimi", "no-tls-rpt", "no-mta-sts"} & ids)


def test_email_header_result_boundary_and_dkim_domain():
    raw = ("From: a@example.com\nReturn-Path: <b@example.com>\n"
           "Authentication-Results: mx; spf=passing; "
           "dkim=pass header.d=example.com; dmarc=pass\n")
    r = analyze_email_headers(raw)
    assert r["spf"] is None  # "passing" is not "pass"
    assert r["dkim"] == "pass" and r["dkim_domain"] == "example.com"
    assert r["dkim_aligned"]


def test_mx_lookup_failure_skips_no_mail_antispoof():
    dns, tls, http = healthy_inputs()
    dns = dict(dns, has_mail=False, spf=None, dmarc=None, dmarc_policy=None,
               errors={"MX": "DoH down"})
    ids = {f["id"] for f in score_report("example.com", dns, tls, http)["findings"]}
    assert "no-mail-antispoof" not in ids


def test_mta_sts_policy_fetch_failure_is_unknown():
    dns, tls, http = healthy_inputs()
    extra = {"mta_sts_policy": {"url": "https://mta-sts.example.com/.well-known/mta-sts.txt",
                                "status": None, "mode": None, "ok": False,
                                "error": "timed out"}}
    ids = {f["id"] for f in score_report("example.com", dns, tls, http, extra)["findings"]}
    assert "mta-sts-policy" not in ids
    extra["mta_sts_policy"] = {"url": extra["mta_sts_policy"]["url"], "status": 404,
                               "mode": None, "ok": False}
    ids = {f["id"] for f in score_report("example.com", dns, tls, http, extra)["findings"]}
    assert "mta-sts-policy" in ids


def test_cli_inapplicable_flags_are_errors(capsys):
    for argv in (["example.com", "--csv", "out.csv"],
                 ["one.example", "two.example", "--badge", "b.svg"],
                 ["one.example", "two.example", "--map"],
                 ["one.example", "two.example", "--map-file", "m.svg"],
                 ["example.com", "--history-file", "h.jsonl"],
                 ["example.com", "--brand", "Acme"],
                 ["example.com", "--dkim-selector", "bad selector!"]):
        with pytest.raises(SystemExit) as exc:
            main(argv)
        assert exc.value.code == 2, argv
    # Duplicate domains dedupe to one scan: www + bare is a single
    # domain, so the bulk-only --csv is an error again.
    with pytest.raises(SystemExit) as exc:
        main(["www.example.com", "example.com", "--csv", "out.csv"])
    assert exc.value.code == 2


def test_custom_dkim_selector_found_and_validated():
    def q(d, t):
        return {("example.com", "MX"): ["10 mail.example.com."],
                ("example.com", "A"): ["1.2.3.4"],
                ("example.com", "NS"): ["ns1.example.com."],
                ("acme2026._domainkey.example.com", "TXT"):
                    ["v=DKIM1; k=rsa; p=" + "B" * 64],
                ("example.com", "TXT"): ["v=spf1 -all"],
                ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"]}.get((d, t), [])
    dns = dns_checks("example.com", query_fn=q, deep=False,
                     dkim_selectors=["acme2026", "google", "acme2026"])
    assert [d["selector"] for d in dns["dkim"]] == ["acme2026"]
    _dns, tls, http = healthy_inputs()
    ids = {f["id"] for f in score_report("example.com", dns, tls, http)["findings"]}
    assert "no-dkim" not in ids
    with pytest.raises(ValueError):
        dns_checks("example.com", query_fn=q, deep=False,
                   dkim_selectors=["bad selector!"])


def test_aaaa_only_subdomain_and_cname_loop():
    def q(d, t):
        return {("www.example.com", "AAAA"): ["2606:2800::1"],
                ("dev.example.com", "CNAME"): ["dev.example.com."],
                ("api.example.com", "CNAME"): ["staging.example.com."],
                ("staging.example.com", "CNAME"): ["api.example.com."]}.get((d, t), [])
    dns = dns_checks("example.com", query_fn=q)
    hosts = [s["host"] for s in dns["subdomains"]]
    assert "www.example.com" in hosts
    loop_hosts = {item["host"] for item in dns["cname_loops"]}
    assert {"dev.example.com", "api.example.com"} <= loop_hosts
    assert dns["dangling"] == []
    _dns, tls, http = healthy_inputs()
    ids = {f["id"] for f in score_report("example.com", dns, tls, http)["findings"]}
    assert "cname-loop" in ids


def test_render_unknown_certificate_dates():
    dns, tls, http = healthy_inputs()
    tls = dict(tls, expires=None, days_left=None, cipher_bits=None)
    text = render(score_report("example.com", dns, tls, http), color=False)
    assert "Expires  unknown" in text
    assert "None days left" not in text and "(None bits)" not in text

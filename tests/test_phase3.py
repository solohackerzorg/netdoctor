"""Phase 3 tests: PDF, bulk, badge, verified ownership, history, attack map.
All offline; DNS is mocked through query_fn."""
import json

import pytest

from netdoctor.checks import score_report
from netdoctor.cli import main
from netdoctor.phase3 import (attack_map_svg, attack_surface, badge_markdown,
                              badge_svg, bulk_csv, bulk_scan, check_ownership,
                              diff_snapshots, load_history, parse_domain_list,
                              pdf_report, render_attack_map_text, render_bulk,
                              render_diff, save_history, snapshot,
                              verification_record)


def make_report(score_findings=True):
    dns = {
        "records": {"A": ["93.184.216.34"], "AAAA": [],
                    "MX": ["10 mail.example.com."], "TXT": ["v=spf1 -all"],
                    "NS": ["ns1.example.com."], "CNAME": [],
                    "CAA": ['0 issue "letsencrypt.org"']},
        "errors": {}, "lookup_errors": [], "spf": "v=spf1 -all",
        "spf_records": ["v=spf1 -all"], "dmarc": "v=DMARC1; p=reject",
        "dmarc_records": ["v=DMARC1; p=reject"], "dmarc_policy": "reject",
        "dkim": [{"selector": "google", "record": "v=DKIM1; p=AAAA",
                  "revoked": False, "testing": False}],
        "bimi": "v=BIMI1; l=https://example.com/logo.svg",
        "mta_sts": "v=STSv1; id=1",
        "tls_rpt": "v=TLSRPTv1; rua=mailto:tlsrpt@example.com",
        "caa": ['0 issue "letsencrypt.org"'], "has_mail": True,
        "null_mx": False, "wildcard": False,
        "dnssec": {"ds": ["1 13 2 ABC"], "ad_flag": True,
                   "ds_error": False, "signed": True},
        "subdomains": [
            {"host": "www.example.com", "a": ["93.184.216.34"], "cname": []},
            {"host": "old.example.com", "a": [], "cname": ["dead.github.io."]},
        ],
        "dangling": [{"host": "old.example.com", "target": "dead.github.io"}],
    }
    tls = {"ok": True, "verified": True, "protocol": "TLSv1.3",
           "cipher": "TLS_AES_256_GCM_SHA384", "cipher_bits": 256,
           "issuer": "Example CA", "subject": "example.com",
           "san": ["example.com"], "san_matches": True,
           "not_before": "2026-01-01", "expires": "2027-01-01",
           "days_left": 300, "weak_cipher": False, "error": None}
    http = {"ok": True, "status": 200, "final_url": "https://example.com/",
            "redirects": [], "response_ms": 120,
            "http_redirects_to_https": True, "error": None,
            "fingerprint": {"server": "nginx", "cdn_waf": "Cloudflare",
                            "technology": []},
            "headers": {
                "strict-transport-security":
                    "max-age=63072000; includeSubDomains; preload",
                "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
                "x-frame-options": "SAMEORIGIN",
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
                "permissions-policy": "camera=(), microphone=(), geolocation=()",
            }}
    extra = {"ct_log": {"ok": True, "certificates": 3,
                        "names": ["api.example.com", "example.com"],
                        "name_count": 2, "issuers": ["Example CA"]},
             "blacklist": {"checked": [], "listed": [], "blocked": [],
                           "skipped": []},
             "mta_sts_policy": {"ok": True, "mode": "enforce"}}
    report = score_report("example.com", dns, tls, http, extra)
    if not score_findings:
        report["findings"] = []
    return report


# --- verified ownership ---------------------------------------------------

def test_verification_record_shape():
    rec = verification_record("https://www.Example.com/x", token="abcDEF123_-xyz")
    assert rec["name"] == "_netdoctor-verify.example.com"
    assert rec["value"] == "netdoctor-verify=abcDEF123_-xyz"
    assert rec["record"].startswith('_netdoctor-verify.example.com. 3600 IN TXT "')
    auto = verification_record("example.com")
    assert len(auto["token"]) >= 24
    with pytest.raises(ValueError):
        verification_record("example.com", token="short")


def test_check_ownership_exact_and_any_token():
    def query(name, rtype):
        assert (name, rtype) == ("_netdoctor-verify.example.com", "TXT")
        return ["netdoctor-verify=abcDEF123_-xyz", "unrelated"]
    assert check_ownership("example.com", query_fn=query)["verified"]
    assert check_ownership("example.com", token="abcDEF123_-xyz",
                           query_fn=query)["verified"]
    assert not check_ownership("example.com", token="wrong-token-123",
                               query_fn=query)["verified"]


def test_check_ownership_spoof_and_failure_are_not_verified():
    spoof = lambda n, t: ["xnetdoctor-verify=abcDEF123_-xyz",
                          "netdoctor-verify=short"]
    assert not check_ownership("example.com", query_fn=spoof)["verified"]

    def boom(name, rtype):
        raise OSError("resolver down")
    result = check_ownership("example.com", query_fn=boom)
    assert result["verified"] is False and result["unknown"] is True


# --- attack surface map ----------------------------------------------------

def test_attack_surface_nodes_edges_and_risk():
    amap = attack_surface(make_report())
    kinds = {n["kind"] for n in amap["nodes"]}
    assert {"domain", "ip", "nameserver", "mail", "subdomain",
            "cname-target", "ct-hostname", "certificate-authority",
            "cdn-waf", "server"} <= kinds
    assert "old.example.com" in amap["high_risk"]
    assert "dead.github.io" in amap["high_risk"]
    assert amap["node_count"] == len(amap["nodes"])
    text = render_attack_map_text(amap)
    assert "HIGH RISK" in text and "dead.github.io" in text
    svg = attack_map_svg(amap)
    assert svg.startswith("<svg") and "example.com" in svg
    assert "#ef4444" in svg  # high-risk nodes are red


def test_attack_map_svg_escapes_labels():
    report = make_report()
    report["http"]["fingerprint"]["server"] = "<script>alert(1)</script>"
    svg = attack_map_svg(attack_surface(report))
    assert "<script>" not in svg and "&lt;script&gt;" in svg


# --- badge -----------------------------------------------------------------

def test_badge_svg_score_grade_and_verified():
    report = make_report()
    svg = badge_svg(report)
    assert f"{report['score']}/100 {report['grade']}" in svg
    assert "verified" not in svg.split("</title>")[0].split("<title>")[1]
    report["ownership"] = {"verified": True}
    assert "verified" in badge_svg(report)
    md = badge_markdown("example.com", "badge.svg")
    assert md.startswith("[![NetDoctor score for example.com](badge.svg)]")


# --- history + change detection ---------------------------------------------

def test_history_save_diff_and_corrupt_lines(tmp_path):
    path = str(tmp_path / "sub" / "history.jsonl")
    report = make_report()
    first = save_history(report, path)
    assert first["diff"] is None
    assert "first recorded scan" in render_diff(first["diff"])

    report2 = make_report()
    report2["score"] = report["score"] - 10
    report2["grade"] = "F"
    report2["categories"]["dns"]["score"] -= 20
    report2["findings"] = report2["findings"] + [
        {"id": "brand-new", "category": "dns", "severity": "low",
         "points": 1, "title": "x", "fix": "y", "fix_record": None}]
    second = save_history(report2, path)
    diff = second["diff"]
    assert diff["score_delta"] == -10
    assert diff["new_findings"] == ["brand-new"]
    assert diff["category_changes"]["dns"]["delta"] == -20
    assert "brand-new" in render_diff(diff)

    with open(path, "a", encoding="utf-8") as fh:
        fh.write("this is not json\n")
    rows = load_history(path)
    assert len(rows) == 2 and rows[0]["domain"] == "example.com"
    assert load_history(str(tmp_path / "missing.jsonl")) == []


def test_diff_snapshots_resolved_findings():
    old = {"domain": "example.com", "score": 50, "grade": "D", "ts": "t1",
           "categories": {"dns": 50}, "finding_ids": ["a", "b"]}
    new = {"domain": "example.com", "score": 70, "grade": "C", "ts": "t2",
           "categories": {"dns": 90}, "finding_ids": ["b"]}
    diff = diff_snapshots(old, new)
    assert diff["resolved_findings"] == ["a"] and diff["score_delta"] == 20
    snap = snapshot(make_report())
    assert snap["domain"] == "example.com" and "ts" in snap


# --- bulk -------------------------------------------------------------------

def test_parse_domain_list_comments_csv_dupes():
    text = "# clients\nexample.com\n\nExample.COM,extra\n\"other.org\"\n# end\n"
    assert parse_domain_list(text) == ["example.com", "other.org"]


def test_bulk_scan_errors_never_kill_batch_and_order_kept():
    def fake(domain):
        if domain == "boom.example":
            raise RuntimeError("network exploded")
        report = make_report()
        report["domain"] = domain
        return report
    reports = bulk_scan(["one.example", "not a domain", "boom.example",
                         "two.example"], fake, workers=4)
    assert [r["domain"] for r in reports] == [
        "one.example", "not a domain", "boom.example", "two.example"]
    assert "error" in reports[1] and "error" in reports[2]
    csv_text = bulk_csv(reports)
    assert csv_text.splitlines()[0].startswith("domain,score,grade")
    assert "boom.example" in csv_text and "network exploded" in csv_text
    table = render_bulk(reports)
    assert "2 scanned" in table and "ERROR" in table


# --- PDF --------------------------------------------------------------------

def test_pdf_report_is_valid_and_white_label():
    report = make_report()
    report["ownership"] = {"verified": True}
    data = pdf_report(report, brand="Acme Security", brand_color="#123abc")
    assert data.startswith(b"%PDF-1.4") and data.rstrip().endswith(b"%%EOF")
    assert b"Acme Security domain health report" in data
    assert b"example.com" in data and b"verified" in data
    assert b"/Type /Catalog" in data and b"startxref" in data
    # xref offsets must point at the objects they claim.
    text = data.decode("cp1252")
    xref_at = int(text.rsplit("startxref", 1)[1].strip().splitlines()[0])
    assert text[xref_at:xref_at + 4] == "xref"


def test_pdf_escapes_parentheses_and_handles_many_findings():
    report = make_report()
    report["findings"] = [
        {"id": f"f{i}", "category": "dns", "severity": "low", "points": 1,
         "title": f"Finding (number {i}) with \\ backslash " + "x" * 120,
         "fix": "Fix it (properly).", "fix_record": "a.example. IN TXT \"v=1\""}
        for i in range(40)]
    data = pdf_report(report, brand_color="not-a-color")
    assert data.startswith(b"%PDF-")
    assert b"\\(number 0\\)" in data
    assert data.count(b"/Type /Page ") >= 2  # paginated


# --- CLI integration (offline paths) -----------------------------------------

def test_cli_verify_token_and_history(capsys, tmp_path):
    assert main(["example.com", "--verify-token", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["name"] == "_netdoctor-verify.example.com"

    history = str(tmp_path / "history.jsonl")
    assert main(["--show-history", "--history-file", history]) == 0
    assert "No scan history" in capsys.readouterr().out


def test_cli_bulk_file_with_only_invalid_domains(capsys, tmp_path):
    bulk = tmp_path / "domains.txt"
    bulk.write_text("# comment\nnot a domain\n", encoding="utf-8")
    assert main(["--bulk", str(bulk), "--no-color"]) == 1
    out = capsys.readouterr().out
    assert "ERROR" in out


# --- 3.1.0: hostile-domain hardening ---------------------------------------

def test_bulk_csv_neutralises_spreadsheet_formulas():
    import csv as csv_mod
    import io as io_mod
    reports = [{"domain": "=2+2", "error": "=cmd|' /C calc'!A0"},
               {"domain": "+SUM(A1:A9)", "error": "@import"},
               {"domain": "-2+3", "error": "\t=HYPERLINK(\"https://evil.example\")"},
               {"domain": "example.com", "error": "plain failure"}]
    rows = list(csv_mod.reader(io_mod.StringIO(bulk_csv(reports))))
    for row in rows[1:]:
        for cell in (row[0], row[-1]):
            assert not cell.lstrip(" \t\r\n")[:1] in ("=", "+", "-", "@"), row
    assert rows[1][0] == "'=2+2" and rows[4][0] == "example.com"


def test_render_bulk_and_attack_map_strip_terminal_escapes():
    reports = [{"domain": "evil.example\x1b[2J", "error": "boom\nFAKE\x07"}]
    table = render_bulk(reports)
    assert "\x1b" not in table and "\x07" not in table and "\nFAKE" not in table
    report = make_report()
    report["dns"]["subdomains"] = [
        {"host": "old.example.com", "a": [], "cname": ["dead\x1b[31m.example."]}]
    text = render_attack_map_text(attack_surface(report))
    assert "\x1b" not in text


def test_pdf_strips_control_characters():
    report = make_report()
    report["findings"] = [{"id": "x", "category": "dns", "severity": "low",
                           "points": 1, "title": "Bad\x1b[2J title\x07",
                           "fix": "Fix\x00 it", "fix_record": None}]
    data = pdf_report(report)
    assert b"\x1b" not in data and b"\x07" not in data and b"\x00" not in data


def test_demo_shareable_domain_links_and_badge_target():
    from pathlib import Path
    demo = (Path(__file__).parent.parent / "docs" / "index.html").read_text(
        encoding="utf-8")
    # Badge Markdown links to ?domain=<domain>; the demo must honour it:
    # read the query string, validate, prefill and auto-run.
    assert "?domain=example.com" in badge_markdown("example.com", "badge.svg")
    assert 'URLSearchParams(location.search).get("domain")' in demo
    assert "cleanDomain(wanted)" in demo
    assert '$("domain").value = domain' in demo
    assert "requestSubmit()" in demo
    assert "?domain=${encodeURIComponent(domain)}" in demo  # share link


# --- 3.2.0 ------------------------------------------------------------------

def test_parse_domain_list_bom_header_and_normalised_dupes():
    text = "\ufeffdomain,score\nexample.com,90\nwww.example.com,80\nexample.com.,70\nother.org\n"
    assert parse_domain_list(text) == ["example.com", "other.org"]
    assert parse_domain_list("hostname\nexample.com\n") == ["example.com"]


def test_load_history_skips_corrupt_types(tmp_path):
    path = tmp_path / "history.jsonl"
    good = {"ts": "t", "domain": "example.com", "score": 90, "grade": "A",
            "categories": {"dns": 90}, "finding_ids": ["x"], "verified": False}
    bad_rows = [
        {"domain": "a.example", "score": "90", "grade": "A",
         "categories": {"dns": "high"}, "finding_ids": "xyz"},
        {"domain": 42, "score": 10, "grade": "F", "categories": {},
         "finding_ids": []},
        {"domain": "b.example", "score": 10, "grade": "F",
         "categories": {"dns": 10}, "finding_ids": "not-a-list"},
    ]
    path.write_text("\n".join(json.dumps(r) for r in [good] + bad_rows) + "\n",
                    encoding="utf-8")
    rows = load_history(str(path))
    assert rows == [good]
    diff = diff_snapshots(rows[0], dict(good, score=80, finding_ids=[]))
    assert diff["score_delta"] == -10 and diff["resolved_findings"] == ["x"]


def test_pdf_lines_fit_page_width():
    import re as re_mod
    report = make_report()
    report["findings"] = [
        {"id": "x", "category": "dns", "severity": "high", "points": 10,
         "title": " ".join(["word"] * 60), "fix": " ".join(["fix"] * 80),
         "fix_record": " ".join(["record"] * 40)}]
    data = pdf_report(report, brand=" ".join(["Brand"] * 20))
    lines = re_mod.findall(rb"\((.*)\) Tj", data)
    # 11pt body wraps at 75 chars; the 9pt footer may reach ~92,
    # which still fits 483pt at that size. Nothing may exceed it.
    assert lines and max(len(line) for line in lines) <= 92


def test_attack_map_svg_labels_clamped_inside_viewbox():
    import re as re_mod
    nodes = [{"id": "domain:example.com", "label": "example.com",
              "kind": "domain", "risk": "info"}]
    for i in range(8):
        label = f"very-long-hostname-{i}.some-provider.example.net"
        nodes.append({"id": f"sub:{label}", "label": label,
                      "kind": "subdomain", "risk": "info"})
    amap = {"domain": "example.com", "nodes": nodes, "edges": [],
            "node_count": len(nodes), "edge_count": 0, "high_risk": []}
    svg = attack_map_svg(amap)
    size = float(re_mod.search(r'viewBox="0 0 ([\d.]+) ', svg).group(1))
    for x, text in re_mod.findall(r'<text x="([\d.]+)" y="[\d.]+"[^>]*>([^<]+)</text>', svg):
        half = len(text) * 3.6
        assert float(x) - half >= -1 and float(x) + half <= size + 1, (x, text)


def test_demo_320_parity_and_seo():
    from pathlib import Path
    demo = (Path(__file__).parent.parent / "docs" / "index.html").read_text(
        encoding="utf-8")
    assert "v3.2" in demo
    assert '"softwareVersion": "3.2.0"' in demo
    assert "FAQPage" in demo
    assert "j.Status !== 0 && j.Status !== 3" in demo  # SERVFAIL is unknown
    assert "100.64" in demo or "p[0]===100" in demo  # CGNAT not public
    assert "dmarc-invalid" in demo or "DMARC record is invalid" in demo
    assert "AbortController" in demo  # timeout fallback for older browsers
    assert ".toggle" not in demo  # dead CSS removed
    sitemap = (Path(__file__).parent.parent / "docs" / "sitemap.xml").read_text(
        encoding="utf-8")
    assert "<lastmod>" in sitemap

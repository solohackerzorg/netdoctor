"""NetDoctor CLI v3. English only."""
from __future__ import annotations

import argparse
import json
import math
import os
import sys

from . import __version__
from .checks import (SECURITY_HEADERS, analyze_email_headers, diagnose,
                     normalize_domain, validate_dkim_selector)
from .phase3 import (attach_ownership, attack_map_svg, attack_surface,
                     badge_markdown, badge_svg, bulk_csv, bulk_scan,
                     check_ownership, default_history_path, load_history,
                     parse_domain_list, pdf_report, render_attack_map_text,
                     render_bulk, render_diff, save_history,
                     verification_record)
from .style import banner, box, paint, safe_text, use_color

CAT_LABELS = {"dns": "DNS", "email": "Email", "tls": "TLS", "headers": "Headers"}


def _bar(score: int, color: bool) -> str:
    filled = round(score / 5)
    kind = "ok" if score >= 75 else "warn" if score >= 50 else "bad"
    return paint("█" * filled, kind, color) + paint("░" * (20 - filled), "dim", color)


def render(report: dict, color: bool = True) -> str:
    out = [banner(color)]
    score, grade = report["score"], report["grade"]
    kind = "ok" if score >= 75 else "warn" if score >= 50 else "bad"
    lines = [f"Domain : {report['domain']}",
             f"Score  : {score}/100   Grade: {grade}",
             f"Findings: {len(report['findings'])} fix item(s)"]
    ownership = report.get("ownership") or {}
    if ownership:
        lines.append("Ownership: " + ("verified (DNS TXT)" if ownership.get("verified")
                                      else "not verified"))
    for cat, label in CAT_LABELS.items():
        c = report["categories"][cat]
        lines.append(f"{label:<8} {c['score']:>3}/100")
    out.append(box(lines, color))
    out.append("")
    for cat, label in CAT_LABELS.items():
        c = report["categories"][cat]
        out.append(f"  {label:<8} {_bar(c['score'], color)} {c['score']}/100")
    dns = report["dns"]
    out.append("")
    out.append(paint("DNS records", "info", color))
    for rtype, values in dns["records"].items():
        shown = ", ".join(safe_text(v) for v in values[:4]) if values else paint("none", "dim", color)
        out.append(f"  {rtype:<6} {shown}")
    sec = dns.get("dnssec", {})
    out.append(f"  DNSSEC {'signed' if sec.get('signed') else 'not signed'}"
               f" · CAA {len(dns.get('caa', []))} record(s)")
    if dns.get("wildcard"):
        out.append(paint("Wildcard DNS (*." + report["domain"] +
                         ") answers for every name; only explicit CNAME "
                         "subdomains are listed.", "warn", color))
    if dns.get("subdomains"):
        out.append(paint("Subdomains found (common names)", "info", color))
        for s in dns["subdomains"]:
            target = ", ".join(safe_text(t) for t in
                               (s["cname"] or s["a"] or s.get("aaaa") or []))
            out.append(f"  {safe_text(s['host'])} -> {target}")
    out.append("")
    out.append(paint("Email security", "info", color))
    def mark(ok):
        return paint("✓", "ok", color) if ok else paint("✗", "bad", color)
    spf_note = ""
    if len(dns.get("spf_records") or []) > 1:
        spf_note = paint(f"  ({len(dns['spf_records'])} SPF records: permerror)", "bad", color)
    out.append(f"  {mark(dns['spf'])} SPF {safe_text(dns['spf']) if dns['spf'] else 'missing'}{spf_note}")
    if dns.get("null_mx"):
        out.append("  Null MX (0 .): this domain declares it accepts no mail.")
    valid_dkim = [d for d in dns["dkim"] if not d.get("revoked") and not d.get("testing")]
    revoked_dkim = [d for d in dns["dkim"] if d.get("revoked")]
    testing_dkim = [d for d in dns["dkim"] if d.get("testing") and not d.get("revoked")]
    dkim_text = ", ".join(safe_text(d["selector"]) for d in valid_dkim) or "no valid selector found"
    if revoked_dkim:
        dkim_text += " (revoked: " + ", ".join(safe_text(d["selector"]) for d in revoked_dkim) + ")"
    if testing_dkim:
        dkim_text += " (testing t=y: " + ", ".join(safe_text(d["selector"]) for d in testing_dkim) + ")"
    out.append(f"  {mark(valid_dkim)} DKIM {dkim_text}")
    dmarc_info = dns.get("dmarc_info") or {}
    if dns["dmarc"] and dmarc_info and not dmarc_info.get("valid"):
        dmarc_text = "invalid (" + "; ".join(dmarc_info.get("problems", [])) + ")"
        out.append(f"  {mark(False)} DMARC {safe_text(dmarc_text)}")
    else:
        out.append(f"  {mark(dns['dmarc'])} DMARC {dns['dmarc_policy'] or ('found' if dns['dmarc'] else 'missing')}")
    out.append(f"  {mark(dns.get('mta_sts'))} MTA-STS · {mark(dns.get('tls_rpt'))} TLS-RPT"
               f" · {mark(dns.get('bimi'))} BIMI")
    tls = report["tls"]
    out.append("")
    out.append(paint("TLS certificate", "info", color))
    if tls.get("protocol"):
        # Shown even when verification failed, so the exact problem
        # (expired, self-signed, wrong host) is visible, not a generic fail.
        if tls.get("verified") is False:
            out.append(paint(f"  Verification FAILED: {safe_text(tls['error'])}", "bad", color))
        bits = tls.get("cipher_bits")
        out.append(f"  Protocol {safe_text(tls['protocol'])} · Cipher {safe_text(tls['cipher'])}"
                   + (f" ({bits} bits)" if bits else ""))
        out.append(f"  Issuer   {safe_text(tls['issuer'])}")
        out.append(f"  SAN      {', '.join(safe_text(x) for x in tls.get('san', [])[:5]) or 'none'}")
        if tls.get("expires") and tls.get("days_left") is not None:
            out.append(f"  Expires  {tls['expires']} ({tls['days_left']} days left)")
        else:
            out.append("  Expires  unknown (certificate dates could not be read)")
    else:
        out.append(paint(f"  Failed: {safe_text(tls['error'])}", "bad", color))
    http = report["http"]
    out.append("")
    out.append(paint("HTTP & security headers", "info", color))
    out.append(f"  Status {http['status']} · {http['response_ms']} ms · {safe_text(http['final_url'])}")
    fp = http.get("fingerprint") or {}
    if fp.get("server") or fp.get("cdn_waf") or fp.get("technology"):
        out.append(f"  Server {safe_text(fp.get('server')) or '?'} · CDN/WAF {safe_text(fp.get('cdn_waf')) or 'none detected'}"
                   + (f" · Tech {', '.join(safe_text(t) for t in fp['technology'])}" if fp.get("technology") else ""))
    out.append(f"  Redirects: {len(http['redirects'])} · HTTP to HTTPS: {http['http_redirects_to_https']}")
    for key, (label, _why) in SECURITY_HEADERS.items():
        present = key in http["headers"]
        out.append(f"  {mark(present)} {label}")
    extra = report.get("extra") or {}
    ct = extra.get("ct_log") or {}
    if ct.get("ok"):
        out.append("")
        out.append(paint("Certificate Transparency", "info", color))
        out.append(f"  {ct['certificates']} certificates · {ct['name_count']} hostnames in public CT logs")
    bl = extra.get("blacklist") or {}
    if bl.get("checked"):
        if bl["listed"]:
            bl_text = paint("LISTED", "bad", color)
        elif bl.get("blocked"):
            bl_text = paint("unknown (Spamhaus refused the query)", "warn", color)
        else:
            bl_text = paint("clean", "ok", color)
        out.append(f"  Blacklist (Spamhaus ZEN): {bl_text}")
    out.append("")
    out.append(paint(f"Score {score}/100 · Grade {grade}", kind, color))
    if not report["findings"]:
        out.append(paint("  No issues found. This domain is healthy.", "ok", color))
    for i, finding in enumerate(report["findings"], 1):
        sev_kind = {"critical": "bad", "high": "bad", "medium": "warn", "low": "dim"}[finding["severity"]]
        out.append(paint(f"  {i}. [{finding['severity'].upper()}] ", sev_kind, color)
                   + f"[{CAT_LABELS[finding['category']]}] {safe_text(finding['title'])}")
        out.append(f"     Fix: {safe_text(finding['fix'])}")
        if finding.get("fix_record"):
            out.append(paint(f"     Copy-paste: {safe_text(finding['fix_record'])}", "accent", color))
    out.append("")
    out.append(paint("Only the domain you provided was checked. No port scanning.", "dim", color))
    return "\n".join(out)


def _write_file(path: str, data, binary: bool = False) -> bool:
    try:
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        mode = "wb" if binary else "w"
        kwargs = {} if binary else {"encoding": "utf-8"}
        with open(path, mode, **kwargs) as fh:
            fh.write(data)
        return True
    except OSError as exc:
        print(f"Cannot write {path}: {exc.strerror or exc}", file=sys.stderr)
        return False


def main(argv=None) -> int:
    # Legacy Windows consoles (cp1252) cannot encode the banner/box glyphs;
    # degrade to replacement characters instead of crashing.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = argparse.ArgumentParser(prog="netdoctor",
        description="Domain health doctor v3: DNS, email security, TLS, HTTP, "
                    "security headers, PDF reports, bulk scans, badges, "
                    "verified ownership, history and attack surface maps.")
    parser.add_argument("domain", nargs="*",
                        help="domain(s) to check, e.g. example.com "
                             "(several domains run a bulk scan)")
    parser.add_argument("--json", action="store_true", help="print JSON report")
    parser.add_argument("--no-color", action="store_true", help="disable colours")
    parser.add_argument("--fast", action="store_true",
                        help="skip deep checks (subdomains, CT log, blacklist)")
    parser.add_argument("--email-headers", metavar="FILE",
                        help="analyze raw email headers from FILE ('-' for stdin) and exit")
    parser.add_argument("--timeout", type=float, default=8.0, help="per-check timeout seconds")
    parser.add_argument("--dkim-selector", action="append", default=[],
                        metavar="NAME",
                        help="also check this custom DKIM selector "
                             "(repeatable), e.g. --dkim-selector acme2026")
    parser.add_argument("--version", action="version", version=f"NetDoctor {__version__}")
    phase3 = parser.add_argument_group("Phase 3")
    phase3.add_argument("--bulk", metavar="FILE",
                        help="bulk scan domains from FILE, one per line "
                             "('#' comments allowed, '-' for stdin)")
    phase3.add_argument("--workers", type=int, default=4,
                        help="bulk scan parallelism, 1-8 (default 4)")
    phase3.add_argument("--csv", metavar="FILE", help="write bulk results as CSV")
    phase3.add_argument("--pdf", metavar="FILE",
                        help="write a PDF report (single domain; in bulk mode "
                             "FILE is a directory, one PDF per domain)")
    phase3.add_argument("--brand", default=None,
                        help="white-label brand name for the PDF report "
                             "(default NetDoctor)")
    phase3.add_argument("--brand-color", default=None,
                        help="white-label brand colour for the PDF, "
                             "e.g. #0f766e (default #0f766e)")
    phase3.add_argument("--badge", metavar="FILE",
                        help="write a score badge SVG and print Markdown to embed it")
    phase3.add_argument("--map", action="store_true",
                        help="print the attack surface map as a tree")
    phase3.add_argument("--map-file", metavar="FILE",
                        help="write the attack surface map as a standalone SVG")
    phase3.add_argument("--verify-token", action="store_true",
                        help="print the DNS TXT record that proves domain "
                             "ownership, then exit (no scan)")
    phase3.add_argument("--verify-check", nargs="?", const="", metavar="TOKEN",
                        help="check the ownership TXT record (optionally for "
                             "an exact TOKEN), then exit (no scan)")
    phase3.add_argument("--no-verify", action="store_true",
                        help="skip the ownership TXT check during a scan")
    phase3.add_argument("--save-history", action="store_true",
                        help="append this scan to history and show changes "
                             "since the previous scan of the domain")
    phase3.add_argument("--history-file", metavar="FILE",
                        help=f"history file (default {default_history_path()})")
    phase3.add_argument("--show-history", action="store_true",
                        help="print recorded scan history and exit")
    phase3.add_argument("--fail-under", type=int, default=50, metavar="SCORE",
                        help="exit 1 if any scanned domain scores below SCORE "
                             "(default 50)")
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0 or args.timeout > 300:
        parser.error("--timeout must be a positive number of seconds (max 300)")
    if not 1 <= args.workers <= 8:
        parser.error("--workers must be between 1 and 8")
    if not 0 <= args.fail_under <= 100:
        parser.error("--fail-under must be between 0 and 100")
    for selector in args.dkim_selector:
        try:
            validate_dkim_selector(selector)
        except ValueError as exc:
            parser.error(str(exc))
    # Flags that cannot apply to the chosen mode must fail loudly:
    # silently ignoring --csv/--badge/--brand leaves the user believing
    # a file exists when nothing was written.
    if args.history_file and not (args.save_history or args.show_history):
        parser.error("--history-file needs --save-history or --show-history")
    if (args.brand or args.brand_color) and not args.pdf:
        parser.error("--brand/--brand-color need --pdf")
    args.brand = args.brand or "NetDoctor"
    args.brand_color = args.brand_color or "#0f766e"
    if args.email_headers or args.show_history:
        stray = [flag for flag, used in (
            ("--csv", args.csv), ("--pdf", args.pdf),
            ("--badge", args.badge), ("--map", args.map),
            ("--map-file", args.map_file), ("--bulk", args.bulk),
            ("--save-history", args.save_history),
            ("--dkim-selector", args.dkim_selector),
            ("--verify-token", args.verify_token),
            ("--verify-check", args.verify_check is not None)) if used]
        if stray:
            parser.error(", ".join(stray) + " cannot be used with "
                         + ("--email-headers" if args.email_headers
                            else "--show-history"))
    if args.email_headers:
        if args.email_headers == "-":
            text = sys.stdin.read()
        else:
            try:
                with open(args.email_headers, encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError as exc:
                print(f"Cannot read {args.email_headers}: {exc.strerror or exc}",
                      file=sys.stderr)
                return 2
        result = analyze_email_headers(text)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(banner(use_color(not args.no_color)))
            for k, v in result.items():
                print(f"  {k:<20} {safe_text(v)}")
        return 0
    if args.show_history:
        rows = load_history(args.history_file or default_history_path())
        wanted = {d.lower() for d in args.domain}
        if wanted:
            rows = [r for r in rows if r["domain"] in wanted]
        if args.json:
            print(json.dumps(rows, indent=2))
        elif not rows:
            print("No scan history recorded yet. Run a scan with --save-history.")
        else:
            for r in rows:
                print(f"{safe_text(r.get('ts', '?'))}  {safe_text(r['domain']):<34} "
                      f"{r.get('score', '?')}/100 {r.get('grade', '')}"
                      + ("  verified" if r.get("verified") else ""))
        return 0

    domains = list(args.domain)
    if args.bulk:
        if args.bulk == "-":
            text = sys.stdin.read()
        else:
            try:
                with open(args.bulk, encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError as exc:
                print(f"Cannot read {args.bulk}: {exc.strerror or exc}",
                      file=sys.stderr)
                return 2
        domains.extend(parse_domain_list(text))
    if not domains:
        if not sys.stdin.isatty():
            parser.error("domain is required, e.g. netdoctor example.com")
        print(banner(use_color(not args.no_color)))
        try:
            domains = [input("Domain to check (e.g. example.com): ").strip()]
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled.")
            return 2

    # Dedupe by normalised form: example.com, www.example.com and
    # example.com. are one scan, not three (and one history row).
    deduped, seen_keys = [], set()
    for raw_domain in domains:
        try:
            key = normalize_domain(raw_domain)
        except ValueError:
            key = raw_domain.strip().lower()
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(raw_domain)
    domains = deduped
    is_bulk = bool(args.bulk) or len(domains) > 1
    if args.csv and not is_bulk:
        parser.error("--csv needs a bulk scan (several domains or --bulk FILE)")
    if is_bulk and (args.badge or args.map or args.map_file):
        parser.error("--badge/--map/--map-file are single-domain options; "
                     "run them for one domain at a time")
    if (args.verify_token or args.verify_check is not None) and (
            args.csv or args.pdf or args.badge or args.map or args.map_file
            or args.save_history or args.dkim_selector):
        parser.error("ownership commands do not scan; drop the scan-only flags")

    if args.verify_token or args.verify_check is not None:
        if len(domains) != 1:
            parser.error("ownership commands take exactly one domain")
        try:
            if args.verify_token:
                record = verification_record(domains[0])
                if args.json:
                    print(json.dumps(record, indent=2))
                else:
                    print("Publish this DNS record to prove you control "
                          f"{record['domain']}:\n")
                    print(f"  {record['record']}\n")
                    print("Then check it with:\n")
                    print(f"  netdoctor {record['domain']} --verify-check "
                          f"{record['token']}")
                return 0
            result = check_ownership(domains[0],
                                     token=args.verify_check or None,
                                     timeout=args.timeout)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(result, indent=2))
        elif result["verified"]:
            print(f"{result['domain']}: ownership VERIFIED (DNS TXT record found).")
        elif result.get("unknown"):
            print(f"{result['domain']}: ownership unknown, the DNS lookup "
                  f"failed ({safe_text(result.get('error'))}). Try again.")
        else:
            print(f"{result['domain']}: not verified. No matching TXT record "
                  f"at {result['name']}. Run with --verify-token for the "
                  "record to publish, and allow time for DNS propagation.")
        return 0 if result["verified"] else 1

    def scan(domain: str) -> dict:
        report = diagnose(domain, timeout=args.timeout, deep=not args.fast,
                          dkim_selectors=args.dkim_selector)
        if not args.no_verify:
            attach_ownership(report, timeout=args.timeout)
        report["attack_surface"] = attack_surface(report)
        return report

    if len(domains) == 1 and not args.bulk:
        try:
            domain = normalize_domain(domains[0])
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        report = scan(domain)
        diff = None
        if args.save_history:
            diff = save_history(report, args.history_file)["diff"]
        wrote = True
        if args.pdf:
            wrote = _write_file(args.pdf, pdf_report(
                report, brand=args.brand, brand_color=args.brand_color),
                binary=True) and wrote
        if args.badge:
            wrote = _write_file(args.badge, badge_svg(report)) and wrote
        if args.map_file:
            wrote = _write_file(args.map_file,
                                attack_map_svg(report["attack_surface"])) and wrote
        if args.json:
            payload = dict(report)
            if args.save_history:
                payload["history_diff"] = diff
            print(json.dumps(payload, indent=2))
        else:
            print(render(report, color=use_color(not args.no_color)))
            if args.map:
                print()
                print(render_attack_map_text(report["attack_surface"]))
            if args.save_history:
                print()
                print(render_diff(diff))
            if args.pdf and wrote:
                print(f"\nPDF report written to {args.pdf}")
            if args.badge and wrote:
                print(f"Badge written to {args.badge}")
                print("Embed it: " + badge_markdown(domain, args.badge))
            if args.map_file and wrote:
                print(f"Attack surface map written to {args.map_file}")
        if not wrote:
            return 2
        return 0 if report["score"] >= args.fail_under else 1

    # Bulk mode: several domains, or an explicit --bulk list.
    reports = bulk_scan(domains, scan, workers=args.workers)
    diffs = {}
    if args.save_history:
        for report in reports:
            if not report.get("error"):
                diffs[report["domain"]] = save_history(
                    report, args.history_file)["diff"]
    wrote = True
    if args.csv:
        wrote = _write_file(args.csv, bulk_csv(reports)) and wrote
    if args.pdf:
        for report in reports:
            if report.get("error"):
                continue
            path = os.path.join(args.pdf, f"{report['domain']}.pdf")
            wrote = _write_file(path, pdf_report(
                report, brand=args.brand, brand_color=args.brand_color),
                binary=True) and wrote
    if args.json:
        payload = []
        for report in reports:
            item = dict(report)
            if report["domain"] in diffs:
                item["history_diff"] = diffs[report["domain"]]
            payload.append(item)
        print(json.dumps(payload, indent=2))
    else:
        print(banner(use_color(not args.no_color)))
        print(render_bulk(reports))
        for domain, diff in diffs.items():
            print(f"\n{safe_text(domain)}: " + render_diff(diff))
        if args.csv and wrote:
            print(f"\nCSV written to {args.csv}")
        if args.pdf and wrote:
            print(f"PDF reports written to {args.pdf}/")
    if not wrote:
        return 2
    ok = [r for r in reports if not r.get("error")]
    if not ok or len(ok) < len(reports):
        return 1
    return 0 if all(r["score"] >= args.fail_under for r in ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())

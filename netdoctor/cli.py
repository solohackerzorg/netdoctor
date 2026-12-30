"""NetDoctor CLI v2. English only."""
from __future__ import annotations

import argparse
import json
import math
import sys

from . import __version__
from .checks import SECURITY_HEADERS, analyze_email_headers, diagnose, normalize_domain
from .style import banner, box, paint, use_color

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
        shown = ", ".join(values[:4]) if values else paint("none", "dim", color)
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
            target = ", ".join(s["cname"] or s["a"])
            out.append(f"  {s['host']} -> {target}")
    out.append("")
    out.append(paint("Email security", "info", color))
    def mark(ok):
        return paint("✓", "ok", color) if ok else paint("✗", "bad", color)
    spf_note = ""
    if len(dns.get("spf_records") or []) > 1:
        spf_note = paint(f"  ({len(dns['spf_records'])} SPF records: permerror)", "bad", color)
    out.append(f"  {mark(dns['spf'])} SPF {dns['spf'] or 'missing'}{spf_note}")
    if dns.get("null_mx"):
        out.append("  Null MX (0 .): this domain declares it accepts no mail.")
    valid_dkim = [d for d in dns["dkim"] if not d.get("revoked") and not d.get("testing")]
    revoked_dkim = [d for d in dns["dkim"] if d.get("revoked")]
    testing_dkim = [d for d in dns["dkim"] if d.get("testing") and not d.get("revoked")]
    dkim_text = ", ".join(d["selector"] for d in valid_dkim) or "no valid selector found"
    if revoked_dkim:
        dkim_text += " (revoked: " + ", ".join(d["selector"] for d in revoked_dkim) + ")"
    if testing_dkim:
        dkim_text += " (testing t=y: " + ", ".join(d["selector"] for d in testing_dkim) + ")"
    out.append(f"  {mark(valid_dkim)} DKIM {dkim_text}")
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
            out.append(paint(f"  Verification FAILED: {tls['error']}", "bad", color))
        out.append(f"  Protocol {tls['protocol']} · Cipher {tls['cipher']} ({tls.get('cipher_bits')} bits)")
        out.append(f"  Issuer   {tls['issuer']}")
        out.append(f"  SAN      {', '.join(tls.get('san', [])[:5]) or 'none'}")
        out.append(f"  Expires  {tls['expires']} ({tls['days_left']} days left)")
    else:
        out.append(paint(f"  Failed: {tls['error']}", "bad", color))
    http = report["http"]
    out.append("")
    out.append(paint("HTTP & security headers", "info", color))
    out.append(f"  Status {http['status']} · {http['response_ms']} ms · {http['final_url']}")
    fp = http.get("fingerprint") or {}
    if fp.get("server") or fp.get("cdn_waf") or fp.get("technology"):
        out.append(f"  Server {fp.get('server') or '?'} · CDN/WAF {fp.get('cdn_waf') or 'none detected'}"
                   + (f" · Tech {', '.join(fp['technology'])}" if fp.get("technology") else ""))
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
                   + f"[{CAT_LABELS[finding['category']]}] {finding['title']}")
        out.append(f"     Fix: {finding['fix']}")
        if finding.get("fix_record"):
            out.append(paint(f"     Copy-paste: {finding['fix_record']}", "accent", color))
    out.append("")
    out.append(paint("Only the domain you provided was checked. No port scanning.", "dim", color))
    return "\n".join(out)


def main(argv=None) -> int:
    # Legacy Windows consoles (cp1252) cannot encode the banner/box glyphs;
    # degrade to replacement characters instead of crashing.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = argparse.ArgumentParser(prog="netdoctor",
        description="Domain health doctor v2: DNS, email security, TLS, HTTP and security headers.")
    parser.add_argument("domain", nargs="?", help="domain to check, e.g. example.com")
    parser.add_argument("--json", action="store_true", help="print JSON report")
    parser.add_argument("--no-color", action="store_true", help="disable colours")
    parser.add_argument("--fast", action="store_true",
                        help="skip deep checks (subdomains, CT log, blacklist)")
    parser.add_argument("--email-headers", metavar="FILE",
                        help="analyze raw email headers from FILE ('-' for stdin) and exit")
    parser.add_argument("--timeout", type=float, default=8.0, help="per-check timeout seconds")
    parser.add_argument("--version", action="version", version=f"NetDoctor {__version__}")
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0 or args.timeout > 300:
        parser.error("--timeout must be a positive number of seconds (max 300)")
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
                print(f"  {k:<20} {v}")
        return 0
    domain = args.domain
    if not domain:
        if not sys.stdin.isatty():
            parser.error("domain is required, e.g. netdoctor example.com")
        print(banner(use_color(not args.no_color)))
        try:
            domain = input("Domain to check (e.g. example.com): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled.")
            return 2
    try:
        domain = normalize_domain(domain)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    report = diagnose(domain, timeout=args.timeout, deep=not args.fast)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render(report, color=use_color(not args.no_color)))
    return 0 if report["score"] >= 50 else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""NetDoctor CLI."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .checks import SECURITY_HEADERS, diagnose, normalize_domain
from .style import banner, box, paint, use_color


def render(report: dict, color: bool = True, lang: str = "both") -> str:
    out = [banner(color)]
    score, grade = report["score"], report["grade"]
    kind = "ok" if score >= 75 else "warn" if score >= 50 else "bad"
    out.append(box([
        f"Domain : {report['domain']}",
        f"Score  : {score}/100   Grade: {grade}",
        f"Findings: {len(report['findings'])} fix item(s)",
    ], color))
    out.append("")
    out.append(paint("DNS records", "info", color))
    for rtype, values in report["dns"]["records"].items():
        shown = ", ".join(values[:4]) if values else paint("none", "dim", color)
        out.append(f"  {rtype:<6} {shown}")
    dns = report["dns"]
    out.append(f"  SPF    {paint('found', 'ok', color) if dns['spf'] else paint('missing', 'bad', color)}")
    dmarc = dns["dmarc_policy"] or ("found" if dns["dmarc"] else "missing")
    out.append(f"  DMARC  {paint(dmarc, 'ok' if dns['dmarc'] else 'bad', color)}")
    tls = report["tls"]
    out.append("")
    out.append(paint("TLS certificate", "info", color))
    if tls["ok"]:
        out.append(f"  Protocol {tls['protocol']} · Cipher {tls['cipher']}")
        out.append(f"  Issuer   {tls['issuer']}")
        out.append(f"  Expires  {tls['expires']} ({tls['days_left']} days left)")
    else:
        out.append(paint(f"  Failed: {tls['error']}", "bad", color))
    http = report["http"]
    out.append("")
    out.append(paint("HTTP & security headers", "info", color))
    out.append(f"  Status {http['status']} · {http['response_ms']} ms · {http['final_url']}")
    out.append(f"  Redirects: {len(http['redirects'])} · HTTP to HTTPS: {http['http_redirects_to_https']}")
    for key, (label, _en, _ur) in SECURITY_HEADERS.items():
        present = key in http["headers"]
        mark = paint("✓", "ok", color) if present else paint("✗", "bad", color)
        out.append(f"  {mark} {label}")
    out.append("")
    out.append(paint(f"Score {score}/100 · Grade {grade}", kind, color))
    if not report["findings"]:
        out.append(paint("  No issues found. Domain sehatmand hai.", "ok", color))
    for i, finding in enumerate(report["findings"], 1):
        sev_kind = {"critical": "bad", "high": "bad", "medium": "warn", "low": "dim"}[finding["severity"]]
        out.append(paint(f"  {i}. [{finding['severity'].upper()}] ", sev_kind, color)
                   + (finding["title_en"] if lang != "ur" else finding["title_ur"]))
        if lang == "both":
            out.append(paint(f"     {finding['title_ur']}", "dim", color))
        fix = finding["fix_ur"] if lang == "ur" else finding["fix_en"]
        out.append(f"     Fix: {fix}")
        if lang == "both":
            out.append(paint(f"     Hal: {finding['fix_ur']}", "dim", color))
    out.append("")
    out.append(paint("Only the domain you provided was checked. No port scanning.", "dim", color))
    return "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="netdoctor",
        description="Domain and network health doctor: DNS, email security, TLS, HTTP and security headers.")
    parser.add_argument("domain", nargs="?", help="domain to check, e.g. example.com")
    parser.add_argument("--json", action="store_true", help="print JSON report")
    parser.add_argument("--no-color", action="store_true", help="disable colours")
    parser.add_argument("--lang", choices=["en", "ur", "both"], default="both",
                        help="explanation language (default both: English + Roman Urdu)")
    parser.add_argument("--timeout", type=float, default=8.0, help="per-check timeout seconds")
    parser.add_argument("--version", action="version", version=f"NetDoctor {__version__}")
    args = parser.parse_args(argv)
    domain = args.domain
    if not domain:
        if not sys.stdin.isatty():
            parser.error("domain is required, e.g. netdoctor example.com")
        print(banner(use_color(not args.no_color)))
        try:
            domain = input("Domain check karein (e.g. example.com): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled.")
            return 2
    try:
        domain = normalize_domain(domain)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    report = diagnose(domain, timeout=args.timeout)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render(report, color=use_color(not args.no_color), lang=args.lang))
    return 0 if report["score"] >= 50 else 1


if __name__ == "__main__":
    raise SystemExit(main())

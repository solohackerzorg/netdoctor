"""NetDoctor Phase 3: PDF reports, bulk scans, badges, verified domain
ownership, scan history with change detection, and attack surface maps.

Everything here is standard library only, like the rest of NetDoctor.
The PDF writer is a small hand-rolled generator (no reportlab), the badge
and attack map are plain SVG, and history is append-only JSON Lines so it
stays readable, diffable and easy to back up. English only.
"""
from __future__ import annotations

import csv
import datetime
import html
import io
import json
import math
import os
import re
import secrets
import textwrap
from concurrent.futures import ThreadPoolExecutor

from .checks import doh_query, normalize_domain
from .style import safe_text

VERIFY_PREFIX = "netdoctor-verify="
CAT_LABELS = {"dns": "DNS", "email": "Email", "tls": "TLS", "headers": "Headers"}


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


# --------------------------------------------------------------------------
# Verified domain ownership (DNS TXT challenge)
# --------------------------------------------------------------------------

def verification_record(domain: str, token: str | None = None) -> dict:
    """Return the DNS TXT record that proves control of ``domain``.

    Publishing this record requires DNS control, so finding it later is
    proof of ownership. The token is random unless one is supplied.
    """
    domain = normalize_domain(domain)
    token = token or secrets.token_urlsafe(24)
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", token):
        raise ValueError("Token must be 8-128 chars of A-Z, a-z, 0-9, '-' or '_'")
    return {
        "domain": domain,
        "name": f"_netdoctor-verify.{domain}",
        "type": "TXT",
        "value": VERIFY_PREFIX + token,
        "token": token,
        "record": f'_netdoctor-verify.{domain}. 3600 IN TXT "{VERIFY_PREFIX}{token}"',
    }


def check_ownership(domain: str, token: str | None = None,
                    timeout: float = 8.0, query_fn=None) -> dict:
    """Check the verification TXT record for ``domain``.

    With ``token`` given, only that exact token counts. Without it, any
    well-formed NetDoctor verification record proves DNS control.
    A failed lookup is reported as unknown, never as unverified proof.
    """
    domain = normalize_domain(domain)
    query = query_fn or (lambda d, t: doh_query(d, t, timeout=timeout))
    name = f"_netdoctor-verify.{domain}"
    try:
        txts = query(name, "TXT")
    except Exception as exc:
        return {"domain": domain, "verified": False, "unknown": True,
                "method": "dns-txt", "name": name, "error": str(exc)}
    found = [t.strip() for t in txts if t.strip().startswith(VERIFY_PREFIX)]
    if token:
        verified = (VERIFY_PREFIX + token) in found
    else:
        verified = any(re.fullmatch(r"[A-Za-z0-9_-]{8,128}",
                                    t[len(VERIFY_PREFIX):]) for t in found)
    return {"domain": domain, "verified": bool(verified), "unknown": False,
            "method": "dns-txt", "name": name,
            "records_found": len(found)}


def attach_ownership(report: dict, timeout: float = 8.0, query_fn=None) -> dict:
    report["ownership"] = check_ownership(
        report["domain"], timeout=timeout, query_fn=query_fn)
    return report


# --------------------------------------------------------------------------
# Attack surface map
# --------------------------------------------------------------------------

def attack_surface(report: dict) -> dict:
    """Build a node/edge map of everything the scan observed.

    Nodes: the domain, address records, nameservers, mail exchangers,
    discovered subdomains and their CNAME targets, CT-log hostnames, the
    TLS issuer, and the CDN/server fingerprint. Dangling CNAME targets are
    flagged ``risk: high`` because they are takeover candidates.
    """
    domain = report["domain"]
    dns = report.get("dns") or {}
    records = dns.get("records") or {}
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def node(nid, label, kind, risk="info"):
        if nid not in nodes:
            nodes[nid] = {"id": nid, "label": label, "kind": kind, "risk": risk}
        elif risk == "high":
            nodes[nid]["risk"] = "high"
        return nid

    def edge(src, dst, relation):
        item = {"from": src, "to": dst, "relation": relation}
        if item not in edges:
            edges.append(item)

    root = node(f"domain:{domain}", domain, "domain")
    for ip in records.get("A", []) + records.get("AAAA", []):
        edge(root, node(f"ip:{ip}", ip, "ip"), "resolves to")
    for ns in records.get("NS", []):
        edge(root, node(f"ns:{ns.rstrip('.')}", ns.rstrip("."), "nameserver"),
             "nameserver")
    for mx in records.get("MX", []):
        parts = mx.split()
        host = parts[-1].rstrip(".") if parts else ""
        if host:
            edge(root, node(f"mx:{host}", host, "mail"), "mail exchanger")
    dangling = {(d["host"], d["target"]) for d in dns.get("dangling", [])}
    dangling |= {(d["host"], d["target"])
                 for d in dns.get("cname_loops", [])}
    for sub in dns.get("subdomains", []):
        host = sub["host"]
        risk = "high" if any(h == host for h, _ in dangling) else "info"
        sid = node(f"sub:{host}", host, "subdomain", risk)
        edge(root, sid, "subdomain")
        for target in sub.get("cname", []):
            t = target.rstrip(".")
            trisk = "high" if (host, t) in dangling else "info"
            edge(sid, node(f"cname:{t}", t, "cname-target", trisk),
                 "CNAME (dangling)" if trisk == "high" else "CNAME")
        for ip in sub.get("a", []) + sub.get("aaaa", []):
            edge(sid, node(f"ip:{ip}", ip, "ip"), "resolves to")
    ct = ((report.get("extra") or {}).get("ct_log") or {})
    for name in ct.get("names", [])[:50]:
        clean = name.lstrip("*.").rstrip(".")
        if clean and clean != domain and clean.endswith("." + domain):
            edge(root, node(f"sub:{clean}", clean, "ct-hostname"),
                 "seen in CT logs")
    tls = report.get("tls") or {}
    if tls.get("issuer"):
        edge(root, node(f"ca:{tls['issuer']}", tls["issuer"], "certificate-authority"),
             "certificate issued by")
    fp = (report.get("http") or {}).get("fingerprint") or {}
    if fp.get("cdn_waf"):
        edge(root, node(f"cdn:{fp['cdn_waf']}", fp["cdn_waf"], "cdn-waf"),
             "behind")
    if fp.get("server"):
        edge(root, node(f"server:{fp['server']}", fp["server"], "server"),
             "server header")
    node_list = sorted(nodes.values(),
                       key=lambda n: (n["kind"] != "domain", n["kind"], n["label"]))
    return {"domain": domain, "nodes": node_list, "edges": edges,
            "node_count": len(node_list), "edge_count": len(edges),
            "high_risk": [n["label"] for n in node_list if n["risk"] == "high"]}


def render_attack_map_text(amap: dict) -> str:
    lines = [f"Attack surface map for {safe_text(amap['domain'])} "
             f"({amap['node_count']} nodes, {amap['edge_count']} links)"]
    by_id = {n["id"]: n for n in amap["nodes"]}
    children: dict[str, list[dict]] = {}
    for e in amap["edges"]:
        children.setdefault(e["from"], []).append(e)
    root_id = f"domain:{amap['domain']}"

    def walk(nid, prefix, seen):
        for i, e in enumerate(children.get(nid, [])):
            last = i == len(children[nid]) - 1
            target = by_id.get(e["to"], {"label": e["to"], "kind": "?", "risk": "info"})
            flag = "  <-- HIGH RISK" if target["risk"] == "high" else ""
            lines.append(f"{prefix}{'└─' if last else '├─'} [{target['kind']}] "
                         f"{safe_text(target['label'])} ({safe_text(e['relation'])}){flag}")
            if e["to"] not in seen:
                walk(e["to"], prefix + ("   " if last else "│  "), seen | {e["to"]})

    lines.append(safe_text(amap["domain"]))
    walk(root_id, "", {root_id})
    if amap["high_risk"]:
        lines.append("High risk: " + ", ".join(safe_text(x) for x in amap["high_risk"]))
    return "\n".join(lines)


_KIND_COLORS = {
    "domain": "#0f766e", "ip": "#2563eb", "nameserver": "#7c3aed",
    "mail": "#db2777", "subdomain": "#0891b2", "cname-target": "#ea580c",
    "ct-hostname": "#65a30d", "certificate-authority": "#9333ea",
    "cdn-waf": "#0d9488", "server": "#475569",
}


def attack_map_svg(amap: dict, width: int = 1100) -> str:
    """Standalone SVG: domain in the centre, everything else around it."""
    nodes = amap["nodes"]
    others = [n for n in nodes if n["kind"] != "domain"]
    ring_r = max(220, min(430, 90 + len(others) * 14))
    size = ring_r * 2 + 260
    cx = cy = size / 2
    pos = {f"domain:{amap['domain']}": (cx, cy)}
    for i, n in enumerate(others):
        angle = (2 * math.pi * i / max(1, len(others))) - math.pi / 2
        # Alternate two rings so labels stay readable with many nodes.
        r = ring_r if i % 2 == 0 else ring_r * 0.68
        pos[n["id"]] = (cx + r * math.cos(angle), cy + r * math.sin(angle))
    esc = lambda v: html.escape(safe_text(v))
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
           f'viewBox="0 0 {size:.0f} {size:.0f}" role="img">',
           f"<title>Attack surface map for {esc(amap['domain'])}</title>",
           f'<rect width="100%" height="100%" fill="#0b1220"/>',
           f'<text x="{cx:.0f}" y="34" fill="#e2e8f0" font-family="monospace" '
           f'font-size="20" text-anchor="middle">Attack surface: '
           f'{esc(amap["domain"])}</text>']
    for e in amap["edges"]:
        if e["from"] in pos and e["to"] in pos:
            x1, y1 = pos[e["from"]]
            x2, y2 = pos[e["to"]]
            color = "#ef4444" if "dangling" in e["relation"] else "#334155"
            out.append(f'<line x1="{x1:.0f}" y1="{y1:.0f}" x2="{x2:.0f}" '
                       f'y2="{y2:.0f}" stroke="{color}" stroke-width="1.5"/>')
    for n in nodes:
        x, y = pos[n["id"]]
        color = "#ef4444" if n["risk"] == "high" else _KIND_COLORS.get(n["kind"], "#64748b")
        radius = 26 if n["kind"] == "domain" else 10
        out.append(f'<circle cx="{x:.0f}" cy="{y:.0f}" r="{radius}" fill="{color}"/>')
        label = n["label"] if len(n["label"]) <= 34 else n["label"][:33] + "…"
        # Clamp label centres so edge labels stay inside the viewBox
        # (12px monospace is about 7.2px per character).
        half = len(label) * 3.6 + 4
        label_x = min(max(x, half), size - half)
        kind_half = len(n["kind"]) * 3.0 + 4
        kind_x = min(max(x, kind_half), size - kind_half)
        label_y = min(y + radius + 15, size - 18)
        kind_y = min(y + radius + 29, size - 5)
        out.append(f'<text x="{label_x:.0f}" y="{label_y:.0f}" fill="#cbd5e1" '
                   f'font-family="monospace" font-size="12" text-anchor="middle">'
                   f'{esc(label)}</text>')
        out.append(f'<text x="{kind_x:.0f}" y="{kind_y:.0f}" fill="#64748b" '
                   f'font-family="monospace" font-size="10" text-anchor="middle">'
                   f'{esc(n["kind"])}</text>')
    out.append("</svg>")
    return "\n".join(out)


# --------------------------------------------------------------------------
# Score badge (shields-style SVG)
# --------------------------------------------------------------------------

def _grade_color(score: int) -> str:
    return ("#16a34a" if score >= 90 else "#65a30d" if score >= 75 else
            "#ca8a04" if score >= 60 else "#ea580c" if score >= 40 else "#dc2626")


def badge_svg(report: dict, label: str = "NetDoctor") -> str:
    score, grade = report["score"], report["grade"]
    verified = bool((report.get("ownership") or {}).get("verified"))
    right = f"{score}/100 {grade}" + (" verified" if verified else "")
    left_w = 14 + len(label) * 7
    right_w = 14 + len(right) * 7
    total = left_w + right_w
    esc = lambda v: html.escape(safe_text(v))
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" role="img" aria-label="{esc(label)}: {esc(right)}">
<title>{esc(label)}: {esc(right)}</title>
<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
<clipPath id="r"><rect width="{total}" height="20" rx="3"/></clipPath>
<g clip-path="url(#r)"><rect width="{left_w}" height="20" fill="#0f172a"/><rect x="{left_w}" width="{right_w}" height="20" fill="{_grade_color(score)}"/><rect width="{total}" height="20" fill="url(#s)"/></g>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,sans-serif" font-size="11">
<text x="{left_w / 2:.0f}" y="15" fill="#010101" fill-opacity=".3">{esc(label)}</text>
<text x="{left_w / 2:.0f}" y="14">{esc(label)}</text>
<text x="{left_w + right_w / 2:.0f}" y="15" fill="#010101" fill-opacity=".3">{esc(right)}</text>
<text x="{left_w + right_w / 2:.0f}" y="14">{esc(right)}</text></g></svg>'''


def badge_markdown(domain: str, badge_path: str = "netdoctor-badge.svg") -> str:
    return (f"[![NetDoctor score for {domain}]({badge_path})]"
            f"(https://solohackerzorg.github.io/netdoctor/?domain={domain})")


# --------------------------------------------------------------------------
# Scan history + change detection (JSON Lines)
# --------------------------------------------------------------------------

def default_history_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".netdoctor", "history.jsonl")


def snapshot(report: dict) -> dict:
    return {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "domain": report["domain"], "score": report["score"],
        "grade": report["grade"],
        "categories": {k: v["score"] for k, v in report["categories"].items()},
        "finding_ids": sorted({f["id"] for f in report["findings"]}),
        "verified": bool((report.get("ownership") or {}).get("verified")),
    }


def _valid_history_row(row) -> bool:
    """Schema-check a history row: corrupt types (a string score, a
    string finding_ids) must be skipped like corrupt JSON, not crash
    the diff arithmetic later."""
    if not isinstance(row, dict):
        return False
    if not isinstance(row.get("domain"), str) or not row["domain"]:
        return False
    score = row.get("score")
    if not isinstance(score, (int, float)) or isinstance(score, bool):
        return False
    if not isinstance(row.get("grade"), str):
        return False
    categories = row.get("categories")
    if not isinstance(categories, dict) or not all(
            isinstance(v, (int, float)) and not isinstance(v, bool)
            for v in categories.values()):
        return False
    finding_ids = row.get("finding_ids")
    if not isinstance(finding_ids, list) or not all(
            isinstance(v, str) for v in finding_ids):
        return False
    if "ts" in row and not isinstance(row["ts"], str):
        return False
    if "verified" in row and not isinstance(row["verified"], bool):
        return False
    return True


def load_history(path: str) -> list[dict]:
    try:
        with open(path, encoding="utf-8") as fh:
            rows = []
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue  # a corrupt line must not lose the whole history
                if _valid_history_row(row):
                    rows.append(row)
            return rows
    except FileNotFoundError:
        return []


def save_history(report: dict, path: str | None = None) -> dict:
    """Append a snapshot; return it plus the change diff vs the previous
    scan of the same domain (``diff`` is None on the first scan)."""
    path = path or default_history_path()
    previous = [r for r in load_history(path) if r["domain"] == report["domain"]]
    snap = snapshot(report)
    diff = diff_snapshots(previous[-1], snap) if previous else None
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(snap) + "\n")
    return {"path": path, "snapshot": snap, "diff": diff}


def diff_snapshots(old: dict, new: dict) -> dict:
    def ids(row):
        value = row.get("finding_ids")
        return set(value) if isinstance(value, list) else set()
    old_ids, new_ids = ids(old), ids(new)
    cats = {}
    for cat in CAT_LABELS:
        o = (old.get("categories") or {}).get(cat)
        n = (new.get("categories") or {}).get(cat)
        if isinstance(o, (int, float)) and isinstance(n, (int, float)) and o != n:
            cats[cat] = {"from": o, "to": n, "delta": n - o}
    return {
        "domain": new["domain"], "previous_ts": old.get("ts"),
        "score_from": old.get("score"), "score_to": new.get("score"),
        "score_delta": (new.get("score") or 0) - (old.get("score") or 0),
        "grade_from": old.get("grade"), "grade_to": new.get("grade"),
        "category_changes": cats,
        "new_findings": sorted(new_ids - old_ids),
        "resolved_findings": sorted(old_ids - new_ids),
    }


def render_diff(diff: dict | None) -> str:
    if not diff:
        return "History: first recorded scan for this domain, nothing to compare yet."
    sign = "+" if diff["score_delta"] > 0 else ""
    lines = [f"Change since {diff['previous_ts']}: score "
             f"{diff['score_from']} -> {diff['score_to']} "
             f"({sign}{diff['score_delta']}), grade "
             f"{diff['grade_from']} -> {diff['grade_to']}"]
    for cat, c in diff["category_changes"].items():
        lines.append(f"  {CAT_LABELS[cat]}: {c['from']} -> {c['to']} ({c['delta']:+d})")
    if diff["new_findings"]:
        lines.append("  New findings: " + ", ".join(diff["new_findings"]))
    if diff["resolved_findings"]:
        lines.append("  Resolved: " + ", ".join(diff["resolved_findings"]))
    if not diff["new_findings"] and not diff["resolved_findings"] \
            and not diff["category_changes"]:
        lines.append("  No changes in findings or category scores.")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Bulk scan
# --------------------------------------------------------------------------

def parse_domain_list(text: str) -> list[str]:
    """One domain per line; blank lines and # comments skipped, CSV rows
    use their first column, duplicates removed keeping order. Invalid
    entries are kept as-is so the bulk run can report them as errors
    instead of silently dropping a domain the user asked about."""
    out, seen = [], set()
    # Excel CSV exports start with a UTF-8 BOM; without stripping it
    # the first domain is "invalid" for no visible reason.
    text = (text or "").lstrip("\ufeff")
    for raw in text.splitlines():
        value = raw.strip().lstrip("\ufeff").split(",")[0].strip().strip('"').strip()
        if not value or value.startswith("#"):
            continue
        if not out and value.lower() in ("domain", "hostname", "host",
                                         "url", "site"):
            continue  # CSV header row, not a domain to scan
        try:
            key = normalize_domain(value)
        except ValueError:
            key = value.lower()
        if key not in seen:
            seen.add(key)
            out.append(value)
    return out


def bulk_scan(domains: list[str], diagnose_fn, workers: int = 4) -> list[dict]:
    """Scan many domains. One bad domain never kills the batch: it comes
    back as an ``error`` row. Order matches the input order."""
    workers = max(1, min(int(workers or 1), 8))

    def run(raw):
        try:
            domain = normalize_domain(raw)
        except ValueError as exc:
            return {"domain": raw, "error": str(exc)}
        try:
            return diagnose_fn(domain)
        except Exception as exc:  # keep the batch alive
            return {"domain": domain, "error": f"Scan failed: {exc}"}

    if workers == 1 or len(domains) <= 1:
        return [run(d) for d in domains]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(run, domains))


def _csv_safe(value):
    """Neutralise spreadsheet formula injection.

    Bulk lists are untrusted input: a "domain" like =2+2 or an error
    string starting with @, + or - would run as a formula when the CSV
    is opened in Excel/Sheets. A leading apostrophe forces text."""
    if isinstance(value, str) and value.lstrip(" \t\r\n")[:1] in ("=", "+", "-", "@"):
        return "'" + value
    return value


def bulk_csv(reports: list[dict]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["domain", "score", "grade", "dns", "email", "tls",
                     "headers", "findings", "verified", "error"])
    for r in reports:
        if r.get("error"):
            writer.writerow([_csv_safe(r["domain"]), "", "", "", "", "", "", "", "",
                             _csv_safe(r["error"])])
        else:
            cats = r["categories"]
            writer.writerow([_csv_safe(r["domain"]), r["score"], _csv_safe(r["grade"]),
                             cats["dns"]["score"], cats["email"]["score"],
                             cats["tls"]["score"], cats["headers"]["score"],
                             len(r["findings"]),
                             bool((r.get("ownership") or {}).get("verified")), ""])
    return buf.getvalue()


def render_bulk(reports: list[dict]) -> str:
    lines = [f"{'Domain':<34} {'Score':>5} {'Grade':<5} {'DNS':>4} "
             f"{'Email':>5} {'TLS':>4} {'Head':>4}  Fixes"]
    for r in reports:
        if r.get("error"):
            lines.append(f"{safe_text(r['domain'])[:34]:<34} ERROR: {safe_text(r['error'])}")
        else:
            c = r["categories"]
            verified = " verified" if (r.get("ownership") or {}).get("verified") else ""
            lines.append(f"{safe_text(r['domain'])[:34]:<34} {r['score']:>5} {safe_text(r['grade']):<5} "
                         f"{c['dns']['score']:>4} {c['email']['score']:>5} "
                         f"{c['tls']['score']:>4} {c['headers']['score']:>4}  "
                         f"{len(r['findings'])}{verified}")
    ok = [r for r in reports if not r.get("error")]
    if ok:
        avg = round(sum(r["score"] for r in ok) / len(ok))
        worst = min(ok, key=lambda r: r["score"])
        lines.append(f"\n{len(ok)} scanned, average {avg}/100, "
                     f"lowest {safe_text(worst['domain'])} ({worst['score']}/100)"
                     + (f", {len(reports) - len(ok)} error(s)"
                        if len(reports) > len(ok) else ""))
    return "\n".join(lines)


# --------------------------------------------------------------------------
# PDF report (hand-rolled, zero dependencies, white-label ready)
# --------------------------------------------------------------------------

def _pdf_escape(text: str) -> str:
    # Helvetica core font is WinAnsi; replace anything outside it honestly
    # with '?' rather than emitting broken bytes.
    safe = safe_text(text).encode("cp1252", "replace").decode("cp1252")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(text: str, width: int) -> list[str]:
    lines: list[str] = []
    for para in str(text).splitlines() or [""]:
        lines.extend(textwrap.wrap(para, width=width) or [""])
    return lines


def pdf_report(report: dict, brand: str = "NetDoctor",
               brand_color: str = "#0f766e") -> bytes:
    """A clean multi-page PDF: summary, category scores, findings with
    fixes, attack surface summary and ownership status. ``brand`` and
    ``brand_color`` make it white-label ready for client reports."""
    m = re.fullmatch(r"#?([0-9a-fA-F]{6})", (brand_color or "").strip())
    hexv = m.group(1) if m else "0f766e"
    r, g, b = (int(hexv[i:i + 2], 16) / 255 for i in (0, 2, 4))
    amap = report.get("attack_surface") or attack_surface(report)
    ownership = report.get("ownership") or {}

    # Build (text, size, bold, color) lines, then paginate.
    body: list[tuple[str, int, bool, tuple]] = []
    dark, grey = (0.06, 0.09, 0.16), (0.39, 0.45, 0.55)

    def add(text, size=11, bold=False, color=dark, width=None):
        # 483pt of text width (595pt page, 56pt margins); Helvetica
        # averages roughly 0.55em per character, so wrap by font size
        # instead of one width for title and body alike.
        if width is None:
            width = max(20, int(483 / (size * 0.58)))
        for line in _wrap(text, width):
            body.append((line, size, bold, color))

    def gap(points=8):
        body.append(("", points, False, dark))

    add(f"{brand} domain health report", 20, True, (r, g, b))
    add(f"Domain: {report['domain']}", 13, True)
    verified_text = ("verified (DNS TXT)" if ownership.get("verified")
                     else "not verified")
    add(f"Score: {report['score']}/100   Grade: {report['grade']}   "
        f"Ownership: {verified_text}", 12, True)
    add(f"Generated {_now()} by {brand}. Only public DNS, TLS and HTTP "
        "information was checked. No port scanning.", 10, False, grey)
    gap(12)
    add("Category scores", 14, True, (r, g, b))
    for cat, label in CAT_LABELS.items():
        c = report["categories"][cat]
        filled = round(c["score"] / 5)
        add(f"{label:<8} {c['score']:>3}/100  {'#' * filled}{'-' * (20 - filled)}"
            f"  (weight {c['weight']}%)", 11)
    gap(12)
    add(f"Findings and fixes ({len(report['findings'])})", 14, True, (r, g, b))
    if not report["findings"]:
        add("No issues found. This domain is healthy.")
    for i, f in enumerate(report["findings"], 1):
        add(f"{i}. [{f['severity'].upper()}] [{CAT_LABELS[f['category']]}] "
            f"{f['title']}", 11, True)
        add(f"   Fix: {f['fix']}", 11)
        if f.get("fix_record"):
            add(f"   Copy-paste: {f['fix_record']}", 10, False, (r, g, b))
        gap(5)
    gap(8)
    add("Attack surface summary", 14, True, (r, g, b))
    add(f"{amap['node_count']} nodes, {amap['edge_count']} links observed "
        "(addresses, nameservers, mail exchangers, subdomains, CNAME "
        "targets, CT-log hostnames, certificate issuer, CDN/server).")
    kinds: dict[str, int] = {}
    for n in amap["nodes"]:
        kinds[n["kind"]] = kinds.get(n["kind"], 0) + 1
    add("By type: " + ", ".join(f"{k} x{v}" for k, v in sorted(kinds.items())))
    if amap["high_risk"]:
        add("HIGH RISK (dangling / takeover candidates): "
            + ", ".join(amap["high_risk"]), 11, True, (0.86, 0.15, 0.15))
    else:
        add("No dangling CNAME takeover candidates were observed.")
    gap(10)
    add(f"Report generated by {brand} (NetDoctor, open source, MIT). "
        "Scores are guidance, not a guarantee of security.", 9, False, grey)

    # Paginate: A4-ish page, 56pt margins, baseline from the top.
    page_w, page_h, margin = 595, 842, 56
    pages: list[list[tuple]] = [[]]
    y = page_h - margin
    for line, size, bold, color in body:
        step = size + 5
        if y - step < margin:
            pages.append([])
            y = page_h - margin
        pages[-1].append((line, size, bold, color, y))
        y -= step

    objects: list[bytes] = []

    def obj(data: bytes) -> int:
        objects.append(data)
        return len(objects)  # 1-based object number

    font_regular = obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
                       b"/Encoding /WinAnsiEncoding >>")
    font_bold = obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold "
                    b"/Encoding /WinAnsiEncoding >>")
    page_ids = []
    content_ids = []
    for page in pages:
        stream = [f"{r:.3f} {g:.3f} {b:.3f} rg 0 {page_h - 14} {page_w} 14 re f"]
        for line, size, bold, color, baseline in page:
            if not line:
                continue
            stream.append(
                f"BT /{'F2' if bold else 'F1'} {size} Tf "
                f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg "
                f"{margin} {baseline:.0f} Td ({_pdf_escape(line)}) Tj ET")
        data = "\n".join(stream).encode("cp1252", "replace")
        content_ids.append(obj(b"<< /Length " + str(len(data)).encode()
                               + b" >>\nstream\n" + data + b"\nendstream"))
    pages_id_placeholder = len(objects) + len(pages) + 1
    for content_id in content_ids:
        page_ids.append(obj(
            f"<< /Type /Page /Parent {pages_id_placeholder} 0 R "
            f"/MediaBox [0 0 {page_w} {page_h}] "
            f"/Resources << /Font << /F1 {font_regular} 0 R "
            f"/F2 {font_bold} 0 R >> >> /Contents {content_id} 0 R >>".encode()))
    pages_id = obj(("<< /Type /Pages /Kids ["
                    + " ".join(f"{i} 0 R" for i in page_ids)
                    + f"] /Count {len(page_ids)} >>").encode())
    assert pages_id == pages_id_placeholder
    catalog_id = obj(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode())
    info_id = obj((f"<< /Title ({_pdf_escape(brand)} report for "
                   f"{_pdf_escape(report['domain'])}) "
                   f"/Author ({_pdf_escape(brand)}) /Creator (NetDoctor) >>"
                   ).encode("cp1252", "replace"))

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, data in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + data + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R "
            f"/Info {info_id} 0 R >>\nstartxref\n{xref}\n%%EOF\n").encode()
    return bytes(out)

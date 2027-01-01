<p align="center">
  <img src="docs/logo.svg" alt="NetDoctor logo, an N built from network nodes with a heartbeat pulse and doctor cross" width="560">
</p>

# NetDoctor v3: Open Source Domain Health Checker for DNS, Email Security, TLS and Headers

[![Tests](https://github.com/solohackerzorg/netdoctor/actions/workflows/tests.yml/badge.svg)](https://github.com/solohackerzorg/netdoctor/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Live demo](https://img.shields.io/badge/live-demo-2dd4bf)](https://solohackerzorg.github.io/netdoctor/)

**Check whether a domain is actually healthy, in one command.** NetDoctor v3 is a free, open source domain health checker for domain owners, developers and security teams. It inspects DNS, email security, TLS, redirects and security headers, then gives category scores for **DNS, Email, TLS and Headers**, a weighted total, and a fix list with **copy-paste DNS records and header snippets**.

**Live demo:** https://solohackerzorg.github.io/netdoctor/

```bash
python -m netdoctor example.com
```

## Why NetDoctor exists

A website can look fine in a browser while its email is spoofable, its certificate expires next week, a forgotten subdomain points at a dead service, and half its security headers are missing. The usual way to find out is five different websites and a lot of guessing. NetDoctor puts the checks that matter into one honest report and explains every fix in plain English.

## What it checks

- **DNS category** A, AAAA, MX, TXT, NS, CNAME and CAA records over DNS-over-HTTPS, DNSSEC (DS record and AD flag), common subdomain discovery, dangling CNAME detection (subdomain takeover risk; wildcard DNS is detected so it cannot fake subdomains), and a Spamhaus ZEN blacklist check on the domain's apex and MX host IPv4 addresses (a refused Spamhaus query is reported as unknown, never as clean; private/reserved IPs are skipped). Failed DNS lookups are reported as unknown, never as missing records, and internationalised domains such as `münchen.de` are checked in punycode form
- **Email category** SPF with strength, 10-lookup-limit, malformed-term and multiple-record permerror analysis, DKIM discovery across common selectors (google, default, selector1/2, k1, mail and more, including revoked and testing-mode `t=y` keys) plus your own custom selectors with repeatable `--dkim-selector NAME`, DMARC validation (a record receivers would ignore, like `p=rejectt` or `pct=abc`, is flagged invalid instead of scoring clean), BIMI, MTA-STS (TXT record plus the HTTPS policy file, including testing/none mode), TLS-RPT, null MX (`0 .`) handling, and anti-spoofing records for domains with no MX. Presence alone is not enough: an iodef-only CAA record, a BIMI record without an HTTPS logo, a TLS-RPT record without `rua=` and an MTA-STS TXT without `id=` are all flagged
- **TLS category** protocol version, cipher and weak-cipher detection, issuer, SAN coverage, certificate dates and days left with early warnings. If verification fails (expired, self-signed or wrong hostname), the certificate is still read and the exact problem, expiry and SANs are reported instead of a generic failure
- **Headers category** HSTS strength (only counted on HTTPS, where browsers honour it), Content-Security-Policy including script unsafe-inline/unsafe-eval, wildcard script sources, script-src-elem and frame-ancestors (which counts instead of X-Frame-Options), HTTPS-to-HTTP redirect downgrades and redirect loops, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, redirect chain, HTTP to HTTPS redirect, response time, and server/CDN/technology fingerprinting. A header that is present but has an invalid value browsers ignore is flagged, not counted as protection
- **Certificate Transparency** certificate and hostname counts from public CT logs (crt.sh)
- **Fix generator** findings carry the exact record or header to paste, for example the DMARC TXT, CAA record or HSTS header
- **Email header analyzer** paste raw headers from a received email and get SPF/DKIM/DMARC results, From/Return-Path alignment and hop count
- **Category scores** DNS, Email, TLS and Headers each score 0 to 100 and combine into a weighted total with an A to F grade
- **Phase 3 product features** white-label PDF report export, bulk scan of many domains with a summary table and CSV, a score badge SVG you can embed in your own README or site, verified domain ownership through a DNS TXT challenge, scan history with change detection between runs, and an attack surface map (terminal tree plus standalone SVG) of addresses, nameservers, mail exchangers, subdomains, CNAME targets, CT-log hostnames, certificate issuer and CDN/server

Only the domain you provide is checked. No port scanning, no intrusive probing, short timeouts, one request at a time.

## Install and usage

Zero dependencies. Python 3.10 or newer.

```bash
git clone https://github.com/solohackerzorg/netdoctor.git
cd netdoctor
python -m netdoctor example.com
```

Options:

```bash
python -m netdoctor example.com --json              # machine-readable report
python -m netdoctor example.com --fast              # skip subdomains, CT log, blacklist
python -m netdoctor example.com --no-color          # plain output for logs
python -m netdoctor example.com --dkim-selector acme2026   # custom DKIM selector (repeatable)
python -m netdoctor --email-headers headers.txt     # analyze raw email headers
python -m netdoctor                                 # interactive prompt
```

### Phase 3: PDF, bulk, badge, verified ownership, history, attack map

```bash
# White-label PDF report for a client
python -m netdoctor example.com --pdf report.pdf --brand "Your Agency" --brand-color "#123abc"

# Bulk scan: several domains, or a list file (one per line, # comments allowed)
python -m netdoctor example.com other.org third.net --csv results.csv
python -m netdoctor --bulk domains.txt --csv results.csv --pdf reports/ --workers 4

# Score badge SVG plus the Markdown to embed it
python -m netdoctor example.com --badge netdoctor-badge.svg

# Attack surface map in the terminal, and as a standalone SVG
python -m netdoctor example.com --map --map-file attack-map.svg

# Verified domain ownership: publish the TXT record, then check it.
# Every normal scan also reports verified / not verified automatically.
python -m netdoctor example.com --verify-token
python -m netdoctor example.com --verify-check <token>

# Scan history with change detection (score, categories, new/resolved findings)
python -m netdoctor example.com --save-history
python -m netdoctor --show-history
python -m netdoctor example.com --save-history --history-file ./history.jsonl
```

Scanning untrusted domains is hardened: DNS TXT values, Server headers and certificate names are stripped of terminal escape sequences before printing, bulk CSV cells are neutralised against spreadsheet formula injection, redirects to private, loopback, link-local or credential-carrying URLs are refused instead of followed, and an SPF record like `v=spf1 +all -all` is reported for what it is (the first `all` wins) instead of scoring clean.

Bulk mode never lets one bad domain kill the batch: invalid or failing
domains come back as error rows in the table and CSV, and the exit code is
`1` if any domain errors or scores below `--fail-under` (default 50), which
makes it safe for CI and cron monitoring. History is append-only JSON Lines
at `~/.netdoctor/history.jsonl` by default, so it is easy to read, diff and
back up. The PDF writer, badge and map are generated with the standard
library only, so NetDoctor stays zero-dependency.

Exit code is `0` when the score is 50 or above, `1` below that, `2` for usage errors, so it drops cleanly into CI or a cron health check.

### On your phone (Termux)

```bash
pkg install python git
git clone https://github.com/solohackerzorg/netdoctor.git
cd netdoctor
python -m netdoctor example.com
```

### On Windows (PowerShell)

```powershell
git clone https://github.com/solohackerzorg/netdoctor.git
cd netdoctor
python -m netdoctor example.com
```

## Web demo

The [live demo](https://solohackerzorg.github.io/netdoctor/) runs the DNS and Email categories in your browser. Reports are shareable: `https://solohackerzorg.github.io/netdoctor/?domain=example.com` prefills that domain and runs the scan automatically, the address bar updates to the shareable link after every scan, the copy button shares that exact report link, and the score badge Markdown links to the same deep link. The demo checks: records, CAA, DNSSEC, SPF, DKIM selectors, DMARC, BIMI, MTA-STS TXT record, TLS-RPT, subdomain discovery, dangling CNAME, blacklist and CT log summary, with category bars and copy-paste fixes. Browsers cannot read TLS certificates or arbitrary response headers, so the TLS and Headers categories live in the CLI. The demo says so on the page instead of faking results.

## How scoring works

Each category starts at 100 and loses points per finding by severity. The total is weighted: Email 30%, DNS 25%, TLS 25%, Headers 20%. A missing address record or broken TLS is critical; missing SPF, DKIM or DMARC is high; missing BIMI or TLS-RPT is low. The report lists every deduction with the fix, so the score is never a mystery number.

## NetDoctor vs the alternatives

| | NetDoctor | Manual web tools | Full scanners |
|---|---|---|---|
| DNS + SPF + DKIM + DMARC | Yes | Separate sites | Sometimes |
| CAA, DNSSEC, BIMI, MTA-STS | Yes | Rarely | Sometimes |
| Dangling subdomain check | Yes | No | Sometimes |
| Category scores + copy-paste fixes | Yes | No | No |
| TLS expiry warning | Yes | Separate site | Yes |
| Zero dependencies, one command | Yes | No | Rarely |
| Port scanning / intrusive | Never | Varies | Often |

## FAQ

**Does NetDoctor scan ports or attack the site?**
No. It resolves public DNS, opens one TLS connection, and fetches the homepage following redirects. That is the same traffic a browser makes. Subdomain discovery only queries common names in public DNS.

**Why DNS-over-HTTPS?**
It works on networks where plain UDP DNS is blocked or filtered, including many phone and campus networks.

**The demo score differs from the CLI score. Why?**
The browser demo scores the DNS and Email categories. The CLI adds TLS and Headers, so its score is the complete one.

**DKIM says no selector found, but my provider signs mail. Why?**
NetDoctor probes common selector names. If your provider uses a custom selector, pass it with `--dkim-selector NAME` (repeatable), using the exact selector from your provider's DKIM settings. The browser demo probes common selectors only.

**Can I check a domain I do not own?**
The checks only read public information, but be respectful: check your own domains, client domains with permission, and public examples.

## Roadmap

Shipped in v3 (Phase 3): PDF report export, bulk scan, score badge, verified
domain ownership, scan history with change detection, and the attack surface
map. Next: API, GitHub Action, scheduled scans and alerts, team workspace.
See [CHANGELOG.md](CHANGELOG.md) for what shipped in each version.

## Development

```bash
python -m pytest -q
```

Tests are offline with mocked DNS, HTTP and TLS, so they run anywhere in seconds.

## Related open source tools

More free, open source tools by [Muhammad Naseer](https://github.com/solohackerzorg):

- [LeakLynx secrets scanner](https://github.com/solohackerzorg/leaklynx): open source scanner for finding leaked secrets.
- [OrphanDNS subdomain takeover checker](https://github.com/solohackerzorg/orphandns): open source checker for dangling DNS records that can lead to subdomain takeover.
- [PR Tracker GitHub pull request tracker](https://github.com/solohackerzorg/pr-tracker): sorts your open GitHub pull requests by what needs action first, so changes requested, failing checks and stale PRs never slip.

## Author

Built by **Muhammad Naseer**, Founder and Chairperson of ASTRIV. I work across cybersecurity, artificial intelligence and education technology, and contribute to open source projects including jwcrypto and gosec.

- GitHub: https://github.com/solohackerzorg
- LinkedIn: https://www.linkedin.com/in/realmuhammadnaseer

If NetDoctor helped you fix a domain, a star helps other people find it, and following keeps you posted on new checks. Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).

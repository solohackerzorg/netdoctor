# Changelog

## 3.2.0 - 2027-01-02

Custom DKIM selectors, plus invalid policies no longer score clean:

- New: repeatable `--dkim-selector NAME` checks your mail provider's
  custom DKIM selector alongside the common ones, so a domain signing
  with a non-common selector no longer gets a false "no DKIM" finding.
  Invalid selector names are a clean usage error.
- Invalid DMARC records (`p=rejectt`, missing `p=`, `pct=abc`,
  duplicate tags, bad `rua=`/`adkim=`/`aspf=`) are flagged high in the
  CLI and demo instead of scoring as a healthy policy.
- Present-but-invalid security headers (`X-Frame-Options: banana` and
  friends) are flagged; CSP wildcard script sources and
  `script-src-elem 'unsafe-inline'` are caught; HSTS only counts on an
  HTTPS final URL, where browsers honour it.
- A DNS-over-HTTPS error status (SERVFAIL/REFUSED) is now treated as
  a failed lookup (unknown), not as a missing record, in the CLI and
  demo. NXDOMAIN stays a legitimate empty answer.
- Malformed SPF terms (`all:foo`, empty `include:`, bad domains,
  wrong-family `ip4:`/`ip6:` values) and `redirect=` combined with an
  `all` term are flagged; the demo gained the SPF lookup-limit and IP
  validity checks the CLI already had.
- Presence-only policies are content-checked: iodef-only CAA, BIMI
  without an HTTPS logo, TLS-RPT without `rua=`, MTA-STS TXT without
  `id=`. An MTA-STS policy fetch that fails on the network is unknown,
  not invalid, and an MX lookup failure no longer triggers the
  no-mail anti-spoofing finding.
- Email header analyzer: `spf=passing` no longer reads as `pass`, and
  the DKIM signing domain (`header.d=`) is extracted with alignment.
- CLI: inapplicable flag combinations (`--csv` on a single domain,
  `--badge`/`--map` in bulk, `--brand` without `--pdf`,
  `--history-file` alone) are usage errors instead of silent no-ops;
  duplicate domains are scanned once. Bulk lists strip a UTF-8 BOM,
  skip a CSV header row and dedupe `www.`/trailing-dot forms.
  Corrupt history rows are skipped instead of crashing the diff.
- Deep scan sees AAAA-only subdomains and flags CNAME self/chain
  loops. Certificate dates that could not be read render as unknown.
- Demo: blacklist checks skip CGNAT/benchmarking/documentation IPs
  like the CLI, DKIM testing-mode selectors show in the tile, findings
  are severity-sorted, clipboard failure keeps the button readable,
  reduced-motion is honoured, older browsers get a timeout fallback,
  and the page gained an FAQ section with FAQPage schema.

## 3.1.0 - 2026-12-31

Shareable demo links plus hostile-domain hardening:

- Shareable demo links: the live demo now honours
  `?domain=example.com` (prefill, validate, auto-run), updates the
  address bar to the shareable link after every scan, and the copy
  button shares that exact report link. Score badge Markdown already
  linked to `?domain=<domain>`; those links now land on the domain's
  report instead of a blank form.
- Terminal escape injection fixed: DNS TXT values, the Server header,
  TLS issuer/SANs, subdomain targets, finding text and bulk/attack-map
  output are stripped of control characters and bidi overrides before
  printing, so a hostile domain cannot spoof or corrupt the report of
  whoever scans it. PDF and SVG output strip them too.
- Bulk CSV formula injection fixed: domain and error cells starting
  with `=`, `+`, `-` or `@` are prefixed so spreadsheets treat them as
  text, never as formulas.
- Redirects to private, loopback, link-local (cloud metadata),
  reserved, local-name or credential-carrying URLs are refused instead
  of followed, including inet_aton forms like `2130706433` and
  IPv4-mapped IPv6. The domain you type stays your choice; see
  SECURITY.md for the exact boundary.
- SPF false-clean fixed: the first `all` term wins (receivers stop at
  the first match), so `v=spf1 +all -all` is critical, not clean.
  Multiple `all` terms and unrecognised mechanisms are flagged invalid
  in the CLI and the demo.
- Demo: the try buttons and form cannot start a second scan while one
  is running.

## 3.0.0 - 2026-12-30

Phase 3 product features, still zero dependencies:

- PDF report export: `netdoctor example.com --pdf report.pdf`, with
  white-label `--brand` and `--brand-color` for client reports. The PDF
  writer is hand-rolled standard library, paginated, with category scores,
  findings with copy-paste fixes, attack surface summary and ownership
  status.
- Bulk scan: several domains at once or `--bulk domains.txt` (one per line,
  comments and CSV first-column supported), `--workers 1-8`, summary table,
  `--csv results.csv`, one PDF per domain with `--pdf reports/`, and
  `--fail-under SCORE` for CI. One bad domain becomes an error row, never a
  crashed batch.
- Score badge: `--badge netdoctor-badge.svg` writes a shields-style SVG
  (score, grade, verified marker) and prints the Markdown to embed it.
- Verified domain ownership: `--verify-token` prints the
  `_netdoctor-verify.<domain>` TXT record to publish, `--verify-check`
  confirms it, and every normal scan reports verified / not verified
  automatically (`--no-verify` skips the extra lookup). A failed lookup is
  reported as unknown, never as proof either way.
- Scan history and change detection: `--save-history` appends a JSON Lines
  snapshot (default `~/.netdoctor/history.jsonl`) and diffs score, grade,
  category scores and new/resolved findings against the previous scan;
  `--show-history` lists past scans, `--history-file` relocates the store.
- Attack surface map: `--map` prints a terminal tree and `--map-file`
  writes a standalone SVG of addresses, nameservers, mail exchangers,
  subdomains, CNAME targets, CT-log hostnames, certificate issuer and
  CDN/server, with dangling takeover candidates flagged high risk. The map
  is also included in `--json` output as `attack_surface`.

## 2.1.0 - 2026-12-30

- TLS: when certificate verification fails (expired, self-signed, wrong
  hostname), NetDoctor now reads the certificate and reports the exact
  problem, expiry date and SAN coverage instead of a generic failure.
- Internationalised domains work: `münchen.de` is checked as its punycode
  form instead of being rejected (CLI and demo).
- False-positive fixes: wildcard DNS no longer makes every common subdomain
  look real (only explicit CNAMEs are listed), a null MX (`0 .`) no longer
  triggers mail-setup findings, failed DNS lookups are reported as unknown
  instead of missing records, CSP `frame-ancestors` counts instead of
  X-Frame-Options, `unsafe-inline` in `style-src` is not flagged as a script
  risk, and DoH answers are filtered by record type so a CNAME hop is never
  shown as an A record.
- False-clean fixes: multiple SPF or DMARC records are flagged (receivers
  treat them as permerror / ignore the policy), policy markers must start
  the TXT record so verification strings cannot spoof SPF/DMARC, DKIM
  testing mode (`t=y`) no longer counts as protection, HTTPS-to-HTTP
  redirect downgrades and redirect loops are reported, and the Spamhaus
  check now also covers MX host IPs while skipping private/reserved IPs.
- Email header analyzer: display-name addresses cannot spoof the From
  domain, and only the topmost Authentication-Results header is trusted.
- Demo: one failed DNS lookup no longer aborts the whole scan, and CAA
  records keep their flags and tag.
- CLI: `--timeout nan`/huge values are rejected cleanly, and legacy Windows
  consoles no longer crash on the banner glyphs.

## 2.0.1 - 2026-12-29

- False-positive fixes: CAA records keep their flags and tag (were shown as the
  bare CA domain), SPF analysis counts each lookup mechanism once and reads the
  exact `all` term, IPv6-only CNAME targets are no longer called dangling, and a
  failed DNS lookup is no longer reported as a dangling record.
- False-clean fixes: revoked DKIM keys (empty `p=`) no longer count as valid,
  a Spamhaus query refusal is reported as unknown instead of clean, MTA-STS
  `mode: none` and invalid policy files no longer pass, and missing security
  headers are not claimed when no HTTP response was received.
- Security: HTTP redirects to non-HTTP(S) URLs (for example `file://`) are refused.
- Email header analyzer stops at the blank line, so body text cannot spoof results.
- Domains with no MX record now get an anti-spoofing finding when SPF/DMARC are absent.
- Stricter domain validation, clean CLI errors for unreadable header files and
  non-positive timeouts, and web-demo parity for all of the above plus fetch timeouts.

## 2.0.0 - 2026-12-29

- English only: removed the language option and all non-English text from the CLI, demo and docs.
- Category scores: DNS, Email, TLS and Headers, each 0-100, weighted into the total.
- Email depth: DKIM common-selector discovery, SPF strength and lookup-limit analysis,
  BIMI, MTA-STS (TXT plus HTTPS policy file) and TLS-RPT.
- DNS depth: CAA, DNSSEC (DS/AD), common subdomain discovery, dangling CNAME
  (subdomain takeover) detection, Spamhaus ZEN blacklist check.
- TLS depth: cipher strength, SAN coverage, certificate dates.
- Header depth: HSTS strength, CSP unsafe keywords, server/CDN/technology fingerprint.
- Fix generator: copy-paste DNS records and header snippets on findings.
- Certificate Transparency summary from public CT logs (crt.sh).
- Email header analyzer: `netdoctor --email-headers file.txt`.
- `--fast` flag skips deep checks. Demo rebuilt with the same DNS/email checks in-browser.

## 1.0.0

- Initial release: DNS, SPF, DMARC, TLS, redirects and security headers with a 0-100 score.

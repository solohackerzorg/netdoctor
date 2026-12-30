# Changelog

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

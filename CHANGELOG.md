# Changelog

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

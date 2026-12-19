<p align="center">
  <img src="docs/logo.svg" alt="NetDoctor logo — an N built from network nodes with a heartbeat pulse and doctor cross" width="560">
</p>

# NetDoctor: Domain Health Checker CLI for DNS, Email Security, TLS and Security Headers

[![Tests](https://github.com/solohackerzorg/netdoctor/actions/workflows/tests.yml/badge.svg)](https://github.com/solohackerzorg/netdoctor/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Live demo](https://img.shields.io/badge/live-demo-2dd4bf)](https://solohackerzorg.github.io/netdoctor/)

**Check whether a domain is actually healthy, in one command.** NetDoctor inspects DNS records, email security (SPF and DMARC), the TLS certificate, redirects and security headers, then gives a 0 to 100 score with a plain fix list in English and Roman Urdu.

**Live demo:** https://solohackerzorg.github.io/netdoctor/

```bash
python -m netdoctor example.com
```

## Why NetDoctor exists

A website can look fine in a browser while its email is spoofable, its certificate expires next week, and half its security headers are missing. The usual way to find out is five different websites and a lot of guessing. NetDoctor puts the checks that matter into one honest report, and explains every fix in language a school admin, freelancer or student can act on, not only a sysadmin.

## What it checks

- **DNS records** A, AAAA, MX, TXT, NS and CNAME, resolved over DNS-over-HTTPS so it works even where UDP DNS is blocked
- **Email security** SPF record, DMARC record and DMARC policy strength (none, quarantine, reject)
- **TLS certificate** protocol version, cipher, issuer, expiry date and days left, with early warnings
- **HTTP behaviour** final status, redirect chain, HTTP to HTTPS redirect, first response time
- **Security headers** HSTS, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- **Score and grade** 0 to 100 with A to F grade, every deduction explained with a fix in English and Roman Urdu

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
python -m netdoctor example.com --json        # machine-readable report
python -m netdoctor example.com --lang ur     # Roman Urdu only
python -m netdoctor example.com --lang en     # English only
python -m netdoctor example.com --no-color    # plain output for logs
python -m netdoctor                           # interactive prompt
```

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

The [live demo](https://solohackerzorg.github.io/netdoctor/) runs DNS, SPF and DMARC checks in your browser with a shareable score card and an English / Roman Urdu toggle. Browsers cannot read TLS certificates or arbitrary response headers, so those checks live in the CLI. The demo says so on the page instead of faking results.

## How scoring works

Every domain starts at 100. Findings deduct points by severity: a missing address record or broken TLS costs 25, missing SPF or DMARC costs 10 each, missing HSTS or CSP costs 5 each, smaller header and redirect issues cost 3 to 6. The report lists every deduction with the fix, so the score is never a mystery number.

## NetDoctor vs the alternatives

| | NetDoctor | Manual web tools | Full scanners |
|---|---|---|---|
| DNS + SPF + DMARC | Yes | Separate sites | Sometimes |
| TLS expiry warning | Yes | Separate site | Yes |
| Security headers | Yes | Separate site | Yes |
| Roman Urdu fixes | Yes | No | No |
| Runs offline-friendly, zero deps | Yes | No | Rarely |
| Port scanning / intrusive | Never | Varies | Often |

## FAQ

**Does NetDoctor scan ports or attack the site?**
No. It resolves public DNS, opens one TLS connection, and fetches the homepage following redirects. That is the same traffic a browser makes.

**Why DNS-over-HTTPS?**
It works on networks where plain UDP DNS is blocked or filtered, including many phone and campus networks.

**The demo score differs from the CLI score. Why?**
The browser demo can only check DNS and email security. The CLI adds TLS, redirects and headers, so its score is the complete one.

**Can I check a domain I do not own?**
The checks only read public information, but be respectful: check your own domains, client domains with permission, and public examples.

**What does a low score mean first?**
Fix critical items first: address record, TLS, then SPF and DMARC. Headers after that. The report is already ordered by what was found, with severity labels.

## Development

```bash
python -m pytest -q
```

Tests are offline with mocked DNS, HTTP and TLS, so they run anywhere in seconds.

## Author

Built by **Muhammad Naseer**, Founder and Chairperson of ASTRIV, Islamabad. I work across cybersecurity, artificial intelligence and education technology, and contribute to open source projects including jwcrypto and gosec.

- GitHub: https://github.com/solohackerzorg
- LinkedIn: https://www.linkedin.com/in/realmuhammadnaseer

If NetDoctor helped you fix a domain, a star helps other people find it, and following keeps you posted on new checks. Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).

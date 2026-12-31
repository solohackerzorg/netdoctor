# Security Policy

NetDoctor only reads public information about a domain the user provides:
public DNS records, the TLS certificate presented on port 443, and the
homepage response and headers. It does not scan ports, brute force, or test
credentials.

If you find a security issue in NetDoctor itself, please open a private
security advisory on GitHub or contact the maintainer through the profile
at https://github.com/solohackerzorg instead of filing a public issue with
exploit details.

Redirect boundary: the domain you type is your choice and is fetched
as given. Redirects are chosen by that domain's server, so NetDoctor
refuses to follow them to private, loopback, link-local, reserved or
local/internal addresses, or to URLs carrying embedded credentials.
A public hostname that resolves to a private address through DNS
rebinding cannot be distinguished without a resolution race and is
out of scope for a local CLI; do not bulk-scan untrusted lists from a
network where that matters.

Supported version: the latest release on the main branch.

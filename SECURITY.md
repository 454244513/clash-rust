# Security Policy

## Supported versions

Only the current `0.1.0-alpha.1` Phase 1 code is in scope. It is an alpha kernel
for local use, not a hardened public proxy service.

## Exposure constraints

The SOCKS5 and HTTP CONNECT listeners bind only to `127.0.0.1` and provide no
authentication. Do not expose them publicly: do not change the bind address,
forward the ports from another interface, or place the listeners behind a
public proxy or tunnel. The HTTP upstream outbound is also unauthenticated and
cleartext, so only use it on trusted local links.

These are deployment constraints for the current implementation, not optional
hardening recommendations. Public binding and authentication are future
candidates in the [roadmap](docs/roadmap.md), not Phase 1 features.

## Reporting

Once this repository is public on GitHub, report suspected vulnerabilities
through that repository's **Security → Report a vulnerability** page (GitHub
Security Advisories). Do not include exploit details, credentials, private
configuration, or other sensitive information in a public issue.

Until the repository is published, keep reports private and share them only
with the maintainers through the private channel they provide. Please include
the affected version, a minimal reproduction using loopback-only test
services, the observed and expected behavior, and any relevant logs with
payload and credentials removed.

## Please do not include

- Real proxy credentials, authentication headers, or subscription URLs.
- Payload captures or private traffic in public reports.
- Requests to run tests against external networks.

Maintainers will acknowledge a private report when possible, investigate
against the documented Phase 1 behavior, and coordinate disclosure after a fix
is available.

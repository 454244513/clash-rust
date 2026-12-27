# ADR 0001: Phase 1 Scope and Technical Baseline

- Status: Accepted
- Date: 2026-12-28
- Owners: Clash Rust Contributors

## Context

Clash Rust is a rule-based local proxy client written in Rust. The first phase
delivers a small, testable kernel from an empty repository. It is not a complete
Clash or Mihomo replacement and does not claim compatibility with either
project. No code, artwork, or branding from those projects is reused.

## Phase 1 scope

- YAML configuration with strict unknown-field and required-field checking.
- Ordered rules: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, and a
  final `MATCH`.
- Local SOCKS5 without authentication, CONNECT only.
- Local HTTP CONNECT for HTTP/1.0 and HTTP/1.1 clients.
- Outbounds: `DIRECT`, `REJECT`, and an unauthenticated cleartext HTTP CONNECT
  upstream proxy (`type: http`).
- Loopback-only listeners on `127.0.0.1`.
- A shared connection limit, graceful shutdown, and redacted debug logging.

## Non-goals

The first phase does not implement VMess, VLESS, Trojan, Shadowsocks, proxy
groups, GEOIP, TUN, UDP, BIND or UDP ASSOCIATE, proxy authentication, TLS
upstreams, ordinary HTTP forwarding, DNS server features, remote subscriptions,
a GUI, system service integration, installers, or public exposure.

## Dependencies and layout

- `clash-rust-core`: `serde` (derive), `serde_yaml`, `thiserror`, `ipnet`.
- `clash-rust`: `tokio` (`rt-multi-thread`, `macros`, `net`, `io-util`, `time`,
  `sync`, `signal`), `clap` (derive), `tracing`, `tracing-subscriber`, and the
  local core crate. `tempfile` is a development dependency.
- Both packages use version `0.1.0-alpha.1`, Rust 2021, and
  `MIT OR Apache-2.0`.
- No dynamic async outbound trait is used. An internal enum dispatches
  `DIRECT`, `REJECT`, and HTTP upstream connections.

## Protocol subset

- SOCKS5 follows RFC 1928: version 5, no-auth method only, CONNECT only, IPv4,
  domain, and IPv6 address types. Unsupported commands and address types receive
  their specified replies.
- HTTP accepts a single CONNECT request with an authority of `host:port`,
  `ipv4:port`, or `[ipv6]:port`. Other syntactically valid methods receive 405.
- Upstream HTTP proxies receive the original target authority, including the
  domain name, never a resolved IP substituted for that domain.
- Both entry listeners and upstream CONNECT reads cap headers at 16 KiB.
- Client handshakes use `handshake-timeout-ms`; resolution for DIRECT and
  upstream dialing plus the upstream CONNECT exchange use `dial-timeout-ms`.

## Error mapping

| Condition | SOCKS5 reply | HTTP status |
| --- | --- | --- |
| Rule target is REJECT | `0x02` | 403 |
| Connection refused | `0x05` | 502 |
| Dial or upstream CONNECT timeout | `0x04` | 504 |
| DNS resolution failure | `0x04` | 502 |
| Upstream non-200, malformed/oversized response, other dial failure | `0x01` | 502 |
| Malformed request or invalid domain | `0x01` | 400 |
| Unsupported SOCKS command | `0x07` | - |
| Unsupported SOCKS method | `0xFF` | - |
| Unsupported SOCKS address type | `0x08` | - |
| Unsupported HTTP method | - | 405 |

Invalid YAML or CLI configuration errors print `error: <field>: <reason>` and
exit with status 2. Runtime binding failures exit with status 1. A normal
shutdown signal exits with status 0 after at most two seconds of draining.

## Logging and exposure

The listeners bind only to `127.0.0.1`, have no authentication, and must not be
exposed publicly. `info` logging is reserved for startup, listening addresses,
and fatal errors. Per-connection protocol, target, rule target, outbound, and
result details are `debug` only. Payload bytes, authentication headers, complete
HTTP request headers, proxy credentials, and SOCKS method lists are never
logged.

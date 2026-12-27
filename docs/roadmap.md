# Roadmap

Clash Rust Phase 1 is a narrow, tested kernel. The items below are **future
candidates only**; none are implemented in `0.1.0-alpha.1`. This is not a
commitment to a release date, ordering, or compatibility target.

## Candidate areas for later phases

- **More proxy protocols** — for example VMess, VLESS, Trojan, and
  Shadowsocks, with their required transport and security handling.
- **Proxy groups** — selection, fallback, load balancing, and health checks.
- **GEOIP routing** — database loading and IP-to-region rule matching.
- **DNS module** — a configurable resolver, caching, and split-DNS policies.
- **TUN mode** — a virtual interface and system-route integration.
- **UDP** — SOCKS5 UDP ASSOCIATE and other UDP forwarding paths.
- **Remote subscriptions** — fetching, validating, and refreshing provider
  configuration.
- **GUI** — a desktop or web interface for configuration and connections.
- **Installers and packaging** — signed binaries, system service integration,
  and platform packages.
- **Credential management and authentication** — inbound authentication,
  encrypted upstream credentials, and OS-keychain-backed secret storage.

Each candidate needs its own scope, threat review for local exposure, and
design record before implementation. Phase 1 behavior and limits are described
in the [README](../README.md) and
[architecture document](architecture.md).

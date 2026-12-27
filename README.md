# Clash Rust

Clash Rust is an alpha-stage, rule-based local proxy client written in Rust.
Phase 1 delivers a small, testable kernel: strict YAML configuration, ordered
rule routing, local SOCKS5 and HTTP CONNECT listeners, and `DIRECT`, `REJECT`,
or unauthenticated cleartext HTTP CONNECT upstream outbounds.

[中文说明](README.zh-CN.md)

## Project status

The current version is `0.1.0-alpha.1`. This is a Clash-like Phase 1 MVP, not a
complete Clash or Mihomo replacement. It is not affiliated with Clash or
Mihomo, does not reuse their code, artwork, or branding, and does not claim
configuration or feature compatibility with them.

## Phase 1 features

- Strict YAML configuration: every top-level field is required, unknown fields
  are rejected, and ports, timeouts, connection limits, proxy entries, and rules
  are validated.
- Ordered routing rules: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`,
  and a single final `MATCH`.
- Local SOCKS5 listener with RFC 1928 no-authentication method negotiation and
  CONNECT only. IPv4, domain, and IPv6 targets are supported.
- Local HTTP CONNECT listener for HTTP/1.0 and HTTP/1.1 clients. Only CONNECT is
  accepted; ordinary HTTP forwarding is not implemented.
- Outbounds: `DIRECT`, `REJECT`, and `type: http` (unauthenticated, cleartext
  HTTP CONNECT upstream). An upstream always receives the original target
  authority, preserving domain names.
- Bounded handshakes (16 KiB header cap for HTTP, `handshake-timeout-ms`) and
  bounded dial/upstream work (`dial-timeout-ms`).
- A shared connection limit across both listeners and graceful shutdown with a
  two-second drain window.

### Not implemented in Phase 1

VMess, VLESS, Trojan, Shadowsocks, proxy groups, GEOIP rules, TUN, UDP, SOCKS5
BIND or UDP ASSOCIATE, authentication, TLS upstreams, ordinary HTTP forwarding,
a DNS server module, remote subscriptions, GUI, system service integration, and
installers. Only the local system resolver is used for DNS resolution. See the
[roadmap](docs/roadmap.md) for later candidates; none are implemented yet.

## Requirements

- Rust stable via `rustup`, including the `rustfmt` and `clippy` components.
  The repository's `rust-toolchain.toml` selects the stable channel.
- Cargo and Git.

## Build and test

Run these from the repository root:

```sh
cargo check --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --locked
cargo build --workspace --release --locked
```

The automated tests use loopback addresses only, local echo servers, and local
simulated proxies. They do not require external network access or real
credentials.

## Usage

```sh
cargo run -p clash-rust -- --version
cargo run -p clash-rust -- --help
cargo run -p clash-rust -- check -f configs/example.yaml
cargo run -p clash-rust -- run -f configs/example.yaml
```

`check` validates the YAML file, including every rule, prints a summary with
the proxy count, rule count, SOCKS5 address, and HTTP address, and exits with
status `0`. Invalid configuration or command-line arguments print
`error: <field or rule number>: <reason>` and exit with status `2`.

`run` validates the configuration first (without binding any port on failure),
then binds both loopback listeners. A bind failure exits with status `1` and
leaves neither listener running. On startup two `info` logs report the
protocol (`socks5` and `http-connect`) and actual listening addresses. Send
`Ctrl-C` (or `SIGTERM` on Unix) to stop accepting new connections, drain for at
most two seconds, abort any remaining connections, and exit with status `0`.

Per-connection protocol, target, rule target, outbound, and result details are
logged only at `debug`. Logging never includes payload bytes, complete HTTP
request headers, authentication headers, SOCKS method lists, or proxy
credentials.

## Configuration

The runnable example is [configs/example.yaml](configs/example.yaml):

```yaml
mode: rule
log-level: info
bind-address: "127.0.0.1"
socks-port: 7890
port: 7891
dial-timeout-ms: 10000
handshake-timeout-ms: 10000
max-connections: 1024
proxies: []
rules:
  - "DOMAIN-SUFFIX,localhost,DIRECT"
  - "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve"
  - "MATCH,DIRECT"
```

All top-level fields are required and unknown fields are rejected. Allowed
values:

| Field | Allowed values |
| --- | --- |
| `mode` | `rule` only |
| `log-level` | `error`, `warn`, `info`, or `debug` |
| `bind-address` | exactly `"127.0.0.1"` |
| `socks-port`, `port` | `1..=65535`, and they must differ |
| `dial-timeout-ms`, `handshake-timeout-ms` | `50..=600000` |
| `max-connections` | `1..=65535` |
| `proxies` | list (may be empty) |
| `rules` | non-empty list of rule strings |

Each proxy entry requires `name`, `type`, `server`, and `port`. `type` must be
`http`; `name` matches `[A-Za-z0-9._-]{1,64}`, must be unique, and must not be
`DIRECT`, `REJECT`, or `MATCH` ignoring case. `server` is a non-empty hostname
or IP address with no scheme, path, or whitespace; `port` is `1..=65535`.

```yaml
proxies:
  - name: "upstream-http"
    type: "http"
    server: "127.0.0.1"
    port: 18080
```

To use an upstream, add it to `proxies` and name it as a rule target:

```yaml
rules:
  - "DOMAIN-SUFFIX,localhost,upstream-http"
  - "MATCH,DIRECT"
```

### Rules

Rules are comma-separated. Rule type and `no-resolve` are case-insensitive;
surrounding whitespace in each field is ignored. Targets are `DIRECT`, `REJECT`,
or a configured proxy name, matched case-sensitively.

| Rule | Behavior |
| --- | --- |
| `DOMAIN,<domain>,<target>` | Exact domain match, case-insensitive, with one trailing dot removed. |
| `DOMAIN-SUFFIX,<suffix>,<target>` | Matches the suffix itself or its subdomains on a label boundary. `example.com` does not match `badexample.com`. |
| `DOMAIN-KEYWORD,<keyword>,<target>` | Case-insensitive substring match against the normalized domain. |
| `IP-CIDR,<cidr>,<target>[,no-resolve]` | IPv4 or IPv6 CIDR match using `ipnet`. |
| `MATCH,<target>` | Fallback and required exactly once as the final rule. |

Rules are evaluated in YAML order and the first match wins. Domain rules never
match an IP literal target. A domain is normalized to lowercase and one
trailing dot is removed. An `IP-CIDR` rule with `no-resolve` skips domain
targets. Without `no-resolve`, a domain target triggers one system-resolver
lookup, then evaluation restarts from the first rule with the resulting IPs.
If resolution returns no addresses, that CIDR rule does not match. `DIRECT`
resolves when needed, or reuses IPs already obtained during routing; an HTTP
upstream keeps the original domain in its CONNECT authority.

## Client examples

With `configs/example.yaml` running, local clients can use either listener:

```sh
curl --socks5-hostname 127.0.0.1:7890 http://localhost:8080/
curl --proxy http://127.0.0.1:7891 --proxytunnel http://localhost:8080/
```

The HTTP listener speaks CONNECT only, so clients must use it as a CONNECT
tunnel proxy rather than for plain HTTP forwarding.

## Loopback-only and no authentication

Both listeners bind only to `127.0.0.1`. Phase 1 has no authentication and must
not be exposed publicly: do not change the bind address, forward its ports, or
put it behind a public proxy. Upstream `type: http` proxies are also
unauthenticated and cleartext.

## Documentation

- [Architecture](docs/architecture.md) — crate layering, data flow, routing and
  DNS behavior, error mapping, redaction, and concurrency.
- [Roadmap](docs/roadmap.md) — future candidates, none implemented in Phase 1.
- [ADR 0001: Phase 1 scope](docs/adr/0001-phase1-scope.md) — scope, non-goals,
  dependencies, protocol subset, and error mapping baseline.
- [Contributing](CONTRIBUTING.md) — local build, quality checks, and review
  checklist.
- [Security policy](SECURITY.md) — reporting and exposure constraints.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache License
2.0](LICENSE-APACHE), at your option (`MIT OR Apache-2.0`). Copyright (c) 2026
Clash Rust Contributors.

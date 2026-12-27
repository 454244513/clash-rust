# Architecture

Phase 1 is split into a pure logic crate and a runtime crate. It is deliberately
small: one configuration type, one router, one outbound dispatcher, two local
listener protocols, and a shared runtime and relay.

## Crate layering

### `clash-rust-core` (`crates/clash-rust-core`)

No network or async code lives here.

- `config.rs` — strict YAML parsing and validation. `Config` is the single
  configuration type used by every later module. All top-level fields are
  required and unknown fields are rejected. Validation covers the fixed
  `127.0.0.1` bind address, distinct ports, timeout and connection bounds,
  proxy entry shape, proxy name rules, and rule strings.
- `rule.rs` — `Host` (`Domain(String)` or `Ip(IpAddr)`), `Target { host, port }`,
  `RouteTarget` (`Direct`, `Reject`, or a configured `Proxy(String)`),
  `Rule`/`RuleKind`, `RuleSet`, request-domain normalization, and rule parsing.
- `router.rs` — `Router::evaluate` walks rules in order and returns
  `Matched(RouteTarget)` or `NeedResolve`. `Router::from_config` enforces
  rule-level targets and `MATCH` placement.
- `error.rs` — configuration error type and human-readable field or rule
  location.

The core crate uses `serde`, `serde_yaml`, `thiserror`, and `ipnet`.

### `clash-rust` (`crates/clash-rust`)

- `main.rs` / `cli.rs` — `clap` CLI with `check -f/--config <FILE>` and
  `run -f/--config <FILE>`, plus `--version` and `--help`. Invalid configuration
  or arguments exit `2`. Runtime startup errors exit `1`.
- `outbound.rs` — internal enum dispatch for `DIRECT`, `REJECT`, and HTTP
  upstream, returning a connected `tokio::net::TcpStream`. Errors distinguish
  rule rejection, connection refused, timeout, DNS failure, unsupported
  outbound, upstream rejection, upstream protocol errors, and other I/O.
- `socks5.rs` — RFC 1928 no-authentication CONNECT listener.
- `http.rs` — HTTP/1.0 and HTTP/1.1 CONNECT-only listener.
- `runtime.rs` — configuration validation, shared state, both listener accept
  loops, the shared semaphore, connection tasks, shutdown drain, and redacted
  connection logging. `run_with_shutdown(config, shutdown_future)` is exported
  from the crate root for tests and embedders.
- `relay.rs` — bidirectional relay using `tokio::io::copy_bidirectional`,
  preserving half-closes. Error responses are written, the stream is
  half-closed, and pipelined input is briefly drained so the client can read
  the response.

The runtime crate uses `tokio` (multi-thread runtime, macros, net, io-util,
time, sync, signal), `clap` with derive, `tracing`, and `tracing-subscriber`.
`tempfile` is a development dependency. It depends on `clash-rust-core` by path.
There is no dynamic async outbound trait; an internal enum keeps dispatch
simple.

## Connection data flow

1. `main` loads the YAML file into `Config`, then builds a `Router` from it.
   `run` does this before binding any port and exits `2` on failure.
2. `run_with_shutdown` binds the SOCKS5 and HTTP listeners to `127.0.0.1` using
   `socks-port` and `port`. If the second bind fails, the first listener is
   dropped and the call returns a bind error. Two `info` logs report
   `listener ready` with the protocol and actual address.
3. Each accept loop accepts a connection, acquires a permit from one shared
   semaphore, assigns a monotonically increasing connection ID, and spawns a
   handler task that owns the permit for its whole lifetime.
4. The handler performs protocol parsing and client handshake under
   `handshake-timeout-ms` (HTTP header reads also stop at 16 KiB).
5. A parsed target goes to `Shared::route_and_connect`, which evaluates the
   router and performs at most one resolution pass when required.
6. The chosen outbound is dialed under `dial-timeout-ms`. Only after it
   succeeds does the listener send its success response:
   - SOCKS5: `05 00 00` followed by the outbound TCP `local_addr()` encoded as
     IPv4 or IPv6 plus network-order port.
   - HTTP: `HTTP/1.1 200 Connection Established\r\n\r\n`.
7. The handler relays both directions with `copy_bidirectional` until both
   halves close. Phase 1 has no idle timeout for an established tunnel.
8. On a protocol or outbound failure, the handler writes the mapped error
   response (HTTP errors include `Content-Length: 0` and `Connection: close`)
   and closes the connection. Payload is never logged.

## Routing and DNS resolution behavior

### Normalization and rule matching

- Request domains are lowercased and one trailing dot is removed. Domains that
  are not valid ASCII host forms are rejected; no IDNA or other international
  conversion is performed.
- `DOMAIN` matches the normalized domain exactly, case-insensitively.
- `DOMAIN-SUFFIX` matches the suffix itself or a subdomain on a dot boundary.
- `DOMAIN-KEYWORD` is a case-insensitive substring test against the normalized
  domain.
- Domain rules do not apply to `Host::Ip`.
- `IP-CIDR` uses `ipnet` and matches IPv4 or IPv6 addresses directly.
- Rules are evaluated from the top in YAML order. The first match wins;
  `MATCH` is the required final fallback.

### Domain targets on IP-CIDR

- With `no-resolve`, an `IP-CIDR` rule skips a domain target.
- Without `no-resolve`, evaluating a domain target returns `NeedResolve`. The
  runtime calls the local system resolver once (`tokio::net::lookup_host`)
  within `dial-timeout-ms`, stores the returned IP list, and restarts rule
  evaluation from the first rule with that list.
- An empty resolution result makes that `IP-CIDR` rule not match, so evaluation
  continues.
- A resolved miss does not stop routing; later rules still get a chance to
  match.

### Outbound resolution

- `REJECT` opens no connection and does nothing else.
- `DIRECT` for an IP target dials that address. For a domain target it uses the
  IP list already obtained during routing if present; otherwise it resolves the
  domain itself within the dial budget. It tries resolved addresses in order,
  keeps the last meaningful error, and returns the first successful connection.
  Resolution plus all attempts share the `dial-timeout-ms` budget.
- An HTTP upstream connects to the configured proxy `server:port` (server may
  be a hostname or IP) without TLS and without authentication. It sends:

  ```text
  CONNECT <authority> HTTP/1.1
  Host: <authority>
  Proxy-Connection: Keep-Alive

  ```

  `<authority>` is the original target: `host:port` for a domain or IPv4 target
  and `[addr]:port` for IPv6. A resolved IP list is never substituted for the
  original domain.
- The upstream response is read byte-by-byte or with exact byte preservation
  until `\r\n\r\n`, capped at 16 KiB and bounded by `dial-timeout-ms`. Only
  status `200` succeeds. Any bytes already received after the header terminator
  are retained as the start of tunnel data and are not lost.

Both entry parsers likewise avoid over-reading into user data: the SOCKS5
fields use exact reads, and the HTTP reader preserves bytes read past the
request-header terminator as the first tunnel bytes.

## Error mapping

| Condition | SOCKS5 reply | HTTP status |
| --- | --- | --- |
| Rule target is `REJECT` | `0x02` | 403 |
| Connection refused | `0x05` | 502 |
| Dial or upstream CONNECT timeout | `0x04` | 504 |
| DNS resolution failed | `0x04` | 502 |
| Upstream non-200, malformed/oversized response, other dial failure | `0x01` | 502 |
| Malformed SOCKS request or invalid domain | `0x01` | 400 (malformed HTTP request/authority) |
| Unsupported SOCKS command | `0x07` | — |
| Unsupported SOCKS method | `0xFF` | — |
| Unsupported SOCKS address type | `0x08` | — |
| Unsupported HTTP method | — | 405 |

Additional SOCKS5 protocol details:

- The version byte must be `0x05`. Method negotiation offers only `0x00`
  (no authentication). If the client's method list contains `0x00`, the reply
  is `05 00`; otherwise `05 FF` is sent and the connection closes.
- Only CONNECT (`0x01`) is supported. Any other command receives
  `05 07 00 01 00 00 00 00 00 00` and closes.
- Address types are IPv4 (`0x01`), domain (`0x03`, one-byte length, zero length
  or invalid domain rejected), and IPv6 (`0x04`). An unknown address type
  receives `05 08 00 01 00 00 00 00 00 00` and closes.
- Every field is read with exact reads; fragmented handshakes are handled.
  The handshake is bounded by `handshake-timeout-ms`.

HTTP listener details:

- Accepts one `CONNECT <authority> HTTP/1.1` or `HTTP/1.0` request line.
  Authorities are `host:port`, `ipv4:port`, or `[ipv6]:port` with port
  `1..=65535`. Paths, schemes, userinfo, a missing port, and extra whitespace
  are rejected.
- The header terminator is `\r\n\r\n`; the whole request header is capped at
  16 KiB under `handshake-timeout-ms`. Excess or malformed requests get 400.
- Non-CONNECT syntactically valid methods get 405. Authentication headers are
  ignored and never logged. There is no request body parsing.
- A client that sends tunnel data immediately after the headers does not lose
  it; the reader keeps pre-read bytes and relays them after the 200 response.

## Logging and redaction

`log-level` selects the maximum tracing level. `info` is used only for startup
readiness (two `listener ready` lines with protocol and address) and fatal
errors. Connection IDs, protocol, target, rule target, outbound, and result are
emitted only at `debug`, in one per-connection completion line after a failure
or finish. Accept-loop failures are logged at `debug` with only the error kind.

No log level records payload bytes, complete HTTP request headers,
authentication headers, SOCKS candidate method lists, or proxy credentials.
SOCKS replies and HTTP error statuses carry no payload.

## Concurrency and shutdown

One `Arc<tokio::sync::Semaphore>` is shared by both listeners with
`max-connections` permits. Each listener accepts a connection and then waits
for a permit before spawning its handler; the permit moves into the handler
task and is released when that task ends. This places the limit on active
handlers across both protocols rather than on idle listener slots. A waiting
connection therefore makes no protocol progress until a permit is available.
In practice with `max-connections: N`, at most `N` active connections can be
in handshake, routing, dialing, or relaying, and the next accepted connection
waits before its protocol handshake is read.

On shutdown (for the binary: `Ctrl-C`, plus `SIGTERM` on Unix):

1. Both accept loops stop accepting new connections.
2. Active connection tasks get up to two seconds total to finish.
3. Any still-running tasks are aborted and their handles awaited.
4. Both listeners are released and `run_with_shutdown` returns `Ok(())`;
   the binary exits with status `0`.

If either listener cannot bind, the already-bound listener is dropped and the
runtime returns an error; no connection tasks are spawned for the failed
startup. Configuration is validated before any binding.

## Test layout

- `crates/clash-rust-core`: unit tests for configuration validation, rule
  parsing, domain normalization, and router behavior.
- `crates/clash-rust/src/*.rs` `#[cfg(test)]` modules: outbound dialing,
  simulated HTTP upstream behavior including bytes after headers and malformed
  or oversized responses, SOCKS5 handshake/fragmentation/error mapping, and HTTP
  CONNECT parsing/error mapping.
- `crates/clash-rust/tests/e2e.rs`: loopback end-to-end matrix through the
  runtime: both protocols, IPv4/`localhost`/IPv6, 1 MiB payloads with
  half-close, HTTP upstream chain preserving the original domain, rule
  priority/resolution behavior, error mapping, 32 concurrent tunnels per
  protocol, and malformed input.
- `crates/clash-rust/tests/runtime.rs`: bind failures, invalid config, ready
  logs, port conflict cleanup, shutdown timing, and `max-connections`
  backpressure.

All tests use loopback addresses and local simulated services only.

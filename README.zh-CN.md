# Clash Rust

Clash Rust 是一个用 Rust 编写的、处于 alpha 阶段的规则分流本地代理客户端。
第一阶段交付一个小而完整、可测试的内核：严格 YAML 配置、有序规则分流、
本地 SOCKS5 与 HTTP CONNECT 监听器，以及 `DIRECT`、`REJECT` 或无认证明文
HTTP CONNECT 上游出口。

[English](README.md)

## 项目状态

当前版本为 `0.1.0-alpha.1`。这是 Clash-like（类 Clash）的第一阶段最小可行产品，
**不是** Clash 或 Mihomo 的完整替代品，与 Clash、Mihomo 不存在隶属关系，也不复用
它们的代码、素材或品牌，亦不宣称与其配置或功能兼容。

## 第一阶段已实现

- 严格 YAML 配置：全部顶层字段必填，拒绝未知字段，并校验端口、超时、连接上限、
  代理项和规则。
- 有序规则：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`，以及必须且只能
  出现一次并位于末尾的 `MATCH`。
- 本地 SOCKS5 监听器：按 RFC 1928 仅支持无认证方法协商与 CONNECT 命令，支持 IPv4、
  域名、IPv6 目标。
- 本地 HTTP CONNECT 监听器：支持 HTTP/1.0 与 HTTP/1.1 客户端的 CONNECT 请求；不实现
  普通 HTTP 明文转发。
- 出口：`DIRECT`、`REJECT` 和 `type: http`（无认证、明文的 HTTP CONNECT 上游）。
  上游始终收到原始目标 authority，域名不会被替换成解析后的 IP。
- 有界握手（HTTP 请求头上限 16 KiB，客户端握手受 `handshake-timeout-ms` 限制）与
  有界拨号/上游操作（受 `dial-timeout-ms` 限制）。
- 两个监听器共享的连接上限，以及最多等待两秒的优雅关闭。

### 第一阶段未实现

VMess、VLESS、Trojan、Shadowsocks、代理组、GEOIP 规则、TUN、UDP、SOCKS5 BIND 与
UDP ASSOCIATE、认证、TLS 上游、普通 HTTP 转发、DNS 服务模块、远程订阅、GUI、系统
服务集成、安装包。DNS 解析仅调用本机系统解析器。后续候选见
[路线图](docs/roadmap.md)，均未实现。

## 环境要求

- 通过 `rustup` 安装的 Rust stable，包含 `rustfmt` 和 `clippy` 组件。仓库的
  `rust-toolchain.toml` 选择 stable 通道。
- Cargo 和 Git。

## 构建与测试

在仓库根目录执行：

```sh
cargo check --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --locked
cargo build --workspace --release --locked
```

自动化测试只使用回环地址、本地 echo 服务和本地模拟代理，不访问外网，也不使用真实
凭据。

## 用法

```sh
cargo run -p clash-rust -- --version
cargo run -p clash-rust -- --help
cargo run -p clash-rust -- check -f configs/example.yaml
cargo run -p clash-rust -- run -f configs/example.yaml
```

`check` 校验 YAML 文件及全部规则，输出代理数、规则数、SOCKS5 地址和 HTTP 地址摘要，
合法时退出码为 `0`。配置或命令行参数非法时在 stderr 输出
`error: <字段或规则序号>: <原因>`，退出码为 `2`。

`run` 先校验配置（失败时不会绑定任何端口），再绑定两个回环监听器。任一绑定失败时
退出码为 `1`，不留下半启动的监听器。启动时通过两条 `info` 日志输出协议（`socks5`
与 `http-connect`）和实际监听地址。收到 `Ctrl-C`（Unix 另含 `SIGTERM`）后停止接受
新连接，最多等待两秒，终止仍未结束的连接，并以退出码 `0` 结束。

每条连接的协议、目标、规则目标、出口和结果只在 `debug` 级别记录。任何级别都不记录
载荷字节、完整 HTTP 请求头、认证头、SOCKS 方法列表或代理凭据。

## 配置

可直接运行的示例见 [configs/example.yaml](configs/example.yaml)：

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

全部顶层字段必填，未知字段会被拒绝。允许值：

| 字段 | 允许值 |
| --- | --- |
| `mode` | 仅 `rule` |
| `log-level` | `error`、`warn`、`info`、`debug` |
| `bind-address` | 仅精确的 `"127.0.0.1"` |
| `socks-port`、`port` | `1..=65535`，且两者必须不同 |
| `dial-timeout-ms`、`handshake-timeout-ms` | `50..=600000` |
| `max-connections` | `1..=65535` |
| `proxies` | 列表（可为空） |
| `rules` | 非空的规则字符串列表 |

每个代理项必须有 `name`、`type`、`server`、`port`。`type` 只能为 `http`；`name`
匹配 `[A-Za-z0-9._-]{1,64}`，必须唯一，且忽略大小写后不得为 `DIRECT`、`REJECT`、
`MATCH`。`server` 为非空主机名或 IP，不带协议、路径或空白；`port` 为
`1..=65535`。

```yaml
proxies:
  - name: "upstream-http"
    type: "http"
    server: "127.0.0.1"
    port: 18080
```

添加代理后，在规则目标中写该代理名即可使用：

```yaml
rules:
  - "DOMAIN-SUFFIX,localhost,upstream-http"
  - "MATCH,DIRECT"
```

### 规则

规则以逗号分隔。规则类型与 `no-resolve` 忽略大小写，各字段首尾空白会被忽略。目标
只能是 `DIRECT`、`REJECT` 或配置中定义的代理名，区分大小写。

| 规则 | 行为 |
| --- | --- |
| `DOMAIN,<域名>,<目标>` | 精确匹配域名，忽略大小写，去掉末尾一个点。 |
| `DOMAIN-SUFFIX,<后缀>,<目标>` | 匹配后缀本身或子域，按点边界判断；`example.com` 不匹配 `badexample.com`。 |
| `DOMAIN-KEYWORD,<关键词>,<目标>` | 对规范化后的域名做大小写不敏感的子串匹配。 |
| `IP-CIDR,<CIDR>,<目标>[,no-resolve]` | 使用 `ipnet` 匹配 IPv4 或 IPv6 CIDR。 |
| `MATCH,<目标>` | 保底规则，必须且只能出现一次，并且必须位于最后一条。 |

规则按 YAML 顺序评估，首个命中的规则生效。域名规则不匹配 IP 字面量目标。请求域名先
转为小写并去掉末尾一个点。带 `no-resolve` 的 `IP-CIDR` 会跳过域名目标；不带
`no-resolve` 时，遇到域名会调用一次系统解析器，然后从头重新评估全部规则。若解析结果
为空，该 CIDR 规则视为不匹配。`DIRECT` 在需要时解析域名，或复用规则评估阶段得到的
IP 列表；HTTP 上游则始终在 CONNECT authority 中保留原始域名。

## 客户端示例

使用 `configs/example.yaml` 启动后，本地客户端可以这样连接两个监听器：

```sh
curl --socks5-hostname 127.0.0.1:7890 http://localhost:8080/
curl --proxy http://127.0.0.1:7891 --proxytunnel http://localhost:8080/
```

HTTP 监听器只支持 CONNECT，因此客户端应把它作为 CONNECT 隧道代理使用，而不是用于
普通 HTTP 转发。

## 仅回环与无认证

两个监听器都只绑定 `127.0.0.1`。第一阶段没有认证，不得暴露在公网：不要修改绑定
地址、转发其端口或把它放在公网代理之后。`type: http` 上游同样无认证且为明文。

## 文档

- [架构](docs/architecture.md)：crate 分层、数据流、规则与 DNS 行为、错误映射、日志
  脱敏、并发上限。
- [路线图](docs/roadmap.md)：后续候选，第一阶段均未实现。
- [ADR 0001：第一阶段范围](docs/adr/0001-phase1-scope.md)：范围、非目标、依赖、
  协议子集与错误映射基线。
- [贡献指南](CONTRIBUTING.md)：本地构建、质量检查与提交前清单。
- [安全策略](SECURITY.md)：报告方式与暴露约束。

## 许可证

按任选其一以 [MIT](LICENSE-MIT) 或 [Apache License 2.0](LICENSE-APACHE) 许可
（`MIT OR Apache-2.0`）。版权行：Copyright (c) 2026 Clash Rust Contributors。

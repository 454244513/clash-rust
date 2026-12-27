use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use serde_yaml::Value;

use crate::error::ConfigError;

const MIN_TIMEOUT_MS: i64 = 50;
const MAX_TIMEOUT_MS: i64 = 600_000;
const MAX_CONNECTIONS_LIMIT: i64 = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Rule,
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Mode::Rule => f.write_str("rule"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Error => "error",
            LogLevel::Warn => "warn",
            LogLevel::Info => "info",
            LogLevel::Debug => "debug",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub name: String,
    pub proxy_type: String,
    pub server: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub mode: Mode,
    pub log_level: LogLevel,
    pub bind_address: String,
    pub socks_port: u16,
    pub port: u16,
    pub dial_timeout_ms: u64,
    pub handshake_timeout_ms: u64,
    pub max_connections: u16,
    pub proxies: Vec<ProxyConfig>,
    pub rules: Vec<String>,
}

impl Config {
    pub fn from_yaml(input: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig =
            serde_yaml::from_str(input).map_err(|error| map_serde_error(error, None))?;

        let mode = match scalar_string(&raw.mode, "mode")?.as_str() {
            "rule" => Mode::Rule,
            _ => return Err(ConfigError::new("mode", "must be \"rule\"")),
        };

        let log_level = match scalar_string(&raw.log_level, "log-level")?.as_str() {
            "error" => LogLevel::Error,
            "warn" => LogLevel::Warn,
            "info" => LogLevel::Info,
            "debug" => LogLevel::Debug,
            _ => {
                return Err(ConfigError::new(
                    "log-level",
                    "must be error, warn, info, or debug",
                ))
            }
        };

        let bind_address = scalar_string(&raw.bind_address, "bind-address")?;
        if bind_address != "127.0.0.1" {
            return Err(ConfigError::new(
                "bind-address",
                "must be exactly 127.0.0.1; public and other loopback bindings are not supported",
            ));
        }

        let socks_port = parse_port(&raw.socks_port, "socks-port")?;
        let port = parse_port(&raw.port, "port")?;
        if socks_port == port {
            return Err(ConfigError::new("port", "must differ from socks-port"));
        }

        let dial_timeout_ms = parse_timeout(&raw.dial_timeout_ms, "dial-timeout-ms")?;
        let handshake_timeout_ms =
            parse_timeout(&raw.handshake_timeout_ms, "handshake-timeout-ms")?;
        let max_connections = parse_max_connections(&raw.max_connections)?;
        let proxies = parse_proxies(&raw.proxies)?;
        let rules = parse_rules(&raw.rules)?;

        Ok(Self {
            mode,
            log_level,
            bind_address,
            socks_port,
            port,
            dial_timeout_ms,
            handshake_timeout_ms,
            max_connections,
            proxies,
            rules,
        })
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let input = fs::read_to_string(path).map_err(|error| {
            ConfigError::new("config", format!("cannot read {}: {error}", path.display()))
        })?;
        Self::from_yaml(&input)
    }

    pub fn dial_timeout(&self) -> Duration {
        Duration::from_millis(self.dial_timeout_ms)
    }

    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_millis(self.handshake_timeout_ms)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawConfig {
    mode: Value,
    log_level: Value,
    bind_address: Value,
    socks_port: Value,
    port: Value,
    dial_timeout_ms: Value,
    handshake_timeout_ms: Value,
    max_connections: Value,
    proxies: Value,
    rules: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProxy {
    name: Value,
    #[serde(rename = "type")]
    proxy_type: Value,
    server: Value,
    port: Value,
}

fn scalar_string(value: &Value, field: &str) -> Result<String, ConfigError> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| ConfigError::new(field, "must be a string"))
}

fn scalar_integer(value: &Value, field: &str) -> Result<i64, ConfigError> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .ok_or_else(|| ConfigError::new(field, "must be an integer in the supported range")),
        _ => Err(ConfigError::new(field, "must be an integer")),
    }
}

fn parse_port(value: &Value, field: &str) -> Result<u16, ConfigError> {
    let port = scalar_integer(value, field)?;
    u16::try_from(port)
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| ConfigError::new(field, "must be in 1..=65535"))
}

fn parse_timeout(value: &Value, field: &str) -> Result<u64, ConfigError> {
    let timeout = scalar_integer(value, field)?;
    if (MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout) {
        Ok(timeout as u64)
    } else {
        Err(ConfigError::new(
            field,
            format!("must be in {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}"),
        ))
    }
}

fn parse_max_connections(value: &Value) -> Result<u16, ConfigError> {
    let max_connections = scalar_integer(value, "max-connections")?;
    if (1..=MAX_CONNECTIONS_LIMIT).contains(&max_connections) {
        Ok(max_connections as u16)
    } else {
        Err(ConfigError::new(
            "max-connections",
            format!("must be in 1..={MAX_CONNECTIONS_LIMIT}"),
        ))
    }
}

fn parse_proxies(value: &Value) -> Result<Vec<ProxyConfig>, ConfigError> {
    let items = value
        .as_sequence()
        .ok_or_else(|| ConfigError::new("proxies", "must be a list"))?;
    let mut proxies = Vec::with_capacity(items.len());
    let mut names = HashSet::new();

    for (index, item) in items.iter().enumerate() {
        let prefix = format!("proxies[{index}]");
        let raw: RawProxy = serde_yaml::from_value(item.clone())
            .map_err(|error| map_serde_error(error, Some(&prefix)))?;

        let name = scalar_string(&raw.name, &format!("{prefix}.name"))?;
        let name_field = format!("{prefix}.name");
        validate_proxy_name(&name, &name_field)?;
        if !names.insert(name.to_ascii_lowercase()) {
            return Err(ConfigError::new(
                name_field,
                "proxy names must be unique (case-insensitive)",
            ));
        }

        let proxy_type = scalar_string(&raw.proxy_type, &format!("{prefix}.type"))?;
        if proxy_type != "http" {
            return Err(ConfigError::new(
                format!("{prefix}.type"),
                "only the http proxy type is supported",
            ));
        }

        let server_field = format!("{prefix}.server");
        let server = scalar_string(&raw.server, &server_field)?;
        if !is_valid_server(&server) {
            return Err(ConfigError::new(
                server_field,
                "must be a non-empty hostname or IP without scheme, path, or whitespace",
            ));
        }

        let port = parse_port(&raw.port, &format!("{prefix}.port"))?;
        proxies.push(ProxyConfig {
            name,
            proxy_type,
            server,
            port,
        });
    }

    Ok(proxies)
}

fn parse_rules(value: &Value) -> Result<Vec<String>, ConfigError> {
    let items = value
        .as_sequence()
        .ok_or_else(|| ConfigError::new("rules", "must be a list"))?;
    let mut rules = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let rule = item
            .as_str()
            .ok_or_else(|| ConfigError::new(format!("rules[{index}]"), "must be a string"))?;
        rules.push(rule.to_owned());
    }
    Ok(rules)
}

fn validate_proxy_name(name: &str, field: &str) -> Result<(), ConfigError> {
    let valid_chars = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid_chars {
        return Err(ConfigError::new(field, "must match [A-Za-z0-9._-]{1,64}"));
    }
    if ["DIRECT", "REJECT", "MATCH"]
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
    {
        return Err(ConfigError::new(
            field,
            "must not be DIRECT, REJECT, or MATCH (case-insensitive)",
        ));
    }
    Ok(())
}

fn is_valid_server(server: &str) -> bool {
    if server.is_empty() || !server.is_ascii() {
        return false;
    }
    if server.parse::<IpAddr>().is_ok() {
        return true;
    }
    is_hostname(server)
}

fn is_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn map_serde_error(error: serde_yaml::Error, prefix: Option<&str>) -> ConfigError {
    let full = error.to_string();
    let concise = full.split(" at line ").next().unwrap_or(&full).trim();

    for (marker, message) in [
        ("missing field `", "is required"),
        ("missing field '", "is required"),
        ("unknown field `", "is not a recognized field"),
        ("unknown field '", "is not a recognized field"),
    ] {
        if let Some(start) = concise.find(marker) {
            let rest = &concise[start + marker.len()..];
            if let Some(end) = rest.find(['`', '\'']) {
                let field = &rest[..end];
                let path = match prefix {
                    Some(prefix) => format!("{prefix}.{field}"),
                    None => field.to_owned(),
                };
                return ConfigError::new(path, message);
            }
        }
    }

    ConfigError::new(prefix.unwrap_or("config"), concise)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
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
"#;

    fn with_replacement(from: &str, to: &str) -> String {
        VALID.replacen(from, to, 1)
    }

    fn error(input: &str) -> ConfigError {
        Config::from_yaml(input).expect_err("configuration should be rejected")
    }

    #[test]
    fn valid_config_and_defaults() {
        let config = Config::from_yaml(VALID).expect("valid config");
        assert_eq!(config.mode, Mode::Rule);
        assert_eq!(config.log_level, LogLevel::Info);
        assert_eq!(config.bind_address, "127.0.0.1");
        assert_eq!(config.socks_port, 7890);
        assert_eq!(config.port, 7891);
        assert_eq!(config.dial_timeout_ms, 10_000);
        assert_eq!(config.handshake_timeout_ms, 10_000);
        assert_eq!(config.max_connections, 1024);
        assert!(config.proxies.is_empty());
        assert_eq!(config.rules.len(), 3);
    }

    #[test]
    fn valid_proxy_and_log_levels() {
        let yaml = format!(
            "{}proxies:\n  - name: \"upstream-http\"\n    type: \"http\"\n    server: \"localhost\"\n    port: 18080\n",
            VALID.replace("log-level: info", "log-level: debug").replace("proxies: []\n", "")
        );
        let config = Config::from_yaml(&yaml).expect("proxy config");
        assert_eq!(config.log_level, LogLevel::Debug);
        assert_eq!(config.proxies.len(), 1);
        assert_eq!(config.proxies[0].name, "upstream-http");
        assert_eq!(config.proxies[0].server, "localhost");
        assert_eq!(config.proxies[0].port, 18080);
    }

    #[test]
    fn missing_field_is_rejected_by_name() {
        let err = error(&with_replacement("mode: rule\n", ""));
        assert_eq!(err.field(), "mode");
    }

    #[test]
    fn unknown_top_level_field_is_rejected() {
        let err = error(&format!("{VALID}\nunknown-option: true\n"));
        assert_eq!(err.field(), "unknown-option");
    }

    #[test]
    fn invalid_mode_is_rejected() {
        let err = error(&with_replacement("mode: rule", "mode: direct"));
        assert_eq!(err.field(), "mode");
    }

    #[test]
    fn all_log_levels_are_accepted() {
        for level in ["error", "warn", "info", "debug"] {
            let yaml = with_replacement("log-level: info", &format!("log-level: {level}"));
            let config = Config::from_yaml(&yaml).expect("supported log level");
            assert_eq!(config.log_level.as_str(), level);
        }
    }

    #[test]
    fn invalid_log_level_is_rejected() {
        let err = error(&with_replacement("log-level: info", "log-level: trace"));
        assert_eq!(err.field(), "log-level");
    }

    #[test]
    fn non_loopback_bind_address_is_rejected() {
        for address in ["0.0.0.0", "127.0.0.2", "::1", "localhost"] {
            let yaml = with_replacement(
                "bind-address: \"127.0.0.1\"",
                &format!("bind-address: \"{address}\""),
            );
            let err = error(&yaml);
            assert_eq!(err.field(), "bind-address");
        }
    }

    #[test]
    fn zero_ports_are_rejected() {
        let err = error(&with_replacement("socks-port: 7890", "socks-port: 0"));
        assert_eq!(err.field(), "socks-port");
        let err = error(&with_replacement("port: 7891", "port: 0"));
        assert_eq!(err.field(), "port");
    }

    #[test]
    fn out_of_range_ports_are_rejected() {
        let err = error(&with_replacement("socks-port: 7890", "socks-port: 65536"));
        assert_eq!(err.field(), "socks-port");
        let err = error(&with_replacement("port: 7891", "port: 70000"));
        assert_eq!(err.field(), "port");
        let err = error(&with_replacement("port: 7891", "port: -1"));
        assert_eq!(err.field(), "port");
    }

    #[test]
    fn duplicate_ports_are_rejected() {
        let err = error(&with_replacement("port: 7891", "port: 7890"));
        assert_eq!(err.field(), "port");
    }

    #[test]
    fn out_of_range_timeouts_are_rejected() {
        let err = error(&with_replacement(
            "dial-timeout-ms: 10000",
            "dial-timeout-ms: 49",
        ));
        assert_eq!(err.field(), "dial-timeout-ms");
        let err = error(&with_replacement(
            "handshake-timeout-ms: 10000",
            "handshake-timeout-ms: 600001",
        ));
        assert_eq!(err.field(), "handshake-timeout-ms");
    }

    #[test]
    fn timeout_boundaries_are_accepted() {
        for value in [50, 600_000] {
            let yaml = with_replacement(
                "dial-timeout-ms: 10000",
                &format!("dial-timeout-ms: {value}"),
            );
            assert_eq!(
                Config::from_yaml(&yaml)
                    .expect("boundary timeout")
                    .dial_timeout_ms,
                value
            );
        }
    }

    #[test]
    fn out_of_range_max_connections_is_rejected() {
        for value in [0, 65_536] {
            let yaml = with_replacement(
                "max-connections: 1024",
                &format!("max-connections: {value}"),
            );
            let err = error(&yaml);
            assert_eq!(err.field(), "max-connections");
        }
    }

    fn config_with_proxies(proxy_block: &str) -> String {
        VALID.replace("proxies: []\n", &format!("proxies:\n{proxy_block}"))
    }

    #[test]
    fn proxy_missing_field_is_rejected_with_index() {
        let yaml =
            config_with_proxies("  - name: \"upstream\"\n    type: \"http\"\n    port: 18080\n");
        let err = error(&yaml);
        assert_eq!(err.field(), "proxies[0].server");
    }

    #[test]
    fn proxy_unknown_field_is_rejected_with_index() {
        let yaml = config_with_proxies(
            "  - name: \"upstream\"\n    type: \"http\"\n    server: \"127.0.0.1\"\n    port: 18080\n    extra: true\n",
        );
        let err = error(&yaml);
        assert_eq!(err.field(), "proxies[0].extra");
    }

    #[test]
    fn duplicate_proxy_names_are_rejected() {
        let yaml = config_with_proxies(
            "  - name: \"upstream\"\n    type: \"http\"\n    server: \"127.0.0.1\"\n    port: 18080\n  - name: \"UPSTREAM\"\n    type: \"http\"\n    server: \"127.0.0.1\"\n    port: 18081\n",
        );
        let err = error(&yaml);
        assert_eq!(err.field(), "proxies[1].name");
    }

    #[test]
    fn reserved_proxy_names_are_rejected_case_insensitively() {
        for name in ["DIRECT", "Reject", "match"] {
            let yaml = config_with_proxies(&format!(
                "  - name: \"{name}\"\n    type: \"http\"\n    server: \"127.0.0.1\"\n    port: 18080\n"
            ));
            let err = error(&yaml);
            assert_eq!(err.field(), "proxies[0].name");
        }
    }

    #[test]
    fn invalid_proxy_names_are_rejected() {
        for name in [
            "",
            "has space",
            "slash/name",
            "toolongname123456789012345678901234567890123456789012345678901234567890",
        ] {
            let yaml = config_with_proxies(&format!(
                "  - name: \"{name}\"\n    type: \"http\"\n    server: \"127.0.0.1\"\n    port: 18080\n"
            ));
            let err = error(&yaml);
            assert_eq!(err.field(), "proxies[0].name");
        }
    }

    #[test]
    fn proxy_type_must_be_http() {
        let yaml = config_with_proxies(
            "  - name: \"upstream\"\n    type: \"https\"\n    server: \"127.0.0.1\"\n    port: 18080\n",
        );
        let err = error(&yaml);
        assert_eq!(err.field(), "proxies[0].type");
    }

    #[test]
    fn invalid_proxy_servers_are_rejected() {
        for server in [
            "",
            "http://127.0.0.1",
            "127.0.0.1/path",
            "bad host",
            "bad_host",
            "-bad.example",
        ] {
            let yaml = config_with_proxies(&format!(
                "  - name: \"upstream\"\n    type: \"http\"\n    server: \"{server}\"\n    port: 18080\n"
            ));
            let err = error(&yaml);
            assert_eq!(err.field(), "proxies[0].server");
        }
    }

    #[test]
    fn valid_proxy_servers_are_accepted() {
        for server in ["127.0.0.1", "::1", "localhost", "Proxy.Example.com"] {
            let yaml = config_with_proxies(&format!(
                "  - name: \"upstream\"\n    type: \"http\"\n    server: \"{server}\"\n    port: 18080\n"
            ));
            assert_eq!(
                Config::from_yaml(&yaml)
                    .expect("valid proxy server")
                    .proxies[0]
                    .server,
                server
            );
        }
    }

    #[test]
    fn proxy_port_zero_is_rejected() {
        let yaml = config_with_proxies(
            "  - name: \"upstream\"\n    type: \"http\"\n    server: \"127.0.0.1\"\n    port: 0\n",
        );
        let err = error(&yaml);
        assert_eq!(err.field(), "proxies[0].port");
    }

    #[test]
    fn proxies_must_be_a_list() {
        let err = error(&with_replacement("proxies: []", "proxies: {}"));
        assert_eq!(err.field(), "proxies");
    }

    #[test]
    fn rules_must_be_strings() {
        let yaml = with_replacement("  - \"MATCH,DIRECT\"", "  - 42");
        let err = error(&yaml);
        assert_eq!(err.field(), "rules[2]");
    }

    #[test]
    fn example_file_is_valid() {
        let config = Config::from_file(Path::new("../../configs/example.yaml"))
            .expect("example configuration");
        assert_eq!(config.rules.len(), 3);
    }
}

use std::fmt;
use std::net::IpAddr;

use ipnet::IpNet;
use thiserror::Error;

use crate::config::ProxyConfig;
use crate::error::ConfigError;

const MAX_DOMAIN_LENGTH: usize = 253;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    #[error("domain is empty")]
    Empty,
    #[error("domain exceeds 253 characters")]
    TooLong,
    #[error("domain contains an invalid character")]
    InvalidCharacter,
    #[error("domain contains an empty label")]
    EmptyLabel,
    #[error("domain label starts or ends with a hyphen")]
    HyphenEdge,
}

/// Normalizes a request domain: ASCII lowercase and one trailing dot removed.
pub fn normalize_request_domain(input: &str) -> Result<String, DomainError> {
    if input.is_empty() {
        return Err(DomainError::Empty);
    }
    if input.len() > MAX_DOMAIN_LENGTH {
        return Err(DomainError::TooLong);
    }

    let lowered = input.to_ascii_lowercase();
    let normalized = lowered.strip_suffix('.').unwrap_or(&lowered);
    validate_normalized_domain(normalized)?;
    Ok(normalized.to_owned())
}

fn validate_normalized_domain(domain: &str) -> Result<(), DomainError> {
    if domain.is_empty() {
        return Err(DomainError::Empty);
    }
    if domain.len() > MAX_DOMAIN_LENGTH {
        return Err(DomainError::TooLong);
    }
    for label in domain.split('.') {
        if label.is_empty() {
            return Err(DomainError::EmptyLabel);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(DomainError::HyphenEdge);
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(DomainError::InvalidCharacter);
        }
    }
    Ok(())
}

fn parse_rule_domain(input: &str) -> Result<String, DomainError> {
    if input.is_empty() {
        return Err(DomainError::Empty);
    }
    if input.len() > MAX_DOMAIN_LENGTH {
        return Err(DomainError::TooLong);
    }
    if !input.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
    }) {
        return Err(DomainError::InvalidCharacter);
    }

    let normalized = input.strip_suffix('.').unwrap_or(input);
    validate_normalized_domain(normalized)?;
    Ok(normalized.to_owned())
}

fn valid_keyword(keyword: &str) -> bool {
    !keyword.is_empty()
        && keyword.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Domain(String),
    Ip(IpAddr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

impl Target {
    pub fn new(host: Host, port: u16) -> Self {
        Self { host, port }
    }

    /// Formats the target as an authority without normalizing the domain.
    pub fn authority(&self) -> String {
        match &self.host {
            Host::Domain(domain) => format!("{domain}:{}", self.port),
            Host::Ip(IpAddr::V4(ip)) => format!("{ip}:{}", self.port),
            Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", self.port),
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.authority())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteTarget {
    Direct,
    Reject,
    Proxy(String),
}

impl fmt::Display for RouteTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RouteTarget::Direct => f.write_str("DIRECT"),
            RouteTarget::Reject => f.write_str("REJECT"),
            RouteTarget::Proxy(name) => f.write_str(name),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleKind {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    IpCidr(IpNet),
    Match,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub kind: RuleKind,
    pub target: RouteTarget,
    pub no_resolve: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    rules: Vec<Rule>,
}

impl RuleSet {
    pub fn parse(raw_rules: &[String], proxies: &[ProxyConfig]) -> Result<Self, ConfigError> {
        let mut rules = Vec::with_capacity(raw_rules.len());
        let mut match_seen = false;

        for (index, raw) in raw_rules.iter().enumerate() {
            let field = format!("rules[{index}]");
            if raw.trim().is_empty() {
                return Err(ConfigError::new(field, "rule must not be empty"));
            }
            if match_seen {
                return Err(ConfigError::new(
                    field,
                    "rule appears after MATCH; MATCH must be the last rule",
                ));
            }

            let fields: Vec<&str> = raw.split(',').map(str::trim).collect();
            let rule_type = fields[0];

            if rule_type.eq_ignore_ascii_case("MATCH") {
                expect_field_count(&field, &fields, 2)?;
                let target = parse_target(fields[1], proxies, &field)?;
                rules.push(Rule {
                    kind: RuleKind::Match,
                    target,
                    no_resolve: false,
                });
                match_seen = true;
            } else if rule_type.eq_ignore_ascii_case("DOMAIN") {
                expect_field_count(&field, &fields, 3)?;
                let domain = parse_rule_domain(fields[1]).map_err(|error| {
                    ConfigError::new(&field, format!("invalid domain: {error}"))
                })?;
                let target = parse_target(fields[2], proxies, &field)?;
                rules.push(Rule {
                    kind: RuleKind::Domain(domain),
                    target,
                    no_resolve: false,
                });
            } else if rule_type.eq_ignore_ascii_case("DOMAIN-SUFFIX") {
                expect_field_count(&field, &fields, 3)?;
                let suffix = parse_rule_domain(fields[1]).map_err(|error| {
                    ConfigError::new(&field, format!("invalid domain suffix: {error}"))
                })?;
                let target = parse_target(fields[2], proxies, &field)?;
                rules.push(Rule {
                    kind: RuleKind::DomainSuffix(suffix),
                    target,
                    no_resolve: false,
                });
            } else if rule_type.eq_ignore_ascii_case("DOMAIN-KEYWORD") {
                expect_field_count(&field, &fields, 3)?;
                if !valid_keyword(fields[1]) {
                    return Err(ConfigError::new(
                        field,
                        "invalid domain keyword: must match [a-z0-9._-]+ and be non-empty",
                    ));
                }
                let target = parse_target(fields[2], proxies, &field)?;
                rules.push(Rule {
                    kind: RuleKind::DomainKeyword(fields[1].to_owned()),
                    target,
                    no_resolve: false,
                });
            } else if rule_type.eq_ignore_ascii_case("IP-CIDR") {
                if fields.len() != 3 && fields.len() != 4 {
                    return Err(ConfigError::new(
                        field,
                        format!("IP-CIDR expects 3 or 4 fields, got {}", fields.len()),
                    ));
                }
                let cidr = fields[1].parse::<IpNet>().map_err(|_| {
                    ConfigError::new(&field, format!("invalid CIDR \"{}\"", fields[1]))
                })?;
                let no_resolve = if fields.len() == 4 {
                    if fields[3].eq_ignore_ascii_case("no-resolve") {
                        true
                    } else {
                        return Err(ConfigError::new(
                            field,
                            "only the no-resolve option is supported for IP-CIDR",
                        ));
                    }
                } else {
                    false
                };
                let target = parse_target(fields[2], proxies, &field)?;
                rules.push(Rule {
                    kind: RuleKind::IpCidr(cidr),
                    target,
                    no_resolve,
                });
            } else {
                return Err(ConfigError::new(
                    field,
                    format!("unknown rule type \"{rule_type}\""),
                ));
            }
        }

        if !match_seen {
            return Err(ConfigError::new(
                "rules",
                "must end with exactly one MATCH rule",
            ));
        }

        Ok(Self { rules })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

fn expect_field_count(field: &str, fields: &[&str], expected: usize) -> Result<(), ConfigError> {
    if fields.len() == expected {
        Ok(())
    } else {
        Err(ConfigError::new(
            field,
            format!(
                "expected {expected} comma-separated fields, got {}",
                fields.len()
            ),
        ))
    }
}

fn parse_target(
    field: &str,
    proxies: &[ProxyConfig],
    rule_field: &str,
) -> Result<RouteTarget, ConfigError> {
    match field {
        "DIRECT" => Ok(RouteTarget::Direct),
        "REJECT" => Ok(RouteTarget::Reject),
        "" => Err(ConfigError::new(rule_field, "rule target is required")),
        name if proxies.iter().any(|proxy| proxy.name == name) => {
            Ok(RouteTarget::Proxy(name.to_owned()))
        }
        name => Err(ConfigError::new(
            rule_field,
            format!("unknown rule target \"{name}\""),
        )),
    }
}

pub(crate) fn suffix_matches(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Mode;

    fn proxy(name: &str) -> ProxyConfig {
        ProxyConfig {
            name: name.to_owned(),
            proxy_type: "http".to_owned(),
            server: "127.0.0.1".to_owned(),
            port: 18080,
        }
    }

    fn rules(input: &[&str]) -> Result<RuleSet, ConfigError> {
        let raw: Vec<String> = input.iter().map(|value| (*value).to_owned()).collect();
        RuleSet::parse(&raw, &[proxy("upstream-http")])
    }

    fn domain_error(input: &str) -> DomainError {
        normalize_request_domain(input).expect_err("domain should be rejected")
    }

    #[test]
    fn normalizes_request_domains() {
        assert_eq!(normalize_request_domain("LocalHost.").unwrap(), "localhost");
        assert_eq!(
            normalize_request_domain("A.B-1.example").unwrap(),
            "a.b-1.example"
        );
    }

    #[test]
    fn rejects_invalid_request_domains() {
        assert_eq!(domain_error(""), DomainError::Empty);
        assert_eq!(domain_error("a..b"), DomainError::EmptyLabel);
        assert_eq!(domain_error("-a.example"), DomainError::HyphenEdge);
        assert_eq!(domain_error("a-.example"), DomainError::HyphenEdge);
        assert_eq!(domain_error("bad_domain"), DomainError::InvalidCharacter);
        assert_eq!(domain_error("exämple.com"), DomainError::InvalidCharacter);
        assert_eq!(domain_error(&"a".repeat(254)), DomainError::TooLong);
    }

    #[test]
    fn parses_all_rule_kinds_case_insensitively_for_type_and_option() {
        let parsed = rules(&[
            " domain , example.com. , DIRECT ",
            "domain-suffix,example.net,upstream-http",
            "DoMaIn-KeYwOrD,foo_bar-1,REJECT",
            "ip-cidr, 127.0.0.0/8, upstream-http, NO-RESOLVE",
            "match, DIRECT",
        ])
        .unwrap();
        assert_eq!(parsed.len(), 5);
        assert_eq!(
            parsed.rules()[0].kind,
            RuleKind::Domain("example.com".into())
        );
        assert_eq!(
            parsed.rules()[1].kind,
            RuleKind::DomainSuffix("example.net".into())
        );
        assert_eq!(
            parsed.rules()[2].kind,
            RuleKind::DomainKeyword("foo_bar-1".into())
        );
        assert!(parsed.rules()[3].no_resolve);
        assert_eq!(
            parsed.rules()[3].target,
            RouteTarget::Proxy("upstream-http".into())
        );
        assert_eq!(parsed.rules()[4].kind, RuleKind::Match);
    }

    #[test]
    fn dot_boundary_for_suffix() {
        assert!(suffix_matches("example.com", "example.com"));
        assert!(suffix_matches("a.example.com", "example.com"));
        assert!(suffix_matches("a.b.example.com", "example.com"));
        assert!(!suffix_matches("badexample.com", "example.com"));
        assert!(!suffix_matches("example.com.evil", "example.com"));
    }

    #[test]
    fn invalid_rule_forms_are_rejected() {
        let bad_cases: &[&[&str]] = &[
            &[""],
            &["   "],
            &["MATCH"],
            &["MATCH,DIRECT,extra"],
            &["DOMAIN,example.com"],
            &["DOMAIN,example.com,DIRECT,extra"],
            &["DOMAIN-SUFFIX,example.com"],
            &["DOMAIN-KEYWORD,foo"],
            &["IP-CIDR,127.0.0.0/8"],
            &["IP-CIDR,127.0.0.0/8,DIRECT,resolve"],
            &["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve,extra"],
            &["IP-CIDR,not-a-cidr,DIRECT", "MATCH,DIRECT"],
            &["UNKNOWN,foo,DIRECT", "MATCH,DIRECT"],
            &["DOMAIN,example.com,UNKNOWN", "MATCH,DIRECT"],
            &["DOMAIN,example.com,direct", "MATCH,DIRECT"],
            &["DOMAIN,EXAMPLE.com,DIRECT", "MATCH,DIRECT"],
            &["DOMAIN-SUFFIX,-bad.example,DIRECT", "MATCH,DIRECT"],
            &["DOMAIN-KEYWORD,bad/keyword,DIRECT", "MATCH,DIRECT"],
            &["DOMAIN-KEYWORD,,DIRECT", "MATCH,DIRECT"],
            &["DOMAIN-KEYWORD,BAD,DIRECT", "MATCH,DIRECT"],
            &["DOMAIN,example.com,DIRECT"],
            &["MATCH,DIRECT", "DOMAIN,example.com,DIRECT"],
            &["MATCH,DIRECT", "MATCH,DIRECT"],
            &["DOMAIN-SUFFIX,,DIRECT", "MATCH,DIRECT"],
            &["DOMAIN,a..b,DIRECT", "MATCH,DIRECT"],
            &["DOMAIN,a-.example,DIRECT", "MATCH,DIRECT"],
        ];
        for case in bad_cases {
            assert!(rules(case).is_err(), "expected rejection for {case:?}");
        }
    }

    #[test]
    fn missing_match_is_rejected() {
        let err = rules(&["DOMAIN,localhost,DIRECT"]).unwrap_err();
        assert_eq!(err.field(), "rules");
    }

    #[test]
    fn rule_type_and_options_are_trimmed() {
        let parsed = rules(&["  DOMAIN , example.com , DIRECT  ", " MATCH , DIRECT "]).unwrap();
        assert_eq!(
            parsed.rules()[0].kind,
            RuleKind::Domain("example.com".into())
        );
        assert_eq!(parsed.rules()[1].target, RouteTarget::Direct);
    }

    #[test]
    fn config_mode_enum_is_usable() {
        assert_eq!(Mode::Rule.to_string(), "rule");
        assert_eq!(crate::config::LogLevel::Debug.as_str(), "debug");
    }
}

use std::net::IpAddr;

use thiserror::Error;

use crate::config::{Config, ProxyConfig};
use crate::error::ConfigError;
use crate::rule::{
    normalize_request_domain, suffix_matches, DomainError, Host, RouteTarget, RuleKind, RuleSet,
    Target,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchOutcome {
    Matched(RouteTarget),
    NeedResolve,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RouterError {
    #[error(transparent)]
    InvalidDomain(#[from] DomainError),
    #[error("no matching rule")]
    NoMatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Router {
    rules: RuleSet,
}

impl Router {
    pub fn new(raw_rules: &[String], proxies: &[ProxyConfig]) -> Result<Self, ConfigError> {
        Ok(Self {
            rules: RuleSet::parse(raw_rules, proxies)?,
        })
    }

    pub fn from_config(config: &Config) -> Result<Self, ConfigError> {
        Self::new(&config.rules, &config.proxies)
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn evaluate(
        &self,
        target: &Target,
        resolved_ips: Option<&[IpAddr]>,
    ) -> Result<MatchOutcome, RouterError> {
        let domain = match &target.host {
            Host::Domain(raw) => Some(normalize_request_domain(raw)?),
            Host::Ip(_) => None,
        };

        for rule in self.rules.rules() {
            let matched = match &rule.kind {
                RuleKind::Domain(expected) => domain.as_deref() == Some(expected.as_str()),
                RuleKind::DomainSuffix(suffix) => domain
                    .as_deref()
                    .is_some_and(|name| suffix_matches(name, suffix)),
                RuleKind::DomainKeyword(keyword) => {
                    domain.as_deref().is_some_and(|name| name.contains(keyword))
                }
                RuleKind::IpCidr(cidr) => match &target.host {
                    Host::Ip(ip) => cidr.contains(ip),
                    Host::Domain(_) if rule.no_resolve => false,
                    Host::Domain(_) => match resolved_ips {
                        None => return Ok(MatchOutcome::NeedResolve),
                        Some(ips) => ips.iter().any(|ip| cidr.contains(ip)),
                    },
                },
                RuleKind::Match => true,
            };

            if matched {
                return Ok(MatchOutcome::Matched(rule.target.clone()));
            }
        }

        Err(RouterError::NoMatch)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    fn router(rules: &[&str]) -> Router {
        let raw: Vec<String> = rules.iter().map(|rule| (*rule).to_owned()).collect();
        Router::new(&raw, &[]).expect("valid router")
    }

    fn target(host: Host, port: u16) -> Target {
        Target::new(host, port)
    }

    fn domain(name: &str) -> Target {
        target(Host::Domain(name.to_owned()), 80)
    }

    #[test]
    fn domain_rule_is_exact_and_case_insensitive() {
        let router = router(&["DOMAIN,example.com,REJECT", "MATCH,DIRECT"]);
        assert_eq!(
            router.evaluate(&domain("ExAmPlE.CoM."), None).unwrap(),
            MatchOutcome::Matched(RouteTarget::Reject)
        );
        assert_eq!(
            router.evaluate(&domain("www.example.com"), None).unwrap(),
            MatchOutcome::Matched(RouteTarget::Direct)
        );
    }

    #[test]
    fn domain_rules_do_not_match_ip_hosts() {
        let router = router(&[
            "DOMAIN,127.0.0.1,REJECT",
            "DOMAIN-SUFFIX,0.0.1,REJECT",
            "DOMAIN-KEYWORD,127,REJECT",
            "MATCH,DIRECT",
        ]);
        let ip = target(Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 80);
        assert_eq!(
            router.evaluate(&ip, None).unwrap(),
            MatchOutcome::Matched(RouteTarget::Direct)
        );
    }

    #[test]
    fn domain_suffix_has_label_boundary() {
        let router = router(&["DOMAIN-SUFFIX,example.com,REJECT", "MATCH,DIRECT"]);
        for matched in [
            "example.com",
            "a.example.com",
            "a.b.example.com",
            "EXAMPLE.COM.",
        ] {
            assert_eq!(
                router.evaluate(&domain(matched), None).unwrap(),
                MatchOutcome::Matched(RouteTarget::Reject),
                "{matched} should match"
            );
        }
        for unmatched in [
            "badexample.com",
            "example.com.evil",
            "example.co",
            "xexample.com",
        ] {
            assert_eq!(
                router.evaluate(&domain(unmatched), None).unwrap(),
                MatchOutcome::Matched(RouteTarget::Direct),
                "{unmatched} should not match"
            );
        }
    }

    #[test]
    fn domain_keyword_is_case_insensitive_substring() {
        let router = router(&["DOMAIN-KEYWORD,ad-1,REJECT", "MATCH,DIRECT"]);
        assert_eq!(
            router.evaluate(&domain("x.AD-1.example"), None).unwrap(),
            MatchOutcome::Matched(RouteTarget::Reject)
        );
        assert_eq!(
            router.evaluate(&domain("example.com"), None).unwrap(),
            MatchOutcome::Matched(RouteTarget::Direct)
        );
    }

    #[test]
    fn ipv4_cidr_boundaries() {
        let router = router(&["IP-CIDR,192.0.2.0/24,REJECT", "MATCH,DIRECT"]);
        for address in ["192.0.2.0", "192.0.2.1", "192.0.2.255"] {
            let ip = target(Host::Ip(address.parse().unwrap()), 443);
            assert_eq!(
                router.evaluate(&ip, None).unwrap(),
                MatchOutcome::Matched(RouteTarget::Reject)
            );
        }
        for address in ["192.0.1.255", "192.0.3.0", "203.0.113.1"] {
            let ip = target(Host::Ip(address.parse().unwrap()), 443);
            assert_eq!(
                router.evaluate(&ip, None).unwrap(),
                MatchOutcome::Matched(RouteTarget::Direct)
            );
        }
    }

    #[test]
    fn ipv6_cidr_matches() {
        let router = router(&["IP-CIDR,2001:db8::/32,REJECT", "MATCH,DIRECT"]);
        let matched = target(
            Host::Ip(IpAddr::V6("2001:db8:ffff::1".parse::<Ipv6Addr>().unwrap())),
            443,
        );
        let unmatched = target(Host::Ip(IpAddr::V6("2001:db9::1".parse().unwrap())), 443);
        assert_eq!(
            router.evaluate(&matched, None).unwrap(),
            MatchOutcome::Matched(RouteTarget::Reject)
        );
        assert_eq!(
            router.evaluate(&unmatched, None).unwrap(),
            MatchOutcome::Matched(RouteTarget::Direct)
        );
    }

    #[test]
    fn no_resolve_skips_domains() {
        let router = router(&["IP-CIDR,127.0.0.0/8,REJECT,no-resolve", "MATCH,DIRECT"]);
        assert_eq!(
            router.evaluate(&domain("localhost"), None).unwrap(),
            MatchOutcome::Matched(RouteTarget::Direct)
        );
        assert_eq!(
            router
                .evaluate(
                    &domain("localhost"),
                    Some(&[IpAddr::V4(Ipv4Addr::LOCALHOST)])
                )
                .unwrap(),
            MatchOutcome::Matched(RouteTarget::Direct)
        );
    }

    #[test]
    fn domain_without_no_resolve_requests_resolution() {
        let router = router(&["IP-CIDR,127.0.0.0/8,REJECT", "MATCH,DIRECT"]);
        assert_eq!(
            router.evaluate(&domain("localhost"), None).unwrap(),
            MatchOutcome::NeedResolve
        );
        let loopback = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        assert_eq!(
            router
                .evaluate(&domain("localhost"), Some(&loopback))
                .unwrap(),
            MatchOutcome::Matched(RouteTarget::Reject)
        );
        let public = [IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))];
        assert_eq!(
            router
                .evaluate(&domain("localhost"), Some(&public))
                .unwrap(),
            MatchOutcome::Matched(RouteTarget::Direct)
        );
    }

    #[test]
    fn empty_resolution_skips_ip_rule_and_does_not_ask_again() {
        let router = router(&[
            "IP-CIDR,127.0.0.0/8,REJECT",
            "IP-CIDR,::/0,DIRECT",
            "MATCH,REJECT",
        ]);
        assert_eq!(
            router.evaluate(&domain("example.test"), Some(&[])).unwrap(),
            MatchOutcome::Matched(RouteTarget::Reject)
        );
    }

    #[test]
    fn first_match_wins() {
        let router = router(&[
            "DOMAIN-SUFFIX,example.com,REJECT",
            "DOMAIN,www.example.com,DIRECT",
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "MATCH,DIRECT",
        ]);
        assert_eq!(
            router.evaluate(&domain("www.example.com"), None).unwrap(),
            MatchOutcome::Matched(RouteTarget::Reject)
        );
    }

    #[test]
    fn match_is_fallback() {
        let router = router(&["DOMAIN,never.example,REJECT", "MATCH,DIRECT"]);
        assert_eq!(
            router.evaluate(&domain("other.example"), None).unwrap(),
            MatchOutcome::Matched(RouteTarget::Direct)
        );
    }

    #[test]
    fn invalid_request_domain_is_reported() {
        let router = router(&["MATCH,DIRECT"]);
        let error = router.evaluate(&domain("bad_domain"), None).unwrap_err();
        assert_eq!(
            error,
            RouterError::InvalidDomain(DomainError::InvalidCharacter)
        );
    }

    #[test]
    fn target_authority_formats_ipv6_with_brackets() {
        let target = target(Host::Ip(IpAddr::V6("2001:db8::1".parse().unwrap())), 8080);
        assert_eq!(target.authority(), "[2001:db8::1]:8080");
        assert_eq!(target.to_string(), "[2001:db8::1]:8080");
    }
}

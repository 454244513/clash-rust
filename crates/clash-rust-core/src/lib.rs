//! Pure configuration, rule parsing, and routing logic.

pub mod config;
pub mod error;
pub mod router;
pub mod rule;

pub use config::{Config, LogLevel, Mode, ProxyConfig};
pub use error::ConfigError;
pub use router::{MatchOutcome, Router, RouterError};
pub use rule::{
    normalize_request_domain, DomainError, Host, RouteTarget, Rule, RuleKind, RuleSet, Target,
};

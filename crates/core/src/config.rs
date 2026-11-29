//! Process configuration from environment variables.
//!
//! Secrets are never logged. `Debug` redacts the database URL deliberately.

use std::fmt;
use std::time::Duration;

use sada_observability::LogFormat;

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";
const DEFAULT_RATE_LIMIT: u32 = 300;
const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
const DEFAULT_LOG_FILTER: &str = "info";

#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    pub bind_addr: String,
    pub database_url: String,
    pub log_filter: String,
    pub log_format: LogFormat,
    pub version: String,
    pub rate_limit_per_minute: u32,
    pub max_body_bytes: usize,
    pub signature_skew: Duration,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("bind_addr", &self.bind_addr)
            .field("database_url", &"<redacted>")
            .field("log_filter", &self.log_filter)
            .field("log_format", &self.log_format)
            .field("version", &self.version)
            .field("rate_limit_per_minute", &self.rate_limit_per_minute)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("signature_skew", &self.signature_skew)
            .finish()
    }
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let database_url = std::env::var("SADA_DATABASE_URL")
            .or_else(|_| std::env::var("DATABASE_URL"))
            .map_err(|_| anyhow::anyhow!("SADA_DATABASE_URL is required"))?;
        let bind_addr = env_or("SADA_BIND_ADDR", DEFAULT_BIND_ADDR);
        let log_filter = env_or("SADA_LOG_FILTER", DEFAULT_LOG_FILTER);
        let log_format = LogFormat::parse(&env_or("SADA_LOG_FORMAT", "pretty"));
        let rate_limit_per_minute = parse_env("SADA_RATE_LIMIT_PER_MINUTE", DEFAULT_RATE_LIMIT)?;
        let max_body_bytes = parse_env("SADA_MAX_BODY_BYTES", DEFAULT_MAX_BODY_BYTES)?;
        let signature_skew_seconds = parse_env("SADA_SIGNATURE_SKEW_SECONDS", 300_u64)?;

        if bind_addr.trim().is_empty() {
            anyhow::bail!("SADA_BIND_ADDR cannot be empty");
        }
        if rate_limit_per_minute == 0 {
            anyhow::bail!("SADA_RATE_LIMIT_PER_MINUTE must be greater than zero");
        }
        if max_body_bytes == 0 {
            anyhow::bail!("SADA_MAX_BODY_BYTES must be greater than zero");
        }

        Ok(Self {
            bind_addr,
            database_url,
            log_filter,
            log_format,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            rate_limit_per_minute,
            max_body_bytes,
            signature_skew: Duration::from_secs(signature_skew_seconds),
        })
    }
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| default.to_owned())
}

fn parse_env<T>(name: &str, default: T) -> anyhow::Result<T>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display + Send + Sync + 'static,
{
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => value
            .parse::<T>()
            .map_err(|error| anyhow::anyhow!("{name} is invalid: {error}")),
        _ => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_redacts_database_url() {
        let config = Config {
            bind_addr: "127.0.0.1:0".to_owned(),
            database_url: "postgres://user:password@host/db".to_owned(),
            log_filter: "info".to_owned(),
            log_format: LogFormat::Pretty,
            version: "0.1.0".to_owned(),
            rate_limit_per_minute: 10,
            max_body_bytes: 1024,
            signature_skew: Duration::from_secs(300),
        };
        let text = format!("{config:?}");
        assert!(!text.contains("password"));
        assert!(text.contains("<redacted>"));
    }
}

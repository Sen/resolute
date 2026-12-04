//! Configuration file structures and parsing for Resolute DNS proxy.

use anyhow::{Context, Result};
use serde::Deserialize;
use serde::de::IgnoredAny;
use std::collections::HashMap;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::path::Path;

use crate::upstream::Socks5Proxy;

/// Root configuration structure
#[derive(Debug, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub geoip: GeoIpConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub domain_list: DomainListConfig,
    /// Web dashboard and query log; absent means off
    pub web: Option<WebConfig>,
    #[serde(default)]
    pub proxies: HashMap<String, ProxyConfig>,
    #[serde(default)]
    pub upstreams: HashMap<String, UpstreamConfig>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    pub default: DefaultConfig,
}

/// Server listening configuration
#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    /// Addresses to listen on (e.g., ["127.0.0.1:53", "[::1]:53"])
    /// Can be a single address string or an array of addresses
    #[serde(
        default = "default_listen",
        deserialize_with = "deserialize_listen_addrs"
    )]
    pub listen: Vec<SocketAddr>,
    /// Log level (trace, debug, info, warn, error)
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// How long an attempt waits for an upstream while a later upstream in its order is
    /// left to try
    #[serde(default = "default_attempt_timeout_ms")]
    pub attempt_timeout_ms: u64,
}

fn default_attempt_timeout_ms() -> u64 {
    2000
}

/// The upstreams' own query timeout. An attempt timeout this long or longer never cuts an
/// attempt short.
const UPSTREAM_TIMEOUT_MS: u64 = 10_000;

impl ServerConfig {
    fn validate(&self) -> Result<()> {
        if !(1..UPSTREAM_TIMEOUT_MS).contains(&self.attempt_timeout_ms) {
            anyhow::bail!(
                "server.attempt_timeout_ms must be between 1 and {}, got {}",
                UPSTREAM_TIMEOUT_MS - 1,
                self.attempt_timeout_ms
            );
        }
        Ok(())
    }
}

fn default_listen() -> Vec<SocketAddr> {
    vec![SocketAddr::from(([127, 0, 0, 1], 53))]
}

/// Deserialize listen addresses from either a single string or an array
fn deserialize_listen_addrs<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<SocketAddr>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, SeqAccess, Visitor};
    use std::fmt;

    struct ListenAddrsVisitor;

    impl<'de> Visitor<'de> for ListenAddrsVisitor {
        type Value = Vec<SocketAddr>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a string or array of socket addresses")
        }

        fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            let addr: SocketAddr = value.parse().map_err(de::Error::custom)?;
            Ok(vec![addr])
        }

        fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut addrs = Vec::new();
            while let Some(s) = seq.next_element::<String>()? {
                let addr: SocketAddr = s.parse().map_err(de::Error::custom)?;
                addrs.push(addr);
            }
            if addrs.is_empty() {
                return Err(de::Error::custom("listen address list cannot be empty"));
            }
            Ok(addrs)
        }
    }

    deserializer.deserialize_any(ListenAddrsVisitor)
}

fn default_log_level() -> String {
    "info".to_string()
}

/// GeoIP database configuration
#[derive(Debug, Deserialize)]
pub struct GeoIpConfig {
    /// Path to MaxMind mmdb file (local path)
    pub path: Option<String>,
    /// URL to download mmdb file from (will be cached locally)
    pub url: Option<String>,
    /// Proxy to use for downloading (references [proxies.xxx])
    pub proxy: Option<String>,
    /// Directory to cache downloaded mmdb file (default: ~/.cache/resolute)
    pub cache_dir: Option<String>,
    /// How old the downloaded database may get before it is downloaded again, at startup
    /// and while running (0 = disabled, default: 24)
    #[serde(default = "default_update_interval")]
    pub update_interval_hours: u64,
}

fn default_update_interval() -> u64 {
    24
}

impl GeoIpConfig {
    /// Validate that either path or url is specified
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.path.is_none() && self.url.is_none() {
            anyhow::bail!("GeoIP config must specify either 'path' or 'url'");
        }
        Ok(())
    }

    /// Get the cache directory path
    pub fn get_cache_dir(&self) -> std::path::PathBuf {
        if let Some(ref dir) = self.cache_dir {
            std::path::PathBuf::from(dir)
        } else {
            dirs::cache_dir()
                .unwrap_or_else(|| std::path::PathBuf::from("."))
                .join("resolute")
        }
    }
}

/// DNS cache configuration
#[derive(Debug, Clone, Deserialize)]
pub struct CacheConfig {
    /// Enable DNS caching (default: true)
    #[serde(default = "default_cache_enabled")]
    pub enabled: bool,
    /// Maximum number of cached entries (default: 10000)
    #[serde(default = "default_cache_max_entries")]
    pub max_entries: u64,
    /// Minimum TTL in seconds (default: 60)
    #[serde(default = "default_cache_min_ttl")]
    pub min_ttl: u32,
    /// Maximum TTL in seconds (default: 86400 = 24 hours)
    #[serde(default = "default_cache_max_ttl")]
    pub max_ttl: u32,
    /// TTL for negative responses (NXDOMAIN, etc.) in seconds (default: 300)
    #[serde(default = "default_cache_negative_ttl")]
    pub negative_ttl: u32,
    /// Answer from expired entries and refresh them in the background (default: false)
    #[serde(default)]
    pub optimistic: bool,
    /// TTL written into every record of a stale answer, in seconds (default: 30)
    #[serde(default = "default_cache_optimistic_answer_ttl")]
    pub optimistic_answer_ttl: u32,
    /// How long after expiry an entry may still answer, in seconds (default: 43200 = 12 hours)
    #[serde(default = "default_cache_optimistic_max_age")]
    pub optimistic_max_age: u32,
}

fn default_cache_enabled() -> bool {
    true
}

fn default_cache_max_entries() -> u64 {
    10000
}

fn default_cache_min_ttl() -> u32 {
    60
}

fn default_cache_max_ttl() -> u32 {
    86400
}

fn default_cache_negative_ttl() -> u32 {
    300
}

fn default_cache_optimistic_answer_ttl() -> u32 {
    30
}

fn default_cache_optimistic_max_age() -> u32 {
    43200
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: default_cache_enabled(),
            max_entries: default_cache_max_entries(),
            min_ttl: default_cache_min_ttl(),
            max_ttl: default_cache_max_ttl(),
            negative_ttl: default_cache_negative_ttl(),
            optimistic: false,
            optimistic_answer_ttl: default_cache_optimistic_answer_ttl(),
            optimistic_max_age: default_cache_optimistic_max_age(),
        }
    }
}

/// Domain list configuration for v2fly/domain-list-community
#[derive(Debug, Deserialize)]
pub struct DomainListConfig {
    /// URL for geosite dat file
    /// Default: https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat.xz
    #[serde(default = "default_domain_list_url")]
    pub url: String,
    /// Proxy to use for downloading (references [proxies.xxx])
    pub proxy: Option<String>,
    /// Cache directory for downloaded domain lists
    pub cache_dir: Option<String>,
    /// Update interval in hours (0 = no caching)
    #[serde(default = "default_domain_list_update_interval")]
    pub update_interval_hours: u64,
}

fn default_domain_list_url() -> String {
    "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat.xz".to_string()
}

fn default_domain_list_update_interval() -> u64 {
    24
}

impl Default for DomainListConfig {
    fn default() -> Self {
        Self {
            url: default_domain_list_url(),
            proxy: None,
            cache_dir: None,
            update_interval_hours: default_domain_list_update_interval(),
        }
    }
}

impl DomainListConfig {
    /// Get the cache directory path
    pub fn get_cache_dir(&self) -> std::path::PathBuf {
        if let Some(ref dir) = self.cache_dir {
            std::path::PathBuf::from(dir)
        } else {
            dirs::cache_dir()
                .unwrap_or_else(|| std::path::PathBuf::from("."))
                .join("resolute")
                .join("domain-lists")
        }
    }
}

/// Web dashboard and query log configuration
#[derive(Debug, Clone, Deserialize)]
pub struct WebConfig {
    /// Address the web page listens on (default: 127.0.0.1:8053)
    #[serde(default = "default_web_listen")]
    pub listen: SocketAddr,
    /// SQLite file holding the query log (default: <cache dir>/resolute/query-log.sqlite)
    pub db_path: Option<String>,
    /// Days of query records to keep, 1 to 90 (default: 7)
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    /// Basic Auth user name; set together with `password`
    pub username: Option<String>,
    /// Basic Auth password; set together with `username`
    pub password: Option<String>,
}

fn default_web_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8053))
}

fn default_retention_days() -> u32 {
    7
}

impl WebConfig {
    /// The SQLite file path, defaulting to the shared Resolute cache directory
    pub fn db_file(&self) -> std::path::PathBuf {
        match &self.db_path {
            Some(path) => std::path::PathBuf::from(path),
            None => dirs::cache_dir()
                .unwrap_or_else(|| std::path::PathBuf::from("."))
                .join("resolute")
                .join("query-log.sqlite"),
        }
    }

    /// The Basic Auth user name and password, when both are set
    pub fn credentials(&self) -> Option<(&str, &str)> {
        Some((self.username.as_deref()?, self.password.as_deref()?))
    }

    fn validate(&self) -> Result<()> {
        if !(1..=90).contains(&self.retention_days) {
            anyhow::bail!(
                "web.retention_days must be between 1 and 90, got {}",
                self.retention_days
            );
        }
        if self.username.is_some() != self.password.is_some() {
            anyhow::bail!("web.username and web.password must be set together");
        }
        Ok(())
    }
}

/// Proxy server configuration
#[derive(Debug, Clone, Deserialize)]
pub struct ProxyConfig {
    /// Proxy server URL (e.g., "http://127.0.0.1:8080" or "socks5://127.0.0.1:1080")
    pub url: String,
    /// Outbound IP address of this proxy (for EDNS Client Subnet)
    pub outbound_ip: IpAddr,
    /// Optional description
    #[serde(default)]
    #[allow(dead_code)]
    pub description: Option<String>,
}

impl ProxyConfig {
    /// Parse proxy URL and return type and address. Credentials are checked here, at
    /// startup, rather than on every connection: a SOCKS5 proxy's against its login rules
    /// (RFC 1929), which reqwest's and DoT's SOCKS5 clients both enforce, and any proxy's
    /// for a user without a password, which an HTTP proxy would drop without a word.
    pub fn parse_url(&self) -> Result<ProxyType> {
        let proxy = if let Some(addr) = self.url.strip_prefix("http://") {
            ProxyType::Http(addr.to_string())
        } else if let Some(addr) = self.url.strip_prefix("https://") {
            ProxyType::Https(addr.to_string())
        } else if let Some(addr) = self.url.strip_prefix("socks5://") {
            ProxyType::Socks5(addr.to_string())
        } else {
            anyhow::bail!(
                "Invalid proxy URL '{}'. Must start with http://, https://, or socks5://",
                redact_proxy_url(&self.url)
            )
        };
        // Built as the DoH client and the downloads build it, so a URL reqwest refuses (an
        // unencoded '/' in a password, say) stops startup too
        reqwest_proxy(&self.url)?;
        if let ProxyType::Socks5(_) = proxy {
            Socks5Proxy::parse(&self.url).with_context(|| {
                format!("Invalid SOCKS5 proxy URL '{}'", redact_proxy_url(&self.url))
            })?;
        } else if let Ok(url) = reqwest::Url::parse(&self.url)
            && !url.username().is_empty()
            && url.password().is_none()
        {
            anyhow::bail!(
                "Proxy URL '{}' has a user without a password; write it as user:password@",
                redact_proxy_url(&self.url)
            );
        }
        Ok(proxy)
    }
}

/// `url` without its user info, for logs and errors: a proxy URL may hold a password.
/// Everything up to the last `@` is hidden, so a password with an unencoded `/`, `?` or
/// `#` (which ends the URL's authority early) is hidden too.
pub fn redact_proxy_url(url: &str) -> String {
    let (scheme, rest) = match url.find("://") {
        Some(i) => url.split_at(i + 3),
        None => ("", url),
    };
    match rest.rfind('@') {
        Some(at) => format!("{scheme}***@{}", &rest[at + 1..]),
        None => url.to_string(),
    }
}

/// The reqwest proxy for a proxy URL. A `socks5://` proxy becomes `socks5h://`, so the
/// proxy, not the system resolver, looks up the host names sent through it.
pub fn reqwest_proxy(url: &str) -> Result<reqwest::Proxy> {
    let reqwest_url = match url.strip_prefix("socks5://") {
        Some(rest) => format!("socks5h://{rest}"),
        None => url.to_string(),
    };
    reqwest::Proxy::all(&reqwest_url)
        .with_context(|| format!("Invalid proxy URL: {}", redact_proxy_url(url)))
}

/// Parsed proxy type
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum ProxyType {
    Http(String),
    Https(String),
    Socks5(String),
}

/// Upstream DNS server configuration
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum UpstreamConfig {
    /// DNS over HTTPS
    Doh {
        /// Full URL (e.g., "https://1.1.1.1/dns-query")
        url: String,
        /// Proxy to use for this upstream (reference to [proxies.xxx])
        proxy: Option<String>,
        /// EDNS client IP mode
        #[serde(default)]
        edns_client_ip: EdnsClientIp,
        /// Rate limit: the most queries per second sent through one egress IP
        max_qps: Option<NonZeroU32>,
        /// Removed setting, read only to reject it with a pointer to the upstream order
        fallback: Option<IgnoredAny>,
    },
    /// DNS over TLS
    Dot {
        /// Server address with port (e.g., "9.9.9.9:853")
        server: String,
        /// TLS hostname for certificate verification
        hostname: String,
        /// Proxy to use for this upstream (only socks5 supported for DOT)
        proxy: Option<String>,
        /// EDNS client IP mode
        #[serde(default)]
        edns_client_ip: EdnsClientIp,
        /// Rate limit: the most queries per second sent through one egress IP
        max_qps: Option<NonZeroU32>,
        /// Removed setting, read only to reject it with a pointer to the upstream order
        fallback: Option<IgnoredAny>,
    },
}

impl UpstreamConfig {
    pub fn edns_client_ip(&self) -> &EdnsClientIp {
        match self {
            UpstreamConfig::Doh { edns_client_ip, .. } => edns_client_ip,
            UpstreamConfig::Dot { edns_client_ip, .. } => edns_client_ip,
        }
    }

    pub fn proxy(&self) -> Option<&String> {
        match self {
            UpstreamConfig::Doh { proxy, .. } => proxy.as_ref(),
            UpstreamConfig::Dot { proxy, .. } => proxy.as_ref(),
        }
    }

    pub fn max_qps(&self) -> Option<NonZeroU32> {
        match self {
            UpstreamConfig::Doh { max_qps, .. } => *max_qps,
            UpstreamConfig::Dot { max_qps, .. } => *max_qps,
        }
    }

    fn has_fallback(&self) -> bool {
        match self {
            UpstreamConfig::Doh { fallback, .. } => fallback.is_some(),
            UpstreamConfig::Dot { fallback, .. } => fallback.is_some(),
        }
    }
}

/// EDNS Client Subnet IP source
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum EdnsClientIp {
    /// Use the public (egress) IP of the direct connection, from [default] local_ip
    Local,
    /// Don't send EDNS Client Subnet
    #[default]
    None,
    /// Use the proxy's outbound IP (auto, uses the proxy configured for upstream)
    Proxy,
    /// Use a specific IP address with optional prefix (e.g., "1.2.3.4" or "120.76.0.0/14")
    #[serde(untagged)]
    Custom(EdnsSubnet),
}

/// EDNS Client Subnet with IP and optional prefix length
#[derive(Debug, Clone, PartialEq)]
pub struct EdnsSubnet {
    pub ip: IpAddr,
    pub prefix_len: Option<u8>,
}

impl<'de> Deserialize<'de> for EdnsSubnet {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;

        // Try to parse as CIDR (e.g., "120.76.0.0/14")
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let ip: IpAddr = ip_str.parse().map_err(|e| {
                serde::de::Error::custom(format!("Invalid IP address '{}': {}", ip_str, e))
            })?;
            let prefix_len: u8 = prefix_str.parse().map_err(|e| {
                serde::de::Error::custom(format!("Invalid prefix length '{}': {}", prefix_str, e))
            })?;

            // Validate prefix length
            let max_prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix_len > max_prefix {
                return Err(serde::de::Error::custom(format!(
                    "Prefix length {} exceeds maximum {} for {:?}",
                    prefix_len, max_prefix, ip
                )));
            }

            Ok(EdnsSubnet {
                ip,
                prefix_len: Some(prefix_len),
            })
        } else {
            // Parse as plain IP address
            let ip: IpAddr = s.parse().map_err(|e| {
                serde::de::Error::custom(format!("Invalid IP address '{}': {}", s, e))
            })?;
            Ok(EdnsSubnet {
                ip,
                prefix_len: None,
            })
        }
    }
}

/// Routing rule for domain matching
#[derive(Debug, Clone, Deserialize)]
pub struct Rule {
    /// Domain suffixes to match (e.g., [".cn", ".baidu.com"])
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    /// Domain keywords to match
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    /// Exact domains to match
    #[serde(default)]
    pub domain: Vec<String>,
    /// Domain list names to load from v2fly/domain-list-community
    /// (e.g., ["cn", "google", "geolocation-!cn"])
    #[serde(default)]
    pub domain_list: Vec<String>,
    /// Local file paths containing domain lists
    #[serde(default)]
    pub domain_list_file: Vec<String>,
    /// Upstream order to use when matched
    #[serde(deserialize_with = "deserialize_upstream_order")]
    pub upstream: Vec<String>,
    /// Override proxy for this rule (reference to [proxies.xxx])
    pub proxy: Option<String>,
    /// Override EDNS client IP for this rule
    pub edns_client_ip: Option<EdnsClientIp>,
}

/// Default/fallback routing configuration
#[derive(Debug, Deserialize)]
pub struct DefaultConfig {
    /// Default upstream order (used when no rule matches)
    #[serde(deserialize_with = "deserialize_upstream_order")]
    pub upstream: Vec<String>,
    /// Default proxy (optional)
    pub proxy: Option<String>,
    /// Default EDNS client IP mode
    #[serde(default)]
    pub edns_client_ip: EdnsClientIp,
    /// Public (egress) IP of the direct connection, sent by the "local" EDNS mode (required when that mode is used)
    pub local_ip: Option<IpAddr>,
    /// Ask another upstream when the default upstream's answer is outside a country
    pub geoip_check: Option<GeoIpCheck>,
}

/// `[default.geoip_check]`: when the default upstream answers with A/AAAA addresses and
/// none of them is in `country`, the query is asked again of `upstream`, and that answer is
/// the one returned.
#[derive(Debug, Deserialize)]
pub struct GeoIpCheck {
    /// Two-letter country code the answer's addresses should be in, such as "CN"
    pub country: String,
    /// Upstream order asked instead, each with its own proxy and EDNS mode
    #[serde(deserialize_with = "deserialize_upstream_order")]
    pub upstream: Vec<String>,
}

/// An upstream order: one upstream name, or a list of them tried in turn.
fn deserialize_upstream_order<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    match OneOrMany::deserialize(deserializer) {
        Ok(OneOrMany::One(name)) => Ok(vec![name]),
        Ok(OneOrMany::Many(names)) => Ok(names),
        Err(_) => Err(serde::de::Error::custom(
            "upstream must be an upstream name or a list of upstream names",
        )),
    }
}

impl Config {
    /// Load configuration from a TOML file
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = std::fs::read_to_string(path.as_ref())
            .with_context(|| format!("Failed to read config file: {:?}", path.as_ref()))?;
        Self::parse(&content)
    }

    /// Parse configuration from TOML string
    pub fn parse(content: &str) -> Result<Self> {
        let config: Config = toml::from_str(content).context("Failed to parse TOML config")?;
        config.validate()?;
        Ok(config)
    }

    /// Validate configuration
    fn validate(&self) -> Result<()> {
        // Validate GeoIP config
        self.geoip.validate()?;

        // Validate proxy URLs
        for (name, proxy) in &self.proxies {
            proxy
                .parse_url()
                .with_context(|| format!("Invalid proxy '{}'", name))?;
        }

        self.server.validate()?;

        // Check that every upstream order is valid
        for (idx, rule) in self.rules.iter().enumerate() {
            self.validate_upstream_order(&format!("Rule #{}", idx + 1), &rule.upstream)?;
            // Check proxy references in rules
            if let Some(ref proxy_name) = rule.proxy
                && !self.proxies.contains_key(proxy_name)
            {
                anyhow::bail!(
                    "Rule references unknown proxy '{}'. Available: {:?}",
                    proxy_name,
                    self.proxies.keys().collect::<Vec<_>>()
                );
            }
        }

        self.validate_upstream_order("[default]", &self.default.upstream)?;

        if let Some(check) = &self.default.geoip_check {
            if check.country.len() != 2 || !check.country.chars().all(|c| c.is_ascii_alphabetic()) {
                anyhow::bail!(
                    "default.geoip_check.country '{}' must be a two-letter country code, such as \"CN\"",
                    check.country
                );
            }
            self.validate_upstream_order("[default.geoip_check]", &check.upstream)?;
        }

        // Check proxy reference in default config
        if let Some(ref proxy_name) = self.default.proxy
            && !self.proxies.contains_key(proxy_name)
        {
            anyhow::bail!("Default proxy '{}' not found in proxies", proxy_name);
        }

        // Check proxy reference in domain_list config
        if let Some(ref proxy_name) = self.domain_list.proxy
            && !self.proxies.contains_key(proxy_name)
        {
            anyhow::bail!(
                "domain_list.proxy '{}' not found in proxies. Available: {:?}",
                proxy_name,
                self.proxies.keys().collect::<Vec<_>>()
            );
        }

        // Check proxy reference in geoip config
        if let Some(ref proxy_name) = self.geoip.proxy
            && !self.proxies.contains_key(proxy_name)
        {
            anyhow::bail!(
                "geoip.proxy '{}' not found in proxies. Available: {:?}",
                proxy_name,
                self.proxies.keys().collect::<Vec<_>>()
            );
        }

        // The query log stores passed-over upstreams as "name: reason, ..." and reads the
        // first name back up to the ':', so a name holding either separator would be cut.
        if let Some(name) = self.upstreams.keys().find(|name| name.contains([':', ','])) {
            anyhow::bail!("Upstream name '{}' must not contain ':' or ','", name);
        }

        // Check proxy references in upstreams
        for (name, upstream) in &self.upstreams {
            if let Some(proxy_name) = upstream.proxy()
                && !self.proxies.contains_key(proxy_name)
            {
                anyhow::bail!(
                    "Upstream '{}' references unknown proxy '{}'. Available: {:?}",
                    name,
                    proxy_name,
                    self.proxies.keys().collect::<Vec<_>>()
                );
            }
        }

        // A DoT upstream connects only through SOCKS5. Checked here, before any download,
        // with the same choice of proxy the router makes: the rule's or [default]'s, else
        // the upstream's own (the GeoIP check's upstreams always use their own).
        for (idx, rule) in self.rules.iter().enumerate() {
            self.validate_dot_proxies(
                &format!("Rule #{}", idx + 1),
                &rule.upstream,
                rule.proxy.as_ref(),
            )?;
        }
        self.validate_dot_proxies(
            "[default]",
            &self.default.upstream,
            self.default.proxy.as_ref(),
        )?;
        if let Some(check) = &self.default.geoip_check {
            self.validate_dot_proxies("[default.geoip_check]", &check.upstream, None)?;
        }

        if let Some(name) = self
            .upstreams
            .iter()
            .find_map(|(name, upstream)| upstream.has_fallback().then_some(name))
        {
            anyhow::bail!(
                "Upstream '{}' sets fallback, which was removed; list the upstreams in order \
                 in the rule's upstream instead, such as upstream = [\"{}\", \"other\"]",
                name,
                name
            );
        }

        if let Some(web) = &self.web {
            web.validate()?;
        }

        // "local" ECS mode sends [default] local_ip, so it must be set
        if self.default.local_ip.is_none() {
            let uses_local = self
                .upstreams
                .iter()
                .filter(|(_, upstream)| *upstream.edns_client_ip() == EdnsClientIp::Local)
                .map(|(name, _)| format!("upstream '{}'", name))
                .chain(
                    self.rules
                        .iter()
                        .enumerate()
                        .filter(|(_, rule)| rule.edns_client_ip == Some(EdnsClientIp::Local))
                        .map(|(idx, _)| format!("rule #{}", idx + 1)),
                )
                .chain(
                    (self.default.edns_client_ip == EdnsClientIp::Local)
                        .then(|| "[default]".to_string()),
                )
                .next();
            if let Some(location) = uses_local {
                anyhow::bail!(
                    "{} uses edns_client_ip = \"local\" but [default] local_ip is not set; \
                     set it to your public (egress) IP",
                    location
                );
            }
        }

        Ok(())
    }

    /// Check an upstream order: not empty, each name a known upstream, none twice.
    fn validate_upstream_order(&self, owner: &str, order: &[String]) -> Result<()> {
        if order.is_empty() {
            anyhow::bail!("{} has an empty upstream list", owner);
        }
        let mut seen = HashSet::new();
        for name in order {
            if !self.upstreams.contains_key(name) {
                anyhow::bail!(
                    "{} references unknown upstream '{}'. Available: {:?}",
                    owner,
                    name,
                    self.upstreams.keys().collect::<Vec<_>>()
                );
            }
            if !seen.insert(name) {
                anyhow::bail!("{} lists upstream '{}' twice", owner, name);
            }
        }
        Ok(())
    }

    /// Check that no DoT upstream in `order` goes through a proxy other than SOCKS5, with
    /// `proxy_override` (a rule's or [default]'s) in place of the upstream's own. The proxy
    /// and upstream names are known to exist.
    fn validate_dot_proxies(
        &self,
        owner: &str,
        order: &[String],
        proxy_override: Option<&String>,
    ) -> Result<()> {
        for name in order {
            let upstream = &self.upstreams[name];
            let Some(proxy_name) = proxy_override.or_else(|| upstream.proxy()) else {
                continue;
            };
            if !matches!(upstream, UpstreamConfig::Dot { .. }) {
                continue;
            }
            if !matches!(self.proxies[proxy_name].parse_url()?, ProxyType::Socks5(_)) {
                anyhow::bail!(
                    "{}: DoT upstream '{}' cannot use proxy '{}': DoT supports only socks5:// proxies",
                    owner,
                    name,
                    proxy_name
                );
            }
        }
        Ok(())
    }

    /// Get the EDNS Client Subnet based on the mode
    pub fn resolve_edns_subnet(
        &self,
        mode: &EdnsClientIp,
        proxy_name: Option<&str>,
    ) -> Option<EdnsSubnet> {
        match mode {
            EdnsClientIp::None => None,
            EdnsClientIp::Local => self.default.local_ip.map(|ip| EdnsSubnet {
                ip,
                prefix_len: None,
            }),
            EdnsClientIp::Proxy => {
                // Use the proxy's outbound IP
                proxy_name
                    .and_then(|name| self.proxies.get(name))
                    .map(|p| EdnsSubnet {
                        ip: p.outbound_ip,
                        prefix_len: None,
                    })
            }
            EdnsClientIp::Custom(subnet) => Some(subnet.clone()),
        }
    }

    /// Get proxy config by name
    #[allow(dead_code)]
    pub fn get_proxy(&self, name: &str) -> Option<&ProxyConfig> {
        self.proxies.get(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_config() {
        let toml = r#"
[server]
listen = "127.0.0.1:5353"
log_level = "debug"

[geoip]
path = "/path/to/GeoLite2-Country.mmdb"

[proxies.hk]
url = "http://127.0.0.1:8080"
outbound_ip = "1.2.3.4"
description = "Hong Kong proxy"

[proxies.us]
url = "socks5://127.0.0.1:1080"
outbound_ip = "5.6.7.8"

[upstreams.cloudflare]
type = "doh"
url = "https://1.1.1.1/dns-query"
proxy = "us"
edns_client_ip = "proxy"

[upstreams.alidns]
type = "doh"
url = "https://dns.alidns.com/dns-query"
edns_client_ip = "local"

[upstreams.quad9]
type = "dot"
server = "9.9.9.9:853"
hostname = "dns.quad9.net"
proxy = "us"

[[rules]]
domain_suffix = [".cn", ".baidu.com"]
upstream = "alidns"

[[rules]]
domain = ["google.com"]
domain_keyword = ["github"]
upstream = "cloudflare"
proxy = "hk"
edns_client_ip = "proxy"

[default]
upstream = "cloudflare"
proxy = "us"
edns_client_ip = "proxy"
local_ip = "203.0.113.10"
"#;

        let config = Config::parse(toml).unwrap();
        assert_eq!(config.server.listen[0].port(), 5353);
        assert_eq!(config.upstreams.len(), 3);
        assert_eq!(config.proxies.len(), 2);
        assert_eq!(config.rules.len(), 2);

        // Test default config
        assert_eq!(config.default.upstream, ["cloudflare"]);
        assert_eq!(config.default.proxy, Some("us".to_string()));

        // Test proxy resolution
        let us_subnet = config.resolve_edns_subnet(&EdnsClientIp::Proxy, Some("us"));
        assert_eq!(us_subnet.map(|s| s.ip), Some("5.6.7.8".parse().unwrap()));
    }

    #[test]
    fn test_proxy_url_parsing() {
        let http_proxy = ProxyConfig {
            url: "http://127.0.0.1:8080".to_string(),
            outbound_ip: "1.2.3.4".parse().unwrap(),
            description: None,
        };
        assert!(matches!(
            http_proxy.parse_url().unwrap(),
            ProxyType::Http(_)
        ));

        let socks5_proxy = ProxyConfig {
            url: "socks5://127.0.0.1:1080".to_string(),
            outbound_ip: "1.2.3.4".parse().unwrap(),
            description: None,
        };
        assert!(matches!(
            socks5_proxy.parse_url().unwrap(),
            ProxyType::Socks5(_)
        ));
    }

    #[test]
    fn test_invalid_proxy_reference() {
        let toml = r#"
[server]
listen = "127.0.0.1:53"

[geoip]
path = "/path/to/db.mmdb"

[upstreams.alidns]
type = "doh"
url = "https://dns.alidns.com/dns-query"
proxy = "nonexistent"

[default]
upstream = "alidns"
"#;

        let result = Config::parse(toml);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("nonexistent"));
    }

    #[test]
    fn test_invalid_upstream_reference() {
        let toml = r#"
[server]
listen = "127.0.0.1:53"

[geoip]
path = "/path/to/db.mmdb"

[upstreams.alidns]
type = "doh"
url = "https://dns.alidns.com/dns-query"

[[rules]]
domain_suffix = [".cn"]
upstream = "nonexistent"

[default]
upstream = "alidns"
"#;

        let result = Config::parse(toml);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("nonexistent"));
    }

    #[test]
    fn test_simple_config() {
        // Test minimal config with just default upstream
        let toml = r#"
[server]
listen = "127.0.0.1:53"

[geoip]
path = "/path/to/db.mmdb"

[upstreams.cloudflare]
type = "doh"
url = "https://1.1.1.1/dns-query"

[default]
upstream = "cloudflare"
"#;

        let config = Config::parse(toml).unwrap();
        assert_eq!(config.default.upstream, ["cloudflare"]);
        assert_eq!(config.default.proxy, None);
    }

    fn parse_with_edns(
        upstream_edns: &str,
        rule_edns: &str,
        default_extra: &str,
    ) -> Result<Config> {
        Config::parse(&format!(
            r#"
[server]
listen = "127.0.0.1:53"

[geoip]
path = "/path/to/db.mmdb"

[upstreams.alidns]
type = "doh"
url = "https://dns.alidns.com/dns-query"
{upstream_edns}

[[rules]]
domain_suffix = [".cn"]
upstream = "alidns"
{rule_edns}

[default]
upstream = "alidns"
{default_extra}
"#
        ))
    }

    #[test]
    fn local_edns_requires_local_ip() {
        let cases = [
            (r#"edns_client_ip = "local""#, "", "", "upstream 'alidns'"),
            ("", r#"edns_client_ip = "local""#, "", "rule #1"),
            ("", "", r#"edns_client_ip = "local""#, "[default]"),
        ];
        for (upstream_edns, rule_edns, default_extra, location) in cases {
            let err = parse_with_edns(upstream_edns, rule_edns, default_extra)
                .unwrap_err()
                .to_string();
            assert!(err.contains(location), "{err}");
            assert!(err.contains("local_ip"), "{err}");
        }
    }

    #[test]
    fn local_edns_uses_local_ip() {
        let config = parse_with_edns(
            r#"edns_client_ip = "local""#,
            "",
            "local_ip = \"203.0.113.10\"",
        )
        .unwrap();
        let subnet = config.resolve_edns_subnet(&EdnsClientIp::Local, None);
        assert_eq!(subnet.map(|s| s.ip), Some("203.0.113.10".parse().unwrap()));
    }

    fn parse_with_web(web: &str) -> Result<Config> {
        Config::parse(&format!(
            r#"
[server]
listen = "127.0.0.1:53"

[geoip]
path = "/path/to/db.mmdb"

[upstreams.alidns]
type = "doh"
url = "https://dns.alidns.com/dns-query"

[default]
upstream = "alidns"

{web}
"#
        ))
    }

    fn parse_with_geoip_check(check: &str) -> Result<Config> {
        Config::parse(&format!(
            r#"
[server]
listen = "127.0.0.1:53"

[geoip]
path = "/path/to/db.mmdb"

[upstreams.alidns]
type = "doh"
url = "https://223.5.5.5/dns-query"

[upstreams.cloudflare]
type = "doh"
url = "https://1.1.1.1/dns-query"

[default]
upstream = "alidns"

[default.geoip_check]
{check}
"#
        ))
    }

    #[test]
    fn geoip_check_parses_country_and_upstream() {
        let config = parse_with_geoip_check("country = \"CN\"\nupstream = \"cloudflare\"").unwrap();
        let check = config.default.geoip_check.unwrap();
        assert_eq!(
            (check.country.as_str(), check.upstream.as_slice()),
            ("CN", ["cloudflare".to_string()].as_slice())
        );
    }

    #[test]
    fn a_proxy_url_is_logged_without_its_credentials() {
        for (url, shown) in [
            (
                "socks5://alice:s3cret@10.0.0.1:1080",
                "socks5://***@10.0.0.1:1080",
            ),
            ("http://a:p@ss@10.0.0.1:8080", "http://***@10.0.0.1:8080"),
            (
                "http://user:pa/ss?#@10.0.0.1:8080",
                "http://***@10.0.0.1:8080",
            ),
            ("socks5://10.0.0.1:1080", "socks5://10.0.0.1:1080"),
            ("alice:s3cret@10.0.0.1", "***@10.0.0.1"),
        ] {
            assert_eq!(redact_proxy_url(url), shown);
        }
        for url in [
            "socks5://alice:s3cret@[bad",
            "http://user:s3/cret@10.0.0.1:8080",
        ] {
            let error = format!("{:#}", reqwest_proxy(url).unwrap_err());
            assert!(!error.contains("s3"), "{error}");
        }
    }

    #[test]
    fn a_dot_upstream_routed_through_a_non_socks5_proxy_is_rejected() {
        let base = "[server]\nlisten = \"127.0.0.1:53\"\n\n[geoip]\npath = \"/db.mmdb\"\n\n\
                    [proxies.web]\nurl = \"http://127.0.0.1:8080\"\noutbound_ip = \"192.0.2.1\"\n\n\
                    [proxies.sock]\nurl = \"socks5://127.0.0.1:1080\"\noutbound_ip = \"192.0.2.1\"\n\n\
                    [upstreams.doh]\ntype = \"doh\"\nurl = \"https://1.1.1.1/dns-query\"\n\n\
                    [upstreams.dot]\ntype = \"dot\"\nserver = \"1.1.1.1:853\"\n\
                    hostname = \"one.one.one.one\"\n";
        for (setup, expected) in [
            (
                "[[rules]]\ndomain = [\"a.test\"]\nupstream = [\"doh\", \"dot\"]\n\
                 proxy = \"web\"\n\n[default]\nupstream = \"doh\"\n",
                Some("Rule #1: DoT upstream 'dot' cannot use proxy 'web'"),
            ),
            (
                "[default]\nupstream = \"dot\"\nproxy = \"web\"\n",
                Some("[default]: DoT upstream 'dot' cannot use proxy 'web'"),
            ),
            (
                "[default]\nupstream = \"doh\"\nproxy = \"web\"\n\n\
                 [default.geoip_check]\ncountry = \"CN\"\nupstream = \"dot\"\n",
                None,
            ),
            (
                "[default]\nupstream = [\"doh\", \"dot\"]\nproxy = \"sock\"\n",
                None,
            ),
        ] {
            let result = Config::parse(&format!("{base}{setup}"));
            match expected {
                Some(expected) => {
                    let err = result.unwrap_err().to_string();
                    assert!(err.contains(expected), "{err}");
                }
                None => {
                    result.unwrap();
                }
            }
        }
        // The upstream's own proxy, used where nothing overrides it
        let own = base.replace("hostname = ", "proxy = \"web\"\nhostname = ");
        let err = Config::parse(&format!(
            "{own}[default.geoip_check]\ncountry = \"CN\"\nupstream = \"dot\"\n\n\
             [default]\nupstream = \"doh\"\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("[default.geoip_check]: DoT upstream 'dot'"),
            "{err}"
        );
    }

    #[test]
    fn a_proxy_url_with_credentials_a_proxy_would_refuse_is_rejected() {
        for (url, refused) in [
            ("http://alice@127.0.0.1:8080", true),
            ("socks5://alice@127.0.0.1:1080", true),
            ("socks5://:pw@127.0.0.1:1080", true),
            (
                format!("socks5://{}:pw@127.0.0.1:1080", "a".repeat(256)).as_str(),
                true,
            ),
            ("ftp://alice@127.0.0.1:21", true),
            ("http://user:pa/ss@10.0.0.1:8080", true),
            ("socks5://alice:s3cret@127.0.0.1:1080", false),
            ("http://127.0.0.1:8080", false),
        ] {
            let proxy = ProxyConfig {
                url: url.to_string(),
                outbound_ip: "192.0.2.1".parse().unwrap(),
                description: None,
            };
            let result = proxy.parse_url();
            assert_eq!(result.is_err(), refused, "{url}: {result:?}");
            // A wrong scheme is the error, not the missing password
            if url.starts_with("ftp") {
                let err = result.unwrap_err().to_string();
                assert!(err.contains("Must start with"), "{err}");
            }
        }
    }

    #[test]
    fn an_upstream_name_with_a_colon_or_comma_is_rejected() {
        for name in ["dns:west", "dns,west"] {
            let toml = format!(
                "[server]\nlisten = \"127.0.0.1:53\"\n\n[geoip]\npath = \"/path/to/db.mmdb\"\n\n\
                 [upstreams.\"{name}\"]\ntype = \"doh\"\nurl = \"https://1.1.1.1/dns-query\"\n\n\
                 [default]\nupstream = \"{name}\"\n"
            );
            let err = Config::parse(&toml).unwrap_err().to_string();
            assert!(err.contains(name), "{err}");
        }
    }

    #[test]
    fn geoip_check_rejects_a_bad_country_or_unknown_upstream() {
        for (check, expected) in [
            (
                "country = \"China\"\nupstream = \"cloudflare\"",
                "two-letter",
            ),
            ("country = \"C1\"\nupstream = \"cloudflare\"", "two-letter"),
            (
                "country = \"CN\"\nupstream = \"missing\"",
                "unknown upstream 'missing'",
            ),
        ] {
            let err = parse_with_geoip_check(check).unwrap_err().to_string();
            assert!(err.contains(expected), "{err}");
        }
    }

    #[test]
    fn web_is_off_without_a_web_section() {
        assert!(parse_with_web("").unwrap().web.is_none());
    }

    #[test]
    fn web_section_defaults_to_loopback_seven_days_and_no_auth() {
        let config = parse_with_web("[web]").unwrap();
        let web = config.web.unwrap();
        assert_eq!(web.listen, "127.0.0.1:8053".parse().unwrap());
        assert_eq!(web.retention_days, 7);
        assert_eq!(web.credentials(), None);
    }

    #[test]
    fn web_credentials_need_both_username_and_password() {
        let err = parse_with_web("[web]\nusername = \"admin\"")
            .unwrap_err()
            .to_string();
        assert!(err.contains("username and web.password"), "{err}");

        let config = parse_with_web("[web]\nusername = \"admin\"\npassword = \"secret\"").unwrap();
        assert_eq!(config.web.unwrap().credentials(), Some(("admin", "secret")));
    }

    #[test]
    fn web_retention_days_must_be_1_to_90() {
        for days in [0, 91] {
            let err = parse_with_web(&format!("[web]\nretention_days = {days}"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("retention_days"), "{err}");
        }
        assert!(parse_with_web("[web]\nretention_days = 90").is_ok());
    }

    /// Three upstreams a, b, and c with the given extra lines each.
    fn parse_with_limits(a: &str, b: &str, c: &str) -> Result<Config> {
        Config::parse(&format!(
            r#"
[server]
listen = "127.0.0.1:53"

[geoip]
path = "/path/to/db.mmdb"

[upstreams.a]
type = "doh"
url = "https://223.5.5.5/dns-query"
{a}

[upstreams.b]
type = "dot"
server = "1.12.12.12:853"
hostname = "dot.pub"
{b}

[upstreams.c]
type = "doh"
url = "https://1.1.1.1/dns-query"
{c}

[default]
upstream = "a"
"#
        ))
    }

    #[test]
    fn rate_limit_parses_on_doh_and_dot() {
        let config = parse_with_limits("max_qps = 20", "max_qps = 15", "").unwrap();
        let limit = |name: &str| config.upstreams[name].max_qps().map(NonZeroU32::get);
        assert_eq!(
            (limit("a"), limit("b"), limit("c")),
            (Some(20), Some(15), None)
        );
        assert!(
            format!(
                "{:#}",
                parse_with_limits("max_qps = 0", "", "").unwrap_err()
            )
            .contains("nonzero")
        );
    }

    #[test]
    fn a_leftover_fallback_fails_startup_with_a_pointer_to_the_upstream_order() {
        let err = format!(
            "{:#}",
            parse_with_limits("max_qps = 5\nfallback = \"b\"", "", "").unwrap_err()
        );
        assert!(
            err.contains("Upstream 'a' sets fallback, which was removed"),
            "{err}"
        );
        assert!(err.contains("upstream = [\"a\", \"other\"]"), "{err}");
    }

    /// Upstreams a, b, and c, and one rule with `upstream` set to `order`.
    fn parse_with_order(order: &str) -> Result<Config> {
        Config::parse(&format!(
            r#"
[server]
listen = "127.0.0.1:53"

[geoip]
path = "/path/to/db.mmdb"

[upstreams.a]
type = "doh"
url = "https://223.5.5.5/dns-query"

[upstreams.b]
type = "doh"
url = "https://1.12.12.12/dns-query"

[[rules]]
domain = ["x.test"]
upstream = {order}

[default]
upstream = "a"
"#
        ))
    }

    #[test]
    fn upstream_takes_one_name_or_a_list_in_order() {
        assert_eq!(parse_with_order("\"b\"").unwrap().rules[0].upstream, ["b"]);
        assert_eq!(
            parse_with_order("[\"b\", \"a\"]").unwrap().rules[0].upstream,
            ["b", "a"]
        );
    }

    #[test]
    fn a_bad_upstream_order_is_rejected() {
        for (order, expected) in [
            ("[]", "Rule #1 has an empty upstream list"),
            ("[\"a\", \"a\"]", "Rule #1 lists upstream 'a' twice"),
            (
                "[\"a\", \"nope\"]",
                "Rule #1 references unknown upstream 'nope'",
            ),
            (
                "5",
                "upstream must be an upstream name or a list of upstream names",
            ),
        ] {
            let err = format!("{:#}", parse_with_order(order).unwrap_err());
            assert!(err.contains(expected), "{expected}: {err}");
        }
    }

    #[test]
    fn attempt_timeout_defaults_to_two_seconds_and_must_stay_below_the_upstream_timeout() {
        let with = |line: &str| {
            Config::parse(&format!(
                "[server]\n{line}\n[geoip]\npath = \"/x.mmdb\"\n[upstreams.a]\ntype = \"doh\"\nurl = \"https://a.invalid/dns-query\"\n[default]\nupstream = \"a\"\n"
            ))
        };
        assert_eq!(with("").unwrap().server.attempt_timeout_ms, 2000);
        assert_eq!(
            with("attempt_timeout_ms = 9999")
                .unwrap()
                .server
                .attempt_timeout_ms,
            9999
        );
        for bad in [0, 10_000] {
            let err = format!(
                "{:#}",
                with(&format!("attempt_timeout_ms = {bad}")).unwrap_err()
            );
            assert!(err.contains("between 1 and 9999"), "{err}");
        }
    }
}

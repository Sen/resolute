//! DNS routing engine with rule-based upstream selection.

use anyhow::{Context, Result};
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{info, trace, warn};

use crate::cache::DnsCache;
use crate::config::{Config, EdnsClientIp, EdnsSubnet, ProxyConfig, Rule, UpstreamConfig};
use crate::domain_list::{DomainList, DomainListLoader, DomainMatcher, normalize_name};
use crate::edns::{add_edns_client_subnet, extract_response_ips};
use crate::geoip::GeoIpLookup;
use crate::upstream::{self, UpstreamClient};

/// Where a query goes once routed: an upstream client plus the ECS to attach.
/// Built once at startup for every rule and for the default.
struct Route {
    upstream_name: String,
    proxy_name: Option<String>,
    edns_subnet: Option<EdnsSubnet>,
    client: Arc<dyn UpstreamClient>,
}

impl Route {
    /// Attach this route's ECS (the only place ECS is added) and send the query.
    async fn query(&self, mut message: Message) -> Result<Message> {
        if let Some(subnet) = &self.edns_subnet {
            add_edns_client_subnet(&mut message, subnet);
        }
        self.client.query(message).await
    }
}

/// Information about how a rule was matched
#[derive(Debug, Clone)]
pub struct MatchInfo {
    /// Match type (domain, domain_suffix, domain_keyword, domain_regexp)
    pub match_type: String,
    /// The value that matched
    pub matched_value: String,
    /// Rule index (1-based for display)
    pub rule_index: usize,
}

/// Compiled rule: every domain it matches and its route
struct CompiledRule {
    /// The rule's own domain / domain_suffix / domain_keyword plus its loaded lists
    domains: DomainMatcher,
    /// Rule index (for logging)
    rule_index: usize,
    route: Route,
}

/// Builds the client for an upstream: `(label, upstream, proxy) -> client`.
type Connect<'a> = dyn FnMut(String, &UpstreamConfig, Option<&ProxyConfig>) -> Result<Arc<dyn UpstreamClient>>
    + 'a;

/// The routing table: rules in order, then the default route.
struct Routes {
    rules: Vec<CompiledRule>,
    default: Route,
}

impl Routes {
    /// Compile every rule and the default into a `Route`. `domain_lists[i]` holds the
    /// loaded domain lists of `config.rules[i]`, merged here with the rule's own entries.
    /// Clients are shared per (upstream, proxy).
    fn compile(
        config: &Config,
        domain_lists: Vec<DomainList>,
        connect: &mut Connect,
    ) -> Result<Self> {
        let mut clients = HashMap::new();
        let mut rules = Vec::new();
        for (idx, (rule, loaded_domains)) in config.rules.iter().zip(domain_lists).enumerate() {
            let route = build_route(
                config,
                &rule.upstream,
                rule.proxy.as_ref(),
                rule.edns_client_ip.as_ref(),
                &mut clients,
                connect,
            )?;
            rules.push(CompiledRule {
                domains: DomainMatcher::new(rule_domains(rule, loaded_domains)),
                rule_index: idx + 1, // 1-based for display
                route,
            });
        }
        // The default's EDNS mode always comes from [default], never from the upstream.
        let default = build_route(
            config,
            &config.default.upstream,
            config.default.proxy.as_ref(),
            Some(&config.default.edns_client_ip),
            &mut clients,
            connect,
        )?;
        Ok(Self { rules, default })
    }

    /// Pick the route for a query: the first matching rule, else the default.
    fn select(&self, query_name: &str) -> (&Route, Option<MatchInfo>) {
        self.match_domain_rules(query_name)
            .unwrap_or((&self.default, None))
    }

    fn match_domain_rules(&self, query_name: &str) -> Option<(&Route, Option<MatchInfo>)> {
        let name = normalize_name(query_name);
        self.rules.iter().find_map(|compiled| {
            let hit = compiled.domains.matches(&name)?;
            let info = MatchInfo {
                match_type: hit.kind.to_string(),
                matched_value: hit.value.to_string(),
                rule_index: compiled.rule_index,
            };
            Some((&compiled.route, Some(info)))
        })
    }
}

/// A rule's own domain entries merged with its loaded domain lists.
fn rule_domains(rule: &Rule, loaded: DomainList) -> DomainList {
    let mut list = DomainList {
        domains: rule.domain.clone(),
        domain_suffixes: rule.domain_suffix.clone(),
        keywords: rule.domain_keyword.clone(),
        regexps: Vec::new(),
    };
    list.merge(loaded);
    list
}

/// Build one route. Rule and default share this: an override wins over the upstream's
/// own proxy / EDNS mode.
fn build_route(
    config: &Config,
    upstream_name: &str,
    proxy_override: Option<&String>,
    edns_override: Option<&EdnsClientIp>,
    clients: &mut HashMap<(String, Option<String>), Arc<dyn UpstreamClient>>,
    connect: &mut Connect,
) -> Result<Route> {
    let upstream = config
        .upstreams
        .get(upstream_name)
        .with_context(|| format!("Upstream '{}' not found", upstream_name))?;
    let proxy_name = proxy_override.or(upstream.proxy()).cloned();
    let edns_mode = edns_override.unwrap_or(upstream.edns_client_ip());
    let edns_subnet = config.resolve_edns_subnet(edns_mode, proxy_name.as_deref());

    let key = (upstream_name.to_string(), proxy_name.clone());
    let client = match clients.get(&key) {
        Some(client) => client.clone(),
        None => {
            let via = proxy_name.as_deref().unwrap_or("direct");
            let proxy_config = proxy_name
                .as_ref()
                .and_then(|name| config.proxies.get(name));
            let client = connect(format!("{}@{}", upstream_name, via), upstream, proxy_config)?;
            info!("Initialized upstream: {} via {}", upstream_name, via);
            clients.insert(key, client.clone());
            client
        }
    };

    Ok(Route {
        upstream_name: upstream_name.to_string(),
        proxy_name,
        edns_subnet,
        client,
    })
}

/// Load each rule's domain lists (geosite names may download over the network).
async fn load_domain_lists(config: &Config) -> Vec<DomainList> {
    // Get proxy URL if configured
    let domain_list_proxy_url = config
        .domain_list
        .proxy
        .as_ref()
        .and_then(|name| config.proxies.get(name))
        .map(|p| p.url.clone());

    let mut loader = DomainListLoader::new(
        config.domain_list.url.clone(),
        domain_list_proxy_url,
        config.domain_list.get_cache_dir(),
        config.domain_list.update_interval_hours,
    );

    let mut domain_lists = Vec::new();
    for (idx, rule) in config.rules.iter().enumerate() {
        let mut loaded_domains = DomainList::new();

        // Load from domain_list (geosite names like "cn", "google")
        for name in &rule.domain_list {
            match loader.load(name).await {
                Ok(list) => {
                    info!(
                        "Rule #{}: Loaded domain list '{}': {} rules",
                        idx + 1,
                        name,
                        list.len()
                    );
                    loaded_domains.merge(list);
                }
                Err(e) => {
                    warn!(
                        "Rule #{}: Failed to load domain list '{}': {}",
                        idx + 1,
                        name,
                        e
                    );
                }
            }
        }

        // Load from local files
        for path in &rule.domain_list_file {
            match loader.load_file(path) {
                Ok(list) => {
                    info!(
                        "Rule #{}: Loaded domain list file '{}': {} rules",
                        idx + 1,
                        path,
                        list.len()
                    );
                    loaded_domains.merge(list);
                }
                Err(e) => {
                    warn!(
                        "Rule #{}: Failed to load domain list file '{}': {}",
                        idx + 1,
                        path,
                        e
                    );
                }
            }
        }

        domain_lists.push(loaded_domains);
    }
    domain_lists
}

/// DNS Router that handles rule matching and upstream selection
pub struct Router {
    routes: Routes,
    geoip: Arc<GeoIpLookup>,
    /// DNS response cache
    cache: DnsCache,
}

impl Router {
    /// Build the router from configuration: connects upstreams and loads domain lists.
    pub async fn from_config(config: Config, geoip: GeoIpLookup) -> Result<Self> {
        let domain_lists = load_domain_lists(&config).await;
        let routes = Routes::compile(&config, domain_lists, &mut upstream::connect)?;

        // Initialize DNS cache
        let cache = DnsCache::new(config.cache.clone());
        if config.cache.enabled {
            info!(
                "DNS cache enabled: max_entries={}, min_ttl={}s, max_ttl={}s",
                config.cache.max_entries, config.cache.min_ttl, config.cache.max_ttl
            );
        } else {
            info!("DNS cache disabled");
        }

        Ok(Self {
            routes,
            geoip: Arc::new(geoip),
            cache,
        })
    }

    /// Resolve a DNS query
    pub async fn resolve(&self, request: &Message) -> Result<Message> {
        // Extract query name
        let query = request
            .queries()
            .first()
            .context("No query in DNS message")?;
        let query_name = query.name().to_string();
        let query_type = query.query_type();

        trace!("Resolving {} {:?}", query_name, query_type);

        // Check cache first
        if let Some(cached_response) = self.cache.lookup(request).await {
            self.log_cache_hit(&query_name, query_type, &cached_response);
            return Ok(cached_response);
        }

        let (route, match_info) = self.routes.select(&query_name);
        let response = self
            .query_upstream(request, route, match_info.as_ref())
            .await?;

        // Cache the response
        self.cache.store(request, &response).await;

        Ok(response)
    }

    /// Get cache statistics
    #[allow(dead_code)]
    pub fn cache_stats(&self) -> crate::cache::CacheStats {
        self.cache.stats()
    }

    /// Query an upstream DNS server
    async fn query_upstream(
        &self,
        request: &Message,
        route: &Route,
        match_info: Option<&MatchInfo>,
    ) -> Result<Message> {
        // Extract query info for logging
        let query_name = request
            .queries()
            .first()
            .map(|q| q.name().to_string())
            .unwrap_or_else(|| "?".to_string());
        let query_type = request
            .queries()
            .first()
            .map(|q| q.query_type())
            .unwrap_or(RecordType::A);

        let mut response = route.query(request.clone()).await?;

        // Ensure response has correct ID
        response.set_id(request.id());

        // Log the query result
        self.log_query_result(&query_name, query_type, route, match_info, &response);

        Ok(response)
    }

    /// Log query result with IPs and country codes
    fn log_query_result(
        &self,
        query_name: &str,
        query_type: RecordType,
        route: &Route,
        match_info: Option<&MatchInfo>,
        response: &Message,
    ) {
        let ips = extract_response_ips(response);

        // Format IPs with country codes
        let ips_with_geo: Vec<String> = ips
            .iter()
            .map(|ip| {
                let country = self
                    .geoip
                    .lookup_country(*ip)
                    .unwrap_or_else(|| "??".to_string());
                format!("{}({})", ip, country)
            })
            .collect();

        let result_str = if ips_with_geo.is_empty() {
            // No A/AAAA records, show response code
            format!("{:?}", response.response_code())
        } else {
            ips_with_geo.join(", ")
        };

        let proxy_str = route.proxy_name.as_deref().unwrap_or("direct");
        let edns_str = route
            .edns_subnet
            .as_ref()
            .map(|s| {
                if let Some(prefix) = s.prefix_len {
                    format!("{}/{}", s.ip, prefix)
                } else {
                    s.ip.to_string()
                }
            })
            .unwrap_or_else(|| "none".to_string());

        // Format match info
        let match_str = match_info
            .map(|m| format!("rule#{} {}:{}", m.rule_index, m.match_type, m.matched_value))
            .unwrap_or_else(|| "default".to_string());

        info!(
            "{} {:?} [{}] -> {} via {} [ECS:{}] => {}",
            query_name.trim_end_matches('.'),
            query_type,
            match_str,
            route.upstream_name,
            proxy_str,
            edns_str,
            result_str
        );
    }

    /// Log cache hit with IPs and country codes
    fn log_cache_hit(&self, query_name: &str, query_type: RecordType, response: &Message) {
        let ips = extract_response_ips(response);

        // Format IPs with country codes
        let ips_with_geo: Vec<String> = ips
            .iter()
            .map(|ip| {
                let country = self
                    .geoip
                    .lookup_country(*ip)
                    .unwrap_or_else(|| "??".to_string());
                format!("{}({})", ip, country)
            })
            .collect();

        let result_str = if ips_with_geo.is_empty() {
            format!("{:?}", response.response_code())
        } else {
            ips_with_geo.join(", ")
        };

        info!(
            "{} {:?} [CACHE] => {}",
            query_name.trim_end_matches('.'),
            query_type,
            result_str
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edns::extract_edns_client_subnet;
    use async_trait::async_trait;
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;
    use std::sync::Mutex;

    /// Records each query it receives as (client label, message) and echoes it back.
    struct FakeUpstream {
        label: String,
        seen: Arc<Mutex<Vec<(String, Message)>>>,
    }

    #[async_trait]
    impl UpstreamClient for FakeUpstream {
        async fn query(&self, message: Message) -> Result<Message> {
            self.seen
                .lock()
                .unwrap()
                .push((self.label.clone(), message.clone()));
            Ok(message)
        }

        fn name(&self) -> &str {
            &self.label
        }
    }

    const CONFIG: &str = r#"
[server]
listen = "127.0.0.1:5353"

[geoip]
path = "/unused.mmdb"

[proxies.p1]
url = "socks5://127.0.0.1:1080"
outbound_ip = "198.51.100.1"

[proxies.p2]
url = "socks5://127.0.0.1:1081"
outbound_ip = "198.51.100.2"

[upstreams.up]
type = "doh"
url = "https://upstream.invalid/dns-query"
proxy = "p1"
edns_client_ip = "proxy"

[[rules]]
domain = ["inherit.test"]
upstream = "up"

[[rules]]
domain = ["override.test"]
upstream = "up"
proxy = "p2"
edns_client_ip = "203.0.113.0/24"

[[rules]]
domain_suffix = [".same.test"]
upstream = "up"

[default]
upstream = "up"
"#;

    /// Compile CONFIG with fake upstreams; returns the routes, the labels of every
    /// client created, and the log of queries the fakes received.
    fn compile() -> (Routes, Vec<String>, Arc<Mutex<Vec<(String, Message)>>>) {
        let config = Config::parse(CONFIG).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut connected = Vec::new();
        let mut connect = |label: String, _: &UpstreamConfig, _: Option<&ProxyConfig>| {
            connected.push(label.clone());
            Ok(Arc::new(FakeUpstream {
                label,
                seen: seen.clone(),
            }) as Arc<dyn UpstreamClient>)
        };
        let lists = vec![DomainList::new(); config.rules.len()];
        let routes = Routes::compile(&config, lists, &mut connect).unwrap();
        (routes, connected, seen)
    }

    /// Route `name` and send it upstream; returns (client label, ECS the upstream saw, rule index).
    async fn send(
        routes: &Routes,
        seen: &Mutex<Vec<(String, Message)>>,
        name: &str,
    ) -> (String, Option<String>, Option<usize>) {
        let mut message = Message::new();
        message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        let (route, info) = routes.select(name);
        route.query(message).await.unwrap();
        let (label, sent) = seen.lock().unwrap().pop().unwrap();
        let ecs = extract_edns_client_subnet(&sent)
            .map(|s| format!("{}/{}", s.addr(), s.source_prefix()));
        (label, ecs, info.map(|i| i.rule_index))
    }

    #[tokio::test]
    async fn test_rule_without_override_uses_upstream_proxy_and_ecs() {
        let (routes, _, seen) = compile();
        assert_eq!(
            send(&routes, &seen, "inherit.test.").await,
            (
                "up@p1".to_string(),
                Some("198.51.100.1/24".to_string()),
                Some(1)
            )
        );
    }

    #[tokio::test]
    async fn test_rule_override_beats_upstream_proxy_and_ecs() {
        let (routes, _, seen) = compile();
        assert_eq!(
            send(&routes, &seen, "override.test.").await,
            (
                "up@p2".to_string(),
                Some("203.0.113.0/24".to_string()),
                Some(2)
            )
        );
    }

    #[tokio::test]
    async fn test_default_uses_upstream_proxy_but_its_own_ecs_mode() {
        let (routes, _, seen) = compile();
        // [default] has no edns_client_ip, so it sends none even though the upstream says "proxy".
        assert_eq!(
            send(&routes, &seen, "unmatched.test.").await,
            ("up@p1".to_string(), None, None)
        );
    }

    #[test]
    fn test_routes_share_one_client_per_upstream_and_proxy() {
        let (_, connected, _) = compile();
        assert_eq!(connected, vec!["up@p1", "up@p2"]);
    }
}

//! DNS routing engine with rule-based upstream selection.

use anyhow::{Context, Result};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use tracing::{info, trace, warn};

use crate::cache::DnsCache;
use crate::config::{Config, EdnsClientIp, EdnsSubnet, ProxyConfig, Rule, UpstreamConfig};
use crate::domain_list::{DomainList, DomainListLoader, DomainMatcher, normalize_name};
use crate::edns::{add_edns_client_subnet, extract_response_ips};
use crate::geoip::GeoIpLookup;
use crate::query_log::{QueryLog, QueryRecord, RouteRecord, now_ms};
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
    /// Re-asks a default-route query whose answer is outside a country
    geoip_check: Option<GeoIpCheckRoute>,
}

/// The compiled `[default.geoip_check]`.
struct GeoIpCheckRoute {
    /// Uppercase two-letter country code
    country: String,
    route: Route,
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
        // The check's upstream uses its own proxy and EDNS mode.
        let geoip_check = match &config.default.geoip_check {
            Some(check) => Some(GeoIpCheckRoute {
                country: check.country.to_ascii_uppercase(),
                route: build_route(config, &check.upstream, None, None, &mut clients, connect)?,
            }),
            None => None,
        };
        Ok(Self {
            rules,
            default,
            geoip_check,
        })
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
    /// Where each answered query is recorded, when the web dashboard is on
    query_log: Option<QueryLog>,
}

impl Router {
    /// Build the router from configuration: connects upstreams and loads domain lists.
    pub async fn from_config(
        config: Config,
        geoip: GeoIpLookup,
        query_log: Option<QueryLog>,
    ) -> Result<Self> {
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
            query_log,
        })
    }

    /// Resolve a DNS query from `client`, and record it in the query log.
    pub async fn resolve(&self, request: &Message, client: IpAddr) -> Result<Message> {
        let started = Instant::now();
        let time_ms = now_ms();
        let query = request
            .queries()
            .first()
            .context("No query in DNS message")?;
        let query_name = query.name().to_string();
        let query_type = query.query_type();

        trace!("Resolving {} {:?}", query_name, query_type);

        let record = |route: Option<RouteRecord>,
                      rcode: ResponseCode,
                      answers: &[String],
                      error: Option<String>| {
            if let Some(log) = &self.query_log {
                log.record(QueryRecord {
                    time_ms,
                    client: client.to_canonical(),
                    name: normalize_name(&query_name),
                    query_type: format!("{:?}", query_type),
                    route,
                    rcode: format!("{:?}", rcode),
                    answers: answers.join(", "),
                    error,
                    duration_ms: elapsed_ms(started),
                });
            }
        };

        // Check cache first
        if let Some(cached_response) = self.cache.lookup(request).await {
            let answers = self.describe_answers(&cached_response);
            info!(
                "{} {:?} [CACHE] => {}",
                query_name.trim_end_matches('.'),
                query_type,
                result_text(&cached_response, &answers)
            );
            record(None, cached_response.response_code(), &answers, None);
            return Ok(cached_response);
        }

        let (route, match_info) = self.routes.select(&query_name);
        let mut route_record = RouteRecord {
            rule_index: match_info.as_ref().map(|m| m.rule_index as u32),
            matched: match_info
                .as_ref()
                .map(|m| format!("{}:{}", m.match_type, m.matched_value)),
            upstream: route.upstream_name.clone(),
            proxy: route.proxy_name.clone(),
            ecs: route.edns_subnet.as_ref().map(ecs_text),
        };
        let mut response = match route.query(request.clone()).await {
            Ok(response) => response,
            Err(e) => {
                let error = format!("{:#}", e);
                record(Some(route_record), ResponseCode::ServFail, &[], Some(error));
                return Err(e);
            }
        };
        let mut answers = self.describe_answers(&response);

        if match_info.is_none()
            && let Some(check) = &self.routes.geoip_check
            && none_in_country(&extract_response_ips(&response), |ip| {
                self.geoip.is_country(ip, &check.country)
            })
        {
            log_answer(&query_name, query_type, &route_record, &response, &answers);
            route_record = RouteRecord {
                rule_index: None,
                matched: Some(format!("geoip:!{}", check.country)),
                upstream: check.route.upstream_name.clone(),
                proxy: check.route.proxy_name.clone(),
                ecs: check.route.edns_subnet.as_ref().map(ecs_text),
            };
            response = match check.route.query(request.clone()).await {
                Ok(response) => response,
                Err(e) => {
                    let error = format!("{:#}", e);
                    record(Some(route_record), ResponseCode::ServFail, &[], Some(error));
                    return Err(e);
                }
            };
            answers = self.describe_answers(&response);
        }

        // Ensure response has correct ID
        response.set_id(request.id());
        log_answer(&query_name, query_type, &route_record, &response, &answers);
        record(Some(route_record), response.response_code(), &answers, None);

        // Cache the response
        self.cache.store(request, &response).await;

        Ok(response)
    }

    /// Get cache statistics
    #[allow(dead_code)]
    pub fn cache_stats(&self) -> crate::cache::CacheStats {
        self.cache.stats()
    }

    /// The response's A/AAAA addresses with their countries, as `ip(CC)`.
    fn describe_answers(&self, response: &Message) -> Vec<String> {
        extract_response_ips(response)
            .into_iter()
            .map(|ip| {
                let country = self
                    .geoip
                    .lookup_country(ip)
                    .unwrap_or_else(|| "??".to_string());
                format!("{}({})", ip, country)
            })
            .collect()
    }
}

/// Whether a GeoIP check asks again: the answer has addresses and none is in the country.
fn none_in_country(ips: &[IpAddr], in_country: impl Fn(IpAddr) -> bool) -> bool {
    !ips.is_empty() && !ips.iter().any(|&ip| in_country(ip))
}

/// Log where a query went and what came back, as
/// `name TYPE [rule#N match | default] -> upstream via proxy [ECS:subnet] => answers`.
fn log_answer(
    query_name: &str,
    query_type: RecordType,
    route: &RouteRecord,
    response: &Message,
    answers: &[String],
) {
    let label = match (route.rule_index, route.matched.as_deref()) {
        (Some(index), Some(matched)) => format!("rule#{} {}", index, matched),
        (None, Some(matched)) => format!("default {}", matched),
        _ => "default".to_string(),
    };
    info!(
        "{} {:?} [{}] -> {} via {} [ECS:{}] => {}",
        query_name.trim_end_matches('.'),
        query_type,
        label,
        route.upstream,
        route.proxy.as_deref().unwrap_or("direct"),
        route.ecs.as_deref().unwrap_or("none"),
        result_text(response, answers)
    );
}

/// The part of a log line after `=>`: the answers, or the response code when there are none.
fn result_text(response: &Message, answers: &[String]) -> String {
    if answers.is_empty() {
        format!("{:?}", response.response_code())
    } else {
        answers.join(", ")
    }
}

/// An ECS subnet as `ip` or `ip/prefix`.
fn ecs_text(subnet: &EdnsSubnet) -> String {
    match subnet.prefix_len {
        Some(prefix) => format!("{}/{}", subnet.ip, prefix),
        None => subnet.ip.to_string(),
    }
}

fn elapsed_ms(started: Instant) -> u32 {
    u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX)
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

[upstreams.check]
type = "doh"
url = "https://check.invalid/dns-query"
proxy = "p2"
edns_client_ip = "proxy"

[default]
upstream = "up"

[default.geoip_check]
country = "cn"
upstream = "check"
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
        assert_eq!(connected, vec!["up@p1", "up@p2", "check@p2"]);
    }

    #[tokio::test]
    async fn test_geoip_check_route_uses_its_upstream_proxy_and_ecs() {
        let (routes, _, seen) = compile();
        let check = routes.geoip_check.as_ref().unwrap();
        assert_eq!(check.country, "CN");

        let mut message = Message::new();
        message.add_query(Query::query(
            Name::from_ascii("x.test.").unwrap(),
            RecordType::A,
        ));
        check.route.query(message).await.unwrap();
        let (label, sent) = seen.lock().unwrap().pop().unwrap();
        let ecs = extract_edns_client_subnet(&sent).map(|s| s.addr().to_string());
        assert_eq!(
            (label.as_str(), ecs.as_deref()),
            ("check@p2", Some("198.51.100.2"))
        );
    }

    #[test]
    fn test_geoip_check_asks_again_only_when_no_address_is_in_the_country() {
        let cn: IpAddr = "223.5.5.5".parse().unwrap();
        let us: IpAddr = "8.8.8.8".parse().unwrap();
        let in_cn = |ip: IpAddr| ip == cn;
        assert!(none_in_country(&[us], in_cn));
        assert!(!none_in_country(&[us, cn], in_cn));
        assert!(!none_in_country(&[cn], in_cn));
        assert!(!none_in_country(&[], in_cn));
    }
}

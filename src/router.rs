//! DNS routing engine with rule-based upstream selection.

use anyhow::{Context, Result};
use hickory_proto::op::{Header, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsCode;
use hickory_proto::serialize::binary::BinDecodable;
use std::collections::HashMap;
use std::fmt::{self, Write};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::{Level, debug, info, trace, warn};

use crate::cache::{CacheHit, CacheKey, CachedWire, DnsCache, RefreshGuard, reply_to};
use crate::config::{Config, EdnsClientIp, EdnsSubnet, ProxyConfig, Rule, UpstreamConfig};
use crate::domain_list::{DomainList, DomainListLoader, DomainMatcher, normalize_name};
use crate::edns::{add_edns_client_subnet, extract_response_ips};
use crate::geoip::{GeoIpDatabase, GeoIpLookup};
use crate::query_log::{QueryLog, QueryRecord, RouteRecord, now_ms};
use crate::rate_limit::RateLimiter;
use crate::server::error_response;
use crate::upstream::{self, UpstreamClient};

/// One upstream of an upstream order: an upstream client plus the ECS to attach.
struct Route {
    upstream_name: String,
    proxy_name: Option<String>,
    edns_subnet: Option<EdnsSubnet>,
    endpoint: Endpoint,
}

/// The client for one (upstream, proxy) pair and its rate limit, shared by every route using it.
#[derive(Clone)]
struct Endpoint {
    client: Arc<dyn UpstreamClient>,
    limiter: Option<Arc<RateLimiter>>,
}

/// The routes a rule, the default, or the GeoIP check tries in turn. Built once at startup.
/// It is never empty, so it is kept as the routes before the last one, and the last one.
struct UpstreamOrder {
    earlier: Vec<Route>,
    last: Route,
}

/// Routes to ask in turn, as `ask` takes them: the earlier ones, then the last one.
type RouteSpan<'a> = (&'a [Route], &'a Route);

impl UpstreamOrder {
    fn all(&self) -> RouteSpan<'_> {
        (&self.earlier, &self.last)
    }

    /// The part of this order a GeoIP check asks for an answer `answered` gave, and whether
    /// the order goes on to `answered`'s destination after it: asking that again would
    /// repeat the query, so the answer stands instead. `None` when the order starts there.
    fn before(&self, answered: &Route) -> Option<(RouteSpan<'_>, bool)> {
        let reached = self
            .earlier
            .iter()
            .position(|route| route.same_destination(answered))
            .or_else(|| {
                self.last
                    .same_destination(answered)
                    .then_some(self.earlier.len())
            });
        match reached {
            Some(index) => self.earlier[..index]
                .split_last()
                .map(|(last, earlier)| ((earlier, last), true)),
            None => Some((self.all(), false)),
        }
    }
}

impl Route {
    /// Take one query of this route's rate limit; always true without a limit.
    fn try_acquire(&self) -> bool {
        self.endpoint
            .limiter
            .as_ref()
            .is_none_or(|limiter| limiter.try_acquire())
    }

    /// Whether both routes send a query the same way: same upstream, proxy, and ECS.
    fn same_destination(&self, other: &Route) -> bool {
        self.upstream_name == other.upstream_name
            && self.proxy_name == other.proxy_name
            && self.edns_subnet == other.edns_subnet
    }

    /// Attach this route's ECS (the only place ECS is added) and send the query. The
    /// client's DNS Cookie is dropped: it belongs to the client and Resolute, and an
    /// upstream echoing it would put one client's cookie in an answer shared with others.
    async fn query(&self, mut message: Message) -> Result<Message> {
        if let Some(edns) = message.edns.as_mut() {
            edns.options_mut().remove(EdnsCode::Cookie);
        }
        if let Some(subnet) = &self.edns_subnet {
            add_edns_client_subnet(&mut message, subnet);
        }
        self.endpoint.client.query(message).await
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
    order: UpstreamOrder,
}

/// Builds the client for an upstream: `(label, upstream, proxy) -> client`.
type Connect<'a> = dyn FnMut(String, &UpstreamConfig, Option<&ProxyConfig>) -> Result<Arc<dyn UpstreamClient>>
    + 'a;

/// The routing table: rules in order, then the default route.
struct Routes {
    rules: Vec<CompiledRule>,
    default: UpstreamOrder,
    /// Re-asks a default-route query whose answer is outside a country
    geoip_check: Option<GeoIpCheckRoute>,
    /// How long an attempt waits while a later upstream in its order is left to try
    attempt_timeout: Duration,
}

/// The compiled `[default.geoip_check]`.
struct GeoIpCheckRoute {
    /// Uppercase two-letter country code
    country: String,
    order: UpstreamOrder,
}

impl Routes {
    /// Compile every rule and the default into an `UpstreamOrder`. `domain_lists[i]` holds the
    /// loaded domain lists of `config.rules[i]`, merged here with the rule's own entries.
    /// Clients and rate limits are shared per (upstream, proxy).
    fn compile(
        config: &Config,
        domain_lists: Vec<DomainList>,
        connect: &mut Connect,
    ) -> Result<Self> {
        let mut clients = HashMap::new();
        let mut rules = Vec::new();
        for (idx, (rule, loaded_domains)) in config.rules.iter().zip(domain_lists).enumerate() {
            let order = build_order(
                config,
                &rule.upstream,
                rule.proxy.as_ref(),
                rule.edns_client_ip.as_ref(),
                &mut clients,
                connect,
            )
            .with_context(|| format!("Rule #{}", idx + 1))?;
            let rule_index = idx + 1; // 1-based for display
            rules.push(CompiledRule {
                domains: DomainMatcher::new(&rule_domains(rule, loaded_domains))
                    .with_context(|| format!("Rule #{}", rule_index))?,
                rule_index,
                order,
            });
        }
        // The default's EDNS mode always comes from [default], never from the upstream.
        let default = build_order(
            config,
            &config.default.upstream,
            config.default.proxy.as_ref(),
            Some(&config.default.edns_client_ip),
            &mut clients,
            connect,
        )
        .context("[default]")?;
        // The check's upstreams use their own proxy and EDNS mode.
        let geoip_check = match &config.default.geoip_check {
            Some(check) => Some(GeoIpCheckRoute {
                country: check.country.to_ascii_uppercase(),
                order: build_order(config, &check.upstream, None, None, &mut clients, connect)
                    .context("[default.geoip_check]")?,
            }),
            None => None,
        };
        Ok(Self {
            rules,
            default,
            geoip_check,
            attempt_timeout: Duration::from_millis(config.server.attempt_timeout_ms),
        })
    }

    /// Pick the upstream order for a query name passed through `normalize_name`: the first matching
    /// rule, else the default.
    fn select(&self, name: &str) -> (&UpstreamOrder, Option<MatchInfo>) {
        self.match_domain_rules(name)
            .unwrap_or((&self.default, None))
    }

    fn match_domain_rules(&self, name: &str) -> Option<(&UpstreamOrder, Option<MatchInfo>)> {
        self.rules.iter().find_map(|compiled| {
            let hit = compiled.domains.matches(name)?;
            let info = MatchInfo {
                match_type: hit.kind.to_string(),
                matched_value: hit.value.to_string(),
                rule_index: compiled.rule_index,
            };
            Some((&compiled.order, Some(info)))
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

/// Build an upstream order from upstream names. Rule and default share this: an override
/// wins over each upstream's own proxy / EDNS mode.
fn build_order(
    config: &Config,
    upstream_names: &[String],
    proxy_override: Option<&String>,
    edns_override: Option<&EdnsClientIp>,
    endpoints: &mut HashMap<(String, Option<String>), Endpoint>,
    connect: &mut Connect,
) -> Result<UpstreamOrder> {
    let mut earlier = Vec::with_capacity(upstream_names.len());
    for name in upstream_names {
        earlier.push(build_route(
            config,
            name,
            proxy_override,
            edns_override,
            endpoints,
            connect,
        )?);
    }
    let last = earlier.pop().context("Empty upstream list")?;
    Ok(UpstreamOrder { earlier, last })
}

/// Build the route to one upstream.
fn build_route(
    config: &Config,
    upstream_name: &str,
    proxy_override: Option<&String>,
    edns_override: Option<&EdnsClientIp>,
    endpoints: &mut HashMap<(String, Option<String>), Endpoint>,
    connect: &mut Connect,
) -> Result<Route> {
    let upstream = config
        .upstreams
        .get(upstream_name)
        .with_context(|| format!("Upstream '{}' not found", upstream_name))?;
    let proxy_name = proxy_override.or_else(|| upstream.proxy()).cloned();
    let edns_mode = edns_override.unwrap_or_else(|| upstream.edns_client_ip());
    let edns_subnet = config.resolve_edns_subnet(edns_mode, proxy_name.as_deref());

    let key = (upstream_name.to_string(), proxy_name.clone());
    let endpoint = match endpoints.get(&key) {
        Some(endpoint) => endpoint.clone(),
        None => {
            let via = proxy_name.as_deref().unwrap_or("direct");
            let proxy_config = proxy_name
                .as_ref()
                .and_then(|name| config.proxies.get(name));
            let endpoint = Endpoint {
                client: connect(format!("{}@{}", upstream_name, via), upstream, proxy_config)?,
                limiter: upstream
                    .max_qps()
                    .map(|max_qps| Arc::new(RateLimiter::new(max_qps))),
            };
            info!("Initialized upstream: {} via {}", upstream_name, via);
            endpoints.insert(key, endpoint.clone());
            endpoint
        }
    };
    Ok(Route {
        upstream_name: upstream_name.to_string(),
        proxy_name,
        edns_subnet,
        endpoint,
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

    let loader = DomainListLoader::new(
        config.domain_list.url.clone(),
        domain_list_proxy_url,
        config.domain_list.get_cache_dir(),
        config.domain_list.update_interval_hours,
    );

    // Collect every requested geosite name across all rules so dlc.dat is scanned once
    // on demand, and count uses so each list can be moved out on its last use without cloning.
    let mut remaining_uses: HashMap<String, usize> = HashMap::new();
    for rule in &config.rules {
        for name in &rule.domain_list {
            *remaining_uses.entry(name.to_lowercase()).or_insert(0) += 1;
        }
    }

    let mut preloaded = if remaining_uses.is_empty() {
        Ok(HashMap::new())
    } else {
        loader
            .load_all(remaining_uses.keys().map(String::as_str))
            .await
            .map_err(|e| e.to_string())
    };

    let mut domain_lists = Vec::with_capacity(config.rules.len());
    for (idx, rule) in config.rules.iter().enumerate() {
        let mut loaded_domains = DomainList::new();

        // Load from domain_list (geosite names like "cn", "google")
        for name in &rule.domain_list {
            let key = name.to_lowercase();
            let result = match preloaded.as_mut() {
                Ok(map) => {
                    let last_use = match remaining_uses.get_mut(&key) {
                        Some(count) => {
                            *count = count.saturating_sub(1);
                            *count == 0
                        }
                        None => true,
                    };
                    let entry = if last_use {
                        map.remove(&key)
                    } else {
                        map.get(&key).cloned()
                    };
                    entry.ok_or_else(|| format!("Domain list '{}' not found in geosite.dat", name))
                }
                Err(err) => Err(err.clone()),
            };
            match result {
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

/// The reply to a resolved standard DNS query: a freshly fetched message, or pre-encoded
/// wire bytes built from a cache entry.
#[derive(Debug)]
pub enum Resolved {
    Message(Message),
    Wire(Vec<u8>),
}

/// DNS Router that handles rule matching and upstream selection
pub struct Router {
    routes: Routes,
    geoip: Arc<GeoIpLookup>,
    /// DNS response cache
    cache: DnsCache,
    /// Where each answered query is recorded, when the web dashboard is on
    query_log: Option<QueryLog>,
    /// Leading queries being asked upstream, for coalescing identical ones
    in_flight: InFlight,
}

/// Client queries that missed the cache and are being asked upstream, by cache key.
/// Each holds the receiver its leading query publishes the outcome on.
type InFlight = Mutex<HashMap<CacheKey, watch::Receiver<Option<Forwarded>>>>;

/// How a client query that missed the cache takes part in coalescing.
enum Joined<'a> {
    /// The cache is off: the query is asked on its own
    Alone,
    Lead(Leading<'a>),
    /// An identical query is being asked: wait for its outcome
    Follow(watch::Receiver<Option<Forwarded>>),
}

/// The leading query of one cache key, until `finish` or drop. Followers still waiting
/// when it is dropped without `finish` (its task was cancelled or panicked) get no outcome.
struct Leading<'a> {
    in_flight: &'a InFlight,
    key: CacheKey,
    outcome: watch::Sender<Option<Forwarded>>,
    /// `finish` took the key out of `in_flight`, where a new leading query may have put it
    /// again since
    key_removed: bool,
}

impl Leading<'_> {
    /// Stop taking followers and hand each one the outcome `forwarded` makes. A copy is
    /// made only when someone follows, which most leading queries never have.
    fn finish(&mut self, forwarded: impl FnOnce() -> Forwarded) {
        // Once the key is out, no query can follow: the receivers left are all followers.
        lock(self.in_flight).remove(&self.key);
        self.key_removed = true;
        if !self.outcome.is_closed() {
            self.outcome.send_replace(Some(forwarded()));
        }
    }
}

impl Drop for Leading<'_> {
    fn drop(&mut self) {
        if !self.key_removed {
            lock(self.in_flight).remove(&self.key);
        }
    }
}

/// A poisoned lock only means another thread panicked mid-update; the map stays usable.
fn lock(
    in_flight: &InFlight,
) -> MutexGuard<'_, HashMap<CacheKey, watch::Receiver<Option<Forwarded>>>> {
    in_flight.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The outcome a leading query hands its followers, or `None` when it ended without one.
async fn leader_outcome(mut outcome: watch::Receiver<Option<Forwarded>>) -> Option<Forwarded> {
    let forwarded = outcome.wait_for(Option::is_some).await.ok()?;
    forwarded.as_ref().map(Forwarded::share)
}

impl Router {
    /// Build the router from configuration: connects upstreams and loads domain lists.
    pub async fn from_config(
        config: Config,
        geoip: Arc<GeoIpLookup>,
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
            geoip,
            cache,
            query_log,
            in_flight: InFlight::default(),
        })
    }

    /// Resolve a DNS query from `client`, and record it in the query log.
    /// A stale answer from the cache starts a background refresh of that query. With the
    /// cache on, a query that misses it while an identical one is being asked upstream
    /// waits for that leading query and shares its outcome (a coalesced query).
    pub async fn resolve(self: &Arc<Self>, request: &Message, client: IpAddr) -> Result<Resolved> {
        let started = Instant::now();
        let time_ms = now_ms();
        let query = request.queries.first().context("No query in DNS message")?;
        let query_name = query.name().to_string();
        let query_type = query.query_type();

        trace!("Resolving {} {:?}", query_name, query_type);

        let record = |route: Option<Arc<RouteRecord>>,
                      cached: bool,
                      stale: bool,
                      coalesced: bool,
                      rcode: ResponseCode,
                      answers: Option<&Arc<str>>,
                      error: Option<String>| {
            if let Some(log) = &self.query_log {
                log.record(QueryRecord {
                    time_ms,
                    client: client.to_canonical(),
                    name: normalize_name(&query_name),
                    query_type: format!("{:?}", query_type),
                    route,
                    cached,
                    stale,
                    coalesced,
                    rcode: format!("{:?}", rcode),
                    answers: answers.cloned().unwrap_or_default(),
                    error,
                    duration_ms: elapsed_ms(started),
                });
            }
        };

        let key = self.cache.key(request);

        let serve_hit = |hit: CacheHit, key: &CacheKey| {
            let rcode = hit.wire.rcode();
            info!(
                "{} {:?} [{}] => {}",
                query_name.trim_end_matches('.'),
                query_type,
                if hit.stale { "STALE" } else { "CACHE" },
                result_text(rcode, &hit.answers)
            );
            record(
                Some(hit.route.clone()),
                true,
                hit.stale,
                false,
                rcode,
                Some(&hit.answers),
                None,
            );
            if hit.stale
                && let Some(refresh) = self.cache.start_refresh(key)
            {
                let router = self.clone();
                let request = request.clone();
                let query = query.clone();
                tokio::spawn(async move { router.refresh(&request, &query, refresh).await });
            }
            Resolved::Wire(hit.wire.into_bytes())
        };
        let log_coalesced = |result: &dyn fmt::Display| {
            info!(
                "{} {:?} [COALESCED] => {}",
                query_name.trim_end_matches('.'),
                query_type,
                result
            );
        };

        if let Some(key) = &key
            && let Some(hit) = self.cache.lookup(key, request).await
        {
            return Ok(serve_hit(hit, key));
        }

        let (forwarded, coalesced) = match self.join_in_flight(key) {
            Joined::Follow(outcome) => match leader_outcome(outcome).await {
                Some(forwarded) => (forwarded, true),
                None => {
                    let error = "the leading query ended without an answer";
                    log_coalesced(&"ServFail");
                    let rcode = ResponseCode::ServFail;
                    record(
                        None,
                        false,
                        false,
                        true,
                        rcode,
                        None,
                        Some(error.to_string()),
                    );
                    anyhow::bail!(error);
                }
            },
            Joined::Alone => {
                let name = normalize_name(query_name.as_str());
                let forwarded = self
                    .forward(request, query, &query_name, &name, Origin::Client)
                    .await;
                (forwarded, false)
            }
            Joined::Lead(mut leading) => {
                // The query this one missed the cache behind may have finished since
                if let Some(hit) = self.cache.look_again(&leading.key, request).await {
                    leading.finish(|| Forwarded::Answered {
                        by: AnsweredBy::Cache { stale: hit.stale },
                        route: hit.route.clone(),
                        response: ForwardedResponse::Cached(hit.wire.clone()),
                        answers: hit.answers.clone(),
                    });
                    return Ok(serve_hit(hit, &leading.key));
                }
                let key = &leading.key;
                let forwarded = self
                    .forward(request, query, &query_name, key.name(), Origin::Client)
                    .await;
                if let Forwarded::Answered {
                    route,
                    response: ForwardedResponse::Message(response),
                    answers,
                    ..
                } = &forwarded
                {
                    // Before the followers go, so a query arriving after them hits the cache
                    self.cache
                        .store(key, response, answers.clone(), route.clone())
                        .await;
                }
                leading.finish(|| forwarded.share());
                (forwarded, false)
            }
        };

        match forwarded {
            Forwarded::Answered {
                by,
                route,
                response,
                answers,
            } => {
                let (reply, rcode) = match response {
                    ForwardedResponse::Message(response) => {
                        let reply = reply_to(response, request);
                        let rcode = reply.response_code;
                        (Resolved::Message(reply), rcode)
                    }
                    ForwardedResponse::Cached(cached) => {
                        let rcode = cached.rcode();
                        (Resolved::Wire(cached.retarget(request)), rcode)
                    }
                };
                if coalesced {
                    log_coalesced(&result_text(rcode, &answers));
                }
                let (cached, stale) = match by {
                    AnsweredBy::Upstream => (false, false),
                    AnsweredBy::Cache { stale } => (true, stale),
                };
                record(
                    Some(route),
                    cached,
                    stale,
                    coalesced,
                    rcode,
                    Some(&answers),
                    None,
                );
                Ok(reply)
            }
            Forwarded::RateLimited(route) => {
                if coalesced {
                    log_coalesced(&"ServFail");
                }
                let error = "rate limit used up on every upstream in the order".to_string();
                let rcode = ResponseCode::ServFail;
                record(
                    Some(Arc::new(route)),
                    false,
                    false,
                    coalesced,
                    rcode,
                    None,
                    Some(error),
                );
                Ok(Resolved::Message(error_response(
                    request,
                    ResponseCode::ServFail,
                )))
            }
            Forwarded::Failed(route, e) => {
                if coalesced {
                    log_coalesced(&"ServFail");
                }
                let error = format!("{:#}", e);
                let rcode = ResponseCode::ServFail;
                record(
                    Some(Arc::new(route)),
                    false,
                    false,
                    coalesced,
                    rcode,
                    None,
                    Some(error),
                );
                Err(e)
            }
        }
    }

    /// Relay a non-standard query, such as an UPDATE, that a client sent as `wire` (parsed
    /// as `request`), and record it in the query log. Its zone picks the route, as a
    /// query's name does, and upstreams over their rate limit are passed over. The first
    /// upstream it is sent to is the only one, since it may have applied the change. The
    /// bytes go out as the client sent them and the reply comes back as received but for
    /// its ID, so a TSIG or SIG(0) signature on either stays valid: no ECS, no cache, no
    /// GeoIP check. It is logged with its opcode, such as `Update`, in place of a type.
    /// A message with no zone to route by gets FORMERR when it is an UPDATE, which must have
    /// one (RFC 2136 3.1.1), and NOTIMP otherwise, such as a DSO one.
    pub async fn relay(&self, request: &Message, wire: &[u8], client: IpAddr) -> Result<Vec<u8>> {
        let started = Instant::now();
        let time_ms = now_ms();
        let Some(zone) = request.queries.first() else {
            let rcode = match request.op_code {
                OpCode::Update => ResponseCode::FormErr,
                _ => ResponseCode::NotImp,
            };
            debug!(
                "{:?} message without a zone => {:?}",
                request.op_code, rcode
            );
            return Ok(error_response(request, rcode).to_vec()?);
        };
        let zone_name = zone.name().to_string();
        let kind = request.op_code;

        let (order, match_info) = self.routes.select(&normalize_name(&zone_name));
        let (earlier, last) = order.all();
        let mut passed_over = Vec::new();
        let mut taken = None;
        for route in earlier {
            if route.try_acquire() {
                taken = Some(route);
                break;
            }
            passed_over.push(format!("{}: rate limited", route.upstream_name));
        }
        let taken = taken.or_else(|| last.try_acquire().then_some(last));
        let route = taken.unwrap_or(last);
        let route_record = RouteRecord {
            rule_index: match_info.as_ref().map(|m| m.rule_index as u32),
            matched: match_info
                .as_ref()
                .map(|m| format!("{}:{}", m.match_type, m.matched_value)),
            upstream: route.upstream_name.clone(),
            proxy: route.proxy_name.clone(),
            ecs: None,
            passed_over: (!passed_over.is_empty()).then(|| passed_over.join(", ")),
            rate_limited: taken.is_none(),
        };

        // The reply goes back whatever the rest of it holds, once its header says it is one
        let replied = match taken {
            Some(route) => Some(
                async {
                    let reply = route.endpoint.client.relay(wire.to_vec()).await?;
                    let header = Header::from_bytes(&reply).context("Reply too short")?;
                    if header.message_type != MessageType::Response {
                        anyhow::bail!("Reply is not a DNS response");
                    }
                    // The full rcode, EDNS bits included, when the reply parses
                    let rcode = Message::from_vec(&reply)
                        .map_or_else(|_| header.response_code, |reply| reply.response_code);
                    anyhow::Ok((reply, rcode))
                }
                .await,
            ),
            None => None,
        };
        let (result, rcode, error) = match replied {
            Some(Ok((mut reply, rcode))) => {
                reply[..2].copy_from_slice(&request.id.to_be_bytes());
                let shown = Message::error_msg(0, kind, rcode);
                log_answer(Origin::Client, &zone_name, kind, &route_record, &shown, "");
                (Ok(reply), rcode, None)
            }
            Some(Err(e)) => {
                let error = format!("{e:#}");
                (Err(e), ResponseCode::ServFail, Some(error))
            }
            None => {
                debug!(
                    "{} {:?} -> every upstream up to {} is over its rate limit => ServFail",
                    zone_name.trim_end_matches('.'),
                    kind,
                    route.upstream_name
                );
                let reply = error_response(request, ResponseCode::ServFail).to_vec()?;
                let error = "rate limit used up on every upstream in the order".to_string();
                (Ok(reply), ResponseCode::ServFail, Some(error))
            }
        };
        if let Some(log) = &self.query_log {
            log.record(QueryRecord {
                time_ms,
                client: client.to_canonical(),
                name: normalize_name(&zone_name),
                query_type: format!("{:?}", kind),
                route: Some(Arc::new(route_record)),
                cached: false,
                stale: false,
                coalesced: false,
                rcode: format!("{:?}", rcode),
                answers: Arc::default(),
                error,
                duration_ms: elapsed_ms(started),
            });
        }
        result
    }

    /// Join the client queries with cache key `key` being asked upstream: lead them when
    /// there are none, else follow. Only with a key, which the cache gives only when on.
    fn join_in_flight(&self, key: Option<CacheKey>) -> Joined<'_> {
        let Some(key) = key else {
            return Joined::Alone;
        };
        let mut in_flight = lock(&self.in_flight);
        if let Some(outcome) = in_flight.get(&key) {
            return Joined::Follow(outcome.clone());
        }
        let (outcome, receiver) = watch::channel(None);
        in_flight.insert(key.clone(), receiver);
        Joined::Lead(Leading {
            in_flight: &self.in_flight,
            key,
            outcome,
            key_removed: false,
        })
    }

    /// Ask the upstreams again about a query a stale answer was given for, and cache the
    /// answer. On failure the stale entry stays; `refresh` marks this refresh as running.
    async fn refresh(&self, request: &Message, query: &Query, refresh: RefreshGuard) {
        let key = refresh.key();
        let query_name = query.name().to_string();
        let forwarded = self
            .forward(request, query, &query_name, key.name(), Origin::Refresh)
            .await;
        match forwarded {
            Forwarded::Answered {
                route,
                response: ForwardedResponse::Message(response),
                answers,
                ..
            } => self.cache.store(key, &response, answers, route).await,
            Forwarded::Answered {
                response: ForwardedResponse::Cached(_),
                ..
            } => {}
            // Logged by forward, at debug like any rate-limited query
            Forwarded::RateLimited(_) => {}
            Forwarded::Failed(route, e) => {
                warn!(
                    "[REFRESH] {} {:?} -> {} failed, keeping the stale answer: {:#}",
                    query_name.trim_end_matches('.'),
                    query.query_type(),
                    route.upstream,
                    e
                );
            }
        }
    }

    /// Route `request`, whose question is `query`, and ask its upstream order, then the
    /// GeoIP check's when it applies; logs each answer it gets.
    /// `query_name` is the name as asked, for the log; `name` the one passed through
    /// `normalize_name`, for the rules.
    async fn forward(
        &self,
        request: &Message,
        query: &Query,
        query_name: &str,
        name: &str,
        origin: Origin,
    ) -> Forwarded {
        let query_type = query.query_type();
        let shown_name = query_name.trim_end_matches('.');

        // Logged at debug: the route record shows each upstream passed over and why.
        let log_miss = |route: &Route, miss: &Miss| {
            let via = route.proxy_name.as_deref().unwrap_or("direct");
            match miss {
                Miss::RateLimited => debug!(
                    "{}{} {:?} -> {} via {} is over its rate limit, trying the next upstream",
                    origin.tag(),
                    shown_name,
                    query_type,
                    route.upstream_name,
                    via
                ),
                Miss::Failed { error, .. } => debug!(
                    "{}{} {:?} -> {} via {} failed, trying the next upstream: {:#}",
                    origin.tag(),
                    shown_name,
                    query_type,
                    route.upstream_name,
                    via,
                    error
                ),
            }
        };

        // Every rate limit in the order is used up: SERVFAIL without asking anyone. Logged
        // at debug, because under load this happens for many packets.
        let rate_limited = |route_record: RouteRecord| {
            debug!(
                "{}{} {:?} -> every upstream up to {} is over its rate limit => ServFail",
                origin.tag(),
                shown_name,
                query_type,
                route_record.upstream
            );
            Forwarded::RateLimited(RouteRecord {
                rate_limited: true,
                ..route_record
            })
        };

        let (order, match_info) = self.routes.select(name);
        let rule_index = match_info.as_ref().map(|m| m.rule_index as u32);
        let matched = match_info
            .as_ref()
            .map(|m| format!("{}:{}", m.match_type, m.matched_value));
        let asked = self.ask(order.all(), true, request, &log_miss).await;
        let mut route_record = describe_route(&asked, rule_index, matched);
        let taken = asked.route;
        let mut response = match asked.outcome {
            Outcome::Answered(response) => response,
            Outcome::RateLimited => return rate_limited(route_record),
            Outcome::Failed(e) => return Forwarded::Failed(route_record, e),
        };
        // Countries are looked up for the description and for the GeoIP check, which only
        // a default-route answer gets.
        let check = self
            .routes
            .geoip_check
            .as_ref()
            .filter(|_| match_info.is_none());
        let described = self.answers_are_read();
        let geoip = (described || check.is_some()).then(|| self.geoip.current());
        let located = match &geoip {
            Some(geoip) => answer_countries(geoip, &response),
            None => Vec::new(),
        };
        let mut answers = if described {
            describe_answers(&located)
        } else {
            Arc::default()
        };

        if let Some(check) = check
            && none_in_country(&located, &check.country)
            // The check's order may lead to where this answer came from; then it stands.
            && let Some((routes, reaches)) = check.order.before(taken)
        {
            let check_started = Instant::now();
            let checked = self.ask(routes, !reaches, request, &log_miss).await;
            let matched = Some(format!("geoip:!{}", check.country));
            let checked_record = describe_route(&checked, None, matched);
            // The time covers the whole check.
            let keep_answer = |why: String| {
                debug!(
                    "{}{} {:?} -> GeoIP check got no answer in {} ms, keeping the answer from {} ({})",
                    origin.tag(),
                    shown_name,
                    query_type,
                    elapsed_ms(check_started),
                    taken.upstream_name,
                    why
                );
            };
            let log_first = || {
                log_answer(
                    origin,
                    query_name,
                    query_type,
                    &route_record,
                    &response,
                    &answers,
                );
            };
            match checked.outcome {
                Outcome::Answered(checked_response) => {
                    log_first();
                    route_record = checked_record;
                    response = checked_response;
                    if described && let Some(geoip) = &geoip {
                        answers = describe_answers(&answer_countries(geoip, &response));
                    }
                }
                // Every upstream before the one that gave the answer missed: it stands.
                // Logged at debug like any miss, since the answer's route does not show it.
                Outcome::RateLimited if reaches => {
                    keep_answer("every upstream it would ask is over its rate limit".to_string());
                }
                Outcome::Failed(e) if reaches => {
                    keep_answer(format!(
                        "last upstream {} via {}: {e:#}",
                        checked.route.upstream_name,
                        checked.route.proxy_name.as_deref().unwrap_or("direct")
                    ));
                }
                Outcome::RateLimited => {
                    log_first();
                    return rate_limited(checked_record);
                }
                Outcome::Failed(e) => {
                    log_first();
                    return Forwarded::Failed(checked_record, e);
                }
            }
        }

        log_answer(
            origin,
            query_name,
            query_type,
            &route_record,
            &response,
            &answers,
        );
        Forwarded::Answered {
            by: AnsweredBy::Upstream,
            route: self.cache.intern_route(route_record),
            response: ForwardedResponse::Message(response),
            answers,
        }
    }

    /// Ask `routes` in turn until one answers. An upstream over its rate limit is passed
    /// over without a query (overflow); a failed attempt moves on to the next upstream
    /// (failover). `last_answers` is false when the answer being checked follows the last
    /// route, as for a GeoIP check: the last route then gets the attempt timeout too.
    async fn ask<'a>(
        &self,
        (earlier, last): RouteSpan<'a>,
        last_answers: bool,
        request: &Message,
        log_miss: impl Fn(&Route, &Miss),
    ) -> Asked<'a> {
        let mut passed_over = String::new();
        let mut sent = false;
        for route in earlier {
            match self.attempt(route, request, false).await {
                Ok(response) => {
                    return Asked {
                        route,
                        passed_over,
                        outcome: Outcome::Answered(response),
                    };
                }
                Err(miss) => {
                    log_miss(route, &miss);
                    sent |= matches!(miss, Miss::Failed { .. });
                    if !passed_over.is_empty() {
                        passed_over.push_str(", ");
                    }
                    // Writing to a String cannot fail
                    let _ = write!(passed_over, "{}: {}", route.upstream_name, miss.reason());
                }
            }
        }
        let outcome = match self.attempt(last, request, last_answers).await {
            Ok(response) => Outcome::Answered(response),
            Err(Miss::Failed { error, .. }) => Outcome::Failed(error),
            // An earlier attempt was sent, so this is a failure, not a rate-limited query
            Err(Miss::RateLimited) if sent => Outcome::Failed(anyhow::anyhow!(
                "rate limit used up on {}",
                last.upstream_name
            )),
            Err(Miss::RateLimited) => Outcome::RateLimited,
        };
        Asked {
            route: last,
            passed_over,
            outcome,
        }
    }

    /// Send `request` along `route` when its rate limit allows. Unless the route is the
    /// `last` one, with nothing to move on to, the attempt timeout cuts it short and a
    /// SERVFAIL or REFUSED reply counts as a failure.
    async fn attempt(&self, route: &Route, request: &Message, last: bool) -> Result<Message, Miss> {
        if !route.try_acquire() {
            return Err(Miss::RateLimited);
        }
        let failed = |reason, error| Miss::Failed { reason, error };
        if last {
            return route
                .query(request.clone())
                .await
                .map_err(|e| failed("error", e));
        }
        let timeout = self.routes.attempt_timeout;
        let response = match tokio::time::timeout(timeout, route.query(request.clone())).await {
            Ok(result) => result.map_err(|e| failed("error", e))?,
            Err(_) => {
                return Err(failed(
                    "timeout",
                    anyhow::anyhow!("no answer within {} ms", timeout.as_millis()),
                ));
            }
        };
        let reason = match response.response_code {
            ResponseCode::ServFail => "ServFail",
            ResponseCode::Refused => "Refused",
            _ => return Ok(response),
        };
        Err(failed(
            reason,
            anyhow::anyhow!("the upstream answered {}", reason),
        ))
    }

    /// Get cache statistics
    #[allow(dead_code)]
    pub fn cache_stats(&self) -> crate::cache::CacheStats {
        self.cache.stats()
    }

    /// The DNS cache's entry count and estimated bytes (see `DnsCache::memory`).
    pub fn cache_memory(&self) -> (u64, u64) {
        self.cache.memory()
    }

    /// The size of the GeoIP database in use, which is held in memory.
    pub fn geoip_bytes(&self) -> u64 {
        self.geoip.database_bytes()
    }

    /// Whether anything reads the description of an answer: the routing log line (and a
    /// cache hit's, which reuses it) or the query log. Without a reader it is left empty.
    fn answers_are_read(&self) -> bool {
        tracing::enabled!(Level::INFO) || self.query_log.is_some()
    }
}

/// The response's A/AAAA addresses, each with its country when GeoIP knows it.
fn answer_countries<'a>(geoip: &'a GeoIpDatabase, response: &Message) -> Vec<Located<'a>> {
    extract_response_ips(response)
        .into_iter()
        .map(|ip| (ip, geoip.lookup_country(ip)))
        .collect()
}

/// An answer's address and its country code, when GeoIP knows it.
type Located<'a> = (IpAddr, Option<&'a str>);

/// Addresses as logged, `ip(CC), ...` (`??` for an unknown country); empty when there are
/// none.
fn describe_answers(located: &[Located]) -> Arc<str> {
    let mut text = String::new();
    for (ip, country) in located {
        if !text.is_empty() {
            text.push_str(", ");
        }
        // Writing to a String cannot fail
        let _ = write!(text, "{}({})", ip, country.unwrap_or("??"));
    }
    text.into()
}

/// Who a query is forwarded for: a client waiting for the answer, or a background refresh
/// of a stale cache entry. Log lines of a refresh start with `[REFRESH]`.
#[derive(Clone, Copy)]
enum Origin {
    Client,
    Refresh,
}

impl Origin {
    fn tag(self) -> &'static str {
        match self {
            Origin::Client => "",
            Origin::Refresh => "[REFRESH] ",
        }
    }
}

/// How forwarding a query to the upstreams ended.
/// Where a forwarded query's answer came from
#[derive(Clone, Copy)]
enum AnsweredBy {
    Upstream,
    /// The cache, found by a leading query that looked again; a stale answer when
    /// `stale`, as in a cache hit
    Cache {
        stale: bool,
    },
}

#[derive(Clone)]
enum ForwardedResponse {
    Message(Message),
    Cached(CachedWire),
}

enum Forwarded {
    Answered {
        by: AnsweredBy,
        /// How the query was routed; for a cache answer, how the cached answer was
        route: Arc<RouteRecord>,
        response: ForwardedResponse,
        /// The response's addresses as logged, `ip(CC), ...`
        answers: Arc<str>,
    },
    /// Every rate limit in the order was used up, so no upstream was asked
    RateLimited(RouteRecord),
    /// No upstream in the order answered
    Failed(RouteRecord, anyhow::Error),
}

impl Forwarded {
    /// A copy to hand a follower. An error cannot be cloned, so a failure is copied as its
    /// message.
    fn share(&self) -> Forwarded {
        match self {
            Forwarded::Answered {
                by,
                route,
                response,
                answers,
            } => Forwarded::Answered {
                by: *by,
                route: route.clone(),
                response: response.clone(),
                answers: answers.clone(),
            },
            Forwarded::RateLimited(route) => Forwarded::RateLimited(route.clone()),
            Forwarded::Failed(route, e) => {
                Forwarded::Failed(route.clone(), anyhow::Error::msg(format!("{e:#}")))
            }
        }
    }
}

/// Why an upstream in an order did not give the answer.
enum Miss {
    /// Its rate limit was used up, so nothing was sent: an overflow
    RateLimited,
    /// The attempt failed: a failover. `reason` is its short form, as the route record
    /// shows it.
    Failed {
        reason: &'static str,
        error: anyhow::Error,
    },
}

impl Miss {
    fn reason(&self) -> &'static str {
        match self {
            Miss::RateLimited => "rate limited",
            Miss::Failed { reason, .. } => reason,
        }
    }
}

/// How asking an upstream order ended.
struct Asked<'a> {
    /// The route that answered, or the last one when none did
    route: &'a Route,
    /// Each route before `route` and why it did not answer, as `name: reason, ...`
    passed_over: String,
    outcome: Outcome,
}

enum Outcome {
    Answered(Message),
    /// No attempt was sent: every rate limit in the order was used up
    RateLimited,
    Failed(anyhow::Error),
}

/// How a query was routed, from how asking its upstream order ended.
fn describe_route(asked: &Asked, rule_index: Option<u32>, matched: Option<String>) -> RouteRecord {
    let route = asked.route;
    RouteRecord {
        rule_index,
        matched,
        upstream: route.upstream_name.clone(),
        proxy: route.proxy_name.clone(),
        ecs: route.edns_subnet.as_ref().map(ecs_text),
        passed_over: (!asked.passed_over.is_empty()).then(|| asked.passed_over.clone()),
        rate_limited: false,
    }
}

/// Whether a GeoIP check asks again: the answer has addresses and none is in `country`.
fn none_in_country(located: &[Located], country: &str) -> bool {
    !located.is_empty()
        && !located
            .iter()
            .any(|(_, code)| code.is_some_and(|code| code.eq_ignore_ascii_case(country)))
}

/// Log where a query went and what came back, as
/// `name TYPE [rule#N match | default] -> upstream via proxy [ECS:subnet] => answers`,
/// with `(after <upstream>: <reason>, ...)` after the proxy when earlier upstreams in its
/// order were passed over, and `[REFRESH] ` in front for a background refresh.
fn log_answer(
    origin: Origin,
    query_name: &str,
    query_type: impl fmt::Debug,
    route: &RouteRecord,
    response: &Message,
    answers: &str,
) {
    if !tracing::enabled!(Level::INFO) {
        return;
    }
    let label = match (route.rule_index, route.matched.as_deref()) {
        (Some(index), Some(matched)) => format!("rule#{} {}", index, matched),
        (None, Some(matched)) => format!("default {}", matched),
        _ => "default".to_string(),
    };
    let passed_over = match &route.passed_over {
        Some(passed_over) => format!(" (after {})", passed_over),
        None => String::new(),
    };
    info!(
        "{}{} {:?} [{}] -> {} via {}{} [ECS:{}] => {}",
        origin.tag(),
        query_name.trim_end_matches('.'),
        query_type,
        label,
        route.upstream,
        route.proxy.as_deref().unwrap_or("direct"),
        passed_over,
        route.ecs.as_deref().unwrap_or("none"),
        result_text(response.response_code, answers)
    );
}

/// The part of a log line after `=>`: the answers, or the response code when there are none.
/// Formatted only when the line is written.
fn result_text<'a>(rcode: ResponseCode, answers: &'a str) -> ResultText<'a> {
    ResultText { rcode, answers }
}

struct ResultText<'a> {
    rcode: ResponseCode,
    answers: &'a str,
}

impl fmt::Display for ResultText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.answers.is_empty() {
            write!(f, "{:?}", self.rcode)
        } else {
            f.write_str(self.answers)
        }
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
    use hickory_proto::op::{Edns, Query};
    use hickory_proto::rr::Name;
    use hickory_proto::rr::RecordType;
    use hickory_proto::rr::rdata::opt::EdnsOption;
    use std::time::Duration;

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

        async fn relay(&self, _: Vec<u8>) -> Result<Vec<u8>> {
            unreachable!("these tests relay nothing")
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

    /// Compile `config` with fake upstreams; returns the routes, the labels of every
    /// client created, and the log of queries the fakes received.
    type Seen = Arc<Mutex<Vec<(String, Message)>>>;

    fn compile(config: &str) -> (Routes, Vec<String>, Seen) {
        let config = Config::parse(config).unwrap();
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
        let mut message = Message::new(0, MessageType::Query, OpCode::Query);
        message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        let (order, info) = routes.select(&normalize_name(name));
        order.last.query(message).await.unwrap();
        let (label, sent) = seen.lock().unwrap().pop().unwrap();
        let ecs = extract_edns_client_subnet(&sent)
            .map(|s| format!("{}/{}", s.addr(), s.source_prefix()));
        (label, ecs, info.map(|i| i.rule_index))
    }

    #[tokio::test]
    async fn test_rule_without_override_uses_upstream_proxy_and_ecs() {
        let (routes, _, seen) = compile(CONFIG);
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
        let (routes, _, seen) = compile(CONFIG);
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
        let (routes, _, seen) = compile(CONFIG);
        // [default] has no edns_client_ip, so it sends none even though the upstream says "proxy".
        assert_eq!(
            send(&routes, &seen, "unmatched.test.").await,
            ("up@p1".to_string(), None, None)
        );
    }

    #[tokio::test]
    async fn test_a_route_without_ecs_passes_the_client_subnet_but_not_its_cookie() {
        let (routes, _, seen) = compile(CONFIG);
        let mut message = Message::new(0, MessageType::Query, OpCode::Query);
        message.add_query(Query::query(
            Name::from_ascii("unmatched.test.").unwrap(),
            RecordType::A,
        ));
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Subnet("192.0.2.0/24".parse().unwrap()));
        edns.options_mut().insert(EdnsOption::Unknown(
            u16::from(EdnsCode::Cookie),
            vec![1, 2, 3, 4, 5, 6, 7, 8],
        ));
        message.set_edns(edns);

        routes
            .select(&normalize_name("unmatched.test."))
            .0
            .last
            .query(message)
            .await
            .unwrap();
        let (_, sent) = seen.lock().unwrap().pop().unwrap();
        let options = sent.edns.as_ref().unwrap().options();
        assert!(options.get(EdnsCode::Cookie).is_none());
        let ecs = extract_edns_client_subnet(&sent).map(|s| s.addr().to_string());
        assert_eq!(ecs.as_deref(), Some("192.0.2.0"));
    }

    #[test]
    fn test_routes_share_one_client_per_upstream_and_proxy() {
        let (_, connected, _) = compile(CONFIG);
        assert_eq!(connected, vec!["up@p1", "up@p2", "check@p2"]);
    }

    #[tokio::test]
    async fn test_geoip_check_route_uses_its_upstream_proxy_and_ecs() {
        let (routes, _, seen) = compile(CONFIG);
        let check = routes.geoip_check.as_ref().unwrap();
        assert_eq!(check.country, "CN");

        let mut message = Message::new(0, MessageType::Query, OpCode::Query);
        message.add_query(Query::query(
            Name::from_ascii("x.test.").unwrap(),
            RecordType::A,
        ));
        check.order.last.query(message).await.unwrap();
        let (label, sent) = seen.lock().unwrap().pop().unwrap();
        let ecs = extract_edns_client_subnet(&sent).map(|s| s.addr().to_string());
        assert_eq!(
            (label.as_str(), ecs.as_deref()),
            ("check@p2", Some("198.51.100.2"))
        );
    }

    /// Holds every query at a gate until the test opens it, then answers with one A record
    /// or fails. Counts the queries it received.
    struct GatedUpstream {
        calls: std::sync::atomic::AtomicUsize,
        gate: tokio::sync::Semaphore,
        fail: bool,
    }

    impl GatedUpstream {
        fn new(fail: bool) -> Arc<Self> {
            Arc::new(Self {
                calls: Default::default(),
                gate: tokio::sync::Semaphore::new(0),
                fail,
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl UpstreamClient for GatedUpstream {
        async fn query(&self, message: Message) -> Result<Message> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.gate.acquire().await?.forget();
            if self.fail {
                let timed_out = std::io::ErrorKind::TimedOut;
                return Err(std::io::Error::new(timed_out, "upstream timed out").into());
            }
            let mut response = message.clone();
            response.metadata.message_type = hickory_proto::op::MessageType::Response;
            let name = message.queries[0].name().clone();
            response.add_answer(hickory_proto::rr::Record::from_rdata(
                name,
                300,
                hickory_proto::rr::RData::A("93.184.215.14".parse().unwrap()),
            ));
            Ok(response)
        }

        async fn relay(&self, _: Vec<u8>) -> Result<Vec<u8>> {
            unreachable!("these tests relay nothing")
        }

        fn name(&self) -> &str {
            "gated"
        }
    }

    /// A router over `upstream` for every route, with `cache_enabled` and the upstream's
    /// `max_qps` when given, whose query records arrive on the returned receiver.
    fn gated_router(
        upstream: &Arc<GatedUpstream>,
        cache_enabled: bool,
        max_qps: Option<u32>,
    ) -> (Arc<Router>, std::sync::mpsc::Receiver<QueryRecord>) {
        let config = Config::parse(&format!(
            r#"
[server]
listen = "127.0.0.1:5353"

[geoip]
path = "/unused.mmdb"

[cache]
enabled = {cache_enabled}

[upstreams.up]
type = "doh"
url = "https://upstream.invalid/dns-query"
{max_qps}

[[rules]]
domain_suffix = ["rule.test"]
upstream = "up"

[default]
upstream = "up"
"#,
            max_qps = max_qps.map_or(String::new(), |n| format!("max_qps = {n}"))
        ))
        .unwrap();
        let mut connect = |_: String, _: &UpstreamConfig, _: Option<&ProxyConfig>| {
            Ok(upstream.clone() as Arc<dyn UpstreamClient>)
        };
        let lists = vec![DomainList::new(); config.rules.len()];
        let routes = Routes::compile(&config, lists, &mut connect).unwrap();
        let (query_log, records) = QueryLog::channel();
        let router = Router {
            routes,
            geoip: Arc::new(GeoIpLookup::empty()),
            cache: DnsCache::new(config.cache.clone()),
            query_log: Some(query_log),
            in_flight: InFlight::default(),
        };
        (Arc::new(router), records)
    }

    fn request(id: u16, name: &str) -> Message {
        let mut request = Message::new(id, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        request
    }

    impl Resolved {
        fn into_message(self) -> Message {
            match self {
                Resolved::Message(message) => message,
                Resolved::Wire(bytes) => {
                    Message::from_vec(&bytes).expect("cached wire reply must parse")
                }
            }
        }
    }

    type Resolving = tokio::task::JoinHandle<Result<Message>>;

    /// Start resolving `name` from `count` clients at once, with IDs 1..=count.
    fn resolve_many(router: &Arc<Router>, name: &str, count: u16) -> Vec<Resolving> {
        (1..=count)
            .map(|id| {
                let (router, request) = (router.clone(), request(id, name));
                tokio::spawn(async move {
                    router
                        .resolve(&request, [10, 0, 0, 1].into())
                        .await
                        .map(Resolved::into_message)
                })
            })
            .collect()
    }

    /// Let the spawned resolves run until `done` holds (or give up after a while).
    async fn run_until(done: impl Fn() -> bool) {
        for _ in 0..1000 {
            if done() {
                return;
            }
            tokio::task::yield_now().await;
        }
    }

    async fn finish(resolving: Vec<Resolving>) -> Vec<Result<Message>> {
        let mut results = Vec::new();
        for handle in resolving {
            results.push(handle.await.unwrap());
        }
        results
    }

    #[tokio::test]
    async fn test_identical_queries_that_miss_the_cache_share_one_upstream_query() {
        let upstream = GatedUpstream::new(false);
        let (router, records) = gated_router(&upstream, true, None);

        let resolving = resolve_many(&router, "Example.test.", 10);
        run_until(|| router.cache_stats().misses == 10).await;
        upstream.gate.add_permits(10);
        let replies: Vec<Message> = finish(resolving)
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();

        assert_eq!(upstream.calls(), 1);
        let ids: Vec<u16> = replies.iter().map(|reply| reply.id).collect();
        assert_eq!(ids, (1..=10).collect::<Vec<u16>>());
        for reply in &replies {
            assert_eq!(reply.response_code, ResponseCode::NoError);
            assert_eq!(reply.answers.len(), 1);
            assert_eq!(reply.queries[0].name().to_string(), "Example.test.");
        }

        let records: Vec<QueryRecord> = records.try_iter().collect();
        assert_eq!(records.len(), 10);
        assert_eq!(records.iter().filter(|r| r.coalesced).count(), 9);
        for r in &records {
            let route = r.route.as_ref().unwrap();
            assert_eq!((route.upstream.as_str(), route.rule_index), ("up", None));
            assert_eq!(&*r.answers, "93.184.215.14(??)");
        }
    }

    #[tokio::test]
    async fn test_a_cache_hit_records_the_answers_and_route_of_the_query_it_was_stored_by() {
        let upstream = GatedUpstream::new(false);
        let (router, records) = gated_router(&upstream, true, None);
        upstream.gate.add_permits(1);

        for id in 1..=2 {
            router
                .resolve(&request(id, "hit.test."), [10, 0, 0, 1].into())
                .await
                .unwrap();
        }

        assert_eq!(upstream.calls(), 1);
        let records: Vec<QueryRecord> = records.try_iter().collect();
        let cached: Vec<bool> = records.iter().map(|r| r.cached).collect();
        assert_eq!(cached, [false, true]);
        for r in &records {
            assert_eq!(&*r.answers, "93.184.215.14(??)");
        }
        // Both records share the one text and route kept with the cache entry, not copies
        assert!(Arc::ptr_eq(&records[0].answers, &records[1].answers));
        let routes: Vec<&Arc<RouteRecord>> = records.iter().flat_map(|r| &r.route).collect();
        assert_eq!(routes.len(), 2);
        assert!(Arc::ptr_eq(routes[0], routes[1]));
    }

    fn joined_lead(joined: Joined<'_>) -> Leading<'_> {
        match joined {
            Joined::Lead(leading) => leading,
            _ => panic!("expected to lead"),
        }
    }

    #[test]
    fn test_a_finished_leading_query_takes_no_followers_and_leaves_the_next_leader_alone() {
        let upstream = GatedUpstream::new(false);
        let (router, _records) = gated_router(&upstream, true, None);
        let key = || router.cache.key(&request(1, "lead.test.")).unwrap();
        let failed = || {
            Forwarded::RateLimited(RouteRecord {
                rule_index: None,
                matched: None,
                upstream: "up".to_string(),
                proxy: None,
                ecs: None,
                passed_over: None,
                rate_limited: true,
            })
        };

        let mut first = joined_lead(router.join_in_flight(Some(key())));
        let Joined::Follow(mut follower) = router.join_in_flight(Some(key())) else {
            panic!("expected to follow");
        };
        first.finish(failed);
        assert!(matches!(
            *follower.borrow_and_update(),
            Some(Forwarded::RateLimited(_))
        ));

        // Finished: the next query leads, and dropping the first leaves its entry alone
        let mut second = joined_lead(router.join_in_flight(Some(key())));
        drop(first);
        assert!(lock(&router.in_flight).contains_key(&key()));

        // No follower: nothing is handed out, and the entry is gone
        second.finish(|| panic!("no follower to copy the outcome for"));
        assert!(second.outcome.borrow().is_none());
        assert!(lock(&router.in_flight).is_empty());
    }

    #[tokio::test]
    async fn test_with_no_log_reading_answers_the_geoip_check_still_asks_again() {
        let config = Config::parse(
            r#"
[server]
listen = "127.0.0.1:5353"

[geoip]
path = "/unused.mmdb"

[upstreams.first]
type = "doh"
url = "https://first.invalid/dns-query"

[upstreams.check]
type = "doh"
url = "https://check.invalid/dns-query"

[default]
upstream = "first"

[default.geoip_check]
country = "CN"
upstream = "check"
"#,
        )
        .unwrap();
        let (first, check) = (GatedUpstream::new(false), GatedUpstream::new(false));
        first.gate.add_permits(1);
        check.gate.add_permits(1);
        let mut connect = |label: String, _: &UpstreamConfig, _: Option<&ProxyConfig>| {
            let upstream = if label.starts_with("check") {
                &check
            } else {
                &first
            };
            Ok(upstream.clone() as Arc<dyn UpstreamClient>)
        };
        let router = Arc::new(Router {
            routes: Routes::compile(&config, Vec::new(), &mut connect).unwrap(),
            geoip: Arc::new(GeoIpLookup::empty()),
            cache: DnsCache::new(config.cache.clone()),
            query_log: None,
            in_flight: InFlight::default(),
        });
        // No subscriber in this test, so no log line reads the answers either
        assert!(!router.answers_are_read());

        for id in 1..=2 {
            let reply = router
                .resolve(&request(id, "geo.test."), [10, 0, 0, 1].into())
                .await
                .unwrap()
                .into_message();
            assert_eq!(reply.answers.len(), 1);
        }

        // The first answer's address has no known country, so the check asked again; the
        // second query was a cache hit
        assert_eq!((first.calls(), check.calls()), (1, 1));
    }

    #[tokio::test]
    async fn test_followers_share_the_leading_querys_failure() {
        let upstream = GatedUpstream::new(true);
        let (router, records) = gated_router(&upstream, true, None);

        let resolving = resolve_many(&router, "fail.rule.test.", 3);
        run_until(|| router.cache_stats().misses == 3).await;
        upstream.gate.add_permits(3);
        let results = finish(resolving).await;

        assert_eq!(upstream.calls(), 1);
        for result in &results {
            let error = result.as_ref().unwrap_err();
            assert_eq!(format!("{error:#}"), "upstream timed out");
        }
        let records: Vec<QueryRecord> = records.try_iter().collect();
        assert_eq!(records.len(), 3);
        assert_eq!(records.iter().filter(|r| r.coalesced).count(), 2);
        for r in &records {
            assert_eq!(r.rcode, "ServFail");
            assert_eq!(r.error.as_deref(), Some("upstream timed out"));
            assert_eq!(r.route.as_ref().unwrap().rule_index, Some(1));
        }
    }

    #[tokio::test]
    async fn test_the_leading_query_keeps_its_upstream_error() {
        let upstream = GatedUpstream::new(true);
        let (router, _records) = gated_router(&upstream, true, None);

        let resolving = resolve_many(&router, "fail.rule.test.", 1);
        upstream.gate.add_permits(1);
        let error = finish(resolving).await.remove(0).unwrap_err();

        let io_error = error.downcast_ref::<std::io::Error>();
        assert_eq!(
            io_error.map(std::io::Error::kind),
            Some(std::io::ErrorKind::TimedOut)
        );
    }

    #[tokio::test]
    async fn test_only_the_leading_query_takes_from_the_rate_limit() {
        let upstream = GatedUpstream::new(false);
        let (router, _records) = gated_router(&upstream, true, Some(1));

        let resolving = resolve_many(&router, "limited.test.", 5);
        run_until(|| router.cache_stats().misses == 5).await;
        upstream.gate.add_permits(5);

        for result in finish(resolving).await {
            assert_eq!(result.unwrap().response_code, ResponseCode::NoError);
        }
        assert_eq!(upstream.calls(), 1);
    }

    #[tokio::test]
    async fn test_without_the_cache_identical_queries_are_each_asked() {
        let upstream = GatedUpstream::new(false);
        let (router, records) = gated_router(&upstream, false, None);

        let resolving = resolve_many(&router, "example.test.", 5);
        run_until(|| upstream.calls() == 5).await;
        upstream.gate.add_permits(5);

        for result in finish(resolving).await {
            assert_eq!(result.unwrap().response_code, ResponseCode::NoError);
        }
        assert_eq!(upstream.calls(), 5);
        assert!(records.try_iter().all(|r| !r.coalesced));
    }

    #[tokio::test]
    async fn test_a_query_asking_for_dnssec_records_does_not_follow_one_that_did_not() {
        let upstream = GatedUpstream::new(false);
        let (router, _records) = gated_router(&upstream, true, None);

        let plain = resolve_many(&router, "example.test.", 1).remove(0);
        run_until(|| upstream.calls() == 1).await;
        let mut dnssec_ok = request(2, "example.test.");
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        dnssec_ok.set_edns(edns);
        let signed = {
            let router = router.clone();
            tokio::spawn(async move {
                router
                    .resolve(&dnssec_ok, [10, 0, 0, 1].into())
                    .await
                    .map(Resolved::into_message)
            })
        };
        run_until(|| upstream.calls() == 2).await;
        upstream.gate.add_permits(2);

        for result in finish(vec![plain, signed]).await {
            assert!(result.is_ok());
        }
        assert_eq!(upstream.calls(), 2);
    }

    #[tokio::test]
    async fn test_followers_of_a_dropped_leading_query_fail_instead_of_waiting() {
        let upstream = GatedUpstream::new(false);
        let (router, records) = gated_router(&upstream, true, None);

        let leader = resolve_many(&router, "example.test.", 1).remove(0);
        run_until(|| upstream.calls() == 1).await;
        let followers = resolve_many(&router, "example.test.", 3);
        run_until(|| router.cache_stats().misses == 4).await;
        leader.abort();

        let results = tokio::time::timeout(Duration::from_secs(5), finish(followers))
            .await
            .expect("followers must not hang");
        for result in results {
            assert!(result.is_err());
        }
        let records: Vec<QueryRecord> = records.try_iter().collect();
        assert_eq!(records.len(), 3);
        for r in &records {
            assert!(r.coalesced);
            assert!(r.route.is_none());
            assert!(!r.cached);
            assert_eq!(r.rcode, "ServFail");
            assert_eq!(
                r.error.as_deref(),
                Some("the leading query ended without an answer")
            );
        }
        // The next query leads again instead of following the dropped one
        let next = resolve_many(&router, "example.test.", 1);
        upstream.gate.add_permits(1);
        assert!(finish(next).await[0].is_ok());
        assert_eq!(upstream.calls(), 2);
    }

    #[test]
    fn test_geoip_check_asks_again_only_when_no_address_is_in_the_country() {
        let cn = ("223.5.5.5".parse().unwrap(), Some("cn"));
        let us = ("8.8.8.8".parse().unwrap(), Some("US"));
        let unknown = ("192.0.2.1".parse().unwrap(), None);
        assert!(none_in_country(&[us], "CN"));
        assert!(none_in_country(&[unknown], "CN"));
        assert!(!none_in_country(&[us, cn], "CN"));
        assert!(!none_in_country(&[cn], "CN"));
        assert!(!none_in_country(&[], "CN"));
    }

    /// What a scripted upstream does with each query it gets.
    #[derive(Clone, Copy)]
    enum Script {
        /// Answer with one A record
        Answer,
        /// Fail, the way a refused connection does
        Fail,
        /// Reply with this response code and no records
        Reply(ResponseCode),
        /// Reply NOERROR with ID 0 and an empty question (zone) section, as to an UPDATE
        ReplyWithoutZone,
        /// Never reply
        Hang,
        /// Reply with a body that is not a DNS message, as a captive portal may
        NotDns,
        /// Answer after this many milliseconds
        AnswerAfter(u64),
    }

    /// Follows its script and logs each query it gets by its client label, `name@via`.
    struct ScriptedUpstream {
        label: String,
        script: Script,
        calls: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl UpstreamClient for ScriptedUpstream {
        async fn query(&self, message: Message) -> Result<Message> {
            self.calls.lock().unwrap().push(self.label.clone());
            let mut response = message.clone();
            response.metadata.message_type = hickory_proto::op::MessageType::Response;
            match self.script {
                Script::Fail | Script::NotDns => anyhow::bail!("connection refused"),
                Script::Hang => std::future::pending().await,
                Script::Reply(rcode) => {
                    response.metadata.response_code = rcode;
                    return Ok(response);
                }
                Script::ReplyWithoutZone => {
                    response.queries.clear();
                    response.metadata.id = 0;
                    return Ok(response);
                }
                Script::AnswerAfter(ms) => tokio::time::sleep(Duration::from_millis(ms)).await,
                Script::Answer => {}
            }
            response.add_answer(hickory_proto::rr::Record::from_rdata(
                message.queries[0].name().clone(),
                300,
                hickory_proto::rr::RData::A("93.184.215.14".parse().unwrap()),
            ));
            Ok(response)
        }

        /// Echoes the bytes back as a response (QR set), so a test sees what was sent,
        /// unless the script says otherwise.
        async fn relay(&self, wire: Vec<u8>) -> Result<Vec<u8>> {
            self.calls.lock().unwrap().push(self.label.clone());
            match self.script {
                Script::Fail => anyhow::bail!("connection refused"),
                Script::Hang => std::future::pending().await,
                Script::NotDns => Ok(b"<html>Sign in to continue</html>".to_vec()),
                Script::Reply(rcode) => {
                    let mut reply = Message::from_vec(&wire)?;
                    reply.metadata.message_type = hickory_proto::op::MessageType::Response;
                    reply.set_edns(Edns::new());
                    reply.metadata.response_code = rcode;
                    Ok(reply.to_vec()?)
                }
                Script::ReplyWithoutZone => {
                    let mut reply = Message::from_vec(&wire)?;
                    reply.metadata.message_type = hickory_proto::op::MessageType::Response;
                    reply.queries.clear();
                    reply.metadata.id = 0;
                    Ok(reply.to_vec()?)
                }
                _ => {
                    let mut reply = wire;
                    reply[2] |= 0x80;
                    Ok(reply)
                }
            }
        }

        fn name(&self) -> &str {
            &self.label
        }
    }

    /// Upstreams a, b, and c, each with `extra[i]` lines, an attempt timeout of 50 ms, the
    /// cache off, and `tail` (rules and [default]) appended.
    fn order_config(extra: [&str; 3], tail: &str) -> String {
        let [a, b, c] = extra;
        format!(
            r#"
[server]
listen = "127.0.0.1:5353"
attempt_timeout_ms = 50

[geoip]
path = "/unused.mmdb"

[cache]
enabled = false

[proxies.p1]
url = "socks5://127.0.0.1:1080"
outbound_ip = "198.51.100.1"

[upstreams.a]
type = "doh"
url = "https://a.invalid/dns-query"
{a}

[upstreams.b]
type = "doh"
url = "https://b.invalid/dns-query"
{b}

[upstreams.c]
type = "doh"
url = "https://c.invalid/dns-query"
{c}

{tail}
"#
        )
    }

    /// A router over `config` whose upstreams follow `scripts`, by upstream name (any
    /// upstream not listed answers). Returns it with the log of client labels asked, in
    /// order, and the query records.
    fn scripted_router(
        config: &str,
        scripts: &[(&str, Script)],
    ) -> (
        Arc<Router>,
        Arc<Mutex<Vec<String>>>,
        std::sync::mpsc::Receiver<QueryRecord>,
    ) {
        let config = Config::parse(config).unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut connect = |label: String, _: &UpstreamConfig, _: Option<&ProxyConfig>| {
            let upstream = label.split('@').next().unwrap();
            let script = scripts
                .iter()
                .find(|(name, _)| *name == upstream)
                .map_or(Script::Answer, |(_, script)| *script);
            Ok(Arc::new(ScriptedUpstream {
                label,
                script,
                calls: calls.clone(),
            }) as Arc<dyn UpstreamClient>)
        };
        let lists = vec![DomainList::new(); config.rules.len()];
        let (query_log, records) = QueryLog::channel();
        let router = Router {
            routes: Routes::compile(&config, lists, &mut connect).unwrap(),
            geoip: Arc::new(GeoIpLookup::empty()),
            cache: DnsCache::new(config.cache.clone()),
            query_log: Some(query_log),
            in_flight: InFlight::default(),
        };
        (Arc::new(router), calls, records)
    }

    /// Resolve `name` once; returns the reply's response code (or the error) and its record.
    async fn resolve_once(
        router: &Arc<Router>,
        records: &std::sync::mpsc::Receiver<QueryRecord>,
        name: &str,
    ) -> (Result<ResponseCode, String>, RouteRecord) {
        let result = router
            .resolve(&request(1, name), [10, 0, 0, 1].into())
            .await
            .map(|reply| reply.into_message().response_code)
            .map_err(|e| format!("{e:#}"));
        let record = records.try_recv().unwrap();
        (result, Arc::unwrap_or_clone(record.route.unwrap()))
    }

    fn calls(log: &Mutex<Vec<String>>) -> Vec<String> {
        std::mem::take(&mut *log.lock().unwrap())
    }

    const RULE_A_B: &str = "[[rules]]\ndomain_suffix = [\"rule.test\"]\nupstream = [\"a\", \"b\"]\n\n[default]\nupstream = \"c\"";

    #[tokio::test]
    async fn test_a_failed_attempt_fails_over_to_the_next_upstream() {
        let config = order_config(["", "", ""], RULE_A_B);
        let (router, log, records) = scripted_router(&config, &[("a", Script::Fail)]);

        let (result, route) = resolve_once(&router, &records, "x.rule.test.").await;

        assert_eq!(result, Ok(ResponseCode::NoError));
        assert_eq!(calls(&log), ["a@direct", "b@direct"]);
        assert_eq!(
            (route.upstream.as_str(), route.passed_over.as_deref()),
            ("b", Some("a: error"))
        );
    }

    #[tokio::test]
    async fn test_servfail_or_refused_fails_over_but_the_last_upstreams_reply_is_returned() {
        for (rcode, reason) in [
            (ResponseCode::ServFail, "ServFail"),
            (ResponseCode::Refused, "Refused"),
        ] {
            let config = order_config(["", "", ""], RULE_A_B);
            let scripts = [("a", Script::Reply(rcode)), ("b", Script::Reply(rcode))];
            let (router, log, records) = scripted_router(&config, &scripts);

            let (result, route) = resolve_once(&router, &records, "x.rule.test.").await;

            assert_eq!(result, Ok(rcode));
            assert_eq!(calls(&log), ["a@direct", "b@direct"]);
            assert_eq!(route.upstream, "b");
            assert_eq!(route.passed_over, Some(format!("a: {reason}")));
        }
    }

    #[tokio::test]
    async fn test_an_attempt_with_an_upstream_left_to_try_is_cut_short_by_the_attempt_timeout() {
        let config = order_config(["", "", ""], RULE_A_B);
        let (router, log, records) = scripted_router(&config, &[("a", Script::Hang)]);

        let (result, route) = resolve_once(&router, &records, "x.rule.test.").await;

        assert_eq!(result, Ok(ResponseCode::NoError));
        assert_eq!(calls(&log), ["a@direct", "b@direct"]);
        assert_eq!(route.passed_over.as_deref(), Some("a: timeout"));
    }

    #[tokio::test]
    async fn test_the_last_upstream_is_not_cut_short_by_the_attempt_timeout() {
        let config = order_config(["", "", ""], RULE_A_B);
        let scripts = [("a", Script::Fail), ("b", Script::AnswerAfter(200))];
        let (router, _log, records) = scripted_router(&config, &scripts);

        let (result, route) = resolve_once(&router, &records, "x.rule.test.").await;

        assert_eq!(result, Ok(ResponseCode::NoError));
        assert_eq!(route.upstream, "b");
    }

    #[tokio::test]
    async fn test_when_every_upstream_fails_the_query_fails_with_the_last_error() {
        let config = order_config(["", "", ""], RULE_A_B);
        let scripts = [("a", Script::Hang), ("b", Script::Fail)];
        let (router, _log, records) = scripted_router(&config, &scripts);

        let (result, route) = resolve_once(&router, &records, "x.rule.test.").await;

        assert_eq!(result, Err("connection refused".to_string()));
        assert_eq!(
            (route.upstream.as_str(), route.passed_over.as_deref()),
            ("b", Some("a: timeout"))
        );
        assert!(!route.rate_limited);
    }

    #[tokio::test]
    async fn test_an_upstream_over_its_rate_limit_is_passed_over_without_a_query() {
        let config = order_config(["max_qps = 1", "max_qps = 1", ""], RULE_A_B);
        let (router, log, records) = scripted_router(&config, &[]);

        let mut seen = Vec::new();
        for name in ["one.rule.test.", "two.rule.test.", "three.rule.test."] {
            let (result, route) = resolve_once(&router, &records, name).await;
            seen.push((
                result,
                route.upstream,
                route.passed_over,
                route.rate_limited,
            ));
        }

        let overflow = Some("a: rate limited".to_string());
        assert_eq!(
            seen,
            [
                (Ok(ResponseCode::NoError), "a".into(), None, false),
                (
                    Ok(ResponseCode::NoError),
                    "b".into(),
                    overflow.clone(),
                    false
                ),
                (Ok(ResponseCode::ServFail), "b".into(), overflow, true),
            ]
        );
        assert_eq!(calls(&log), ["a@direct", "b@direct"]);
    }

    /// Relay `update` through `router` from 10.0.0.1, returning the reply bytes.
    async fn relay(router: &Router, update: &Message) -> Result<Vec<u8>> {
        let wire = update.to_vec().unwrap();
        router.relay(update, &wire, [10, 0, 0, 1].into()).await
    }

    fn update(id: u16, zone: &str) -> Message {
        let mut update = request(id, zone);
        update.metadata.op_code = OpCode::Update;
        update
    }

    #[tokio::test]
    async fn test_a_relayed_update_goes_out_and_comes_back_byte_for_byte() {
        // b would add ECS to a query, and the client's cookie would be dropped
        let b = "edns_client_ip = \"192.0.2.1\"";
        let config = order_config(["", b, ""], "[default]\nupstream = \"b\"");
        let (router, log, records) = scripted_router(&config, &[]);
        let mut signed = update(7, "zone.test.");
        let mut edns = Edns::new();
        edns.options_mut().insert(EdnsOption::Unknown(
            u16::from(EdnsCode::Cookie),
            vec![1, 2, 3, 4, 5, 6, 7, 8],
        ));
        signed.set_edns(edns);
        let mut echoed = signed.to_vec().unwrap();
        echoed[2] |= 0x80;

        assert_eq!(relay(&router, &signed).await.unwrap(), echoed);
        assert_eq!(calls(&log), ["b@direct"]);
        let route = records.try_recv().unwrap().route.unwrap();
        assert_eq!(route.ecs, None);
    }

    #[tokio::test]
    async fn test_a_relayed_update_goes_to_no_other_upstream_when_its_first_fails() {
        let config = order_config(["", "", ""], RULE_A_B);
        let (router, log, records) = scripted_router(&config, &[("a", Script::Fail)]);

        assert!(relay(&router, &update(1, "x.rule.test.")).await.is_err());
        assert_eq!(calls(&log), ["a@direct"]);
        let record = records.try_recv().unwrap();
        assert_eq!(
            (record.query_type.as_str(), record.rcode.as_str()),
            ("Update", "ServFail")
        );
        assert_eq!(record.route.unwrap().upstream, "a");
    }

    #[tokio::test]
    async fn test_a_message_with_no_zone_gets_notimp_or_formerr_and_goes_nowhere() {
        let config = order_config(["", "", ""], RULE_A_B);
        let (router, log, _records) = scripted_router(&config, &[]);
        let dso = Message::new(9, MessageType::Query, OpCode::Unknown(6));

        let reply = Message::from_vec(&relay(&router, &dso).await.unwrap()).unwrap();

        assert_eq!((reply.id, reply.response_code), (9, ResponseCode::NotImp));
        let update = Message::new(0, MessageType::Query, OpCode::Update);
        let reply = Message::from_vec(&relay(&router, &update).await.unwrap()).unwrap();
        assert_eq!(reply.response_code, ResponseCode::FormErr);
        assert!(calls(&log).is_empty());
    }

    #[tokio::test]
    async fn test_a_relayed_reply_gets_the_requests_id_and_keeps_its_empty_zone() {
        let config = order_config(["", "", ""], RULE_A_B);
        let (router, _log, _records) = scripted_router(&config, &[("a", Script::ReplyWithoutZone)]);

        let reply = relay(&router, &update(7, "x.rule.test.")).await.unwrap();

        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!((reply.id, reply.queries.len()), (7, 0));
    }

    #[tokio::test]
    async fn test_a_relayed_reply_that_is_not_dns_is_a_failure() {
        let config = order_config(["", "", ""], RULE_A_B);
        let (router, _log, records) = scripted_router(&config, &[("a", Script::NotDns)]);

        let err = relay(&router, &update(1, "x.rule.test."))
            .await
            .unwrap_err();

        assert!(err.to_string().contains("not a DNS response"), "{err}");
        assert_eq!(records.try_recv().unwrap().rcode, "ServFail");
    }

    #[tokio::test]
    async fn test_a_relayed_reply_is_logged_with_its_extended_rcode() {
        let config = order_config(["", "", ""], RULE_A_B);
        let (router, _log, records) =
            scripted_router(&config, &[("a", Script::Reply(ResponseCode::BADCOOKIE))]);

        relay(&router, &update(1, "x.rule.test.")).await.unwrap();

        assert_eq!(records.try_recv().unwrap().rcode, "BADCOOKIE");
    }

    #[tokio::test]
    async fn test_a_relayed_update_passes_over_a_full_upstream() {
        let config = order_config(["max_qps = 1", "", ""], RULE_A_B);
        let (router, log, records) = scripted_router(&config, &[]);
        let _ = resolve_once(&router, &records, "one.rule.test.").await;

        relay(&router, &update(2, "two.rule.test.")).await.unwrap();

        assert_eq!(calls(&log), ["a@direct", "b@direct"]);
        let route = records.try_recv().unwrap().route.unwrap();
        assert_eq!(
            (route.upstream.as_str(), route.passed_over.as_deref()),
            ("b", Some("a: rate limited"))
        );
    }

    #[tokio::test]
    async fn test_a_query_that_failed_over_onto_a_full_upstream_failed_rather_than_was_rate_limited()
     {
        let config = order_config(["", "max_qps = 1", ""], RULE_A_B);
        let (router, _log, records) = scripted_router(&config, &[("a", Script::Fail)]);
        let _ = resolve_once(&router, &records, "one.rule.test.").await;

        let (result, route) = resolve_once(&router, &records, "two.rule.test.").await;

        assert_eq!(result, Err("rate limit used up on b".to_string()));
        assert_eq!(route.passed_over.as_deref(), Some("a: error"));
        assert!(!route.rate_limited);
    }

    #[tokio::test]
    async fn test_every_upstream_in_a_rules_order_takes_the_rules_proxy() {
        let tail = "[[rules]]\ndomain_suffix = [\"rule.test\"]\nupstream = [\"a\", \"b\"]\nproxy = \"p1\"\n\n[default]\nupstream = \"c\"";
        let config = order_config(["", "", ""], tail);
        let (router, log, records) = scripted_router(&config, &[("a", Script::Fail)]);

        let (_, route) = resolve_once(&router, &records, "x.rule.test.").await;

        assert_eq!(calls(&log), ["a@p1", "b@p1"]);
        assert_eq!(route.proxy.as_deref(), Some("p1"));
    }

    /// Default order `default` and GeoIP check order `check`, country CN. The scripted
    /// answer's address has no known country, so the check always asks again.
    fn geoip_check_config(extra: [&str; 3], default: &str, check: &str) -> String {
        order_config(
            extra,
            &format!(
                "[default]\nupstream = {default}\n\n[default.geoip_check]\ncountry = \"CN\"\nupstream = {check}"
            ),
        )
    }

    #[tokio::test]
    async fn test_geoip_check_fails_over_like_any_upstream_order() {
        let config = geoip_check_config(["", "", ""], "\"a\"", "[\"b\", \"c\"]");
        let (router, log, records) = scripted_router(&config, &[("b", Script::Fail)]);

        let (result, route) = resolve_once(&router, &records, "geo.test.").await;

        assert_eq!(result, Ok(ResponseCode::NoError));
        assert_eq!(calls(&log), ["a@direct", "b@direct", "c@direct"]);
        assert_eq!(
            (route.upstream.as_str(), route.matched.as_deref()),
            ("c", Some("geoip:!CN"))
        );
        assert_eq!(route.passed_over.as_deref(), Some("b: error"));
    }

    #[tokio::test]
    async fn test_when_every_geoip_check_upstream_fails_the_query_fails_instead_of_keeping_the_answer()
     {
        let config = geoip_check_config(["", "", ""], "\"a\"", "[\"b\", \"c\"]");
        let scripts = [
            ("b", Script::Fail),
            ("c", Script::Reply(ResponseCode::ServFail)),
        ];
        let (router, _log, records) = scripted_router(&config, &scripts);

        let (result, route) = resolve_once(&router, &records, "geo.test.").await;

        // The last check upstream's own reply is what the client gets
        assert_eq!(result, Ok(ResponseCode::ServFail));
        assert_eq!(route.upstream, "c");

        let scripts = [("b", Script::Fail), ("c", Script::Fail)];
        let (router, _log, records) = scripted_router(&config, &scripts);
        let (result, _) = resolve_once(&router, &records, "geo.test.").await;
        assert_eq!(result, Err("connection refused".to_string()));
    }

    #[tokio::test]
    async fn test_geoip_check_whose_order_reaches_the_answering_upstream_keeps_the_answer() {
        // b fails, and asking a next would repeat the query that gave the answer
        let config = geoip_check_config(["", "", ""], "\"a\"", "[\"b\", \"a\"]");
        let (router, log, records) = scripted_router(&config, &[("b", Script::Hang)]);

        let (result, route) = resolve_once(&router, &records, "geo.test.").await;

        assert_eq!(result, Ok(ResponseCode::NoError));
        assert_eq!(calls(&log), ["a@direct", "b@direct"]);
        assert_eq!(
            (route.upstream.as_str(), route.matched.as_deref()),
            ("a", None)
        );
    }

    #[tokio::test]
    async fn test_default_overflowing_to_the_geoip_check_upstream_keeps_the_answer() {
        let config = geoip_check_config(["max_qps = 1", "", ""], "[\"a\", \"b\"]", "\"b\"");
        let (router, log, records) = scripted_router(&config, &[]);

        let _ = resolve_once(&router, &records, "one.test.").await;
        assert_eq!(calls(&log), ["a@direct", "b@direct"]);
        // a is full, so b answers, and the check would only ask b again
        let (result, route) = resolve_once(&router, &records, "two.test.").await;
        assert_eq!(result, Ok(ResponseCode::NoError));
        assert_eq!(calls(&log), ["b@direct"]);
        assert_eq!(route.passed_over.as_deref(), Some("a: rate limited"));
    }

    #[tokio::test]
    async fn test_different_domains_on_same_route_share_one_route_record() {
        let upstream = GatedUpstream::new(false);
        let (router, records) = gated_router(&upstream, true, None);
        upstream.gate.add_permits(2);

        router
            .resolve(&request(1, "one.test."), [10, 0, 0, 1].into())
            .await
            .unwrap();
        router
            .resolve(&request(2, "two.test."), [10, 0, 0, 1].into())
            .await
            .unwrap();
        // Follow-up cache hits should also keep sharing the same RouteRecord
        router
            .resolve(&request(3, "two.test."), [10, 0, 0, 1].into())
            .await
            .unwrap();

        let records: Vec<QueryRecord> = records.try_iter().collect();
        assert_eq!(records.len(), 3);
        let r0 = records[0].route.as_ref().unwrap();
        let r1 = records[1].route.as_ref().unwrap();
        let r2 = records[2].route.as_ref().unwrap();
        assert!(Arc::ptr_eq(r0, r1));
        assert!(Arc::ptr_eq(r0, r2));
    }

    #[tokio::test]
    async fn test_cache_hit_returns_wire_bytes_with_patched_id_and_question_case() {
        let upstream = GatedUpstream::new(false);
        let (router, _records) = gated_router(&upstream, true, None);
        upstream.gate.add_permits(1);

        let first = router
            .resolve(&request(1, "hit.test."), [10, 0, 0, 1].into())
            .await
            .unwrap();
        assert!(matches!(first, Resolved::Message(_)));

        let second = router
            .resolve(&request(222, "HiT.TeSt."), [10, 0, 0, 1].into())
            .await
            .unwrap();
        let Resolved::Wire(bytes) = second else {
            panic!("expected cache hit to return pre-encoded wire bytes");
        };
        let reply = Message::from_vec(&bytes).unwrap();
        assert_eq!(reply.id, 222);
        assert_eq!(reply.queries[0].name().to_string(), "HiT.TeSt.");
        assert_eq!(reply.answers.len(), 1);
    }

    #[tokio::test]
    async fn test_coalesced_follower_of_cached_leader_gets_its_own_id_and_question_case() {
        let upstream = GatedUpstream::new(false);
        let (router, records) = gated_router(&upstream, true, None);
        upstream.gate.add_permits(1);

        // Populate the cache first
        let first_req = request(1, "race.test.");
        router
            .resolve(&first_req, [10, 0, 0, 1].into())
            .await
            .unwrap();
        let _ = records.try_recv().unwrap();

        let key = router.cache.key(&first_req).unwrap();
        let hit = router
            .cache
            .look_again(&key, &request(11, "race.test."))
            .await
            .unwrap();

        // Simulate a follower joining while a leading query publishes that cached hit
        let mut leading = joined_lead(router.join_in_flight(Some(key)));
        let follower = {
            let router = router.clone();
            let req = request(77, "RaCe.TeSt.");
            tokio::spawn(async move {
                let Joined::Follow(outcome) = router.join_in_flight(router.cache.key(&req)) else {
                    panic!("expected follower");
                };
                let Some(Forwarded::Answered {
                    response: ForwardedResponse::Cached(cached),
                    ..
                }) = leader_outcome(outcome).await
                else {
                    panic!("expected cached outcome");
                };
                let rcode = cached.rcode();
                (cached.retarget(&req), rcode)
            })
        };
        tokio::task::yield_now().await;

        leading.finish(|| Forwarded::Answered {
            by: AnsweredBy::Cache { stale: hit.stale },
            route: hit.route.clone(),
            response: ForwardedResponse::Cached(hit.wire.clone()),
            answers: hit.answers.clone(),
        });

        let (bytes, rcode) = follower.await.unwrap();
        let reply = Message::from_vec(&bytes).unwrap();
        assert_eq!(rcode, ResponseCode::NoError);
        assert_eq!(reply.id, 77);
        assert_eq!(reply.queries[0].name().to_string(), "RaCe.TeSt.");
        assert_eq!(reply.answers.len(), 1);
    }

    #[tokio::test]
    async fn test_load_domain_lists_shares_overlapping_categories_and_skips_unrequested() {
        use crate::domain_list::{DomainType, ProtoDomain, ProtoGeoSite};
        use prost::Message as _;

        struct TempDir(std::path::PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let dir = TempDir(std::env::temp_dir().join(format!(
            "resolute-router-domain-lists-{}",
            std::process::id()
        )));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();

        let proto_domain = |domain_type: DomainType, value: &str| ProtoDomain {
            domain_type: domain_type as i32,
            value: value.to_string(),
            attribute: Vec::new(),
        };
        let encode_ld = |out: &mut Vec<u8>, tag: u32, payload: &[u8]| {
            prost::encoding::encode_key(tag, prost::encoding::WireType::LengthDelimited, out);
            prost::encoding::encode_varint(payload.len() as u64, out);
            out.extend_from_slice(payload);
        };

        let cn = ProtoGeoSite {
            country_code: "CN".to_string(),
            domain: vec![
                proto_domain(DomainType::Full, "Exact.CN"),
                proto_domain(DomainType::Domain, "baidu.com"),
            ],
        };
        let google = ProtoGeoSite {
            country_code: "Google".to_string(),
            domain: vec![proto_domain(DomainType::Domain, "google.com")],
        };
        let apple = ProtoGeoSite {
            country_code: "Apple".to_string(),
            domain: vec![proto_domain(DomainType::Domain, "apple.com")],
        };

        // Unrequested category carrying invalid UTF-8 inside field 2 proves skipped categories
        // are not decoded.
        let mut unwanted = Vec::new();
        encode_ld(&mut unwanted, 1, b"UNWANTED");
        encode_ld(&mut unwanted, 2, &[0x12, 0x02, 0xFF, 0xFE]);

        let mut raw = Vec::new();
        encode_ld(&mut raw, 1, &unwanted);
        encode_ld(&mut raw, 1, &cn.encode_to_vec());
        encode_ld(&mut raw, 1, &google.encode_to_vec());
        encode_ld(&mut raw, 1, &apple.encode_to_vec());
        std::fs::write(dir.0.join("dlc.dat"), &raw).unwrap();

        let mut config = Config::parse(
            r#"
[server]
listen = "127.0.0.1:5353"

[geoip]
path = "/unused.mmdb"

[upstreams.up]
type = "doh"
url = "https://upstream.invalid/dns-query"

[[rules]]
domain_list = ["CN", "google"]
upstream = "up"

[[rules]]
domain_list = ["cn", "apple", "missing"]
upstream = "up"

[[rules]]
domain = ["inline.test"]
upstream = "up"

[default]
upstream = "up"
"#,
        )
        .unwrap();
        config.domain_list.url = "http://127.0.0.1:1/unused-dlc.dat".to_string();
        config.domain_list.cache_dir = Some(dir.0.to_string_lossy().into_owned());
        config.domain_list.update_interval_hours = 0;

        let lists = load_domain_lists(&config).await;
        assert_eq!(lists.len(), 3);
        assert_eq!(lists[0].domains, vec!["exact.cn"]);
        assert_eq!(lists[0].domain_suffixes, vec!["baidu.com", "google.com"]);
        assert_eq!(lists[1].domains, vec!["exact.cn"]);
        assert_eq!(lists[1].domain_suffixes, vec!["baidu.com", "apple.com"]);
        assert!(lists[2].is_empty());
    }
}

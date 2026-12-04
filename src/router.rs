//! DNS routing engine with rule-based upstream selection.

use anyhow::{Context, Result};
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::RecordType;
use hickory_proto::rr::rdata::opt::EdnsCode;
use std::collections::HashMap;
use std::fmt::{self, Write};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;
use tokio::sync::watch;
use tracing::{Level, debug, info, trace, warn};

use crate::cache::{CacheHit, CacheKey, DnsCache, RefreshGuard, reply_to};
use crate::config::{Config, EdnsClientIp, EdnsSubnet, ProxyConfig, Rule, UpstreamConfig};
use crate::domain_list::{DomainList, DomainListLoader, DomainMatcher, normalize_name};
use crate::edns::{add_edns_client_subnet, extract_response_ips};
use crate::geoip::{GeoIpDatabase, GeoIpLookup};
use crate::query_log::{QueryLog, QueryRecord, RouteRecord, now_ms};
use crate::rate_limit::RateLimiter;
use crate::server::error_response;
use crate::upstream::{self, UpstreamClient};

/// Where a query goes once routed: an upstream client plus the ECS to attach.
/// Built once at startup for every rule and for the default.
struct Route {
    upstream_name: String,
    proxy_name: Option<String>,
    edns_subnet: Option<EdnsSubnet>,
    endpoint: Endpoint,
    /// Route to the upstream's fallback, taking the queries over its rate limit
    fallback: Option<Box<Route>>,
}

/// The client for one (upstream, proxy) pair and its rate limit, shared by every route using it.
#[derive(Clone)]
struct Endpoint {
    client: Arc<dyn UpstreamClient>,
    limiter: Option<Arc<RateLimiter>>,
}

impl Route {
    /// The first route along the fallback chain with rate limit left, taking one query of
    /// its limit; `None` when every limit on the chain is used up.
    fn take(&self) -> Option<&Route> {
        let mut route = self;
        loop {
            if route.try_acquire() {
                return Some(route);
            }
            route = route.fallback.as_deref()?;
        }
    }

    /// `take` for a query that `answered` already answered: `None` when the chain reaches
    /// `answered`'s destination before a route with rate limit left, since asking it again
    /// would repeat the query; `Some(None)` when every limit before it is used up.
    fn take_unless_reaching(&self, answered: &Route) -> Option<Option<&Route>> {
        let mut route = self;
        loop {
            if route.same_destination(answered) {
                return None;
            }
            if route.try_acquire() {
                return Some(Some(route));
            }
            match route.fallback.as_deref() {
                Some(next) => route = next,
                None => return Some(None),
            }
        }
    }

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
        if let Some(edns) = message.extensions_mut() {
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
    /// Clients and rate limits are shared per (upstream, proxy).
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
            let rule_index = idx + 1; // 1-based for display
            rules.push(CompiledRule {
                domains: DomainMatcher::new(&rule_domains(rule, loaded_domains))
                    .with_context(|| format!("Rule #{}", rule_index))?,
                rule_index,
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

    /// Pick the route for a query name passed through `normalize_name`: the first matching
    /// rule, else the default.
    fn select(&self, name: &str) -> (&Route, Option<MatchInfo>) {
        self.match_domain_rules(name)
            .unwrap_or((&self.default, None))
    }

    fn match_domain_rules(&self, name: &str) -> Option<(&Route, Option<MatchInfo>)> {
        self.rules.iter().find_map(|compiled| {
            let hit = compiled.domains.matches(name)?;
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
/// own proxy / EDNS mode. A fallback route uses its upstream's own proxy and EDNS mode.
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
    // Config validation rejects fallback loops, so this recursion ends.
    let fallback = match upstream.fallback() {
        Some(name) => Some(Box::new(build_route(
            config, name, None, None, endpoints, connect,
        )?)),
        None => None,
    };

    Ok(Route {
        upstream_name: upstream_name.to_string(),
        proxy_name,
        edns_subnet,
        endpoint,
        fallback,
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
    pub async fn resolve(self: &Arc<Self>, request: &Message, client: IpAddr) -> Result<Message> {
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
            info!(
                "{} {:?} [{}] => {}",
                query_name.trim_end_matches('.'),
                query_type,
                if hit.stale { "STALE" } else { "CACHE" },
                result_text(&hit.reply, &hit.answers)
            );
            record(
                None,
                true,
                hit.stale,
                false,
                hit.reply.response_code(),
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
            hit.reply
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
                        response: hit.reply.clone(),
                        answers: hit.answers.clone(),
                    });
                    return Ok(serve_hit(hit, &leading.key));
                }
                let key = &leading.key;
                let forwarded = self
                    .forward(request, query, &query_name, key.name(), Origin::Client)
                    .await;
                if let Forwarded::Answered {
                    response, answers, ..
                } = &forwarded
                {
                    // Before the followers go, so a query arriving after them hits the cache
                    self.cache.store(key, response, answers.clone()).await;
                }
                leading.finish(|| forwarded.share());
                (forwarded, false)
            }
        };

        match forwarded {
            Forwarded::Answered {
                by,
                response,
                answers,
            } => {
                let reply = reply_to(response, request);
                if coalesced {
                    log_coalesced(&result_text(&reply, &answers));
                }
                let rcode = reply.response_code();
                let (route, cached, stale) = match by {
                    AnsweredBy::Upstream(route) => (Some(route), false, false),
                    AnsweredBy::Cache { stale } => (None, true, stale),
                };
                record(route, cached, stale, coalesced, rcode, Some(&answers), None);
                Ok(reply)
            }
            Forwarded::RateLimited(route) => {
                if coalesced {
                    log_coalesced(&"ServFail");
                }
                let error =
                    "rate limit used up on every upstream of the fallback chain".to_string();
                let rcode = ResponseCode::ServFail;
                record(
                    Some(route),
                    false,
                    false,
                    coalesced,
                    rcode,
                    None,
                    Some(error),
                );
                Ok(error_response(request, ResponseCode::ServFail))
            }
            Forwarded::Failed(route, e) => {
                if coalesced {
                    log_coalesced(&"ServFail");
                }
                let error = format!("{:#}", e);
                let rcode = ResponseCode::ServFail;
                record(
                    Some(route),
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
                response, answers, ..
            } => self.cache.store(key, &response, answers).await,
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

    /// Route `request`, whose question is `query`, and ask its upstream, overflowing along
    /// the fallback chain and asking again for the GeoIP check; logs each answer it gets.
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

        // Every rate limit along the route's fallback chain is used up: SERVFAIL without
        // asking anyone. Logged at debug, because under load this happens for many packets.
        let rate_limited = |route_record: RouteRecord| {
            debug!(
                "{}{} {:?} -> {} and its fallbacks are over their rate limits => ServFail",
                origin.tag(),
                query_name.trim_end_matches('.'),
                query_type,
                route_record.upstream
            );
            Forwarded::RateLimited(RouteRecord {
                rate_limited: true,
                ..route_record
            })
        };

        let (route, match_info) = self.routes.select(name);
        let rule_index = match_info.as_ref().map(|m| m.rule_index as u32);
        let matched = match_info
            .as_ref()
            .map(|m| format!("{}:{}", m.match_type, m.matched_value));
        let Some(taken) = route.take() else {
            return rate_limited(describe_route(route, route, rule_index, matched));
        };
        let mut route_record = describe_route(route, taken, rule_index, matched);
        let mut response = match taken.query(request.clone()).await {
            Ok(response) => response,
            Err(e) => return Forwarded::Failed(route_record, e),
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
            // The check's chain may lead to where this answer came from; then it stands.
            && let Some(checked) = check.route.take_unless_reaching(taken)
        {
            log_answer(
                origin,
                query_name,
                query_type,
                &route_record,
                &response,
                &answers,
            );
            let matched = Some(format!("geoip:!{}", check.country));
            let Some(taken) = checked else {
                return rate_limited(describe_route(&check.route, &check.route, None, matched));
            };
            route_record = describe_route(&check.route, taken, None, matched);
            response = match taken.query(request.clone()).await {
                Ok(response) => response,
                Err(e) => return Forwarded::Failed(route_record, e),
            };
            if described && let Some(geoip) = &geoip {
                answers = describe_answers(&answer_countries(geoip, &response));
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
            by: AnsweredBy::Upstream(route_record),
            response,
            answers,
        }
    }

    /// Get cache statistics
    #[allow(dead_code)]
    pub fn cache_stats(&self) -> crate::cache::CacheStats {
        self.cache.stats()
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
#[derive(Clone)]
enum AnsweredBy {
    Upstream(RouteRecord),
    /// The cache, found by a leading query that looked again; a stale answer when
    /// `stale`, as in a cache hit
    Cache {
        stale: bool,
    },
}

enum Forwarded {
    Answered {
        by: AnsweredBy,
        response: Message,
        /// The response's addresses as logged, `ip(CC), ...`
        answers: Arc<str>,
    },
    /// Every rate limit along the chain was used up, so no upstream was asked
    RateLimited(RouteRecord),
    /// The upstream could not be reached or did not answer
    Failed(RouteRecord, anyhow::Error),
}

impl Forwarded {
    /// A copy to hand a follower. An error cannot be cloned, so a failure is copied as its
    /// message.
    fn share(&self) -> Forwarded {
        match self {
            Forwarded::Answered {
                by,
                response,
                answers,
            } => Forwarded::Answered {
                by: by.clone(),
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

/// How a query was routed: `chosen` is the route its rule picked, `taken` the one along
/// `chosen`'s fallback chain that it went to.
fn describe_route(
    chosen: &Route,
    taken: &Route,
    rule_index: Option<u32>,
    matched: Option<String>,
) -> RouteRecord {
    RouteRecord {
        rule_index,
        matched,
        upstream: taken.upstream_name.clone(),
        proxy: taken.proxy_name.clone(),
        ecs: taken.edns_subnet.as_ref().map(ecs_text),
        overflow_from: (taken.upstream_name != chosen.upstream_name)
            .then(|| chosen.upstream_name.clone()),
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
/// with `(overflow from <upstream>)` after the proxy when a rate limit sent it to a fallback,
/// and `[REFRESH] ` in front for a background refresh.
fn log_answer(
    origin: Origin,
    query_name: &str,
    query_type: RecordType,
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
    let overflow = match &route.overflow_from {
        Some(from) => format!(" (overflow from {})", from),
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
        overflow,
        route.ecs.as_deref().unwrap_or("none"),
        result_text(response, answers)
    );
}

/// The part of a log line after `=>`: the answers, or the response code when there are none.
/// Formatted only when the line is written.
fn result_text<'a>(response: &'a Message, answers: &'a str) -> ResultText<'a> {
    ResultText { response, answers }
}

struct ResultText<'a> {
    response: &'a Message,
    answers: &'a str,
}

impl fmt::Display for ResultText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.answers.is_empty() {
            write!(f, "{:?}", self.response.response_code())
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
        let mut message = Message::new();
        message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        let (route, info) = routes.select(&normalize_name(name));
        route.query(message).await.unwrap();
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
        let mut message = Message::new();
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
            .query(message)
            .await
            .unwrap();
        let (_, sent) = seen.lock().unwrap().pop().unwrap();
        let options = sent.extensions().as_ref().unwrap().options();
        assert!(options.get(EdnsCode::Cookie).is_none());
        let ecs = extract_edns_client_subnet(&sent).map(|s| s.addr().to_string());
        assert_eq!(ecs.as_deref(), Some("192.0.2.0"));
    }

    #[test]
    fn test_routes_share_one_client_per_upstream_and_proxy() {
        let (_, connected, _) = compile(CONFIG);
        assert_eq!(connected, vec!["up@p1", "up@p2", "check@p2"]);
    }

    const RATE_LIMIT_CONFIG: &str = r#"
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

[upstreams.limited]
type = "doh"
url = "https://limited.invalid/dns-query"
max_qps = 2
fallback = "spare"

[upstreams.spare]
type = "doh"
url = "https://spare.invalid/dns-query"
proxy = "p2"
edns_client_ip = "proxy"
max_qps = 1

[[rules]]
domain = ["direct.test"]
upstream = "limited"

[[rules]]
domain = ["proxied.test"]
upstream = "limited"
proxy = "p1"
edns_client_ip = "203.0.113.0/24"

[default]
upstream = "spare"
"#;

    /// Where each of `count` queries for `name` goes: the client label, or `None` when
    /// every rate limit on the chain is used up.
    fn take_many(routes: &Routes, name: &str, count: usize) -> Vec<Option<String>> {
        let (route, _) = routes.select(&normalize_name(name));
        (0..count)
            .map(|_| route.take().map(|r| r.endpoint.client.name().to_string()))
            .collect()
    }

    /// Default `a` and GeoIP check `b` with the given extra lines each.
    fn compile_check(a: &str, b: &str) -> Routes {
        let config = format!(
            r#"
[server]
listen = "127.0.0.1:5353"

[geoip]
path = "/unused.mmdb"

[upstreams.a]
type = "doh"
url = "https://a.invalid/dns-query"
{a}

[upstreams.b]
type = "doh"
url = "https://b.invalid/dns-query"
{b}

[default]
upstream = "a"

[default.geoip_check]
country = "CN"
upstream = "b"
"#
        );
        compile(&config).0
    }

    /// Send one default-route query, then run the GeoIP check on it; returns which
    /// upstream answered first and what the check does ("ask <upstream>", "rate limited",
    /// or "keep" when it would repeat the first query).
    fn check_once(routes: &Routes) -> (String, String) {
        let (route, _) = routes.select(&normalize_name("other.test."));
        let taken = route.take().unwrap();
        let check = &routes.geoip_check.as_ref().unwrap().route;
        let step = match check.take_unless_reaching(taken) {
            Some(Some(asked)) => format!("ask {}", asked.upstream_name),
            Some(None) => "rate limited".to_string(),
            None => "keep".to_string(),
        };
        (taken.upstream_name.clone(), step)
    }

    #[test]
    fn test_geoip_check_whose_fallback_leads_back_keeps_the_answer() {
        let routes = compile_check("max_qps = 2", "max_qps = 1\nfallback = \"a\"");
        assert_eq!(check_once(&routes), ("a".into(), "ask b".into()));
        // b is used up and falls back to a, which gave the answer: no second query to a.
        assert_eq!(check_once(&routes), ("a".into(), "keep".into()));
    }

    #[test]
    fn test_default_overflowing_to_the_geoip_check_upstream_keeps_the_answer() {
        let routes = compile_check("max_qps = 1\nfallback = \"b\"", "max_qps = 2");
        assert_eq!(check_once(&routes), ("a".into(), "ask b".into()));
        assert_eq!(check_once(&routes), ("b".into(), "keep".into()));
    }

    #[test]
    fn test_geoip_check_with_every_limit_used_up_is_rate_limited() {
        let routes = compile_check("max_qps = 2", "max_qps = 1");
        assert_eq!(check_once(&routes), ("a".into(), "ask b".into()));
        assert_eq!(check_once(&routes), ("a".into(), "rate limited".into()));
    }

    #[test]
    fn test_over_its_rate_limit_a_route_overflows_to_its_fallback_then_runs_out() {
        let (routes, _, _) = compile(RATE_LIMIT_CONFIG);
        assert_eq!(
            take_many(&routes, "direct.test.", 4),
            [
                Some("limited@direct".to_string()),
                Some("limited@direct".to_string()),
                Some("spare@p2".to_string()),
                None
            ]
        );
    }

    #[test]
    fn test_rate_limits_are_counted_per_upstream_and_proxy() {
        let (routes, _, _) = compile(RATE_LIMIT_CONFIG);
        take_many(&routes, "direct.test.", 2);
        // limited@p1 has its own two queries; the default shares spare@p2 with the fallback.
        assert_eq!(
            take_many(&routes, "proxied.test.", 2),
            [
                Some("limited@p1".to_string()),
                Some("limited@p1".to_string())
            ]
        );
        assert_eq!(
            take_many(&routes, "other.test.", 2),
            [Some("spare@p2".to_string()), None]
        );
    }

    #[tokio::test]
    async fn test_overflow_uses_the_fallback_upstreams_own_proxy_and_ecs() {
        let (routes, _, seen) = compile(RATE_LIMIT_CONFIG);
        take_many(&routes, "proxied.test.", 2);
        let (route, _) = routes.select(&normalize_name("proxied.test."));
        let taken = route.take().unwrap();
        let record = describe_route(route, taken, Some(2), None);
        assert_eq!(
            (record.upstream.as_str(), record.proxy.as_deref()),
            ("spare", Some("p2"))
        );
        assert_eq!(record.overflow_from.as_deref(), Some("limited"));

        let mut message = Message::new();
        message.add_query(Query::query(
            Name::from_ascii("proxied.test.").unwrap(),
            RecordType::A,
        ));
        taken.query(message).await.unwrap();
        let (_, sent) = seen.lock().unwrap().pop().unwrap();
        let ecs = extract_edns_client_subnet(&sent).map(|s| s.addr().to_string());
        assert_eq!(ecs.as_deref(), Some("198.51.100.2"));
    }

    #[tokio::test]
    async fn test_geoip_check_route_uses_its_upstream_proxy_and_ecs() {
        let (routes, _, seen) = compile(CONFIG);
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
            response.set_message_type(hickory_proto::op::MessageType::Response);
            let name = message.queries()[0].name().clone();
            response.add_answer(hickory_proto::rr::Record::from_rdata(
                name,
                300,
                hickory_proto::rr::RData::A("93.184.215.14".parse().unwrap()),
            ));
            Ok(response)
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
        let mut request = Message::new();
        request.set_id(id).set_recursion_desired(true);
        request.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        request
    }

    type Resolving = tokio::task::JoinHandle<Result<Message>>;

    /// Start resolving `name` from `count` clients at once, with IDs 1..=count.
    fn resolve_many(router: &Arc<Router>, name: &str, count: u16) -> Vec<Resolving> {
        (1..=count)
            .map(|id| {
                let (router, request) = (router.clone(), request(id, name));
                tokio::spawn(async move { router.resolve(&request, [10, 0, 0, 1].into()).await })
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
        let ids: Vec<u16> = replies.iter().map(Message::id).collect();
        assert_eq!(ids, (1..=10).collect::<Vec<u16>>());
        for reply in &replies {
            assert_eq!(reply.response_code(), ResponseCode::NoError);
            assert_eq!(reply.answers().len(), 1);
            assert_eq!(reply.queries()[0].name().to_string(), "Example.test.");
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
    async fn test_a_cache_hit_records_the_answers_of_the_query_it_was_stored_by() {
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
        // Both records share the one text kept with the cache entry, not copies of it
        assert!(Arc::ptr_eq(&records[0].answers, &records[1].answers));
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
            Forwarded::RateLimited(describe_route(
                &router.routes.default,
                &router.routes.default,
                None,
                None,
            ))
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
                .unwrap();
            assert_eq!(reply.answers().len(), 1);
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
            assert_eq!(result.unwrap().response_code(), ResponseCode::NoError);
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
            assert_eq!(result.unwrap().response_code(), ResponseCode::NoError);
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
            tokio::spawn(async move { router.resolve(&dnssec_ok, [10, 0, 0, 1].into()).await })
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
}

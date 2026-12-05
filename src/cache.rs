//! DNS response caching using moka.
//!
//! Caches DNS responses with TTL-based expiration. A cached response is replayed as a
//! full reply to the new request, with its TTLs reduced by the time spent in the cache.
//! With `optimistic` on, an expired entry is kept for `optimistic_max_age` more and
//! answers as a stale answer while the router refreshes it in the background.

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::{DNSClass, Record, RecordType};
use moka::Expiry;
use moka::future::Cache;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{debug, trace};

use crate::config::CacheConfig;
use crate::domain_list::normalize_name;
use crate::query_log::RouteRecord;

/// What makes two requests the same question, with the same answer: the cache and the
/// router's request coalescing share an answer only between requests with equal keys.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Lowercase, without the trailing dot
    name: String,
    query_type: RecordType,
    query_class: DNSClass,
    /// The EDNS DO bit: the client asks for DNSSEC records (RRSIGs) in the answer
    dnssec_ok: bool,
    /// The CD bit: the client asks the upstream not to validate DNSSEC
    checking_disabled: bool,
    /// The RD bit: without it the upstream does not resolve the name for the client
    recursion_desired: bool,
    /// The client's own EDNS Client Subnet, which reaches the upstream on a route
    /// without an ECS mode and can change the answer
    client_subnet: Option<ClientSubnet>,
}

impl CacheKey {
    /// The query name: lowercase, without the trailing dot
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// A cached upstream response and when it was stored
#[derive(Debug)]
struct CachedResponse {
    response: Message,
    /// The response's addresses as the router logs them; they cannot change while cached
    answers: Arc<str>,
    /// How the query that got the response was routed
    route: Arc<RouteRecord>,
    stored_at: Instant,
    /// How long this entry is fresh (seconds)
    ttl_secs: u32,
    /// How long the cache keeps this entry: `ttl_secs`, plus the optimistic max age
    keep_secs: u64,
}

/// What an entry costs beyond the sizes `entry_bytes` adds up: moka's bookkeeping (its
/// hash table slot, order queue and timer nodes) and the allocator's rounding. Calibrated
/// against a measured run: 10,000 cached names with two A records each raised the release
/// build's RSS by about 12.1 MB (1,270 bytes per entry) more than with the cache off,
/// while the other terms came to about 1,195 bytes per entry.
const MOKA_ENTRY_OVERHEAD: usize = 80;

/// Bytes of an `Arc`'s two reference counts, stored next to its value.
const ARC_COUNTS: usize = 2 * size_of::<usize>();

/// An estimate of the heap one cache entry holds: the key and its name, the response with
/// its records and questions (names short enough to stay inline), the logged answers, the
/// route with its strings, and moka's own bookkeeping.
fn entry_bytes(key: &CacheKey, value: &CachedResponse) -> u64 {
    let response = &value.response;
    let records = size_of_val(response.answers())
        + size_of_val(response.name_servers())
        + size_of_val(response.additionals());
    let route = &*value.route;
    let route_strings = route.upstream.len()
        + [&route.matched, &route.proxy, &route.ecs, &route.passed_over]
            .into_iter()
            .flatten()
            .map(String::len)
            .sum::<usize>();
    let bytes = size_of::<CacheKey>()
        + key.name.capacity()
        + ARC_COUNTS
        + size_of::<CachedResponse>()
        + records
        + size_of_val(response.queries())
        + ARC_COUNTS
        + value.answers.len()
        + ARC_COUNTS
        + size_of::<RouteRecord>()
        + route_strings
        + MOKA_ENTRY_OVERHEAD;
    bytes as u64
}

/// Custom expiry policy that uses per-entry TTL
struct DnsExpiry;

impl Expiry<CacheKey, Arc<CachedResponse>> for DnsExpiry {
    fn expire_after_create(
        &self,
        _key: &CacheKey,
        value: &Arc<CachedResponse>,
        _current_time: Instant,
    ) -> Option<Duration> {
        Some(Duration::from_secs(value.keep_secs))
    }

    /// A store over an existing entry (such as a background refresh) starts its time
    /// over; moka's default would keep the old entry's expiry.
    fn expire_after_update(
        &self,
        _key: &CacheKey,
        value: &Arc<CachedResponse>,
        _updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(Duration::from_secs(value.keep_secs))
    }
}

/// DNS response cache
pub struct DnsCache {
    /// Behind an `Arc`, since `get` returns a clone of the stored value
    cache: Cache<CacheKey, Arc<CachedResponse>>,
    config: CacheConfig,
    /// Cache statistics
    hits: AtomicU64,
    misses: AtomicU64,
    /// Keys with a background refresh running
    refreshing: Arc<Mutex<HashSet<CacheKey>>>,
}

/// A reply the cache answered with.
#[derive(Debug)]
pub struct CacheHit {
    pub reply: Message,
    /// The `answers` the response was stored with
    pub answers: Arc<str>,
    /// The `route` the response was stored with
    pub route: Arc<RouteRecord>,
    /// Built from an expired entry: the caller should start a background refresh
    pub stale: bool,
}

/// Marks a background refresh of one key as running until it is dropped.
pub struct RefreshGuard {
    refreshing: Arc<Mutex<HashSet<CacheKey>>>,
    key: CacheKey,
}

impl RefreshGuard {
    /// The key of the entry being refreshed
    pub fn key(&self) -> &CacheKey {
        &self.key
    }
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        lock(&self.refreshing).remove(&self.key);
    }
}

/// A poisoned lock only means another thread panicked mid-update; the set stays usable.
fn lock(set: &Mutex<HashSet<CacheKey>>) -> std::sync::MutexGuard<'_, HashSet<CacheKey>> {
    set.lock().unwrap_or_else(|e| e.into_inner())
}

impl DnsCache {
    /// Create a new DNS cache from configuration
    pub fn new(config: CacheConfig) -> Self {
        let cache = Cache::builder()
            .max_capacity(config.max_entries)
            // Use custom expiry policy for per-entry TTL
            .expire_after(DnsExpiry)
            .build();

        debug!(
            "DNS cache initialized: max_entries={}, min_ttl={}s, max_ttl={}s, negative_ttl={}s, optimistic={}",
            config.max_entries,
            config.min_ttl,
            config.max_ttl,
            config.negative_ttl,
            config.optimistic
        );

        Self {
            cache,
            config,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            refreshing: Arc::default(),
        }
    }

    /// Create a disabled cache (always misses)
    #[allow(dead_code)]
    pub fn disabled() -> Self {
        Self {
            cache: Cache::builder()
                .max_capacity(0)
                .expire_after(DnsExpiry)
                .build(),
            config: CacheConfig::default(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            refreshing: Arc::default(),
        }
    }

    /// Check if caching is enabled
    fn is_enabled(&self) -> bool {
        self.config.enabled && self.config.max_entries > 0
    }

    /// The cache key of `request`, or `None` when the cache is off or `request` is not
    /// one it answers. Every other method takes the key built here.
    pub fn key(&self, request: &Message) -> Option<CacheKey> {
        if !self.is_enabled() {
            return None;
        }
        Self::make_key(request)
    }

    /// Look up a cached reply for `request`, whose key is `key`: the stored response with
    /// the request's ID, question and RD flag, and every TTL reduced by its time in the
    /// cache. With `optimistic` on, an entry expired less than `optimistic_max_age` ago
    /// answers as a stale answer with every TTL set to `optimistic_answer_ttl`.
    pub async fn lookup(&self, key: &CacheKey, request: &Message) -> Option<CacheHit> {
        self.lookup_at(key, request, Instant::now()).await
    }

    async fn lookup_at(&self, key: &CacheKey, request: &Message, now: Instant) -> Option<CacheHit> {
        let hit = self.find(key, request, now).await;
        match &hit {
            Some(hit) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                trace!("Cache HIT: {:?} stale={}", key, hit.stale);
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                trace!("Cache MISS: {:?}", key);
            }
        }
        hit
    }

    /// Look up `request` like `lookup` again, for a query that already missed the cache:
    /// not counted in the statistics a second time.
    pub async fn look_again(&self, key: &CacheKey, request: &Message) -> Option<CacheHit> {
        self.find(key, request, Instant::now()).await
    }

    async fn find(&self, key: &CacheKey, request: &Message, now: Instant) -> Option<CacheHit> {
        let cached = self.cache.get(key).await?;
        self.hit(&cached, request, now)
    }

    /// The reply `cached` gives `request` at `now`, or `None` when it may no longer answer.
    fn hit(&self, cached: &CachedResponse, request: &Message, now: Instant) -> Option<CacheHit> {
        let elapsed = now.saturating_duration_since(cached.stored_at);
        let ttl = Duration::from_secs(cached.ttl_secs.into());
        if elapsed < ttl {
            return Some(CacheHit {
                reply: reply_from_cache(&cached.response, request, cached.ttl_secs, elapsed),
                answers: cached.answers.clone(),
                route: cached.route.clone(),
                stale: false,
            });
        }
        let max_age = Duration::from_secs(self.config.optimistic_max_age.into());
        if !self.config.optimistic || elapsed > ttl + max_age {
            return None;
        }
        Some(CacheHit {
            reply: stale_reply(&cached.response, request, self.config.optimistic_answer_ttl),
            answers: cached.answers.clone(),
            route: cached.route.clone(),
            stale: true,
        })
    }

    /// Claim the background refresh of the entry under `key`, or `None` when one is
    /// already running. The refresh counts as running until the guard is dropped.
    pub fn start_refresh(&self, key: &CacheKey) -> Option<RefreshGuard> {
        lock(&self.refreshing)
            .insert(key.clone())
            .then(|| RefreshGuard {
                refreshing: self.refreshing.clone(),
                key: key.clone(),
            })
    }

    /// Store the upstream `response` under `key`, if its response code is cacheable, with
    /// `answers`, the router's description of its addresses, and `route`, how it was
    /// routed, both handed back on a hit.
    pub async fn store(
        &self,
        key: &CacheKey,
        response: &Message,
        answers: Arc<str>,
        route: Arc<RouteRecord>,
    ) {
        let Some(ttl) = self.calculate_ttl(response) else {
            trace!("Not caching {:?}: {:?}", key, response.response_code());
            return;
        };

        if ttl == 0 {
            // An answer that must not be cached also replaces an expired one: a stale
            // entry must not keep answering for a name the upstream now says is gone.
            trace!("Not caching {:?}: TTL is 0", key);
            self.cache.invalidate(key).await;
            return;
        }

        trace!(
            "Cached {:?} for {}s ({} records)",
            key,
            ttl,
            response.answers().len()
        );

        let cached = CachedResponse {
            response: response.clone(),
            answers,
            route,
            stored_at: Instant::now(),
            ttl_secs: ttl,
            keep_secs: u64::from(ttl)
                + if self.config.optimistic {
                    u64::from(self.config.optimistic_max_age)
                } else {
                    0
                },
        };

        // Insert (TTL is handled by custom expiry policy)
        self.cache.insert(key.clone(), Arc::new(cached)).await;
    }

    /// How long to cache a response, or `None` if its response code is not cacheable.
    /// Only NOERROR and NXDOMAIN are cached; a SERVFAIL or REFUSED is a failure of this
    /// attempt, not an answer about the name.
    fn calculate_ttl(&self, response: &Message) -> Option<u32> {
        match response.response_code() {
            ResponseCode::NoError if !response.answers().is_empty() => {}
            // NXDOMAIN, or NOERROR with no answers (NODATA)
            ResponseCode::NoError | ResponseCode::NXDomain => {
                return Some(self.config.negative_ttl);
            }
            _ => return None,
        }

        // Find minimum TTL from all answer records
        let min_ttl = response
            .answers()
            .iter()
            .map(|r| r.ttl())
            .min()
            .unwrap_or(0);

        // Clamp to configured range
        Some(min_ttl.clamp(self.config.min_ttl, self.config.max_ttl))
    }

    /// Cache key from the request's question and its DNSSEC flags. `None` for anything
    /// but a standard query with one question: an UPDATE or NOTIFY names a zone in that
    /// section, and two different ones must never share an answer.
    fn make_key(request: &Message) -> Option<CacheKey> {
        let [query] = request.queries() else {
            return None;
        };
        if request.message_type() != MessageType::Query || request.op_code() != OpCode::Query {
            return None;
        }
        Some(CacheKey {
            name: normalize_name(query.name().to_string()),
            query_type: query.query_type(),
            query_class: query.query_class(),
            dnssec_ok: request
                .extensions()
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            checking_disabled: request.checking_disabled(),
            recursion_desired: request.recursion_desired(),
            client_subnet: request.extensions().as_ref().and_then(|edns| {
                match edns.option(EdnsCode::Subnet) {
                    Some(EdnsOption::Subnet(subnet)) => Some(*subnet),
                    _ => None,
                }
            }),
        })
    }

    /// The number of entries and their estimated size in bytes (see `entry_bytes`).
    pub fn memory(&self) -> (u64, u64) {
        self.cache
            .iter()
            .fold((0, 0), |(entries, bytes), (key, value)| {
                (entries + 1, bytes + entry_bytes(&key, &value))
            })
    }

    /// Get cache statistics
    #[allow(dead_code)]
    pub fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            entries: self.cache.entry_count(),
        }
    }
}

/// Rebuild a cached response as the reply to `request`, `elapsed` after it was stored
/// for `ttl_secs`.
fn reply_from_cache(
    cached: &Message,
    request: &Message,
    ttl_secs: u32,
    elapsed: Duration,
) -> Message {
    let mut reply = reply_to(cached.clone(), request);
    let elapsed = u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX);
    let remaining = ttl_secs.saturating_sub(elapsed);
    age(reply.answers_mut(), elapsed, remaining);
    // Only the answers may be kept past their own TTLs: the entry's time does not cover
    // the other sections' records, such as a 30s glue address next to a 3600s answer.
    count_down(reply.name_servers_mut(), elapsed);
    count_down(reply.additionals_mut(), elapsed);
    reply
}

/// Rebuild an expired cached response as a stale reply to `request`, with every TTL
/// set to `answer_ttl`. The AD flag is cleared: the upstream validated the records for
/// their TTL, and their signatures may have expired since (RFC 4035 section 3.2.3).
fn stale_reply(cached: &Message, request: &Message, answer_ttl: u32) -> Message {
    let mut reply = reply_to(cached.clone(), request);
    reply.set_authentic_data(false);
    set_ttls(reply.answers_mut(), answer_ttl);
    set_ttls(reply.name_servers_mut(), answer_ttl);
    set_ttls(reply.additionals_mut(), answer_ttl);
    reply
}

/// `reply` with `request`'s ID, RD flag, and question.
pub fn reply_to(mut reply: Message, request: &Message) -> Message {
    reply.set_id(request.id());
    reply.set_recursion_desired(request.recursion_desired());
    *reply.queries_mut() = request.queries().to_vec();
    reply
}

fn set_ttls(records: &mut [Record], ttl: u32) {
    for record in records {
        record.set_ttl(ttl);
    }
}

/// Reduce each answer's TTL by `elapsed`, but not below `remaining`, the entry's time
/// left in the cache: `min_ttl` can keep an entry longer than its answers' own TTLs.
fn age(records: &mut [Record], elapsed: u32, remaining: u32) {
    for record in records {
        record.set_ttl(record.ttl().saturating_sub(elapsed).max(remaining));
    }
}

/// Reduce each record's TTL by `elapsed`.
fn count_down(records: &mut [Record], elapsed: u32) {
    for record in records {
        record.set_ttl(record.ttl().saturating_sub(elapsed));
    }
}

/// Cache statistics
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub entries: u64,
}

impl CacheStats {
    /// Calculate hit rate percentage
    #[allow(dead_code)]
    pub fn hit_rate(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            (self.hits as f64 / total as f64) * 100.0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Edns, Query};
    use hickory_proto::rr::{Name, RData};
    use std::net::Ipv4Addr;
    use std::str::FromStr;

    fn config() -> CacheConfig {
        CacheConfig {
            enabled: true,
            max_entries: 100,
            min_ttl: 10,
            max_ttl: 3600,
            negative_ttl: 60,
            optimistic: false,
            optimistic_answer_ttl: 30,
            optimistic_max_age: 3600,
        }
    }

    fn optimistic() -> CacheConfig {
        CacheConfig {
            optimistic: true,
            ..config()
        }
    }

    /// `cache.lookup` for `request`; a miss when the cache gives it no key.
    async fn lookup(cache: &DnsCache, request: &Message) -> Option<CacheHit> {
        lookup_at(cache, request, Instant::now()).await
    }

    async fn lookup_at(cache: &DnsCache, request: &Message, now: Instant) -> Option<CacheHit> {
        let key = cache.key(request)?;
        cache.lookup_at(&key, request, now).await
    }

    /// `cache.store` of `response` to `request`, with no answers to describe; nothing when
    /// the cache gives it no key.
    async fn store(cache: &DnsCache, request: &Message, response: &Message) {
        if let Some(key) = cache.key(request) {
            cache.store(&key, response, "".into(), route()).await;
        }
    }

    /// A route a response was stored with
    fn route() -> Arc<RouteRecord> {
        crate::query_log::tests::record("example.com", "10.0.0.1", 0)
            .route
            .unwrap()
    }

    /// `secs` seconds from now, as seen by a lookup.
    fn later(secs: u64) -> Instant {
        Instant::now() + Duration::from_secs(secs)
    }

    fn request(id: u16, name: &str, query_type: RecordType) -> Message {
        let mut request = Message::new();
        request.set_id(id).set_recursion_desired(true);
        request.add_query(Query::query(Name::from_str(name).unwrap(), query_type));
        request
    }

    /// The upstream's reply to `request`: one A record with `ttl`, or no answers.
    fn response(request: &Message, rcode: ResponseCode, ttl: Option<u32>) -> Message {
        let mut response = Message::new();
        response
            .set_id(request.id())
            .set_message_type(MessageType::Response)
            .set_recursion_desired(true)
            .set_recursion_available(true)
            .set_response_code(rcode);
        response.add_queries(request.queries().to_vec());
        if let Some(ttl) = ttl {
            let name = request.queries()[0].name().clone();
            response.add_answer(Record::from_rdata(
                name,
                ttl,
                RData::A(Ipv4Addr::new(1, 2, 3, 4).into()),
            ));
        }
        response
    }

    #[tokio::test]
    async fn memory_counts_entries_and_grows_with_them() {
        let cache = DnsCache::new(config());
        assert_eq!(cache.memory(), (0, 0));

        let mut sizes = Vec::new();
        for (id, name) in [(1, "a.example."), (2, "b.example.")] {
            let request = request(id, name, RecordType::A);
            store(
                &cache,
                &request,
                &response(&request, ResponseCode::NoError, Some(300)),
            )
            .await;
            sizes.push(cache.memory());
        }
        assert_eq!(sizes[0].0, 1);
        assert_eq!(sizes[1].0, 2);
        assert!(sizes[0].1 > 0);
        assert!(sizes[1].1 > sizes[0].1);
    }

    #[tokio::test]
    async fn test_cache_hit_miss() {
        let cache = DnsCache::new(config());
        let first = request(1, "example.com.", RecordType::A);

        assert!(lookup(&cache, &first).await.is_none());
        store(
            &cache,
            &first,
            &response(&first, ResponseCode::NoError, Some(300)),
        )
        .await;

        assert!(
            lookup(&cache, &request(2, "EXAMPLE.com.", RecordType::A))
                .await
                .is_some()
        );
        assert!(
            lookup(&cache, &request(3, "example.com.", RecordType::AAAA))
                .await
                .is_none()
        );

        let stats = cache.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 2);
    }

    #[tokio::test]
    async fn test_cached_reply_has_the_shape_of_a_fresh_reply_to_the_new_request() {
        let cache = DnsCache::new(config());
        let first = request(1, "example.com.", RecordType::A);
        let fresh = response(&first, ResponseCode::NoError, Some(300));
        store(&cache, &first, &fresh).await;

        let second = request(4242, "Example.COM.", RecordType::A);
        let cached = lookup(&cache, &second).await.unwrap().reply;

        assert_eq!(cached.id(), 4242);
        assert_eq!(cached.queries(), second.queries());
        assert_eq!(cached.message_type(), MessageType::Response);
        assert!(cached.recursion_desired());
        assert!(cached.recursion_available());
        assert_eq!(cached.answers(), fresh.answers());
    }

    #[test]
    fn test_cached_reply_ttls_count_down() {
        let first = request(1, "example.com.", RecordType::A);
        let stored = response(&first, ResponseCode::NoError, Some(300));

        let reply = reply_from_cache(&stored, &first, 300, Duration::from_secs(100));
        assert_eq!(reply.answers()[0].ttl(), 200);

        let reply = reply_from_cache(&stored, &first, 300, Duration::from_secs(1000));
        assert_eq!(reply.answers()[0].ttl(), 0);
    }

    #[test]
    fn test_cached_reply_ttls_last_as_long_as_the_entry() {
        // A 42s record kept for min_ttl = 60s must not be served with TTL 0 after 42s.
        let first = request(1, "example.com.", RecordType::A);
        let stored = response(&first, ResponseCode::NoError, Some(42));

        let reply = reply_from_cache(&stored, &first, 60, Duration::from_secs(10));
        assert_eq!(reply.answers()[0].ttl(), 50);

        let reply = reply_from_cache(&stored, &first, 60, Duration::from_secs(54));
        assert_eq!(reply.answers()[0].ttl(), 6);
    }

    #[test]
    fn test_cached_reply_keeps_other_sections_within_their_own_ttls() {
        // The entry's time comes from the answers; a 30s glue record next to a 3600s
        // answer must not be served for longer than its own 30s.
        let first = request(1, "example.com.", RecordType::A);
        let mut stored = response(&first, ResponseCode::NoError, Some(3600));
        let glue = Record::from_rdata(
            Name::from_str("ns.example.com.").unwrap(),
            30,
            RData::A(Ipv4Addr::new(5, 6, 7, 8).into()),
        );
        stored.add_name_server(glue.clone());
        stored.add_additional(glue);

        let ttls = |elapsed| {
            let reply = reply_from_cache(&stored, &first, 3600, Duration::from_secs(elapsed));
            (
                reply.answers()[0].ttl(),
                reply.name_servers()[0].ttl(),
                reply.additionals()[0].ttl(),
            )
        };
        assert_eq!(ttls(0), (3600, 30, 30));
        assert_eq!(ttls(10), (3590, 20, 20));
        assert_eq!(ttls(100), (3500, 0, 0));
    }

    #[tokio::test]
    async fn test_nxdomain_is_cached_but_servfail_is_not() {
        let cache = DnsCache::new(config());

        let missing = request(1, "missing.test.", RecordType::A);
        store(
            &cache,
            &missing,
            &response(&missing, ResponseCode::NXDomain, None),
        )
        .await;
        let cached = lookup(&cache, &missing).await.unwrap().reply;
        assert_eq!(cached.response_code(), ResponseCode::NXDomain);

        let broken = request(2, "broken.test.", RecordType::A);
        store(
            &cache,
            &broken,
            &response(&broken, ResponseCode::ServFail, None),
        )
        .await;
        assert!(lookup(&cache, &broken).await.is_none());
    }

    #[tokio::test]
    async fn test_cache_disabled() {
        let cache = DnsCache::new(CacheConfig {
            enabled: false,
            ..Default::default()
        });
        let first = request(1, "example.com.", RecordType::A);
        store(
            &cache,
            &first,
            &response(&first, ResponseCode::NoError, Some(300)),
        )
        .await;

        assert!(lookup(&cache, &first).await.is_none());
    }

    #[test]
    fn test_ttl_clamping() {
        let cache = DnsCache::new(CacheConfig {
            min_ttl: 60,
            max_ttl: 300,
            ..config()
        });
        let first = request(1, "example.com.", RecordType::A);

        let low = response(&first, ResponseCode::NoError, Some(10));
        assert_eq!(cache.calculate_ttl(&low), Some(60)); // Clamped to min

        let high = response(&first, ResponseCode::NoError, Some(86400));
        assert_eq!(cache.calculate_ttl(&high), Some(300)); // Clamped to max
    }

    #[tokio::test]
    async fn test_expired_entry_is_a_miss_without_optimistic() {
        let cache = DnsCache::new(config());
        let first = request(1, "example.com.", RecordType::A);
        store(
            &cache,
            &first,
            &response(&first, ResponseCode::NoError, Some(300)),
        )
        .await;

        assert!(lookup_at(&cache, &first, later(301)).await.is_none());
    }

    #[tokio::test]
    async fn test_optimistic_serves_an_expired_entry_as_stale_with_the_answer_ttl() {
        let cache = DnsCache::new(optimistic());
        let first = request(1, "example.com.", RecordType::A);
        let fresh = response(&first, ResponseCode::NoError, Some(300));
        let key = cache.key(&first).unwrap();
        let route = route();
        cache
            .store(&key, &fresh, "192.0.2.1(US)".into(), route.clone())
            .await;

        let hit = lookup_at(&cache, &first, later(100)).await.unwrap();
        assert!(!hit.stale);
        assert_eq!(hit.reply.answers()[0].ttl(), 200);
        assert_eq!(&*hit.answers, "192.0.2.1(US)");
        assert_eq!(hit.route, route);

        let second = request(7, "example.com.", RecordType::A);
        let hit = lookup_at(&cache, &second, later(301)).await.unwrap();
        assert!(hit.stale);
        assert_eq!(&*hit.answers, "192.0.2.1(US)");
        assert_eq!(hit.route, route);
        assert_eq!(hit.reply.id(), 7);
        assert_eq!(hit.reply.answers()[0].ttl(), 30);
        assert_eq!(hit.reply.answers()[0].data(), fresh.answers()[0].data());
    }

    #[tokio::test]
    async fn test_optimistic_serves_negative_answers_stale_too() {
        let cache = DnsCache::new(optimistic());
        let missing = request(1, "missing.test.", RecordType::A);
        store(
            &cache,
            &missing,
            &response(&missing, ResponseCode::NXDomain, None),
        )
        .await;

        // negative_ttl is 60
        let hit = lookup_at(&cache, &missing, later(61)).await.unwrap();
        assert!(hit.stale);
        assert_eq!(hit.reply.response_code(), ResponseCode::NXDomain);
    }

    #[tokio::test]
    async fn test_optimistic_entry_past_max_age_is_a_miss() {
        let cache = DnsCache::new(optimistic());
        let first = request(1, "example.com.", RecordType::A);
        store(
            &cache,
            &first,
            &response(&first, ResponseCode::NoError, Some(300)),
        )
        .await;

        // optimistic_max_age is 3600, counted from expiry
        assert!(lookup_at(&cache, &first, later(300 + 3599)).await.is_some());
        assert!(lookup_at(&cache, &first, later(300 + 3601)).await.is_none());
    }

    #[tokio::test]
    async fn test_storing_a_refreshed_answer_makes_the_entry_fresh_again() {
        let cache = DnsCache::new(optimistic());
        let first = request(1, "example.com.", RecordType::A);
        store(
            &cache,
            &first,
            &response(&first, ResponseCode::NoError, Some(300)),
        )
        .await;
        store(
            &cache,
            &first,
            &response(&first, ResponseCode::NoError, Some(600)),
        )
        .await;

        let hit = lookup_at(&cache, &first, later(301)).await.unwrap();
        assert!(!hit.stale);
    }

    #[tokio::test]
    async fn test_stale_answer_is_not_marked_dnssec_authenticated() {
        // The upstream's RRSIGs may have expired by now (RFC 4035 section 3.2.3).
        let cache = DnsCache::new(optimistic());
        let first = request(1, "example.com.", RecordType::A);
        let mut validated = response(&first, ResponseCode::NoError, Some(300));
        validated.set_authentic_data(true);
        store(&cache, &first, &validated).await;

        let fresh = lookup_at(&cache, &first, later(100)).await.unwrap();
        assert!(fresh.reply.authentic_data());
        let stale = lookup_at(&cache, &first, later(301)).await.unwrap();
        assert!(stale.stale);
        assert!(!stale.reply.authentic_data());
    }

    #[tokio::test]
    async fn test_an_answer_not_to_cache_removes_the_stale_entry() {
        // negative_ttl = 0: the name is gone, so its old address must not answer stale.
        let cache = DnsCache::new(CacheConfig {
            negative_ttl: 0,
            ..optimistic()
        });
        let first = request(1, "example.com.", RecordType::A);
        store(
            &cache,
            &first,
            &response(&first, ResponseCode::NoError, Some(300)),
        )
        .await;
        store(
            &cache,
            &first,
            &response(&first, ResponseCode::NXDomain, None),
        )
        .await;

        assert!(lookup_at(&cache, &first, later(301)).await.is_none());
    }

    #[tokio::test]
    async fn test_servfail_keeps_the_stale_entry() {
        let cache = DnsCache::new(optimistic());
        let first = request(1, "example.com.", RecordType::A);
        store(
            &cache,
            &first,
            &response(&first, ResponseCode::NoError, Some(300)),
        )
        .await;
        store(
            &cache,
            &first,
            &response(&first, ResponseCode::ServFail, None),
        )
        .await;

        assert!(lookup_at(&cache, &first, later(301)).await.unwrap().stale);
    }

    #[tokio::test]
    async fn test_storing_again_restarts_how_long_the_cache_keeps_the_entry() {
        // Real clock: the cache's own eviction must follow the latest store.
        let cache = DnsCache::new(CacheConfig {
            min_ttl: 1,
            optimistic_max_age: 0,
            ..optimistic()
        });
        let first = request(1, "example.com.", RecordType::A);
        store(
            &cache,
            &first,
            &response(&first, ResponseCode::NoError, Some(1)),
        )
        .await;
        store(
            &cache,
            &first,
            &response(&first, ResponseCode::NoError, Some(300)),
        )
        .await;

        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(lookup(&cache, &first).await.is_some());
    }

    #[tokio::test]
    async fn test_dnssec_flags_and_class_keep_answers_apart() {
        // A plain answer has no RRSIGs, so it must not answer a client that asked for them.
        let cache = DnsCache::new(config());
        let plain = request(1, "example.com.", RecordType::A);
        store(
            &cache,
            &plain,
            &response(&plain, ResponseCode::NoError, Some(300)),
        )
        .await;

        let mut dnssec_ok = request(2, "example.com.", RecordType::A);
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        dnssec_ok.set_edns(edns);
        assert!(lookup(&cache, &dnssec_ok).await.is_none());

        let mut checking_disabled = request(3, "example.com.", RecordType::A);
        checking_disabled.set_checking_disabled(true);
        assert!(lookup(&cache, &checking_disabled).await.is_none());

        let mut chaos = request(4, "example.com.", RecordType::A);
        chaos.queries_mut()[0].set_query_class(DNSClass::CH);
        assert!(lookup(&cache, &chaos).await.is_none());

        let mut no_recursion = request(5, "example.com.", RecordType::A);
        no_recursion.set_recursion_desired(false);
        assert!(lookup(&cache, &no_recursion).await.is_none());

        // EDNS without the DO bit asks the same question as no EDNS at all
        let mut plain_edns = request(6, "example.com.", RecordType::A);
        plain_edns.set_edns(Edns::new());
        assert!(lookup(&cache, &plain_edns).await.is_some());
    }

    #[tokio::test]
    async fn test_client_subnets_keep_answers_apart() {
        let with_subnet = |id, subnet: &str| {
            let mut request = request(id, "example.com.", RecordType::A);
            let mut edns = Edns::new();
            edns.options_mut()
                .insert(EdnsOption::Subnet(subnet.parse().unwrap()));
            request.set_edns(edns);
            request
        };
        let cache = DnsCache::new(config());
        let first = with_subnet(1, "1.2.3.0/24");
        store(
            &cache,
            &first,
            &response(&first, ResponseCode::NoError, Some(300)),
        )
        .await;

        assert!(
            lookup(&cache, &with_subnet(2, "1.2.3.0/24"))
                .await
                .is_some()
        );
        assert!(
            lookup(&cache, &with_subnet(3, "5.6.7.0/24"))
                .await
                .is_none()
        );
        assert!(
            lookup(&cache, &with_subnet(4, "1.2.0.0/16"))
                .await
                .is_none()
        );
        assert!(
            lookup(&cache, &request(5, "example.com.", RecordType::A))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_only_a_standard_query_with_one_question_is_cached() {
        let cache = DnsCache::new(config());
        // An UPDATE's zone section looks like a question for the zone's SOA
        let mut update = request(1, "example.com.", RecordType::SOA);
        update.set_op_code(OpCode::Update);
        store(
            &cache,
            &update,
            &response(&update, ResponseCode::NoError, None),
        )
        .await;
        assert!(lookup(&cache, &update).await.is_none());
        let soa = request(2, "example.com.", RecordType::SOA);
        assert!(lookup(&cache, &soa).await.is_none());

        let mut two_questions = request(3, "example.com.", RecordType::A);
        two_questions.add_query(Query::query(
            Name::from_str("example.org.").unwrap(),
            RecordType::A,
        ));
        store(
            &cache,
            &two_questions,
            &response(&two_questions, ResponseCode::NoError, Some(300)),
        )
        .await;
        assert!(lookup(&cache, &two_questions).await.is_none());
        let first_only = request(4, "example.com.", RecordType::A);
        assert!(lookup(&cache, &first_only).await.is_none());
    }

    #[test]
    fn test_one_background_refresh_at_a_time_per_name_and_type() {
        let cache = DnsCache::new(optimistic());
        let key = |id, name, query_type| cache.key(&request(id, name, query_type)).unwrap();
        let a = key(1, "example.com.", RecordType::A);
        let aaaa = key(2, "example.com.", RecordType::AAAA);

        let refresh = cache.start_refresh(&a).unwrap();
        assert_eq!(refresh.key(), &a);
        let same = key(3, "EXAMPLE.com.", RecordType::A);
        assert!(cache.start_refresh(&same).is_none());
        assert!(cache.start_refresh(&aaaa).is_some());

        drop(refresh);
        assert!(cache.start_refresh(&a).is_some());
    }
}

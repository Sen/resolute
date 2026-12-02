//! DNS response caching using moka.
//!
//! Caches DNS responses with TTL-based expiration. A cached response is replayed as a
//! full reply to the new request, with its TTLs reduced by the time spent in the cache.

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{Record, RecordType};
use moka::Expiry;
use moka::future::Cache;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, trace};

use crate::config::CacheConfig;
use crate::domain_list::normalize_name;

/// Cache key: (domain_name, query_type)
type CacheKey = (String, RecordType);

/// A cached upstream response and when it was stored
#[derive(Clone, Debug)]
struct CachedResponse {
    response: Message,
    stored_at: Instant,
    /// How long this entry lives (seconds)
    ttl_secs: u32,
}

/// Custom expiry policy that uses per-entry TTL
struct DnsExpiry;

impl Expiry<CacheKey, CachedResponse> for DnsExpiry {
    fn expire_after_create(
        &self,
        _key: &CacheKey,
        value: &CachedResponse,
        _current_time: Instant,
    ) -> Option<Duration> {
        Some(Duration::from_secs(value.ttl_secs as u64))
    }
}

/// DNS response cache
pub struct DnsCache {
    cache: Cache<CacheKey, CachedResponse>,
    config: CacheConfig,
    /// Cache statistics
    hits: AtomicU64,
    misses: AtomicU64,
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
            "DNS cache initialized: max_entries={}, min_ttl={}s, max_ttl={}s, negative_ttl={}s",
            config.max_entries, config.min_ttl, config.max_ttl, config.negative_ttl
        );

        Self {
            cache,
            config,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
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
        }
    }

    /// Check if caching is enabled
    pub fn is_enabled(&self) -> bool {
        self.config.enabled && self.config.max_entries > 0
    }

    /// Look up a cached reply for `request`: the stored response with the request's ID,
    /// question and RD flag, and every TTL reduced by its time in the cache.
    pub async fn lookup(&self, request: &Message) -> Option<Message> {
        if !self.is_enabled() {
            return None;
        }

        let key = Self::make_key(request)?;

        if let Some(cached) = self.cache.get(&key).await {
            self.hits.fetch_add(1, Ordering::Relaxed);
            trace!("Cache HIT: {} {:?}", key.0, key.1);
            return Some(reply_from_cache(
                &cached.response,
                request,
                cached.ttl_secs,
                cached.stored_at.elapsed(),
            ));
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        trace!("Cache MISS: {} {:?}", key.0, key.1);
        None
    }

    /// Store the upstream `response` to `request`, if its response code is cacheable.
    pub async fn store(&self, request: &Message, response: &Message) {
        if !self.is_enabled() {
            return;
        }

        let Some(key) = Self::make_key(request) else {
            return;
        };

        let Some(ttl) = self.calculate_ttl(response) else {
            trace!(
                "Not caching {} {:?}: {:?}",
                key.0,
                key.1,
                response.response_code()
            );
            return;
        };

        if ttl == 0 {
            trace!("Not caching {} {:?}: TTL is 0", key.0, key.1);
            return;
        }

        trace!(
            "Cached {} {:?} for {}s ({} records)",
            key.0,
            key.1,
            ttl,
            response.answers().len()
        );

        let cached = CachedResponse {
            response: response.clone(),
            stored_at: Instant::now(),
            ttl_secs: ttl,
        };

        // Insert (TTL is handled by custom expiry policy)
        self.cache.insert(key, cached).await;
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

    /// Cache key from the request's first question: (normalized name, type)
    fn make_key(request: &Message) -> Option<CacheKey> {
        let query = request.queries().first()?;
        Some((
            normalize_name(&query.name().to_string()),
            query.query_type(),
        ))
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
    let mut reply = cached.clone();
    reply.set_id(request.id());
    reply.set_recursion_desired(request.recursion_desired());
    *reply.queries_mut() = request.queries().to_vec();

    let elapsed = u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX);
    let remaining = ttl_secs.saturating_sub(elapsed);
    age(reply.answers_mut(), elapsed, remaining);
    age(reply.name_servers_mut(), elapsed, remaining);
    age(reply.additionals_mut(), elapsed, remaining);
    reply
}

/// Reduce each record's TTL by `elapsed`, but not below `remaining`, the entry's time
/// left in the cache: `min_ttl` can keep an entry longer than its records' own TTLs.
fn age(records: &mut [Record], elapsed: u32, remaining: u32) {
    for record in records {
        record.set_ttl(record.ttl().saturating_sub(elapsed).max(remaining));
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
    use hickory_proto::op::{MessageType, Query};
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
        }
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
    async fn test_cache_hit_miss() {
        let cache = DnsCache::new(config());
        let first = request(1, "example.com.", RecordType::A);

        assert!(cache.lookup(&first).await.is_none());
        cache
            .store(&first, &response(&first, ResponseCode::NoError, Some(300)))
            .await;

        assert!(
            cache
                .lookup(&request(2, "EXAMPLE.com.", RecordType::A))
                .await
                .is_some()
        );
        assert!(
            cache
                .lookup(&request(3, "example.com.", RecordType::AAAA))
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
        cache.store(&first, &fresh).await;

        let second = request(4242, "Example.COM.", RecordType::A);
        let cached = cache.lookup(&second).await.unwrap();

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

    #[tokio::test]
    async fn test_nxdomain_is_cached_but_servfail_is_not() {
        let cache = DnsCache::new(config());

        let missing = request(1, "missing.test.", RecordType::A);
        cache
            .store(&missing, &response(&missing, ResponseCode::NXDomain, None))
            .await;
        let cached = cache.lookup(&missing).await.unwrap();
        assert_eq!(cached.response_code(), ResponseCode::NXDomain);

        let broken = request(2, "broken.test.", RecordType::A);
        cache
            .store(&broken, &response(&broken, ResponseCode::ServFail, None))
            .await;
        assert!(cache.lookup(&broken).await.is_none());
    }

    #[tokio::test]
    async fn test_cache_disabled() {
        let cache = DnsCache::new(CacheConfig {
            enabled: false,
            ..Default::default()
        });
        let first = request(1, "example.com.", RecordType::A);
        cache
            .store(&first, &response(&first, ResponseCode::NoError, Some(300)))
            .await;

        assert!(cache.lookup(&first).await.is_none());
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
}

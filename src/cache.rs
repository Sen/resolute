//! DNS response caching using moka.
//!
//! Caches DNS responses with TTL-based expiration. A cached response is replayed as a
//! full reply to the new request, with its TTLs reduced by the time spent in the cache.
//! With `optimistic` on, an expired entry is kept for `optimistic_max_age` more and
//! answers as a stale answer while the router refreshes it in the background.

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::{DNSClass, Name, Record, RecordType};
use moka::Expiry;
use moka::future::Cache;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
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

/// Location and original TTL of one non-OPT resource record in a cached wire message.
#[derive(Debug, Clone, Copy)]
struct TtlField {
    /// Byte offset of the 4-byte big-endian TTL in `wire`
    offset: u16,
    /// True for records in the answer section, false for authority/additional
    is_answer: bool,
    /// Original TTL when the response was stored
    orig_ttl: u32,
}

/// A cached upstream response stored as pre-encoded DNS wire bytes.
#[derive(Debug)]
struct CachedResponse {
    /// Encoded DNS response wire bytes
    wire: Box<[u8]>,
    /// Byte offsets and original TTLs of every non-OPT RR in `wire`
    ttl_fields: Box<[TtlField]>,
    /// Byte length of Question 0's uncompressed QNAME starting at byte 12, or 0 if the
    /// stored response does not have a single uncompressed question
    qname_len: u16,
    /// Full response code (including EDNS extended bits), for logging without re-parsing
    rcode: ResponseCode,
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
/// hash table slot, order queue and timer nodes) and the allocator's rounding.
const MOKA_ENTRY_OVERHEAD: usize = 80;

/// Bytes of an `Arc`'s two reference counts, stored next to its value.
const ARC_COUNTS: usize = 2 * size_of::<usize>();

/// Heap bytes owned by one `RouteRecord` allocation.
fn route_record_bytes(route: &RouteRecord) -> usize {
    let route_strings = route.upstream.len()
        + [&route.matched, &route.proxy, &route.ecs, &route.passed_over]
            .into_iter()
            .flatten()
            .map(String::len)
            .sum::<usize>();
    ARC_COUNTS + size_of::<RouteRecord>() + route_strings
}

/// An estimate of the heap one cache entry holds: the key and its name, the encoded wire
/// message and its TTL patch table, the logged answers, and moka's own bookkeeping.
/// Shared `RouteRecord` allocations are counted once in `DnsCache::memory`.
fn entry_bytes(key: &CacheKey, value: &CachedResponse) -> u64 {
    let bytes = size_of::<CacheKey>()
        + key.name.capacity()
        + ARC_COUNTS
        + size_of::<CachedResponse>()
        + value.wire.len()
        + size_of_val(&*value.ttl_fields)
        + ARC_COUNTS
        + value.answers.len()
        + MOKA_ENTRY_OVERHEAD;
    bytes as u64
}

/// Deduplicates equal `RouteRecord` values with weak references so cache entries sharing
/// a route share one `Arc<RouteRecord>` without keeping evicted routes alive.
struct RouteInterner {
    hasher: RandomState,
    table: Mutex<InternTable>,
}

/// Minimum number of new interner bucket insertions between dead-entry sweeps.
const ROUTE_SWEEP_MIN_THRESHOLD: usize = 256;

struct InternTable {
    buckets: HashMap<u64, RouteBucket>,
    inserts_since_sweep: usize,
    /// Fixed per sweep cycle so new inserts cannot push the threshold out ahead of the counter.
    sweep_threshold: usize,
}

impl Default for InternTable {
    fn default() -> Self {
        Self {
            buckets: HashMap::new(),
            inserts_since_sweep: 0,
            sweep_threshold: ROUTE_SWEEP_MIN_THRESHOLD,
        }
    }
}

enum RouteBucket {
    One(Weak<RouteRecord>),
    Many(Vec<Weak<RouteRecord>>),
}

impl RouteInterner {
    fn new() -> Self {
        Self {
            hasher: RandomState::new(),
            table: Mutex::new(InternTable::default()),
        }
    }

    fn hash(&self, route: &RouteRecord) -> u64 {
        self.hasher.hash_one(route)
    }

    fn intern_with<T>(
        &self,
        route: T,
        as_ref: impl Fn(&T) -> &RouteRecord,
        into_arc: impl FnOnce(T) -> Arc<RouteRecord>,
    ) -> Arc<RouteRecord> {
        let hash = self.hash(as_ref(&route));
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let target = as_ref(&route);

        if let Some(bucket) = table.buckets.get_mut(&hash) {
            match bucket {
                RouteBucket::One(weak) => {
                    if let Some(existing) = weak.upgrade() {
                        if *existing == *target {
                            return existing;
                        }
                        let new_arc = into_arc(route);
                        let prev = weak.clone();
                        *bucket = RouteBucket::Many(vec![prev, Arc::downgrade(&new_arc)]);
                        return new_arc;
                    }
                    let new_arc = into_arc(route);
                    *weak = Arc::downgrade(&new_arc);
                    return new_arc;
                }
                RouteBucket::Many(weaks) => {
                    let mut i = 0;
                    while i < weaks.len() {
                        match weaks[i].upgrade() {
                            Some(existing) if *existing == *target => return existing,
                            Some(_) => i += 1,
                            None => {
                                weaks.swap_remove(i);
                            }
                        }
                    }
                    let new_arc = into_arc(route);
                    weaks.push(Arc::downgrade(&new_arc));
                    return new_arc;
                }
            }
        }

        // Sweep dead buckets periodically so churn of unique routes never grows unboundedly
        table.inserts_since_sweep += 1;
        if table.inserts_since_sweep >= table.sweep_threshold {
            table.buckets.retain(|_, bucket| match bucket {
                RouteBucket::One(w) => w.strong_count() > 0,
                RouteBucket::Many(weaks) => {
                    weaks.retain(|w| w.strong_count() > 0);
                    !weaks.is_empty()
                }
            });
            if table.buckets.capacity() > table.buckets.len().max(64) * 4 {
                table.buckets.shrink_to_fit();
            }
            table.inserts_since_sweep = 0;
            table.sweep_threshold = table.buckets.len().max(ROUTE_SWEEP_MIN_THRESHOLD);
        }

        let new_arc = into_arc(route);
        table
            .buckets
            .insert(hash, RouteBucket::One(Arc::downgrade(&new_arc)));
        new_arc
    }

    fn intern(&self, route: RouteRecord) -> Arc<RouteRecord> {
        self.intern_with(route, |r| r, Arc::new)
    }

    fn intern_arc(&self, route: Arc<RouteRecord>) -> Arc<RouteRecord> {
        self.intern_with(route, |r| r.as_ref(), |r| r)
    }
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
    /// Deduplicates identical `RouteRecord` allocations across entries
    routes: RouteInterner,
}

/// Pre-encoded DNS reply wire bytes from the cache, paired with the metadata needed to
/// log its response code or retarget it to a coalesced follower without re-parsing.
#[derive(Debug, Clone)]
pub struct CachedWire {
    wire: Vec<u8>,
    qname_len: u16,
    rcode: ResponseCode,
}

impl CachedWire {
    /// Full response code (including EDNS extended bits).
    pub fn rcode(&self) -> ResponseCode {
        self.rcode
    }

    /// Consume this cached reply and return its encoded DNS wire bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.wire
    }

    /// Re-target this cached wire reply to another `request` with the same cache key
    /// (for coalesced followers sharing a leading query's cache hit).
    pub fn retarget(mut self, request: &Message) -> Vec<u8> {
        if patch_header_and_qname(&mut self.wire, self.qname_len, request) {
            return self.wire;
        }
        if let Ok(message) = Message::from_vec(&self.wire)
            && let Ok(encoded) = reply_to(message, request).to_vec()
        {
            return encoded;
        }
        patch_id_and_rd(&mut self.wire, request);
        self.wire
    }
}

/// A reply the cache answered with.
#[derive(Debug)]
pub struct CacheHit {
    /// Encoded DNS reply with ID, RD, AD (on stale), QNAME case, and TTLs patched
    pub wire: CachedWire,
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
            routes: RouteInterner::new(),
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
            routes: RouteInterner::new(),
        }
    }

    /// Return a shared `Arc<RouteRecord>` equal to `route`, reusing any live instance.
    pub fn intern_route(&self, route: RouteRecord) -> Arc<RouteRecord> {
        self.routes.intern(route)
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
            let elapsed_secs = u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX);
            let remaining = cached.ttl_secs.saturating_sub(elapsed_secs);
            return Some(CacheHit {
                wire: CachedWire {
                    wire: build_reply_wire(
                        cached,
                        request,
                        PatchMode::Fresh {
                            elapsed: elapsed_secs,
                            remaining,
                        },
                    ),
                    qname_len: cached.qname_len,
                    rcode: cached.rcode,
                },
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
            wire: CachedWire {
                wire: build_reply_wire(
                    cached,
                    request,
                    PatchMode::Stale {
                        answer_ttl: self.config.optimistic_answer_ttl,
                    },
                ),
                qname_len: cached.qname_len,
                rcode: cached.rcode,
            },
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
            trace!("Not caching {:?}: {:?}", key, response.response_code);
            return;
        };

        if ttl == 0 {
            // An answer that must not be cached also replaces an expired one: a stale
            // entry must not keep answering for a name the upstream now says is gone.
            trace!("Not caching {:?}: TTL is 0", key);
            self.cache.invalidate(key).await;
            return;
        }

        let wire = match response.to_vec() {
            Ok(bytes) => bytes,
            Err(e) => {
                debug!("Not caching {:?}: failed to encode response: {}", key, e);
                return;
            }
        };
        let Some((qname_len, ttl_fields)) = parse_wire_layout(&wire) else {
            debug!("Not caching {:?}: could not index wire layout", key);
            return;
        };

        trace!(
            "Cached {:?} for {}s ({} records, {} wire bytes)",
            key,
            ttl,
            response.answers.len(),
            wire.len()
        );

        let route = self.routes.intern_arc(route);
        let cached = CachedResponse {
            wire: wire.into_boxed_slice(),
            ttl_fields,
            qname_len,
            rcode: response.response_code,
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
        match response.response_code {
            ResponseCode::NoError if !response.answers.is_empty() => {}
            // NXDOMAIN, or NOERROR with no answers (NODATA)
            ResponseCode::NoError | ResponseCode::NXDomain => {
                return Some(self.config.negative_ttl);
            }
            _ => return None,
        }

        // Find minimum TTL from all answer records
        let min_ttl = response.answers.iter().map(|r| r.ttl).min().unwrap_or(0);

        // Clamp to configured range
        Some(min_ttl.clamp(self.config.min_ttl, self.config.max_ttl))
    }

    /// Cache key from the request's question and its DNSSEC flags. `None` for anything
    /// but a standard query with one question: an UPDATE or NOTIFY names a zone in that
    /// section, and two different ones must never share an answer.
    fn make_key(request: &Message) -> Option<CacheKey> {
        let [query] = request.queries.as_slice() else {
            return None;
        };
        if request.message_type != MessageType::Query || request.op_code != OpCode::Query {
            return None;
        }
        Some(CacheKey {
            name: normalize_name(query.name().to_string()),
            query_type: query.query_type(),
            query_class: query.query_class(),
            dnssec_ok: request
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            checking_disabled: request.checking_disabled,
            recursion_desired: request.recursion_desired,
            client_subnet: request.edns.as_ref().and_then(|edns| {
                match edns.option(EdnsCode::Subnet) {
                    Some(EdnsOption::Subnet(subnet)) => Some(*subnet),
                    _ => None,
                }
            }),
        })
    }

    /// The number of entries and their estimated size in bytes (see `entry_bytes`).
    /// Shared `RouteRecord` allocations are counted once.
    pub fn memory(&self) -> (u64, u64) {
        let mut seen_routes = HashSet::new();
        self.cache
            .iter()
            .fold((0, 0), |(entries, bytes), (key, value)| {
                let route_bytes = if seen_routes.insert(Arc::as_ptr(&value.route) as usize) {
                    route_record_bytes(&value.route) as u64
                } else {
                    0
                };
                (entries + 1, bytes + entry_bytes(&key, &value) + route_bytes)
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

#[derive(Clone, Copy)]
enum PatchMode {
    Fresh { elapsed: u32, remaining: u32 },
    Stale { answer_ttl: u32 },
}

/// DNS header bitmasks (RFC 1035 / RFC 4035).
const HEADER_RD_BIT: u8 = 0x01;
const HEADER_AD_BIT: u8 = 0x20;
const OPT_RECORD_TYPE: u16 = 41;

/// Walk an encoded DNS response packet to find Question 0's uncompressed QNAME length
/// (at byte 12) and the byte offset + original TTL of every non-OPT resource record.
fn parse_wire_layout(wire: &[u8]) -> Option<(u16, Box<[TtlField]>)> {
    if wire.len() < 12 || wire.len() > usize::from(u16::MAX) {
        return None;
    }
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]);
    let ancount = u16::from_be_bytes([wire[6], wire[7]]);
    let nscount = u16::from_be_bytes([wire[8], wire[9]]);
    let arcount = u16::from_be_bytes([wire[10], wire[11]]);

    let mut pos = 12usize;
    let qname_len = if qdcount == 1 {
        if let Some(len) = uncompressed_qname_len(wire) {
            let next = 12usize.checked_add(usize::from(len))?.checked_add(4)?;
            if next > wire.len() {
                return None;
            }
            pos = next;
            len
        } else {
            skip_name(wire, &mut pos)?;
            pos = pos.checked_add(4)?;
            if pos > wire.len() {
                return None;
            }
            0
        }
    } else {
        for _ in 0..qdcount {
            skip_name(wire, &mut pos)?;
            pos = pos.checked_add(4)?;
            if pos > wire.len() {
                return None;
            }
        }
        0
    };

    let total_rrs = usize::from(ancount) + usize::from(nscount) + usize::from(arcount);
    let mut ttl_fields = Vec::with_capacity(total_rrs);
    for (count, is_answer) in [(ancount, true), (nscount, false), (arcount, false)] {
        for _ in 0..count {
            skip_name(wire, &mut pos)?;
            let header_end = pos.checked_add(10)?;
            if header_end > wire.len() {
                return None;
            }
            let rtype = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
            let ttl_offset = pos + 4;
            let orig_ttl = u32::from_be_bytes([
                wire[ttl_offset],
                wire[ttl_offset + 1],
                wire[ttl_offset + 2],
                wire[ttl_offset + 3],
            ]);
            let rdlength = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]);
            let next = header_end.checked_add(usize::from(rdlength))?;
            if next > wire.len() {
                return None;
            }
            // OPT (type 41) carries extended rcode + EDNS version + flags in its TTL field
            if rtype != OPT_RECORD_TYPE {
                ttl_fields.push(TtlField {
                    offset: u16::try_from(ttl_offset).ok()?,
                    is_answer,
                    orig_ttl,
                });
            }
            pos = next;
        }
    }

    Some((qname_len, ttl_fields.into_boxed_slice()))
}

/// Byte length of an uncompressed QNAME starting at byte 12 (including the trailing 0),
/// or `None` if malformed or compressed.
fn uncompressed_qname_len(wire: &[u8]) -> Option<u16> {
    let mut pos = 12usize;
    let mut labels = 0usize;
    loop {
        let len = *wire.get(pos)?;
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1;
        if len == 0 {
            return u16::try_from(pos - 12).ok();
        }
        let label_len = usize::from(len);
        pos = pos.checked_add(label_len)?;
        if pos > wire.len() {
            return None;
        }
        labels += 1;
        if labels > 128 {
            return None;
        }
    }
}

/// Advance `pos` past one DNS domain name (labels and/or a terminating compression pointer).
fn skip_name(wire: &[u8], pos: &mut usize) -> Option<()> {
    let mut labels = 0usize;
    loop {
        let len = *wire.get(*pos)?;
        match len & 0xC0 {
            0x00 => {
                *pos += 1;
                if len == 0 {
                    return Some(());
                }
                let next = (*pos).checked_add(usize::from(len))?;
                if next > wire.len() {
                    return None;
                }
                *pos = next;
                labels += 1;
                if labels > 128 {
                    return None;
                }
            }
            0xC0 => {
                let next = (*pos).checked_add(2)?;
                if next > wire.len() {
                    return None;
                }
                *pos = next;
                return Some(());
            }
            _ => return None,
        }
    }
}

/// Encode `name` uncompressed into `buf`, returning its byte length (including the root 0).
fn encode_uncompressed_name(name: &Name, buf: &mut [u8; 256]) -> Option<usize> {
    let mut pos = 0usize;
    for label in name.iter() {
        if label.len() > 63 || pos + 1 + label.len() >= 255 {
            return None;
        }
        buf[pos] = label.len() as u8;
        pos += 1;
        buf[pos..pos + label.len()].copy_from_slice(label);
        pos += label.len();
    }
    buf[pos] = 0;
    pos += 1;
    Some(pos)
}

/// Patch the 16-bit DNS message ID and header RD bit in place.
fn patch_id_and_rd(bytes: &mut [u8], request: &Message) {
    if bytes.len() < 12 {
        return;
    }
    bytes[0..2].copy_from_slice(&request.id.to_be_bytes());
    if request.recursion_desired {
        bytes[2] |= HEADER_RD_BIT;
    } else {
        bytes[2] &= !HEADER_RD_BIT;
    }
}

/// Patch ID, RD flag, and Question 0's QNAME case in place when `bytes` has a matching
/// uncompressed QNAME, QTYPE, and QCLASS at byte 12. Returns `false` if the caller must
/// fall back to full message decoding/re-encoding.
fn patch_header_and_qname(bytes: &mut [u8], qname_len: u16, request: &Message) -> bool {
    if bytes.len() < 12 || qname_len == 0 {
        return false;
    }
    let [query] = request.queries.as_slice() else {
        return false;
    };
    let mut qname_buf = [0u8; 256];
    let Some(len) = encode_uncompressed_name(query.name(), &mut qname_buf) else {
        return false;
    };
    if len != usize::from(qname_len) {
        return false;
    }
    let end = 12 + len;
    let Some(question_tail) = bytes.get(end..end + 4) else {
        return false;
    };
    let [qt0, qt1] = u16::from(query.query_type()).to_be_bytes();
    let [qc0, qc1] = u16::from(query.query_class()).to_be_bytes();
    if question_tail != [qt0, qt1, qc0, qc1] {
        return false;
    }
    // Label length bytes are in 0..=63 (disjoint from ASCII letters), so case-insensitive
    // byte equality guarantees identical label boundaries and preserves compression pointers.
    let Some(stored_qname) = bytes.get_mut(12..end) else {
        return false;
    };
    if !stored_qname.eq_ignore_ascii_case(&qname_buf[..len]) {
        return false;
    }
    stored_qname.copy_from_slice(&qname_buf[..len]);
    patch_id_and_rd(bytes, request);
    true
}

/// Build a wire reply to `request` from `cached` by copying the stored bytes and patching
/// header flags, Question 0's casing, and every non-OPT RR TTL in place.
fn build_reply_wire(cached: &CachedResponse, request: &Message, mode: PatchMode) -> Vec<u8> {
    let mut bytes = cached.wire.to_vec();
    if patch_header_and_qname(&mut bytes, cached.qname_len, request) {
        match mode {
            PatchMode::Fresh { elapsed, remaining } => {
                for field in &cached.ttl_fields {
                    let ttl = if field.is_answer {
                        field.orig_ttl.saturating_sub(elapsed).max(remaining)
                    } else {
                        field.orig_ttl.saturating_sub(elapsed)
                    };
                    let start = usize::from(field.offset);
                    if let Some(slot) = bytes.get_mut(start..start + 4) {
                        slot.copy_from_slice(&ttl.to_be_bytes());
                    }
                }
            }
            PatchMode::Stale { answer_ttl } => {
                // Clear AD: the upstream validated the records for their TTL, and their
                // signatures may have expired since (RFC 4035 section 3.2.3).
                bytes[3] &= !HEADER_AD_BIT;
                let ttl_bytes = answer_ttl.to_be_bytes();
                for field in &cached.ttl_fields {
                    let start = usize::from(field.offset);
                    if let Some(slot) = bytes.get_mut(start..start + 4) {
                        slot.copy_from_slice(&ttl_bytes);
                    }
                }
            }
        }
        return bytes;
    }

    // Fallback for unusual upstream responses (e.g. empty question section)
    if let Ok(message) = Message::from_vec(&bytes) {
        let mut reply = reply_to(message, request);
        match mode {
            PatchMode::Fresh { elapsed, remaining } => {
                age(&mut reply.answers, elapsed, remaining);
                count_down(&mut reply.authorities, elapsed);
                count_down(&mut reply.additionals, elapsed);
            }
            PatchMode::Stale { answer_ttl } => {
                reply.metadata.authentic_data = false;
                set_ttls(&mut reply.answers, answer_ttl);
                set_ttls(&mut reply.authorities, answer_ttl);
                set_ttls(&mut reply.additionals, answer_ttl);
            }
        }
        if let Ok(encoded) = reply.to_vec() {
            return encoded;
        }
    }
    patch_id_and_rd(&mut bytes, request);
    if bytes.len() >= 12 && matches!(mode, PatchMode::Stale { .. }) {
        bytes[3] &= !HEADER_AD_BIT;
    }
    bytes
}

/// `reply` with `request`'s ID, RD flag, and question.
pub fn reply_to(mut reply: Message, request: &Message) -> Message {
    reply.metadata.id = request.id;
    reply.metadata.recursion_desired = request.recursion_desired;
    reply.queries.clone_from(&request.queries);
    reply
}

fn set_ttls(records: &mut [Record], ttl: u32) {
    for record in records {
        record.ttl = ttl;
    }
}

/// Reduce each answer's TTL by `elapsed`, but not below `remaining`, the entry's time
/// left in the cache: `min_ttl` can keep an entry longer than its answers' own TTLs.
fn age(records: &mut [Record], elapsed: u32, remaining: u32) {
    for record in records {
        record.ttl = record.ttl.saturating_sub(elapsed).max(remaining);
    }
}

/// Reduce each record's TTL by `elapsed`.
fn count_down(records: &mut [Record], elapsed: u32) {
    for record in records {
        record.ttl = record.ttl.saturating_sub(elapsed);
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
        let mut request = Message::new(id, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(Name::from_ascii(name).unwrap(), query_type));
        request
    }

    /// The upstream's reply to `request`: one A record with `ttl`, or no answers.
    fn response(request: &Message, rcode: ResponseCode, ttl: Option<u32>) -> Message {
        let mut response = Message::response(request.id, OpCode::Query);
        response.metadata.recursion_desired = true;
        response.metadata.recursion_available = true;
        response.metadata.response_code = rcode;
        response.add_queries(request.queries.clone());
        if let Some(ttl) = ttl {
            let name = request.queries[0].name().clone();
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

    fn decode(hit: &CacheHit) -> Message {
        let message = Message::from_vec(&hit.wire.wire).expect("cached wire bytes must parse");
        assert_eq!(message.response_code, hit.wire.rcode());
        message
    }

    #[tokio::test]
    async fn test_cached_reply_has_the_shape_of_a_fresh_reply_to_the_new_request() {
        let cache = DnsCache::new(config());
        let first = request(1, "example.com.", RecordType::A);
        let fresh = response(&first, ResponseCode::NoError, Some(300));
        store(&cache, &first, &fresh).await;

        let second = request(4242, "Example.COM.", RecordType::A);
        let hit = lookup(&cache, &second).await.unwrap();
        let cached = decode(&hit);

        assert_eq!(cached.id, 4242);
        assert_eq!(cached.queries, second.queries);
        assert_eq!(cached.queries[0].name().to_string(), "Example.COM.");
        assert_eq!(cached.message_type, MessageType::Response);
        assert!(cached.recursion_desired);
        assert!(cached.recursion_available);
        assert_eq!(cached.answers, fresh.answers);
    }

    #[tokio::test]
    async fn test_cached_reply_ttls_count_down() {
        let cache = DnsCache::new(config());
        let first = request(1, "example.com.", RecordType::A);
        let stored = response(&first, ResponseCode::NoError, Some(300));
        store(&cache, &first, &stored).await;

        let reply = decode(&lookup_at(&cache, &first, later(100)).await.unwrap());
        assert_eq!(reply.answers[0].ttl, 200);

        let reply = decode(&lookup_at(&cache, &first, later(299)).await.unwrap());
        assert_eq!(reply.answers[0].ttl, 1);
    }

    #[tokio::test]
    async fn test_cached_reply_ttls_last_as_long_as_the_entry() {
        // A 42s record kept for min_ttl = 60s must not be served with TTL 0 after 42s.
        let cache = DnsCache::new(CacheConfig {
            min_ttl: 60,
            ..config()
        });
        let first = request(1, "example.com.", RecordType::A);
        let stored = response(&first, ResponseCode::NoError, Some(42));
        store(&cache, &first, &stored).await;

        let reply = decode(&lookup_at(&cache, &first, later(10)).await.unwrap());
        assert_eq!(reply.answers[0].ttl, 50);

        let reply = decode(&lookup_at(&cache, &first, later(54)).await.unwrap());
        assert_eq!(reply.answers[0].ttl, 6);
    }

    #[tokio::test]
    async fn test_cached_reply_keeps_other_sections_within_their_own_ttls() {
        // The entry's time comes from the answers; a 30s glue record next to a 3600s
        // answer must not be served for longer than its own 30s.
        let cache = DnsCache::new(config());
        let first = request(1, "example.com.", RecordType::A);
        let mut stored = response(&first, ResponseCode::NoError, Some(3600));
        let glue = Record::from_rdata(
            Name::from_str("ns.example.com.").unwrap(),
            30,
            RData::A(Ipv4Addr::new(5, 6, 7, 8).into()),
        );
        stored.add_authority(glue.clone());
        stored.add_additional(glue);
        store(&cache, &first, &stored).await;

        for (elapsed, expected) in [
            (0, (3600, 30, 30)),
            (10, (3590, 20, 20)),
            (100, (3500, 0, 0)),
        ] {
            let reply = decode(&lookup_at(&cache, &first, later(elapsed)).await.unwrap());
            assert_eq!(
                (
                    reply.answers[0].ttl,
                    reply.authorities[0].ttl,
                    reply.additionals[0].ttl,
                ),
                expected
            );
        }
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
        let cached = decode(&lookup(&cache, &missing).await.unwrap());
        assert_eq!(cached.response_code, ResponseCode::NXDomain);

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
        let reply = decode(&hit);
        assert!(!hit.stale);
        assert_eq!(reply.answers[0].ttl, 200);
        assert_eq!(&*hit.answers, "192.0.2.1(US)");
        assert_eq!(hit.route, route);

        let second = request(7, "example.com.", RecordType::A);
        let hit = lookup_at(&cache, &second, later(301)).await.unwrap();
        let reply = decode(&hit);
        assert!(hit.stale);
        assert_eq!(&*hit.answers, "192.0.2.1(US)");
        assert_eq!(hit.route, route);
        assert_eq!(reply.id, 7);
        assert_eq!(reply.answers[0].ttl, 30);
        assert_eq!(reply.answers[0].data, fresh.answers[0].data);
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
        assert_eq!(hit.wire.rcode(), ResponseCode::NXDomain);
        assert_eq!(decode(&hit).response_code, ResponseCode::NXDomain);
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
        validated.metadata.authentic_data = true;
        store(&cache, &first, &validated).await;

        let fresh = lookup_at(&cache, &first, later(100)).await.unwrap();
        assert!(decode(&fresh).authentic_data);
        let stale = lookup_at(&cache, &first, later(301)).await.unwrap();
        assert!(stale.stale);
        assert!(!decode(&stale).authentic_data);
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
        checking_disabled.metadata.checking_disabled = true;
        assert!(lookup(&cache, &checking_disabled).await.is_none());

        let mut chaos = request(4, "example.com.", RecordType::A);
        chaos.queries[0].set_query_class(DNSClass::CH);
        assert!(lookup(&cache, &chaos).await.is_none());

        let mut no_recursion = request(5, "example.com.", RecordType::A);
        no_recursion.metadata.recursion_desired = false;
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
        update.metadata.op_code = OpCode::Update;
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

    #[tokio::test]
    async fn test_cached_wire_reply_preserves_edns_opt_flags_on_fresh_and_stale_hits() {
        let cache = DnsCache::new(optimistic());
        let mut req = request(1, "signed.example.", RecordType::A);
        let mut req_edns = Edns::new();
        req_edns.set_dnssec_ok(true);
        req.set_edns(req_edns);

        let mut stored = response(&req, ResponseCode::NoError, Some(300));
        stored.metadata.authentic_data = true;
        let glue = Record::from_rdata(
            Name::from_str("ns1.signed.example.").unwrap(),
            120,
            RData::A(Ipv4Addr::new(10, 0, 0, 53).into()),
        );
        stored.add_authority(glue.clone());
        stored.add_additional(glue);
        let mut resp_edns = Edns::new();
        resp_edns.set_dnssec_ok(true);
        resp_edns.set_max_payload(1232);
        resp_edns
            .options_mut()
            .insert(EdnsOption::Unknown(10, vec![1, 2, 3, 4]));
        stored.set_edns(resp_edns);

        store(&cache, &req, &stored).await;

        let fresh = decode(&lookup_at(&cache, &req, later(50)).await.unwrap());
        assert_eq!(fresh.answers[0].ttl, 250);
        assert_eq!(fresh.authorities[0].ttl, 70);
        assert_eq!(fresh.additionals[0].ttl, 70);
        let fresh_edns = fresh.edns.as_ref().expect("OPT must survive fresh hit");
        assert!(fresh_edns.flags().dnssec_ok);
        assert_eq!(fresh_edns.max_payload(), 1232);
        assert_eq!(fresh_edns.version(), 0);
        assert_eq!(fresh.response_code, ResponseCode::NoError);
        assert!(fresh_edns.option(EdnsCode::Cookie).is_some());

        let stale = decode(&lookup_at(&cache, &req, later(301)).await.unwrap());
        assert!(!stale.authentic_data);
        assert_eq!(stale.answers[0].ttl, 30);
        assert_eq!(stale.authorities[0].ttl, 30);
        assert_eq!(stale.additionals[0].ttl, 30);
        let stale_edns = stale.edns.as_ref().expect("OPT must survive stale hit");
        assert!(stale_edns.flags().dnssec_ok);
        assert_eq!(stale_edns.max_payload(), 1232);
        assert_eq!(stale_edns.version(), 0);
        assert_eq!(stale.response_code, ResponseCode::NoError);
        assert!(stale_edns.option(EdnsCode::Cookie).is_some());
    }

    #[tokio::test]
    async fn test_cached_wire_reply_echoes_client_question_case_with_compressed_answers() {
        let cache = DnsCache::new(config());
        let first = request(1, "www.example.com.", RecordType::A);
        let mut stored = response(&first, ResponseCode::NoError, None);
        stored.add_answer(Record::from_rdata(
            Name::from_str("www.example.com.").unwrap(),
            300,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(
                Name::from_str("cdn.example.com.").unwrap(),
            )),
        ));
        stored.add_answer(Record::from_rdata(
            Name::from_str("cdn.example.com.").unwrap(),
            300,
            RData::A(Ipv4Addr::new(93, 184, 216, 34).into()),
        ));
        store(&cache, &first, &stored).await;

        let second = request(99, "WwW.ExAmPlE.cOm.", RecordType::A);
        let reply = decode(&lookup(&cache, &second).await.unwrap());
        assert_eq!(reply.id, 99);
        assert_eq!(reply.queries[0].name().to_string(), "WwW.ExAmPlE.cOm.");
        assert_eq!(reply.answers.len(), 2);
        assert_eq!(
            reply.answers[1].data,
            RData::A(Ipv4Addr::new(93, 184, 216, 34).into())
        );
    }

    #[tokio::test]
    async fn test_cached_wire_reply_handles_response_without_question_section() {
        let cache = DnsCache::new(config());
        let first = request(1, "example.com.", RecordType::A);
        let mut stored = response(&first, ResponseCode::NoError, Some(300));
        stored.queries.clear();
        store(&cache, &first, &stored).await;

        let second = request(55, "Example.COM.", RecordType::A);
        let reply = decode(&lookup_at(&cache, &second, later(40)).await.unwrap());
        assert_eq!(reply.id, 55);
        assert_eq!(reply.queries[0].name().to_string(), "Example.COM.");
        assert_eq!(reply.answers[0].ttl, 260);
    }

    #[tokio::test]
    async fn test_cached_wire_reply_falls_back_on_mismatched_qtype_or_qclass() {
        let cache = DnsCache::new(config());
        let first = request(1, "example.com.", RecordType::A);

        // Upstream returned a response whose Question 0 has the wrong QTYPE.
        let mut wrong_qtype = response(&first, ResponseCode::NoError, Some(300));
        wrong_qtype.queries[0].set_query_type(RecordType::AAAA);
        let mut raw = wrong_qtype.to_vec().unwrap();
        let (qname_len, _) = parse_wire_layout(&raw).unwrap();
        assert!(!patch_header_and_qname(&mut raw, qname_len, &first));

        store(&cache, &first, &wrong_qtype).await;
        let second = request(77, "Example.COM.", RecordType::A);
        let hit = lookup_at(&cache, &second, later(30)).await.unwrap();
        let reply = decode(&hit);
        assert_eq!(reply.id, 77);
        assert_eq!(reply.queries[0].name().to_string(), "Example.COM.");
        assert_eq!(reply.queries[0].query_type(), RecordType::A);
        assert_eq!(reply.queries[0].query_class(), DNSClass::IN);
        assert_eq!(reply.answers[0].ttl, 270);

        // Upstream returned a response whose Question 0 has the wrong QCLASS.
        let mut wrong_qclass = response(&first, ResponseCode::NoError, Some(300));
        wrong_qclass.queries[0].set_query_class(DNSClass::CH);
        let mut raw = wrong_qclass.to_vec().unwrap();
        let (qname_len, _) = parse_wire_layout(&raw).unwrap();
        assert!(!patch_header_and_qname(&mut raw, qname_len, &first));

        store(&cache, &first, &wrong_qclass).await;
        let third = request(88, "EXAMPLE.com.", RecordType::A);
        let hit = lookup_at(&cache, &third, later(45)).await.unwrap();
        let reply = decode(&hit);
        assert_eq!(reply.id, 88);
        assert_eq!(reply.queries[0].name().to_string(), "EXAMPLE.com.");
        assert_eq!(reply.queries[0].query_type(), RecordType::A);
        assert_eq!(reply.queries[0].query_class(), DNSClass::IN);
        assert_eq!(reply.answers[0].ttl, 255);
    }

    fn custom_route(upstream: &str, matched: Option<&str>) -> Arc<RouteRecord> {
        Arc::new(RouteRecord {
            rule_index: matched.map(|_| 1),
            matched: matched.map(str::to_string),
            upstream: upstream.to_string(),
            proxy: Some("proxy-a".to_string()),
            ecs: Some("198.51.100.0/24".to_string()),
            passed_over: None,
            rate_limited: false,
        })
    }

    #[tokio::test]
    async fn test_entries_with_identical_routes_share_one_route_record() {
        let shared_cache = DnsCache::new(config());
        let a = request(1, "a.example.", RecordType::A);
        let b = request(2, "b.example.", RecordType::A);
        shared_cache
            .store(
                &shared_cache.key(&a).unwrap(),
                &response(&a, ResponseCode::NoError, Some(300)),
                "".into(),
                custom_route("alidns", Some("domain_suffix:example")),
            )
            .await;
        shared_cache
            .store(
                &shared_cache.key(&b).unwrap(),
                &response(&b, ResponseCode::NoError, Some(300)),
                "".into(),
                custom_route("alidns", Some("domain_suffix:example")),
            )
            .await;

        let hit_a = lookup(&shared_cache, &a).await.unwrap();
        let hit_b = lookup(&shared_cache, &b).await.unwrap();
        assert!(Arc::ptr_eq(&hit_a.route, &hit_b.route));

        // Distinct routes with identical string lengths must report more memory than shared ones
        let distinct_cache = DnsCache::new(config());
        distinct_cache
            .store(
                &distinct_cache.key(&a).unwrap(),
                &response(&a, ResponseCode::NoError, Some(300)),
                "".into(),
                custom_route("alidns", Some("domain_suffix:example")),
            )
            .await;
        distinct_cache
            .store(
                &distinct_cache.key(&b).unwrap(),
                &response(&b, ResponseCode::NoError, Some(300)),
                "".into(),
                custom_route("dnspod", Some("domain_suffix:example")),
            )
            .await;

        let (shared_count, shared_bytes) = shared_cache.memory();
        let (distinct_count, distinct_bytes) = distinct_cache.memory();
        assert_eq!((shared_count, distinct_count), (2, 2));
        assert!(
            shared_bytes < distinct_bytes,
            "shared ({shared_bytes}) should be less than distinct ({distinct_bytes})"
        );
    }

    #[tokio::test]
    async fn test_route_interner_releases_dropped_routes() {
        let cache = DnsCache::new(CacheConfig {
            negative_ttl: 0,
            ..config()
        });
        let req = request(1, "ephemeral.example.", RecordType::A);
        let key = cache.key(&req).unwrap();
        cache
            .store(
                &key,
                &response(&req, ResponseCode::NoError, Some(300)),
                "".into(),
                custom_route("alidns", Some("domain:ephemeral.example")),
            )
            .await;

        let weak = {
            let hit = lookup(&cache, &req).await.unwrap();
            Arc::downgrade(&hit.route)
        };
        assert_eq!(weak.strong_count(), 1);

        // Invalidating the entry must release the route rather than leaking it in the interner
        cache
            .store(
                &key,
                &response(&req, ResponseCode::NXDomain, None),
                "".into(),
                custom_route("alidns", None),
            )
            .await;
        cache.cache.run_pending_tasks().await;
        assert_eq!(weak.strong_count(), 0);
    }

    #[test]
    fn test_route_interner_keeps_sweeping_when_live_routes_remain() {
        let interner = RouteInterner::new();
        // Hold two live routes across multiple sweep cycles (reproduces the growing-threshold bug)
        let _live_a = interner.intern(RouteRecord {
            rule_index: Some(1),
            matched: Some("domain:live-a.example".to_string()),
            upstream: "alidns".to_string(),
            proxy: None,
            ecs: None,
            passed_over: None,
            rate_limited: false,
        });
        let _live_b = interner.intern(RouteRecord {
            rule_index: Some(1),
            matched: Some("domain:live-b.example".to_string()),
            upstream: "alidns".to_string(),
            proxy: None,
            ecs: None,
            passed_over: None,
            rate_limited: false,
        });

        for i in 0..2_000 {
            let _ephemeral = interner.intern(RouteRecord {
                rule_index: Some(2),
                matched: Some(format!("domain:ephemeral-{i}.example")),
                upstream: "cloudflare".to_string(),
                proxy: None,
                ecs: None,
                passed_over: None,
                rate_limited: false,
            });
        }

        let bucket_count = interner.table.lock().unwrap().buckets.len();
        assert!(
            bucket_count <= ROUTE_SWEEP_MIN_THRESHOLD + 2,
            "interner leaked dead buckets across sweeps: {bucket_count}"
        );
    }
}

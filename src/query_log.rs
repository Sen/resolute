//! Query log: one record per answered query, kept in SQLite for the web dashboard.
//!
//! Queries never wait on the disk. `QueryLog::record` hands a record to a bounded queue
//! that one writer thread drains in batches; when the queue is full or a write fails,
//! the records are dropped and counted instead.

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, WaitTimeoutResult};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

/// Records waiting to be written; beyond this, new records are dropped.
const QUEUE_CAPACITY: usize = 10_000;
/// Most records written in one transaction.
const MAX_BATCH: usize = 1_000;
/// Capacity to shrink back to once a burst past `MAX_BATCH` finishes draining.
const SHRINK_CAPACITY: usize = 256;
const PRUNE_INTERVAL: Duration = Duration::from_secs(3600);
const DROP_REPORT_INTERVAL_SECS: u64 = 60;
pub const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 24 * HOUR_MS;

/// What Resolute keeps about one answered query.
#[derive(Debug, Clone, PartialEq)]
pub struct QueryRecord {
    /// When the query arrived, in Unix milliseconds
    pub time_ms: i64,
    pub client: IpAddr,
    /// Lowercase, without the trailing dot
    pub name: String,
    pub query_type: String,
    /// How the query was routed; when the cache answered, how the cached answer was. `None`
    /// for a coalesced query whose leading query ended without an answer. Shared with the
    /// cache entry, so a cache hit does not copy it.
    pub route: Option<Arc<RouteRecord>>,
    /// The cache answered: directly, or for the leading query a coalesced query waited for
    pub cached: bool,
    /// The cache answered with a stale answer from an expired entry
    pub stale: bool,
    /// A coalesced query: it waited for the leading query and carries its route
    pub coalesced: bool,
    /// Response code, as in the routing log line (`NoError`, `NXDomain`, `ServFail`)
    pub rcode: String,
    /// Answer IPs with their countries, `1.2.3.4(US), ...`; empty when there are none.
    /// Shared, so a record does not copy the text the router keeps with a cached answer.
    pub answers: Arc<str>,
    /// Why Resolute answered SERVFAIL itself, when the upstream could not be reached
    pub error: Option<String>,
    pub duration_ms: u32,
}

/// The routing decision for a query that went to an upstream.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RouteRecord {
    /// 1-based rule number; `None` for the default route
    pub rule_index: Option<u32>,
    /// What matched, such as `domain_suffix:cn`
    pub matched: Option<String>,
    pub upstream: String,
    pub proxy: Option<String>,
    pub ecs: Option<String>,
    /// The upstreams before `upstream` in the order and why each did not answer, as
    /// `name: reason, ...`; `None` when the first upstream answered
    pub passed_over: Option<String>,
    /// No upstream was asked: every rate limit in the order, up to `upstream`, was used up
    pub rate_limited: bool,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Handle for adding records to the query log. Cheap to clone.
#[derive(Clone)]
pub struct QueryLog {
    sender: RecordSender,
    drops: Arc<DropReporter>,
}

#[derive(Clone)]
enum RecordSender {
    Queue(QueueSender),
    #[cfg(test)]
    Channel(std::sync::mpsc::Sender<QueryRecord>),
}

impl RecordSender {
    fn try_send(&self, record: QueryRecord) -> Result<(), SendError> {
        match self {
            Self::Queue(sender) => sender.try_send(record),
            #[cfg(test)]
            Self::Channel(sender) => sender.send(record).map_err(|_| SendError::Disconnected),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SendError {
    Full,
    Disconnected,
}

#[derive(Debug, PartialEq, Eq)]
enum DrainStatus {
    Batch { queue_empty: bool },
    Timeout,
    Disconnected,
}

struct QueueState {
    items: VecDeque<QueryRecord>,
    senders: usize,
    receiver_alive: bool,
}

/// Dynamic bounded queue backed by a `VecDeque` so an idle query log allocates no slots.
struct BoundedQueue {
    capacity: usize,
    state: Mutex<QueueState>,
    ready: Condvar,
}

struct QueueSender {
    inner: Arc<BoundedQueue>,
}

struct QueueReceiver {
    inner: Arc<BoundedQueue>,
}

fn bounded_queue(capacity: usize) -> (QueueSender, QueueReceiver) {
    let inner = Arc::new(BoundedQueue {
        capacity,
        state: Mutex::new(QueueState {
            items: VecDeque::new(),
            senders: 1,
            receiver_alive: true,
        }),
        ready: Condvar::new(),
    });
    (
        QueueSender {
            inner: inner.clone(),
        },
        QueueReceiver { inner },
    )
}

impl Clone for QueueSender {
    fn clone(&self) -> Self {
        lock(&self.inner.state).senders += 1;
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl Drop for QueueSender {
    fn drop(&mut self) {
        let closed = {
            let mut state = lock(&self.inner.state);
            state.senders -= 1;
            state.senders == 0
        };
        if closed {
            self.inner.ready.notify_one();
        }
    }
}

impl Drop for QueueReceiver {
    fn drop(&mut self) {
        let mut state = lock(&self.inner.state);
        state.receiver_alive = false;
        state.items.clear();
        state.items.shrink_to_fit();
    }
}

impl QueueSender {
    fn try_send(&self, record: QueryRecord) -> Result<(), SendError> {
        let was_empty = {
            let mut state = lock(&self.inner.state);
            if !state.receiver_alive {
                return Err(SendError::Disconnected);
            }
            if state.items.len() >= self.inner.capacity {
                return Err(SendError::Full);
            }
            let was_empty = state.items.is_empty();
            state.items.push_back(record);
            was_empty
        };
        if was_empty {
            self.inner.ready.notify_one();
        }
        Ok(())
    }
}

impl QueueReceiver {
    fn drain_batch(
        &self,
        batch: &mut Vec<QueryRecord>,
        max_batch: usize,
        timeout: Duration,
    ) -> DrainStatus {
        let deadline = Instant::now().checked_add(timeout);
        let mut state = lock(&self.inner.state);
        while state.items.is_empty() && state.senders > 0 {
            match deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return DrainStatus::Timeout;
                    }
                    let (guard, result) = wait_timeout(&self.inner.ready, state, remaining);
                    state = guard;
                    if result.timed_out() && state.items.is_empty() && state.senders > 0 {
                        return DrainStatus::Timeout;
                    }
                }
                None => {
                    state = wait(&self.inner.ready, state);
                }
            }
        }
        if state.items.is_empty() {
            return DrainStatus::Disconnected;
        }
        let take = state.items.len().min(max_batch);
        batch.extend(state.items.drain(..take));
        let queue_empty = state.items.is_empty();
        if queue_empty && state.items.capacity() > MAX_BATCH {
            state.items.shrink_to(SHRINK_CAPACITY);
        }
        DrainStatus::Batch { queue_empty }
    }

    #[cfg(test)]
    fn allocated_capacity(&self) -> usize {
        lock(&self.inner.state).items.capacity()
    }
}

/// A poisoned lock only means another thread panicked; keep serving queries without panicking.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wait<'a, T>(condvar: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    condvar.wait(guard).unwrap_or_else(PoisonError::into_inner)
}

fn wait_timeout<'a, T>(
    condvar: &Condvar,
    guard: MutexGuard<'a, T>,
    dur: Duration,
) -> (MutexGuard<'a, T>, WaitTimeoutResult) {
    condvar
        .wait_timeout(guard, dur)
        .unwrap_or_else(PoisonError::into_inner)
}

impl QueryLog {
    /// Open (or create) the database, delete records older than `retention_days`, and
    /// start the writer thread. Fails when the database cannot be opened or written.
    pub fn start(path: &Path, retention_days: u32) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("Failed to create directory {:?}", dir))?;
        }
        let conn = open_for_writing(path)?;
        let retention_ms = i64::from(retention_days) * DAY_MS;
        let removed = prune(&conn, now_ms() - retention_ms)?;
        info!(
            "Query log at {:?}: keeping {} days, removed {} old records",
            path, retention_days, removed
        );

        let (sender, receiver) = bounded_queue(QUEUE_CAPACITY);
        let drops = Arc::new(DropReporter::default());
        let writer_drops = drops.clone();
        std::thread::Builder::new()
            .name("query-log".to_string())
            .spawn(move || run_writer(conn, &receiver, retention_ms, &writer_drops))
            .context("Failed to start the query log writer")?;
        Ok(Self {
            sender: RecordSender::Queue(sender),
            drops,
        })
    }

    /// A log whose records arrive on the returned receiver instead of a database.
    #[cfg(test)]
    pub(crate) fn channel() -> (Self, std::sync::mpsc::Receiver<QueryRecord>) {
        let (sender, receiver) = std::sync::mpsc::channel();
        let drops = Arc::default();
        (
            Self {
                sender: RecordSender::Channel(sender),
                drops,
            },
            receiver,
        )
    }

    /// Queue a record for writing; drops it when the writer is behind.
    pub fn record(&self, record: QueryRecord) {
        match self.sender.try_send(record) {
            Ok(()) => {}
            Err(SendError::Full) => self.drops.add(1, "queue full"),
            Err(SendError::Disconnected) => self.drops.add(1, "writer stopped"),
        }
    }
}

/// Counts dropped records and warns at most once a minute.
#[derive(Default)]
struct DropReporter {
    dropped: AtomicU64,
    last_report_secs: AtomicU64,
}

impl DropReporter {
    fn add(&self, count: u64, reason: &str) {
        self.dropped.fetch_add(count, Ordering::Relaxed);
        let now = (now_ms() / 1000) as u64;
        let last = self.last_report_secs.load(Ordering::Relaxed);
        if now >= last + DROP_REPORT_INTERVAL_SECS
            && self
                .last_report_secs
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let dropped = self.dropped.swap(0, Ordering::Relaxed);
            warn!("Query log dropped {} records ({})", dropped, reason);
        }
    }
}

fn run_writer(
    mut conn: Connection,
    receiver: &QueueReceiver,
    retention_ms: i64,
    drops: &DropReporter,
) {
    let mut next_prune = Instant::now() + PRUNE_INTERVAL;
    let mut batch = Vec::new();
    loop {
        if Instant::now() >= next_prune {
            if let Err(e) = prune(&conn, now_ms() - retention_ms) {
                warn!("Query log cleanup failed: {:#}", e);
            }
            next_prune = Instant::now() + PRUNE_INTERVAL;
        }
        let timeout = next_prune.saturating_duration_since(Instant::now());
        let queue_empty = match receiver.drain_batch(&mut batch, MAX_BATCH, timeout) {
            DrainStatus::Batch { queue_empty } => queue_empty,
            DrainStatus::Timeout => continue,
            DrainStatus::Disconnected => return,
        };
        if let Err(e) = insert(&mut conn, &batch) {
            drops.add(batch.len() as u64, &format!("write failed: {:#}", e));
        }
        batch.clear();
        if queue_empty && batch.capacity() > SHRINK_CAPACITY {
            batch.shrink_to(SHRINK_CAPACITY);
        }
    }
}

fn open_for_writing(path: &Path) -> Result<Connection> {
    let mut conn = Connection::open(path)
        .with_context(|| format!("Failed to open query log database {:?}", path))?;
    // Wait for another writer (a second instance, the sqlite3 CLI) instead of dropping the batch
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    // Cap the writer connection's page cache at 512 KiB instead of SQLite's 2 MiB default
    conn.pragma_update(None, "cache_size", -512)?;
    create_schema(&mut conn).with_context(|| format!("Failed to set up query log {:?}", path))?;
    Ok(conn)
}

/// Create the table, or add the columns an older log lacks. One IMMEDIATE transaction, so
/// two instances opening the same old log cannot both see a column missing and both add it.
fn create_schema(conn: &mut Connection) -> rusqlite::Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS queries (
            id INTEGER PRIMARY KEY,
            time_ms INTEGER NOT NULL,
            client TEXT NOT NULL,
            name TEXT NOT NULL,
            query_type TEXT NOT NULL,
            cached INTEGER NOT NULL,
            rule_index INTEGER,
            matched TEXT,
            upstream TEXT,
            proxy TEXT,
            ecs TEXT,
            rcode TEXT NOT NULL,
            answers TEXT NOT NULL,
            error TEXT,
            duration_ms INTEGER NOT NULL,
            passed_over TEXT,
            rate_limited INTEGER NOT NULL DEFAULT 0,
            stale INTEGER NOT NULL DEFAULT 0,
            coalesced INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS queries_time ON queries(time_ms);",
    )?;
    // A log created before rate limits lacks this column
    add_missing_column(&tx, "rate_limited", "INTEGER NOT NULL DEFAULT 0")?;
    // ...and one created before the optimistic cache lacks this one
    add_missing_column(&tx, "stale", "INTEGER NOT NULL DEFAULT 0")?;
    // ...and one created before request coalescing lacks this one
    add_missing_column(&tx, "coalesced", "INTEGER NOT NULL DEFAULT 0")?;
    // ...and one created before upstream orders recorded an overflow as the upstream the
    // rule chose, in overflow_from
    if add_missing_column(&tx, "passed_over", "TEXT")? && column_exists(&tx, "overflow_from")? {
        tx.execute(
            "UPDATE queries SET passed_over = overflow_from || ': rate limited'
             WHERE overflow_from IS NOT NULL",
            [],
        )?;
    }
    tx.commit()
}

/// Add column `name` when the table lacks it; returns whether it was added.
fn add_missing_column(conn: &Connection, name: &str, definition: &str) -> rusqlite::Result<bool> {
    if column_exists(conn, name)? {
        return Ok(false);
    }
    conn.execute(
        &format!("ALTER TABLE queries ADD COLUMN {name} {definition}"),
        [],
    )?;
    Ok(true)
}

fn column_exists(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT count(*) > 0 FROM pragma_table_info('queries') WHERE name = ?1",
        [name],
        |row| row.get(0),
    )
}

fn insert(conn: &mut Connection, records: &[QueryRecord]) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO queries (time_ms, client, name, query_type, cached, rule_index, matched,
                upstream, proxy, ecs, rcode, answers, error, duration_ms, passed_over,
                rate_limited, stale, coalesced)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                ?18)",
        )?;
        for r in records {
            let route = r.route.as_ref();
            stmt.execute(params![
                r.time_ms,
                r.client.to_string(),
                r.name,
                r.query_type,
                r.cached,
                route.and_then(|x| x.rule_index),
                route.and_then(|x| x.matched.as_deref()),
                route.map(|x| x.upstream.as_str()),
                route.and_then(|x| x.proxy.as_deref()),
                route.and_then(|x| x.ecs.as_deref()),
                r.rcode,
                r.answers,
                r.error,
                r.duration_ms,
                route.and_then(|x| x.passed_over.as_deref()),
                route.is_some_and(|x| x.rate_limited),
                r.stale,
                r.coalesced,
            ])?;
        }
    }
    tx.commit()
}

/// Delete records older than `cutoff_ms`; returns how many were removed.
fn prune(conn: &Connection, cutoff_ms: i64) -> rusqlite::Result<usize> {
    conn.execute("DELETE FROM queries WHERE time_ms < ?1", [cutoff_ms])
}

/// Opens read-only connections to the query log for the web pages.
#[derive(Clone)]
pub struct QueryLogReader {
    path: PathBuf,
}

impl QueryLogReader {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn open(&self) -> Result<Connection> {
        let conn = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("Failed to open query log {:?}", self.path))?;
        conn.busy_timeout(Duration::from_secs(5))?;
        Ok(conn)
    }
}

/// A name or client and how many records it has.
#[derive(Debug, Clone, PartialEq)]
pub struct Ranked {
    pub label: String,
    pub count: i64,
}

/// Queries sent through one upstream and proxy (coalesced queries were not sent).
#[derive(Debug, Clone, PartialEq)]
pub struct UpstreamStat {
    pub upstream: String,
    pub proxy: Option<String>,
    pub count: i64,
    pub avg_ms: f64,
}

/// Queries routed by one rule (`None` is the default route), coalesced ones included.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleStat {
    pub rule_index: Option<u32>,
    pub upstream: String,
    pub count: i64,
}

/// Queries in one hour, split by who answered; coalesced queries are in neither.
#[derive(Debug, Clone, PartialEq)]
pub struct HourCount {
    /// Start of the hour, in Unix milliseconds
    pub hour_ms: i64,
    pub cached: i64,
    /// Queries actually sent to an upstream
    pub upstream: i64,
}

/// Totals and rankings over the records since some time.
#[derive(Debug, Clone, PartialEq)]
pub struct Dashboard {
    pub total: i64,
    pub cached: i64,
    /// Cache hits that were stale answers
    pub stale: i64,
    /// Coalesced queries: they waited for a leading query instead of being sent
    pub coalesced: i64,
    pub failed: i64,
    /// Average duration of leading queries, the ones actually sent to an upstream
    pub avg_upstream_ms: Option<f64>,
    /// Only hours that have records, oldest first
    pub hourly: Vec<HourCount>,
    pub top_domains: Vec<Ranked>,
    pub top_clients: Vec<Ranked>,
    pub upstreams: Vec<UpstreamStat>,
    pub rules: Vec<RuleStat>,
    pub top_failed_domains: Vec<Ranked>,
}

const TOP_N: u32 = 10;
const FAILED: &str = "ServFail";
/// The records of queries actually sent to an upstream
const SENT: &str = "cached = 0 AND rate_limited = 0 AND coalesced = 0";

pub fn dashboard(conn: &Connection, since_ms: i64) -> Result<Dashboard> {
    let (total, cached, stale, coalesced, failed, avg_upstream_ms) = conn.query_row(
        &format!(
            "SELECT count(*), coalesce(sum(cached), 0), coalesce(sum(stale), 0),
                coalesce(sum(coalesced), 0), coalesce(sum(rcode = ?2), 0),
                avg(CASE WHEN {SENT} THEN duration_ms END)
             FROM queries WHERE time_ms >= ?1"
        ),
        params![since_ms, FAILED],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        },
    )?;

    let hourly = collect(
        conn,
        &format!(
            "SELECT time_ms / ?2 * ?2 AS hour, sum(cached), sum({SENT})
             FROM queries WHERE time_ms >= ?1 GROUP BY hour ORDER BY hour"
        ),
        params![since_ms, HOUR_MS],
        |row| {
            Ok(HourCount {
                hour_ms: row.get(0)?,
                cached: row.get(1)?,
                upstream: row.get(2)?,
            })
        },
    )?;

    let ranked = |row: &rusqlite::Row| {
        Ok(Ranked {
            label: row.get(0)?,
            count: row.get(1)?,
        })
    };
    let top_domains = collect(
        conn,
        "SELECT name, count(*) AS n FROM queries WHERE time_ms >= ?1
         GROUP BY name ORDER BY n DESC, name LIMIT ?2",
        params![since_ms, TOP_N],
        ranked,
    )?;
    let top_clients = collect(
        conn,
        "SELECT client, count(*) AS n FROM queries WHERE time_ms >= ?1
         GROUP BY client ORDER BY n DESC, client LIMIT ?2",
        params![since_ms, TOP_N],
        ranked,
    )?;
    let top_failed_domains = collect(
        conn,
        "SELECT name, count(*) AS n FROM queries WHERE time_ms >= ?1 AND rcode = ?3
         GROUP BY name ORDER BY n DESC, name LIMIT ?2",
        params![since_ms, TOP_N, FAILED],
        ranked,
    )?;
    let upstreams = collect(
        conn,
        &format!(
            "SELECT upstream, proxy, count(*) AS n, avg(duration_ms) FROM queries
             WHERE time_ms >= ?1 AND {SENT}
             GROUP BY upstream, proxy ORDER BY n DESC, upstream LIMIT ?2"
        ),
        params![since_ms, TOP_N],
        |row| {
            Ok(UpstreamStat {
                upstream: row.get(0)?,
                proxy: row.get(1)?,
                count: row.get(2)?,
                avg_ms: row.get(3)?,
            })
        },
    )?;
    let rules = collect(
        conn,
        "SELECT rule_index,
            max(coalesce(substr(passed_over, 1, instr(passed_over, ':') - 1), upstream)),
            count(*) AS n FROM queries
         WHERE time_ms >= ?1 AND upstream IS NOT NULL AND cached = 0
         GROUP BY rule_index ORDER BY n DESC, rule_index LIMIT ?2",
        params![since_ms, TOP_N],
        |row| {
            Ok(RuleStat {
                rule_index: row.get(0)?,
                upstream: row.get(1)?,
                count: row.get(2)?,
            })
        },
    )?;

    Ok(Dashboard {
        total,
        cached,
        stale,
        coalesced,
        failed,
        avg_upstream_ms,
        hourly,
        top_domains,
        top_clients,
        upstreams,
        rules,
        top_failed_domains,
    })
}

/// Which records the query log page shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    #[default]
    All,
    Cached,
    Failed,
}

/// One page of the query log: records matching `text` (a domain or client fragment),
/// the exact `name` and `client` when given, and `status`, newest first, older than
/// record `before_id` when given.
pub struct LogQuery<'a> {
    pub text: &'a str,
    pub name: Option<&'a str>,
    pub client: Option<&'a str>,
    pub status: Status,
    pub before_id: Option<i64>,
    pub limit: u32,
}

/// A record as read back, with its row id for paging.
#[derive(Debug, Clone, PartialEq)]
pub struct LogEntry {
    pub id: i64,
    pub record: QueryRecord,
}

pub fn search(conn: &Connection, query: &LogQuery) -> Result<Vec<LogEntry>> {
    let status = match query.status {
        Status::All => "1",
        Status::Cached => "cached = 1",
        Status::Failed => "rcode = 'ServFail'",
    };
    let sql = format!(
        "SELECT id, time_ms, client, name, query_type, cached, rule_index, matched,
            upstream, proxy, ecs, rcode, answers, error, duration_ms, passed_over,
            rate_limited, stale, coalesced
         FROM queries
         WHERE id < ?1 AND {status}
           AND (?2 = '' OR instr(name, ?2) > 0 OR instr(client, ?2) > 0)
           AND (?4 IS NULL OR name = ?4) AND (?5 IS NULL OR client = ?5)
         ORDER BY id DESC LIMIT ?3"
    );
    let text = query.text.trim().to_lowercase();
    collect(
        conn,
        &sql,
        params![
            query.before_id.unwrap_or(i64::MAX),
            text,
            query.limit,
            query.name,
            query.client
        ],
        |row| {
            let client: String = row.get(2)?;
            let upstream: Option<String> = row.get(8)?;
            let route = match upstream {
                None => None,
                Some(upstream) => Some(Arc::new(RouteRecord {
                    rule_index: row.get(6)?,
                    matched: row.get(7)?,
                    upstream,
                    proxy: row.get(9)?,
                    ecs: row.get(10)?,
                    passed_over: row.get(15)?,
                    rate_limited: row.get(16)?,
                })),
            };
            Ok(LogEntry {
                id: row.get(0)?,
                record: QueryRecord {
                    time_ms: row.get(1)?,
                    client: client.parse().map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            2,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?,
                    name: row.get(3)?,
                    query_type: row.get(4)?,
                    route,
                    cached: row.get(5)?,
                    stale: row.get(17)?,
                    coalesced: row.get(18)?,
                    rcode: row.get(11)?,
                    answers: row.get::<_, String>(12)?.into(),
                    error: row.get(13)?,
                    duration_ms: row.get(14)?,
                },
            })
        },
    )
}

fn collect<T>(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    map: impl FnMut(&rusqlite::Row) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt.query_map(params, map)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn record(name: &str, client: &str, time_ms: i64) -> QueryRecord {
        QueryRecord {
            time_ms,
            client: client.parse().unwrap(),
            name: name.to_string(),
            query_type: "A".to_string(),
            route: Some(Arc::new(RouteRecord {
                rule_index: Some(1),
                matched: Some("domain_suffix:cn".to_string()),
                upstream: "alidns".to_string(),
                proxy: None,
                ecs: Some("203.0.113.10".to_string()),
                passed_over: None,
                rate_limited: false,
            })),
            cached: false,
            stale: false,
            coalesced: false,
            rcode: "NoError".to_string(),
            answers: "1.2.3.4(CN)".into(),
            error: None,
            duration_ms: 40,
        }
    }

    /// A cache hit on the answer `r` got: same route, no wait.
    fn cached(mut r: QueryRecord) -> QueryRecord {
        r.cached = true;
        r.duration_ms = 0;
        r
    }

    fn stale(r: QueryRecord) -> QueryRecord {
        QueryRecord {
            stale: true,
            ..cached(r)
        }
    }

    /// A follower of `r`'s leading query: same route, its own wait.
    fn coalesced(r: QueryRecord) -> QueryRecord {
        QueryRecord {
            coalesced: true,
            duration_ms: 25,
            ..r
        }
    }

    /// A coalesced query whose leading query ended without an answer: no route, no cache.
    fn orphaned(r: QueryRecord) -> QueryRecord {
        QueryRecord {
            route: None,
            error: Some("the leading query ended without an answer".to_string()),
            ..coalesced(failed(r))
        }
    }

    fn overflowed(mut r: QueryRecord) -> QueryRecord {
        let route = Arc::make_mut(r.route.as_mut().unwrap());
        route.passed_over = Some(format!("{}: rate limited", route.upstream));
        route.upstream = "dnspod".to_string();
        r
    }

    fn rate_limited(r: QueryRecord) -> QueryRecord {
        let mut r = failed(r);
        r.error = Some("rate limit used up".to_string());
        r.duration_ms = 0;
        Arc::make_mut(r.route.as_mut().unwrap()).rate_limited = true;
        r
    }

    fn failed(mut r: QueryRecord) -> QueryRecord {
        r.rcode = "ServFail".to_string();
        r.answers = Arc::default();
        r.error = Some("connection timed out".to_string());
        r
    }

    pub(crate) fn db(records: &[QueryRecord]) -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        create_schema(&mut conn).unwrap();
        insert(&mut conn, records).unwrap();
        conn
    }

    fn page(conn: &Connection, text: &str, status: Status, before_id: Option<i64>) -> Vec<String> {
        search(
            conn,
            &LogQuery {
                text,
                name: None,
                client: None,
                status,
                before_id,
                limit: 2,
            },
        )
        .unwrap()
        .into_iter()
        .map(|e| e.record.name)
        .collect()
    }

    #[test]
    fn search_reads_back_what_was_written() {
        let records = [
            record("a.cn", "192.168.1.5", 1_000),
            cached(record("b.cn", "::1", 2_000)),
            failed(record("c.cn", "192.168.1.6", 3_000)),
            overflowed(record("d.cn", "192.168.1.7", 4_000)),
            rate_limited(record("e.cn", "192.168.1.8", 5_000)),
            stale(record("f.cn", "192.168.1.9", 6_000)),
            coalesced(record("g.cn", "192.168.1.10", 7_000)),
            coalesced(cached(record("h.cn", "192.168.1.11", 8_000))),
            orphaned(record("i.cn", "192.168.1.12", 9_000)),
        ];
        let conn = db(&records);
        let found: Vec<_> = search(
            &conn,
            &LogQuery {
                text: "",
                name: None,
                client: None,
                status: Status::All,
                before_id: None,
                limit: 10,
            },
        )
        .unwrap()
        .into_iter()
        .map(|e| e.record)
        .rev()
        .collect();
        assert_eq!(found, records);
    }

    #[test]
    fn schema_adds_rate_limit_stale_coalesced_and_passed_over_columns_to_a_log_created_before_them()
    {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE queries (
                id INTEGER PRIMARY KEY, time_ms INTEGER NOT NULL, client TEXT NOT NULL,
                name TEXT NOT NULL, query_type TEXT NOT NULL, cached INTEGER NOT NULL,
                rule_index INTEGER, matched TEXT, upstream TEXT, proxy TEXT, ecs TEXT,
                rcode TEXT NOT NULL, answers TEXT NOT NULL, error TEXT,
                duration_ms INTEGER NOT NULL
            );",
        )
        .unwrap();
        create_schema(&mut conn).unwrap();
        create_schema(&mut conn).unwrap();
        let written = [
            rate_limited(overflowed(record("a.cn", "192.168.1.5", 1))),
            stale(record("b.cn", "192.168.1.5", 2)),
            coalesced(record("c.cn", "192.168.1.5", 3)),
        ];
        insert(&mut conn, &written).unwrap();
        assert_eq!(page(&conn, "", Status::All, None), ["c.cn", "b.cn"]);
        let columns: (Option<String>, bool) = conn
            .query_row(
                "SELECT passed_over, rate_limited FROM queries WHERE name = 'a.cn'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(columns, (Some("alidns: rate limited".to_string()), true));
        let stale: bool = conn
            .query_row("SELECT stale FROM queries WHERE name = 'b.cn'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert!(stale);
        let coalesced: bool = conn
            .query_row(
                "SELECT coalesced FROM queries WHERE name = 'c.cn'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(coalesced);
    }

    #[test]
    fn schema_keeps_the_overflows_of_a_log_created_before_upstream_orders() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE queries (
                id INTEGER PRIMARY KEY, time_ms INTEGER NOT NULL, client TEXT NOT NULL,
                name TEXT NOT NULL, query_type TEXT NOT NULL, cached INTEGER NOT NULL,
                rule_index INTEGER, matched TEXT, upstream TEXT, proxy TEXT, ecs TEXT,
                rcode TEXT NOT NULL, answers TEXT NOT NULL, error TEXT,
                duration_ms INTEGER NOT NULL, overflow_from TEXT,
                rate_limited INTEGER NOT NULL DEFAULT 0, stale INTEGER NOT NULL DEFAULT 0,
                coalesced INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO queries (time_ms, client, name, query_type, cached, rule_index,
                upstream, rcode, answers, duration_ms, overflow_from)
            VALUES (1, '10.0.0.1', 'a.cn', 'A', 0, 1, 'dnspod', 'NoError', '', 5, 'alidns'),
                (2, '10.0.0.1', 'b.cn', 'A', 0, 1, 'alidns', 'NoError', '', 5, NULL);",
        )
        .unwrap();
        create_schema(&mut conn).unwrap();
        create_schema(&mut conn).unwrap();

        let passed_over: Vec<Option<String>> = collect(
            &conn,
            "SELECT passed_over FROM queries ORDER BY id",
            params![],
            |row| row.get(0),
        )
        .unwrap();
        assert_eq!(
            passed_over,
            [Some("alidns: rate limited".to_string()), None]
        );
        // The dashboard still labels the rule by the upstream it chose
        assert_eq!(dashboard(&conn, 0).unwrap().rules[0].upstream, "alidns");
    }

    #[test]
    fn search_matches_domain_or_client_fragments_and_pages_newest_first() {
        let conn = db(&[
            record("api.github.com", "192.168.1.5", 1),
            record("github.com", "192.168.1.6", 2),
            record("example.com", "192.168.1.7", 3),
            record("www.github.io", "192.168.1.8", 4),
        ]);
        assert_eq!(
            page(&conn, "GitHub", Status::All, None),
            ["www.github.io", "github.com"]
        );
        // id 2 is github.com, so the next page starts below it
        assert_eq!(
            page(&conn, "github", Status::All, Some(2)),
            ["api.github.com"]
        );
        assert_eq!(page(&conn, "1.7", Status::All, None), ["example.com"]);
    }

    #[test]
    fn search_by_exact_name_or_client_skips_longer_matches() {
        let conn = db(&[
            record("a.cn", "10.0.0.1", 1),
            record("data.cn", "10.0.0.1", 2),
            record("a.cn", "10.0.0.10", 3),
        ]);
        let ids = |name, client| {
            search(
                &conn,
                &LogQuery {
                    text: "",
                    name,
                    client,
                    status: Status::All,
                    before_id: None,
                    limit: 10,
                },
            )
            .unwrap()
            .into_iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
        };
        assert_eq!(ids(Some("a.cn"), None), [3, 1]);
        assert_eq!(ids(None, Some("10.0.0.1")), [2, 1]);
        assert_eq!(ids(Some("a.cn"), Some("10.0.0.1")), [1]);
    }

    #[test]
    fn search_filters_by_status() {
        let conn = db(&[
            record("ok.test", "10.0.0.1", 1),
            cached(record("hit.test", "10.0.0.1", 2)),
            failed(record("bad.test", "10.0.0.1", 3)),
        ]);
        assert_eq!(page(&conn, "", Status::Cached, None), ["hit.test"]);
        assert_eq!(page(&conn, "", Status::Failed, None), ["bad.test"]);
    }

    #[test]
    fn a_coalesced_query_left_without_an_answer_is_a_failure_not_a_cache_hit() {
        let conn = db(&[
            record("a.cn", "10.0.0.1", 1),
            orphaned(record("a.cn", "10.0.0.2", 2)),
        ]);

        let d = dashboard(&conn, 0).unwrap();
        assert_eq!((d.total, d.cached, d.coalesced, d.failed), (2, 0, 1, 1));
        assert_eq!(d.hourly[0].cached, 0);
        // Not routed, so it is in no rule's count
        assert_eq!(
            d.rules,
            [RuleStat {
                rule_index: Some(1),
                upstream: "alidns".to_string(),
                count: 1
            }]
        );
        assert!(page(&conn, "", Status::Cached, None).is_empty());
    }

    #[test]
    fn dashboard_counts_rates_and_rankings_since_the_cutoff() {
        let mut default_route = record("other.test", "10.0.0.2", 3 * HOUR_MS + 5);
        if let Some(route) = default_route.route.as_mut().map(Arc::make_mut) {
            route.rule_index = None;
            route.upstream = "cloudflare".to_string();
            route.proxy = Some("us".to_string());
        }
        default_route.duration_ms = 100;
        let conn = db(&[
            record("too.old", "10.0.0.9", HOUR_MS - 1),
            record("a.cn", "10.0.0.1", 2 * HOUR_MS),
            record("a.cn", "10.0.0.1", 2 * HOUR_MS + 1),
            cached(record("a.cn", "10.0.0.2", 3 * HOUR_MS)),
            failed(record("b.cn", "10.0.0.1", 3 * HOUR_MS + 1)),
            default_route,
        ]);

        let d = dashboard(&conn, HOUR_MS).unwrap();

        assert_eq!((d.total, d.cached, d.failed), (5, 1, 1));
        // (40 + 40 + 40 + 100) / 4 upstream queries; the cache hit is left out
        assert_eq!(d.avg_upstream_ms, Some(55.0));
        assert_eq!(
            d.hourly,
            [
                HourCount {
                    hour_ms: 2 * HOUR_MS,
                    cached: 0,
                    upstream: 2
                },
                HourCount {
                    hour_ms: 3 * HOUR_MS,
                    cached: 1,
                    upstream: 2
                },
            ]
        );
        let labels = |r: &[Ranked]| {
            r.iter()
                .map(|x| (x.label.clone(), x.count))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            labels(&d.top_domains),
            [
                ("a.cn".into(), 3),
                ("b.cn".into(), 1),
                ("other.test".into(), 1)
            ]
        );
        assert_eq!(
            labels(&d.top_clients),
            [("10.0.0.1".into(), 3), ("10.0.0.2".into(), 2)]
        );
        assert_eq!(labels(&d.top_failed_domains), [("b.cn".into(), 1)]);
        assert_eq!(
            d.upstreams,
            [
                UpstreamStat {
                    upstream: "alidns".into(),
                    proxy: None,
                    count: 3,
                    avg_ms: 40.0
                },
                UpstreamStat {
                    upstream: "cloudflare".into(),
                    proxy: Some("us".into()),
                    count: 1,
                    avg_ms: 100.0
                },
            ]
        );
        assert_eq!(
            d.rules,
            [
                RuleStat {
                    rule_index: Some(1),
                    upstream: "alidns".into(),
                    count: 3
                },
                RuleStat {
                    rule_index: None,
                    upstream: "cloudflare".into(),
                    count: 1
                },
            ]
        );
    }

    #[test]
    fn dashboard_leaves_rate_limited_queries_out_of_upstream_stats_and_labels_rules_by_their_upstream()
     {
        let conn = db(&[
            record("a.cn", "10.0.0.1", 0),
            overflowed(record("b.cn", "10.0.0.1", 1)),
            rate_limited(record("c.cn", "10.0.0.1", 2)),
        ]);

        let d = dashboard(&conn, 0).unwrap();

        assert_eq!((d.total, d.failed), (3, 1));
        assert_eq!(d.avg_upstream_ms, Some(40.0));
        assert_eq!(d.hourly[0].upstream, 2);
        let upstreams: Vec<_> = d
            .upstreams
            .iter()
            .map(|u| (u.upstream.as_str(), u.count))
            .collect();
        assert_eq!(upstreams, [("alidns", 1), ("dnspod", 1)]);
        assert_eq!(
            d.rules,
            [RuleStat {
                rule_index: Some(1),
                upstream: "alidns".into(),
                count: 3
            }]
        );
    }

    #[test]
    fn dashboard_counts_stale_answers_among_cache_hits() {
        let conn = db(&[
            record("a.cn", "10.0.0.1", 1),
            cached(record("a.cn", "10.0.0.1", 2)),
            stale(record("a.cn", "10.0.0.1", 3)),
        ]);
        let d = dashboard(&conn, 0).unwrap();
        assert_eq!((d.total, d.cached, d.stale), (3, 2, 1));
    }

    #[test]
    fn dashboard_counts_coalesced_queries_for_rules_but_not_for_upstreams() {
        let mut leading = record("a.cn", "10.0.0.1", 1);
        leading.duration_ms = 100;
        let conn = db(&[
            leading.clone(),
            coalesced(leading.clone()),
            coalesced(leading),
            cached(record("a.cn", "10.0.0.1", 2)),
        ]);

        let d = dashboard(&conn, 0).unwrap();

        assert_eq!((d.total, d.cached, d.coalesced), (4, 1, 2));
        // Only the leading query was sent, so only it counts toward upstream time and load
        assert_eq!(d.avg_upstream_ms, Some(100.0));
        assert_eq!((d.hourly[0].upstream, d.hourly[0].cached), (1, 1));
        let upstreams: Vec<_> = d
            .upstreams
            .iter()
            .map(|u| (u.upstream.as_str(), u.count, u.avg_ms))
            .collect();
        assert_eq!(upstreams, [("alidns", 1, 100.0)]);
        assert_eq!(
            d.rules,
            [RuleStat {
                rule_index: Some(1),
                upstream: "alidns".into(),
                count: 3
            }]
        );
    }

    #[test]
    fn dashboard_of_an_empty_log_has_no_average() {
        let d = dashboard(&db(&[]), 0).unwrap();
        assert_eq!((d.total, d.avg_upstream_ms), (0, None));
    }

    #[test]
    fn prune_removes_only_records_before_the_cutoff() {
        let conn = db(&[
            record("old.test", "10.0.0.1", 99),
            record("new.test", "10.0.0.1", 100),
        ]);
        assert_eq!(prune(&conn, 100).unwrap(), 1);
        assert_eq!(page(&conn, "", Status::All, None), ["new.test"]);
    }

    #[test]
    fn record_drops_instead_of_waiting_when_the_queue_is_full() {
        let (sender, _receiver) = bounded_queue(1);
        let log = QueryLog {
            sender: RecordSender::Queue(sender),
            drops: Arc::default(),
        };
        // Nothing drains the queue, so the second record would block forever if it waited.
        log.record(record("first.test", "10.0.0.1", 1));
        log.record(record("second.test", "10.0.0.1", 2));
        assert_ne!(log.drops.last_report_secs.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn two_writers_upgrading_one_old_log_at_once_both_start() {
        let dir = std::env::temp_dir().join(format!("resolute-qlog-race-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for attempt in 0..20 {
            let path = dir.join(format!("old-{attempt}.sqlite"));
            Connection::open(&path)
                .unwrap()
                .execute_batch(
                    // Like a log an earlier version wrote: already WAL, no rate limit columns
                    "PRAGMA journal_mode = WAL;
                    CREATE TABLE queries (
                        id INTEGER PRIMARY KEY, time_ms INTEGER NOT NULL, client TEXT NOT NULL,
                        name TEXT NOT NULL, query_type TEXT NOT NULL, cached INTEGER NOT NULL,
                        rule_index INTEGER, matched TEXT, upstream TEXT, proxy TEXT, ecs TEXT,
                        rcode TEXT NOT NULL, answers TEXT NOT NULL, error TEXT,
                        duration_ms INTEGER NOT NULL
                    );",
                )
                .unwrap();
            let start = Arc::new(std::sync::Barrier::new(2));
            let writers: Vec<_> = (0..2)
                .map(|_| {
                    let (path, start) = (path.clone(), start.clone());
                    std::thread::spawn(move || {
                        start.wait();
                        open_for_writing(&path)
                            .map(|_| ())
                            .map_err(|e| format!("{e:#}"))
                    })
                })
                .collect();
            for writer in writers {
                assert_eq!(writer.join().unwrap(), Ok(()), "attempt {attempt}");
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn bounded_queue_starts_empty_and_drains_batches_in_fifo_order() {
        let (sender, receiver) = bounded_queue(10);
        assert_eq!(receiver.allocated_capacity(), 0);

        sender.try_send(record("a.test", "10.0.0.1", 1)).unwrap();
        sender.try_send(record("b.test", "10.0.0.1", 2)).unwrap();
        sender.try_send(record("c.test", "10.0.0.1", 3)).unwrap();

        let mut batch = Vec::new();
        assert_eq!(
            receiver.drain_batch(&mut batch, 2, Duration::from_secs(1)),
            DrainStatus::Batch { queue_empty: false }
        );
        let names: Vec<_> = batch.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["a.test", "b.test"]);

        batch.clear();
        assert_eq!(
            receiver.drain_batch(&mut batch, 2, Duration::from_secs(1)),
            DrainStatus::Batch { queue_empty: true }
        );
        let names: Vec<_> = batch.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["c.test"]);
    }

    #[test]
    fn bounded_queue_drops_when_full_and_reports_disconnects() {
        let (sender, receiver) = bounded_queue(2);
        sender
            .try_send(record("first.test", "10.0.0.1", 1))
            .unwrap();
        sender
            .try_send(record("second.test", "10.0.0.1", 2))
            .unwrap();
        assert_eq!(
            sender.try_send(record("third.test", "10.0.0.1", 3)),
            Err(SendError::Full)
        );

        drop(receiver);
        assert_eq!(
            sender.try_send(record("fourth.test", "10.0.0.1", 4)),
            Err(SendError::Disconnected)
        );

        let log = QueryLog {
            sender: RecordSender::Queue(sender),
            drops: Arc::default(),
        };
        log.record(record("fifth.test", "10.0.0.1", 5));
        assert_ne!(log.drops.last_report_secs.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn bounded_queue_drains_remaining_items_then_disconnects_when_all_senders_drop() {
        let (sender, receiver) = bounded_queue(10);
        let clone = sender.clone();
        sender
            .try_send(record("queued.test", "10.0.0.1", 1))
            .unwrap();

        drop(sender);
        let mut batch = Vec::new();
        assert_eq!(
            receiver.drain_batch(&mut batch, 10, Duration::from_secs(1)),
            DrainStatus::Batch { queue_empty: true }
        );
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].name, "queued.test");

        // One sender clone is still alive, so an empty drain times out.
        batch.clear();
        assert_eq!(
            receiver.drain_batch(&mut batch, 10, Duration::from_millis(5)),
            DrainStatus::Timeout
        );

        // Dropping the last sender wakes a blocked receiver with Disconnected.
        let waiter = std::thread::spawn(move || {
            let mut batch = Vec::new();
            receiver.drain_batch(&mut batch, 10, Duration::from_secs(5))
        });
        std::thread::sleep(Duration::from_millis(20));
        drop(clone);
        assert_eq!(waiter.join().unwrap(), DrainStatus::Disconnected);
    }

    #[test]
    fn bounded_queue_wakes_waiting_receiver_when_a_record_arrives() {
        let (sender, receiver) = bounded_queue(10);
        let waiter = std::thread::spawn(move || {
            let mut batch = Vec::new();
            let status = receiver.drain_batch(&mut batch, 10, Duration::from_secs(5));
            (
                status,
                batch.into_iter().map(|r| r.name).collect::<Vec<_>>(),
            )
        });
        std::thread::sleep(Duration::from_millis(20));
        sender.try_send(record("woke.test", "10.0.0.1", 1)).unwrap();
        let (status, names) = waiter.join().unwrap();
        assert_eq!(status, DrainStatus::Batch { queue_empty: true });
        assert_eq!(names, ["woke.test"]);
    }

    #[test]
    fn bounded_queue_shrinks_capacity_after_draining_a_burst() {
        let (sender, receiver) = bounded_queue(QUEUE_CAPACITY);
        let burst = MAX_BATCH + 500;
        for i in 0..burst {
            sender
                .try_send(record(&format!("q{i}.test"), "10.0.0.1", i as i64))
                .unwrap();
        }
        let peak_capacity = receiver.allocated_capacity();
        assert!(peak_capacity >= burst);

        let mut batch = Vec::new();
        assert_eq!(
            receiver.drain_batch(&mut batch, MAX_BATCH, Duration::from_secs(1)),
            DrainStatus::Batch { queue_empty: false }
        );
        assert_eq!(batch.len(), MAX_BATCH);
        assert_eq!(receiver.allocated_capacity(), peak_capacity);

        batch.clear();
        assert_eq!(
            receiver.drain_batch(&mut batch, MAX_BATCH, Duration::from_secs(1)),
            DrainStatus::Batch { queue_empty: true }
        );
        assert_eq!(batch.len(), 500);
        assert!(
            receiver.allocated_capacity() <= MAX_BATCH,
            "expected capacity to shrink after draining burst, got {}",
            receiver.allocated_capacity()
        );
    }

    #[test]
    fn open_for_writing_limits_sqlite_page_cache_to_512_kib() {
        let dir = std::env::temp_dir().join(format!("resolute-qlog-cache-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.sqlite");
        let conn = open_for_writing(&path).unwrap();
        let cache_size: i64 = conn
            .pragma_query_value(None, "cache_size", |row| row.get(0))
            .unwrap();
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(cache_size, -512);
    }

    #[test]
    fn started_log_writes_records_to_the_database_file() {
        let dir = std::env::temp_dir().join(format!("resolute-qlog-{}", std::process::id()));
        let path = dir.join("nested").join("log.sqlite");
        let log = QueryLog::start(&path, 7).unwrap();
        log.record(record("written.test", "10.0.0.1", now_ms()));

        let reader = QueryLogReader::new(path);
        let deadline = Instant::now() + Duration::from_secs(5);
        let names = loop {
            let names = page(&reader.open().unwrap(), "", Status::All, None);
            if !names.is_empty() || Instant::now() > deadline {
                break names;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(names, ["written.test"]);
        let _ = std::fs::remove_dir_all(dir);
    }
}

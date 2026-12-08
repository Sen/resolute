//! Web dashboard and query log pages over HTTP, read from the query log database.

use anyhow::Result;
use askama::Template;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use serde::Deserialize;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{error, info, warn};

use crate::query_log::{
    self, Dashboard, HOUR_MS, LogEntry, LogQuery, QueryLogReader, Ranked, Status, now_ms,
};
use crate::router::Router;

/// Records per query log page.
const PAGE_SIZE: u32 = 100;

const APP_CSS: &str = include_str!("../assets/app.css");
const HTMX_JS: &str = include_str!("../assets/htmx.min.js");

struct AppState {
    reader: QueryLogReader,
    /// Asked for the cache and GeoIP sizes on the dashboard
    router: Arc<Router>,
    /// The whole `Authorization` header value a request must carry, when Basic Auth is on
    expected_authorization: Option<String>,
}

/// Serve the pages on `listener` in the background until the process exits.
pub fn spawn(
    listener: TcpListener,
    reader: QueryLogReader,
    router: Arc<Router>,
    credentials: Option<(&str, &str)>,
) {
    let login = if credentials.is_some() {
        "Basic Auth"
    } else {
        "no login"
    };
    match listener.local_addr() {
        Ok(addr) => info!("Web dashboard listening on http://{} ({})", addr, login),
        Err(e) => warn!("Web dashboard address unknown: {}", e),
    }
    let app = app(reader, router, credentials);
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            error!("Web dashboard stopped: {}", e);
        }
    });
}

fn app(
    reader: QueryLogReader,
    router: Arc<Router>,
    credentials: Option<(&str, &str)>,
) -> axum::Router {
    let state = Arc::new(AppState {
        reader,
        router,
        expected_authorization: credentials.map(|(user, password)| {
            let token =
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
            format!("Basic {token}")
        }),
    });
    axum::Router::new()
        .route("/", get(dashboard_page))
        .route("/log", get(log_page))
        .route("/log/rows", get(log_rows))
        .route(
            "/assets/app.css",
            get(|| async { asset("text/css", APP_CSS) }),
        )
        .route(
            "/assets/htmx.min.js",
            get(|| async { asset("text/javascript", HTMX_JS) }),
        )
        .layer(middleware::from_fn_with_state(state.clone(), require_auth))
        .with_state(state)
}

async fn require_auth(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let Some(expected) = &state.expected_authorization else {
        return next.run(request).await;
    };
    let given = request
        .headers()
        .get(header::AUTHORIZATION)
        .map(HeaderValue::as_bytes);
    if given == Some(expected.as_bytes()) {
        return next.run(request).await;
    }
    (
        StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            "Basic realm=\"Resolute\", charset=\"UTF-8\"",
        )],
        "Login required",
    )
        .into_response()
}

fn asset(content_type: &'static str, body: &'static str) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        body,
    )
}

/// Run a database read off the async threads.
async fn read<T: Send + 'static>(
    state: &AppState,
    query: impl FnOnce(&rusqlite::Connection) -> Result<T> + Send + 'static,
) -> Result<T> {
    let reader = state.reader.clone();
    tokio::task::spawn_blocking(move || query(&reader.open()?)).await?
}

fn read_failed(e: &anyhow::Error) -> Response {
    warn!("Web page could not read the query log: {:#}", e);
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "Could not read the query log",
    )
        .into_response()
}

fn render(template: impl Template) -> Response {
    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            warn!("Web page failed to render: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not render the page",
            )
                .into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
enum Range {
    #[default]
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
}

impl Range {
    fn hours(self) -> i64 {
        match self {
            Range::Day => 24,
            Range::Week => 24 * 7,
        }
    }

    /// Hours between labels under the chart
    fn label_every(self) -> usize {
        match self {
            Range::Day => 4,
            Range::Week => 24,
        }
    }
}

#[derive(Deserialize)]
struct DashboardParams {
    #[serde(default)]
    range: Range,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardPage {
    range: Range,
    d: Dashboard,
    chart: Chart,
    memory: MemoryUse,
}

impl DashboardPage {
    /// The number cards at the top: (label, value)
    fn cards(&self) -> [(&'static str, String); 6] {
        [
            ("Queries", self.d.total.to_string()),
            ("Cache hit rate", self.percent(self.d.cached)),
            ("Stale answer rate", self.percent(self.d.stale)),
            ("Coalesced rate", self.percent(self.d.coalesced)),
            ("Failure rate", self.percent(self.d.failed)),
            ("Avg upstream time", self.avg_upstream()),
        ]
    }

    /// The memory cards: (label, value, sub-line)
    fn memory_cards(&self) -> [(&'static str, String, Option<String>); 4] {
        let m = &self.memory;
        // 0 when the platform cannot tell the process's resident memory
        let resident = |bytes: u64| {
            if m.resident == 0 {
                "–".to_string()
            } else {
                megabytes(bytes)
            }
        };
        [
            ("Resident memory", resident(m.resident), None),
            (
                "DNS cache ≈",
                megabytes(m.cache_bytes),
                Some(format!("{} entries", m.cache_entries)),
            ),
            ("GeoIP database", megabytes(m.geoip), None),
            (
                "Other",
                resident(m.resident.saturating_sub(m.cache_bytes + m.geoip)),
                None,
            ),
        ]
    }

    fn percent(&self, part: i64) -> String {
        if self.d.total == 0 {
            "–".to_string()
        } else {
            format!("{:.1}%", part as f64 * 100.0 / self.d.total as f64)
        }
    }

    fn range_param(&self) -> &'static str {
        match self.range {
            Range::Day => "24h",
            Range::Week => "7d",
        }
    }

    /// The query log showing exactly the records a ranking entry counts.
    fn ranking_link(&self, kind: &str, entry: &Ranked) -> String {
        let label = Some(entry.label.clone());
        let params = match kind {
            "client" => LogParams {
                client: label,
                ..LogParams::default()
            },
            "failed" => LogParams {
                name: label,
                status: Status::Failed,
                ..LogParams::default()
            },
            _ => LogParams {
                name: label,
                ..LogParams::default()
            },
        };
        format!("/log?{}", params.query_string(None))
    }

    fn avg_upstream(&self) -> String {
        self.d
            .avg_upstream_ms
            .map_or_else(|| "–".to_string(), |ms| format!("{:.0} ms", ms))
    }
}

async fn dashboard_page(
    State(state): State<Arc<AppState>>,
    Query(params): Query<DashboardParams>,
) -> Response {
    let range = params.range;
    // Whole hours, ending with the current one
    let last_hour = now_ms().div_euclid(HOUR_MS) * HOUR_MS;
    let first_hour = last_hour - (range.hours() - 1) * HOUR_MS;
    match read(&state, move |conn| query_log::dashboard(conn, first_hour)).await {
        Ok(d) => {
            let chart = Chart::new(&d, first_hour, range);
            let memory = MemoryUse::now(&state.router);
            render(DashboardPage {
                range,
                d,
                chart,
                memory,
            })
        }
        Err(e) => read_failed(&e),
    }
}

/// What the process holds in memory, in bytes, when the dashboard is opened.
struct MemoryUse {
    /// The process's resident memory (RSS), or 0 when the platform cannot tell
    resident: u64,
    cache_entries: u64,
    /// An estimate: see `DnsCache::memory`
    cache_bytes: u64,
    geoip: u64,
}

impl MemoryUse {
    fn now(router: &Router) -> Self {
        let (cache_entries, cache_bytes) = router.cache_memory();
        Self {
            resident: memory_stats::memory_stats().map_or(0, |m| m.physical_mem as u64),
            cache_entries,
            cache_bytes,
            geoip: router.geoip_bytes(),
        }
    }
}

/// `bytes` in MB (2^20 bytes) with one decimal, such as `37.4 MB`.
fn megabytes(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
}

/// The hourly chart, drawn as SVG polylines in a 1000 x 200 box.
struct Chart {
    upstream_points: String,
    cached_points: String,
    max: i64,
    labels: Vec<ChartLabel>,
}

struct ChartLabel {
    left_percent: f64,
    time: Time,
}

const CHART_WIDTH: f64 = 1000.0;
const CHART_HEIGHT: f64 = 200.0;

impl Chart {
    fn new(d: &Dashboard, first_hour: i64, range: Range) -> Self {
        let hours = range.hours() as usize;
        let mut upstream = vec![0; hours];
        let mut cached = vec![0; hours];
        for h in &d.hourly {
            let i = (h.hour_ms - first_hour) / HOUR_MS;
            if let Ok(i) = usize::try_from(i)
                && i < hours
            {
                upstream[i] = h.upstream;
                cached[i] = h.cached;
            }
        }
        let max = upstream
            .iter()
            .chain(&cached)
            .copied()
            .max()
            .unwrap_or(0)
            .max(1);
        let x = |i: usize| i as f64 * CHART_WIDTH / (hours - 1) as f64;
        let points = |values: &[i64]| {
            values
                .iter()
                .enumerate()
                .map(|(i, &v)| {
                    format!(
                        "{:.1},{:.1}",
                        x(i),
                        CHART_HEIGHT - v as f64 * CHART_HEIGHT / max as f64
                    )
                })
                .collect::<Vec<_>>()
                .join(" ")
        };
        let labels = (0..hours)
            .step_by(range.label_every())
            .map(|i| ChartLabel {
                left_percent: x(i) * 100.0 / CHART_WIDTH,
                time: Time::new(first_hour + i as i64 * HOUR_MS, TimeFormat::Hour),
            })
            .collect();
        Self {
            upstream_points: points(&upstream),
            cached_points: points(&cached),
            max,
            labels,
        }
    }
}

// ---------------------------------------------------------------------------
// Query log
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default, Clone)]
struct LogParams {
    /// Domain or client fragment typed in the search box
    #[serde(default)]
    q: String,
    /// Exact domain, set by the dashboard's domain rankings
    #[serde(default, deserialize_with = "empty_as_none")]
    name: Option<String>,
    /// Exact client, set by the dashboard's client ranking
    #[serde(default, deserialize_with = "empty_as_none")]
    client: Option<String>,
    #[serde(default)]
    status: Status,
    before: Option<i64>,
}

fn empty_as_none<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.filter(|s| !s.is_empty()))
}

impl LogParams {
    /// The query string that asks for these records, older than `before` when given.
    fn query_string(&self, before: Option<i64>) -> String {
        let mut pairs = vec![
            ("q", self.q.as_str()),
            ("status", status_param(self.status)),
        ];
        if let Some(name) = &self.name {
            pairs.push(("name", name));
        }
        if let Some(client) = &self.client {
            pairs.push(("client", client));
        }
        let before = before.map(|id| id.to_string());
        if let Some(before) = &before {
            pairs.push(("before", before));
        }
        pairs
            .into_iter()
            .map(|(key, value)| format!("{key}={}", urlencode(value)))
            .collect::<Vec<_>>()
            .join("&")
    }
}

fn urlencode(value: &str) -> String {
    askama::filters::urlencode(value)
        .map(|s| s.to_string())
        .unwrap_or_default()
}

#[derive(Template)]
#[template(path = "log.html")]
struct LogPage {
    params: LogParams,
    rows: LogRows,
}

impl LogPage {
    fn status_param(&self) -> &'static str {
        status_param(self.params.status)
    }
}

#[derive(Template)]
#[template(path = "log_rows.html")]
struct LogRows {
    rows: Vec<Row>,
    /// URL of the next page, when this page is full
    more_url: Option<String>,
}

/// One query record as the table shows it.
struct Row {
    time: Time,
    client: String,
    name: String,
    query_type: String,
    route: Option<String>,
    /// Answered from the cache
    cached: bool,
    /// A cache hit that was a stale answer
    stale: bool,
    /// Waited for the leading query instead of being sent
    coalesced: bool,
    upstream: Option<String>,
    ecs: Option<String>,
    result: String,
    failed: bool,
    error: Option<String>,
    duration_ms: u32,
}

impl From<LogEntry> for Row {
    fn from(entry: LogEntry) -> Self {
        let r = entry.record;
        let failed = r.rcode == "ServFail";
        let (route, upstream, ecs) = match r.route.map(Arc::unwrap_or_clone) {
            None => (None, None, None),
            Some(route) => (
                Some(match (route.rule_index, route.matched) {
                    (Some(index), Some(matched)) => format!("rule#{index} {matched}"),
                    (None, Some(matched)) => format!("default {matched}"),
                    _ => "default".to_string(),
                }),
                Some(format!(
                    "{} via {}{}",
                    route.upstream,
                    route.proxy.as_deref().unwrap_or("direct"),
                    match &route.passed_over {
                        Some(passed_over) => format!(" · after {passed_over}"),
                        None => String::new(),
                    }
                )),
                route.ecs,
            ),
        };
        Self {
            time: Time::new(r.time_ms, TimeFormat::Full),
            client: r.client.to_string(),
            name: r.name,
            query_type: r.query_type,
            route,
            cached: r.cached,
            stale: r.stale,
            coalesced: r.coalesced,
            upstream,
            ecs,
            result: if r.answers.is_empty() {
                r.rcode
            } else {
                r.answers.to_string()
            },
            failed,
            error: r.error,
            duration_ms: r.duration_ms,
        }
    }
}

async fn load_rows(state: &AppState, params: LogParams) -> Result<LogRows> {
    let (entries, params) = read(state, move |conn| {
        let entries = query_log::search(
            conn,
            &LogQuery {
                text: &params.q,
                name: params.name.as_deref(),
                client: params.client.as_deref(),
                status: params.status,
                before_id: params.before,
                limit: PAGE_SIZE,
            },
        )?;
        Ok((entries, params))
    })
    .await?;
    let more_url = (entries.len() == PAGE_SIZE as usize)
        .then(|| entries.last().map(|e| e.id))
        .flatten()
        .map(|last_id| format!("/log/rows?{}", params.query_string(Some(last_id))));
    Ok(LogRows {
        rows: entries.into_iter().map(Row::from).collect(),
        more_url,
    })
}

async fn log_page(State(state): State<Arc<AppState>>, Query(params): Query<LogParams>) -> Response {
    let params = LogParams {
        before: None,
        ..params
    };
    match load_rows(&state, params.clone()).await {
        Ok(rows) => render(LogPage { params, rows }),
        Err(e) => read_failed(&e),
    }
}

async fn log_rows(State(state): State<Arc<AppState>>, Query(params): Query<LogParams>) -> Response {
    match load_rows(&state, params).await {
        Ok(rows) => render(rows),
        Err(e) => read_failed(&e),
    }
}

fn status_param(status: Status) -> &'static str {
    match status {
        Status::All => "all",
        Status::Cached => "cached",
        Status::Failed => "failed",
    }
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

/// A moment rendered as `<time datetime="...Z">` with UTC text; the page's script
/// rewrites the text in the browser's time zone.
struct Time {
    iso: String,
    utc_text: String,
    format: TimeFormat,
}

#[derive(Clone, Copy)]
enum TimeFormat {
    /// Date and time to the second, for the query log
    Full,
    /// Day and hour, for chart labels
    Hour,
}

impl TimeFormat {
    fn as_str(self) -> &'static str {
        match self {
            TimeFormat::Full => "full",
            TimeFormat::Hour => "hour",
        }
    }
}

impl Time {
    fn new(unix_ms: i64, format: TimeFormat) -> Self {
        let secs = unix_ms.div_euclid(1000);
        let (year, month, day) = civil_from_days(secs.div_euclid(86_400));
        let s = secs.rem_euclid(86_400);
        let (hour, minute, second) = (s / 3600, s % 3600 / 60, s % 60);
        Self {
            iso: format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"),
            utc_text: match format {
                TimeFormat::Full => {
                    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
                }
                TimeFormat::Hour => format!("{month:02}-{day:02} {hour:02}:00 UTC"),
            },
            format,
        }
    }
}

/// The (year, month, day) of a count of days since 1970-01-01, in the proleptic
/// Gregorian calendar (Howard Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query_log::tests::record;
    use crate::query_log::{QueryLog, QueryRecord};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn civil_from_days_matches_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(20_789), (2026, 12, 2));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
    }

    #[test]
    fn time_renders_iso_utc() {
        let t = Time::new(1_764_676_985_000, TimeFormat::Full);
        assert_eq!(t.iso, "2025-12-02T12:03:05Z");
        assert_eq!(t.utc_text, "2025-12-02 12:03:05 UTC");
    }

    /// Start the web app on a free port over a fresh database holding `records`.
    async fn start(
        records: Vec<QueryRecord>,
        credentials: Option<(&str, &str)>,
    ) -> (String, TempDir) {
        crate::install_crypto_provider();
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "resolute-web-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("log.sqlite");
        let log = QueryLog::start(&path, 7).unwrap();
        let count = records.len();
        for r in records {
            log.record(r);
        }
        let reader = QueryLogReader::new(path);
        // Wait until the writer thread has stored every record
        for _ in 0..250 {
            let stored = reader
                .open()
                .and_then(|c| {
                    Ok(c.query_row("SELECT count(*) FROM queries", [], |r| r.get::<_, i64>(0))?)
                })
                .unwrap_or(0);
            if stored as usize == count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = app(reader, router().await, credentials);
        tokio::spawn(async move { axum::serve(listener, app).await });
        (base, TempDir(dir))
    }

    /// A router with an empty cache and an empty GeoIP database, which asks no upstream.
    async fn router() -> Arc<Router> {
        let config = crate::config::Config::parse(
            r#"
[server]
listen = "127.0.0.1:5353"

[geoip]
path = "/unused.mmdb"

[upstreams.up]
type = "doh"
url = "https://upstream.invalid/dns-query"

[default]
upstream = "up"
"#,
        )
        .unwrap();
        let geoip = Arc::new(crate::geoip::GeoIpLookup::empty());
        Arc::new(Router::from_config(config, geoip, None).await.unwrap())
    }

    /// Deletes a test's database directory when the test ends.
    struct TempDir(std::path::PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn basic_auth_rejects_missing_or_wrong_credentials() {
        let (base, _dir) = start(vec![], Some(("admin", "secret"))).await;
        let client = reqwest::Client::new();

        let missing = client.get(format!("{base}/")).send().await.unwrap();
        assert_eq!(missing.status(), 401);
        assert!(
            missing.headers()["www-authenticate"]
                .to_str()
                .unwrap()
                .starts_with("Basic")
        );

        let wrong = client
            .get(format!("{base}/log"))
            .basic_auth("admin", Some("nope"))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong.status(), 401);

        let right = client
            .get(format!("{base}/log"))
            .basic_auth("admin", Some("secret"))
            .send()
            .await
            .unwrap();
        assert_eq!(right.status(), 200);
    }

    #[tokio::test]
    async fn pages_open_without_login_when_no_credentials_are_set() {
        let (base, _dir) = start(vec![], None).await;
        for path in [
            "/",
            "/?range=7d",
            "/log",
            "/log/rows",
            "/assets/app.css",
            "/assets/htmx.min.js",
        ] {
            let response = reqwest::get(format!("{base}{path}")).await.unwrap();
            assert_eq!(response.status(), 200, "{path}");
        }
    }

    #[tokio::test]
    async fn query_log_escapes_names_taken_from_dns_queries() {
        let (base, _dir) = start(
            vec![record(
                "<script>alert(1)</script>.test",
                "10.0.0.1",
                now_ms(),
            )],
            None,
        )
        .await;
        let html = reqwest::get(format!("{base}/log"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!html.contains("<script>alert(1)"), "{html}");
        assert!(
            html.contains("&#60;script&#62;alert(1)&#60;/script&#62;.test"),
            "{html}"
        );

        let dashboard = reqwest::get(format!("{base}/"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!dashboard.contains("<script>alert(1)"));
    }

    #[tokio::test]
    async fn dashboard_shows_totals_and_links_rankings_to_the_log() {
        let now = now_ms();
        let (base, _dir) = start(
            vec![
                record("a.cn", "10.0.0.1", now),
                record("a.cn", "10.0.0.2", now),
            ],
            None,
        )
        .await;
        let html = reqwest::get(format!("{base}/"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            html.contains("href=\"/log?q=&#38;status=all&#38;name=a.cn\""),
            "{html}"
        );
        assert!(
            html.contains("href=\"/log?q=&#38;status=all&#38;client=10.0.0.1\""),
            "{html}"
        );
        assert!(html.contains("rule#1"), "{html}");
    }

    #[tokio::test]
    async fn dashboard_shows_memory_use() {
        let (base, _dir) = start(vec![], None).await;
        let html = reqwest::get(format!("{base}/"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        for label in ["Resident memory", "DNS cache ≈", "GeoIP database", "Other"] {
            assert!(html.contains(label), "{label}: {html}");
        }
        assert!(html.contains("0.0 MB"), "{html}");
        assert!(html.contains("0 entries"), "{html}");
    }

    #[test]
    fn megabytes_has_one_decimal() {
        assert_eq!(megabytes(0), "0.0 MB");
        assert_eq!(megabytes(39_216_742), "37.4 MB");
    }

    #[tokio::test]
    async fn coalesced_queries_show_as_a_rate_and_a_mark_in_the_log() {
        let now = now_ms();
        let leading = record("a.cn", "10.0.0.1", now);
        let follower = QueryRecord {
            coalesced: true,
            ..record("a.cn", "10.0.0.2", now)
        };
        let (base, _dir) = start(vec![leading, follower], None).await;

        let dashboard = reqwest::get(format!("{base}/"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let card = dashboard
            .split("Coalesced rate")
            .nth(1)
            .expect("a Coalesced rate card");
        assert!(card.trim_start().starts_with("</div>"), "{card}");
        assert!(card.contains("50.0%"), "{card}");

        let log = reqwest::get(format!("{base}/log"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(log.matches(">Coalesced</span>").count(), 1, "{log}");
    }

    #[tokio::test]
    async fn a_cache_hit_shows_the_route_of_the_answer_it_gave() {
        let hit = QueryRecord {
            cached: true,
            stale: true,
            ..record("a.cn", "10.0.0.2", now_ms())
        };
        let (base, _dir) = start(vec![hit], None).await;

        let log = reqwest::get(format!("{base}/log"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            log.contains(">Stale cache</span> rule#1 domain_suffix:cn"),
            "{log}"
        );
        assert!(
            log.contains("alidns via direct · ECS 203.0.113.10"),
            "{log}"
        );
    }

    #[tokio::test]
    async fn a_coalesced_query_left_without_an_answer_is_not_shown_as_a_cache_hit() {
        let mut orphaned = record("a.cn", "10.0.0.2", now_ms());
        orphaned.route = None;
        orphaned.coalesced = true;
        orphaned.rcode = "ServFail".to_string();
        let (base, _dir) = start(vec![orphaned], None).await;

        let log = reqwest::get(format!("{base}/log"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(log.matches(">Coalesced</span>").count(), 1, "{log}");
        assert!(!log.contains(">Cache</span>"), "{log}");
    }

    #[tokio::test]
    async fn a_full_log_page_links_to_the_next_page() {
        let now = now_ms();
        let records = (0..PAGE_SIZE + 1)
            .map(|i| record(&format!("n{i}.test"), "10.0.0.1", now + i64::from(i)))
            .collect();
        let (base, _dir) = start(records, None).await;
        let html = reqwest::get(format!("{base}/log"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            html.contains("n100.test") && !html.contains("n0.test"),
            "{html}"
        );
        // The 100th newest record is n1.test, row id 2
        assert!(
            html.contains("/log/rows?q=&#38;status=all&#38;before=2"),
            "{html}"
        );

        let rest = reqwest::get(format!("{base}/log/rows?status=all&before=2"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            rest.contains("n0.test") && !rest.contains("before="),
            "{rest}"
        );
    }
}

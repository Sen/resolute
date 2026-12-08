//! Resolute - A DNS proxy with DOH/DOT support, EDNS Client Subnet, and a GeoIP check on answers.

// Use jemalloc as the global allocator (Linux/macOS only, better performance)
#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Use mimalloc as the global allocator on Windows MSVC
#[cfg(target_env = "msvc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod cache;
mod config;
mod domain_list;
mod edns;
mod geoip;
mod log_writer;
mod query_log;
mod rate_limit;
mod router;
mod server;
mod upstream;
mod web;

use anyhow::{Context, Result};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{Level, info, warn};
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::geoip::GeoIpLookup;
use crate::log_writer::{FlushOnDrop, LogWriter};
use crate::query_log::{QueryLog, QueryLogReader};
use crate::router::Router;
use crate::server::DnsServer;

/// Resolute - A DNS proxy with DOH/DOT support, EDNS Client Subnet, and a GeoIP check on answers.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Path to the configuration file
    #[arg(short = 'c', long = "config", default_value = "config.toml")]
    config: PathBuf,
}

/// Install `ring` as the process-wide rustls crypto provider once.
/// Safe to call from both `main` and unit tests before constructing TLS clients.
pub(crate) fn install_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        // Stay on `ring` across the whole dependency graph rather than pulling in `aws-lc-rs`.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.install_default();
    });
}

/// Shared Mozilla root certificates from `webpki-roots`, built once so DoH, DoT, and
/// database downloads neither depend on the host's CA bundle nor parse the roots repeatedly.
fn shared_root_store() -> &'static Arc<rustls::RootCertStore> {
    static ROOTS: std::sync::OnceLock<Arc<rustls::RootCertStore>> = std::sync::OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut store = rustls::RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(store)
    })
}

/// Build a rustls `ClientConfig` backed by `webpki-roots` and `ring`.
pub(crate) fn tls_client_config(alpn: &[&[u8]]) -> rustls::ClientConfig {
    install_crypto_provider();
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(Arc::clone(shared_root_store()))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config
}

/// Start a `reqwest::ClientBuilder` using `webpki-roots` and `ring` (HTTP/2 + HTTP/1.1),
/// avoiding a runtime dependency on the host's CA certificate store.
pub(crate) fn http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().tls_backend_preconfigured(tls_client_config(&[b"h2", b"http/1.1"]))
}

const MAX_WORKER_THREADS: usize = 4;

fn worker_threads_for_parallelism(available: Option<usize>) -> usize {
    available.map_or(2, |n| n.clamp(1, MAX_WORKER_THREADS))
}

fn build_runtime() -> Result<tokio::runtime::Runtime> {
    let worker_threads =
        worker_threads_for_parallelism(std::thread::available_parallelism().ok().map(|n| n.get()));
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(worker_threads)
        .build()
        .context("Failed to build Tokio runtime")
}

fn main() -> Result<()> {
    build_runtime()?.block_on(run())
}

async fn run() -> Result<()> {
    install_crypto_provider();

    // Parse command line arguments
    let args = Args::parse();
    let config_path = args.config;

    // Load configuration
    let config = Config::load(&config_path)
        .with_context(|| format!("Failed to load config from {:?}", config_path))?;

    // Initialize logging. Held to the end of main, so the lines logged before an early
    // error return, or before a signal stops the server, are written out.
    let _flush_log = init_logging(&config.server.log_level)?;

    info!("Starting Resolute DNS proxy");
    info!("Config loaded from: {:?}", config_path);
    for addr in &config.server.listen {
        info!("Listening on: {}", addr);
    }

    // Initialize GeoIP database (may download from URL)
    let geoip_proxy = config
        .geoip
        .proxy
        .as_ref()
        .and_then(|name| config.proxies.get(name));
    let geoip = GeoIpLookup::from_config(&config.geoip, geoip_proxy)
        .await
        .context("Failed to initialize GeoIP database")?;
    let geoip = Arc::new(geoip);
    geoip.spawn_updates(&config.geoip, geoip_proxy);

    // Open the query log and bind the web page before serving DNS, so a bad [web]
    // section stops startup instead of failing silently later.
    let web = config.web.clone();
    let (query_log, web_page) = match &web {
        Some(web) => {
            let db_path = web.db_file();
            let query_log = QueryLog::start(&db_path, web.retention_days)
                .context("Failed to open the query log")?;
            let listener = tokio::net::TcpListener::bind(web.listen)
                .await
                .with_context(|| {
                    format!("Failed to listen for the web dashboard on {}", web.listen)
                })?;
            let reader = QueryLogReader::new(db_path);
            (Some(query_log), Some((listener, reader)))
        }
        None => (None, None),
    };

    // Initialize router (loads domain lists)
    let listen_addrs = config.server.listen.clone();
    let router = Router::from_config(config, geoip, query_log)
        .await
        .context("Failed to initialize router")?;
    let router = Arc::new(router);
    // The web page starts only now, since its dashboard asks the router for memory use
    if let (Some(web), Some((listener, reader))) = (&web, web_page) {
        web::spawn(listener, reader, router.clone(), web.credentials());
    }

    // Start DNS server
    let server = Arc::new(DnsServer::new(listen_addrs, router));
    info!("DNS server starting...");

    // Signals are taken over only now: during startup, which parses domain lists without
    // yielding, a caught signal would wait for the parse to end.
    tokio::select! {
        result = server.run() => result?,
        signal = shutdown_signal() => {
            info!("Received {}, shutting down", signal);
            spawn_shutdown_deadline();
        }
    }

    Ok(())
}

/// Wait for Ctrl-C, or on Unix for SIGTERM too (what `kill` and service managers send),
/// and return its name. Stopping on one returns from `main`, which writes out the log.
/// When they cannot be listened for, it never returns, and a signal ends the process as
/// it would have without it.
async fn shutdown_signal() -> &'static str {
    let signal = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut terminate = signal(SignalKind::terminate())?;
            tokio::select! {
                result = tokio::signal::ctrl_c() => result.map(|()| "Ctrl-C"),
                _ = terminate.recv() => Ok("SIGTERM"),
            }
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c().await.map(|()| "Ctrl-C")
        }
    };
    match signal.await {
        Ok(name) => name,
        Err(e) => {
            warn!("Cannot listen for shutdown signals: {}", e);
            std::future::pending().await
        }
    }
}

/// End the process if shutting down takes longer than 5 seconds. Once a signal is caught,
/// another no longer ends it, and writing the log out can block on a stalled stdout. It
/// exits without a word: stderr may be the same stalled pipe.
fn spawn_shutdown_deadline() {
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(5));
        std::process::exit(1);
    });
}

/// Initialize logging with the specified level, buffered by `LogWriter`
fn init_logging(level: &str) -> Result<FlushOnDrop> {
    let level = level.parse::<Level>().unwrap_or(Level::INFO);

    let filter = EnvFilter::builder()
        .with_default_directive(level.into())
        .from_env_lossy();

    let writer = LogWriter::stdout().context("Failed to start the log flush thread")?;
    let flush_on_drop = writer.flush_on_drop();
    tracing_subscriber::fmt()
        .with_writer(writer)
        .with_env_filter(filter)
        .with_target(true)
        .with_thread_ids(false)
        .with_file(false)
        .with_line_number(false)
        .with_ansi(!cfg!(windows))
        .init();

    Ok(flush_on_drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_threads_caps_at_four_and_defaults_to_two() {
        assert_eq!(worker_threads_for_parallelism(None), 2);
        assert_eq!(worker_threads_for_parallelism(Some(1)), 1);
        assert_eq!(worker_threads_for_parallelism(Some(2)), 2);
        assert_eq!(worker_threads_for_parallelism(Some(4)), 4);
        assert_eq!(worker_threads_for_parallelism(Some(8)), 4);
        assert_eq!(worker_threads_for_parallelism(Some(32)), 4);
    }

    #[test]
    fn build_runtime_uses_capped_worker_threads() {
        let rt = build_runtime().unwrap();
        let expected = std::thread::available_parallelism().map_or(2, |n| n.get().min(4));
        assert_eq!(rt.metrics().num_workers(), expected);
        assert!(rt.metrics().num_workers() <= 4);
    }

    #[test]
    fn tls_and_http_clients_use_shared_webpki_roots() {
        let config = tls_client_config(&[b"h2", b"http/1.1"]);
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert!(Arc::ptr_eq(shared_root_store(), shared_root_store()));
        http_client_builder()
            .build()
            .expect("HTTP client using webpki-roots should build without host CA store");
    }
}

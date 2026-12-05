//! Resolute - A DNS proxy with DOH/DOT support, EDNS Client Subnet, and a GeoIP check on answers.

// Use jemalloc as the global allocator (Linux/macOS only, better performance)
#[cfg(not(target_env = "msvc"))]
use tikv_jemallocator::Jemalloc;

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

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

#[tokio::main]
async fn main() -> Result<()> {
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

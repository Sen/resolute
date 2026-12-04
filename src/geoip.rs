//! GeoIP lookup using MaxMind mmdb database.
//!
//! Supports loading from local file or downloading from URL.

use anyhow::{Context, Result};
use maxminddb::{PathElement, Reader};
use reqwest::Proxy;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime};
use tracing::{debug, info, trace, warn};

use crate::config::{GeoIpConfig, ProxyConfig};

/// How often a waiting GeoIP update looks at the clock.
const UPDATE_CHECK_STEP: Duration = Duration::from_secs(600);

/// GeoIP lookup service. A running update swaps in a newer database; a query keeps the
/// database it started with.
pub struct GeoIpLookup {
    database: RwLock<Arc<GeoIpDatabase>>,
}

impl GeoIpLookup {
    fn new(database: GeoIpDatabase) -> Self {
        Self {
            database: RwLock::new(Arc::new(database)),
        }
    }

    /// Create GeoIP lookup from configuration
    /// If URL is specified, downloads the database (with caching)
    pub async fn from_config(
        config: &GeoIpConfig,
        proxy_config: Option<&ProxyConfig>,
    ) -> Result<Self> {
        // If local path is specified, use it directly
        if let Some(ref path) = config.path {
            info!("Loading GeoIP database from local file: {}", path);
            return GeoIpDatabase::open(path).map(Self::new);
        }

        // Otherwise, download from URL
        if let Some(ref url) = config.url {
            let cache_path = get_cache_path(config, url);

            // Check if we need to download/update
            let should_download = should_download_db(&cache_path, config.update_interval_hours);

            if should_download {
                let database = download_mmdb(url, &cache_path, proxy_config).await?;
                return Ok(Self::new(database));
            }
            info!("Using cached GeoIP database: {:?}", cache_path);
            return GeoIpDatabase::open(&cache_path).map(Self::new);
        }

        anyhow::bail!("No GeoIP source configured (neither path nor url)")
    }

    /// The database a lookup should use now.
    pub fn current(&self) -> Arc<GeoIpDatabase> {
        let database = self.database.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&database)
    }

    fn replace(&self, database: GeoIpDatabase) {
        *self
            .database
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(database);
    }

    /// Keep a downloaded database fresh while running: each time the cached file is
    /// `update_interval_hours` old, download it again and switch to it. A failed update
    /// keeps the current database and tries again one interval later. Does nothing for a
    /// local `path` or an interval of 0.
    pub fn spawn_updates(self: &Arc<Self>, config: &GeoIpConfig, proxy: Option<&ProxyConfig>) {
        let Some(url) = config.url.clone() else {
            return;
        };
        if config.path.is_some() || config.update_interval_hours == 0 {
            return;
        }
        let cache_path = get_cache_path(config, &url);
        let interval = Duration::from_secs(config.update_interval_hours.saturating_mul(3600));
        let proxy = proxy.cloned();
        let lookup = Arc::clone(self);
        tokio::spawn(async move {
            let mut due =
                SystemTime::now().checked_add(interval.saturating_sub(cache_age(&cache_path)));
            while let Some(at) = due {
                // Wait against the wall clock in short steps: a single long sleep runs on a
                // clock that stops while the machine is suspended.
                while let Ok(left) = at.duration_since(SystemTime::now()) {
                    tokio::time::sleep(left.min(UPDATE_CHECK_STEP)).await;
                }
                match download_mmdb(&url, &cache_path, proxy.as_ref()).await {
                    Ok(database) => {
                        lookup.replace(database);
                        info!("GeoIP database updated");
                    }
                    Err(e) => warn!("GeoIP update failed, keeping the current database: {e:#}"),
                }
                due = SystemTime::now().checked_add(interval);
            }
        });
    }
}

/// One loaded MaxMind database.
pub struct GeoIpDatabase {
    reader: Reader<Vec<u8>>,
}

impl GeoIpDatabase {
    fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let reader = Reader::open_readfile(path)
            .with_context(|| format!("Failed to open mmdb file: {:?}", path))?;
        debug!("Loaded GeoIP database: {:?}", path);
        Ok(Self { reader })
    }

    /// Parse downloaded bytes and check the whole database, so a broken download is
    /// rejected before anything uses it.
    fn verified(data: Vec<u8>) -> Result<Self> {
        let reader = Reader::from_source(data).context("Not a MaxMind database")?;
        reader.verify().context("The MaxMind database is corrupt")?;
        Ok(Self { reader })
    }

    /// Look up the country code for an IP address. Only `country.iso_code` is decoded, and
    /// the code is borrowed from the database.
    pub fn lookup_country(&self, ip: IpAddr) -> Option<&str> {
        let lookup_result = match self.reader.lookup(ip) {
            Ok(result) => result,
            Err(e) => {
                if !is_private_ip(ip) {
                    trace!("GeoIP lookup failed for {}: {}", ip, e);
                }
                return None;
            }
        };

        match lookup_result
            .decode_path(&[PathElement::Key("country"), PathElement::Key("iso_code")])
        {
            Ok(Some(country_code)) => {
                trace!("GeoIP lookup {}: {}", ip, country_code);
                Some(country_code)
            }
            Ok(None) => {
                trace!("GeoIP lookup {}: no data", ip);
                None
            }
            Err(e) => {
                if !is_private_ip(ip) {
                    trace!("GeoIP decode failed for {}: {}", ip, e);
                }
                None
            }
        }
    }
}

/// Get the cache file path for a given URL
fn get_cache_path(config: &GeoIpConfig, url: &str) -> PathBuf {
    let cache_dir = config.get_cache_dir();

    // Generate filename from URL (use last path segment or hash)
    let filename = url
        .rsplit('/')
        .next()
        .filter(|s| s.ends_with(".mmdb") || s.ends_with(".mmdb.gz"))
        .map(|s| s.to_string())
        .unwrap_or_else(|| "geoip.mmdb".to_string());

    // Remove .gz extension if present (we'll decompress)
    let filename = filename.trim_end_matches(".gz");

    cache_dir.join(filename)
}

/// Check if we should download/update the database
fn should_download_db(cache_path: &Path, update_interval_hours: u64) -> bool {
    // If file doesn't exist, definitely download
    if !cache_path.exists() {
        return true;
    }

    // If update interval is 0, never auto-update
    if update_interval_hours == 0 {
        return false;
    }

    let age = cache_age(cache_path);
    let max_age = Duration::from_secs(update_interval_hours.saturating_mul(3600));

    if age > max_age {
        debug!(
            "GeoIP database is {:?} old (max: {:?}), will update",
            age, max_age
        );
        true
    } else {
        false
    }
}

/// How long ago the cached database was written; `Duration::MAX` when that is unknown, so
/// an unreadable cache counts as out of date.
fn cache_age(cache_path: &Path) -> Duration {
    fs::metadata(cache_path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .unwrap_or(Duration::MAX)
}

/// Download the database from `url`, check it, and save it to `cache_path`. A download that
/// fails the check leaves the cached file as it was.
async fn download_mmdb(
    url: &str,
    cache_path: &Path,
    proxy_config: Option<&ProxyConfig>,
) -> Result<GeoIpDatabase> {
    if let Some(proxy_cfg) = proxy_config {
        info!(
            "Downloading GeoIP database from: {} via proxy: {}",
            url, proxy_cfg.url
        );
    } else {
        info!("Downloading GeoIP database from: {}", url);
    }

    // Build HTTP client with optional proxy
    let mut client_builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(300)) // 5 minutes timeout for large files
        .connect_timeout(Duration::from_secs(30))
        .use_rustls_tls();

    if let Some(proxy_cfg) = proxy_config {
        let proxy_url = &proxy_cfg.url;
        let reqwest_proxy = if proxy_url.starts_with("socks5://") {
            // reqwest requires socks5h:// for DNS resolution through proxy
            let socks_url = proxy_url.replace("socks5://", "socks5h://");
            Proxy::all(&socks_url)
                .with_context(|| format!("Invalid SOCKS5 proxy URL: {}", proxy_url))?
        } else {
            Proxy::all(proxy_url)
                .with_context(|| format!("Invalid HTTP proxy URL: {}", proxy_url))?
        };
        client_builder = client_builder.proxy(reqwest_proxy);
    }

    let client = client_builder.build()?;

    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("Failed to download from {}", url))?;

    if !response.status().is_success() {
        anyhow::bail!(
            "Failed to download GeoIP database: HTTP {}",
            response.status()
        );
    }

    let bytes = response
        .bytes()
        .await
        .context("Failed to read response body")?;

    info!("Downloaded {} bytes from {}", bytes.len(), url);

    let gzipped = url.ends_with(".gz");
    let cache_path = cache_path.to_path_buf();
    // Decompressing, checking, and writing take a while; keep them off the DNS workers.
    let downloaded = Vec::from(bytes);
    tokio::task::spawn_blocking(move || save_database(downloaded, gzipped, &cache_path))
        .await
        .context("Saving the GeoIP database stopped")?
}

/// Decompress `bytes` when needed, check them, and write them to `cache_path` through a
/// temporary file, so the cached file is only ever replaced by a good database.
fn save_database(downloaded: Vec<u8>, gzipped: bool, cache_path: &Path) -> Result<GeoIpDatabase> {
    let data = if gzipped || is_gzip(&downloaded) {
        debug!("Decompressing gzipped database...");
        let data = decompress_gzip(&downloaded)?;
        drop(downloaded);
        data
    } else {
        downloaded
    };

    if let Some(parent) = cache_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create cache directory: {:?}", parent))?;
    }
    // Named per process, so instances sharing a cache directory never write the same file.
    let temp_path = cache_path.with_extension(format!("mmdb.{}.tmp", std::process::id()));
    let saved = write_verified(data, &temp_path, cache_path);
    if saved.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    saved
}

fn write_verified(data: Vec<u8>, temp_path: &Path, cache_path: &Path) -> Result<GeoIpDatabase> {
    let mut file = fs::File::create(temp_path)
        .with_context(|| format!("Failed to create temp file: {:?}", temp_path))?;
    file.write_all(&data)
        .context("Failed to write database file")?;
    file.sync_all()?;
    drop(file);

    let database = GeoIpDatabase::verified(data)?;
    fs::rename(temp_path, cache_path)
        .with_context(|| format!("Failed to rename {:?} to {:?}", temp_path, cache_path))?;

    info!("GeoIP database saved to: {:?}", cache_path);
    Ok(database)
}

/// Check if data is gzip compressed
fn is_gzip(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

/// Decompress gzip data
fn decompress_gzip(data: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read;

    let mut decoder = flate2::read::GzDecoder::new(data);
    let mut decompressed = Vec::new();
    decoder
        .read_to_end(&mut decompressed)
        .context("Failed to decompress gzip data")?;

    Ok(decompressed)
}

/// Check if an IP is a private/reserved address
fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                // 100.64.0.0/10 (Carrier-grade NAT)
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified()
            // Note: is_unique_local() and is_unicast_link_local() are unstable
        }
    }
}

#[cfg(test)]
impl GeoIpLookup {
    /// A lookup over a database with no networks: every address has no country.
    pub(crate) fn empty() -> Self {
        Self::new(GeoIpDatabase::verified(empty_database_bytes()).expect("valid empty mmdb"))
    }
}

/// A MaxMind database with no networks.
#[cfg(test)]
fn empty_database_bytes() -> Vec<u8> {
    // MaxMind DB format: one search tree node whose both records point to "no data",
    // the data section separator, then the metadata map after its marker.
    fn string(out: &mut Vec<u8>, s: &str) {
        out.push(0x40 | s.len() as u8);
        out.extend_from_slice(s.as_bytes());
    }
    fn uint16(out: &mut Vec<u8>, key: &str, v: u16) {
        string(out, key);
        out.push(0xA2);
        out.extend_from_slice(&v.to_be_bytes());
    }
    let mut db = vec![0, 0, 1, 0, 0, 1];
    db.extend_from_slice(&[0; 16]);
    db.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
    db.push(0xE9); // map of 9 entries
    string(&mut db, "node_count");
    db.extend_from_slice(&[0xC4, 0, 0, 0, 1]);
    uint16(&mut db, "record_size", 24);
    uint16(&mut db, "ip_version", 4);
    string(&mut db, "database_type");
    string(&mut db, "Test");
    string(&mut db, "languages");
    db.extend_from_slice(&[0x00, 0x04]); // empty array
    uint16(&mut db, "binary_format_major_version", 2);
    uint16(&mut db, "binary_format_minor_version", 0);
    string(&mut db, "build_epoch");
    db.extend_from_slice(&[0x08, 0x02, 0, 0, 0, 0, 0, 0, 0, 0]);
    string(&mut db, "description");
    db.push(0xE1);
    string(&mut db, "en");
    string(&mut db, "Test");
    db
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An empty directory of its own for one test.
    fn test_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("resolute-geoip-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_empty_lookup_knows_no_country() {
        let geoip = GeoIpLookup::empty();
        assert_eq!(
            geoip.current().lookup_country("8.8.8.8".parse().unwrap()),
            None
        );
    }

    #[test]
    fn test_replaced_database_serves_new_lookups_while_old_ones_finish() {
        let geoip = GeoIpLookup::empty();
        let before = geoip.current();
        geoip.replace(GeoIpDatabase::verified(empty_database_bytes()).unwrap());
        let after = geoip.current();
        assert!(!Arc::ptr_eq(&before, &after));
        // A lookup that started before the update still reads its own database.
        assert_eq!(before.lookup_country("8.8.8.8".parse().unwrap()), None);
    }

    #[test]
    fn test_saving_a_good_download_replaces_the_cached_file() {
        let cache_path = test_dir("good").join("Country.mmdb");
        fs::write(&cache_path, b"old").unwrap();

        let database = save_database(empty_database_bytes(), false, &cache_path);

        assert!(database.is_ok());
        assert_eq!(fs::read(&cache_path).unwrap(), empty_database_bytes());
        assert_eq!(
            fs::read_dir(cache_path.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[test]
    fn test_saving_a_gzipped_download_stores_it_decompressed() {
        let cache_path = test_dir("gzipped").join("Country.mmdb");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&empty_database_bytes()).unwrap();

        save_database(gz.finish().unwrap(), true, &cache_path).unwrap();

        assert_eq!(fs::read(&cache_path).unwrap(), empty_database_bytes());
    }

    #[test]
    fn test_saving_a_broken_download_keeps_the_cached_file() {
        let cache_path = test_dir("broken").join("Country.mmdb");
        fs::write(&cache_path, b"old").unwrap();

        let result = save_database(b"<html>rate limited</html>".to_vec(), false, &cache_path);

        assert!(result.is_err());
        assert_eq!(fs::read(&cache_path).unwrap(), b"old");
        assert_eq!(
            fs::read_dir(cache_path.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[test]
    fn test_cache_age_of_a_missing_file_is_unbounded() {
        let missing = test_dir("missing").join("missing.mmdb");
        assert_eq!(cache_age(&missing), Duration::MAX);
    }

    #[test]
    fn test_private_ip_detection() {
        // Private IPv4
        assert!(is_private_ip("192.168.1.1".parse().unwrap()));
        assert!(is_private_ip("10.0.0.1".parse().unwrap()));
        assert!(is_private_ip("172.16.0.1".parse().unwrap()));

        // Loopback
        assert!(is_private_ip("127.0.0.1".parse().unwrap()));
        assert!(is_private_ip("::1".parse().unwrap()));

        // Link-local
        assert!(is_private_ip("169.254.1.1".parse().unwrap()));

        // CGNAT
        assert!(is_private_ip("100.64.0.1".parse().unwrap()));
        assert!(is_private_ip("100.127.255.255".parse().unwrap()));

        // Public IP should not be private
        assert!(!is_private_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_private_ip("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn test_cache_path_generation() {
        let config = GeoIpConfig {
            path: None,
            url: Some("https://example.com/GeoLite2-Country.mmdb".to_string()),
            proxy: None,
            cache_dir: Some("/tmp/test".to_string()),
            update_interval_hours: 24,
        };

        let path = get_cache_path(&config, config.url.as_ref().unwrap());
        assert_eq!(path, PathBuf::from("/tmp/test/GeoLite2-Country.mmdb"));
    }

    #[test]
    fn test_cache_path_with_gz() {
        let config = GeoIpConfig {
            path: None,
            url: Some("https://example.com/GeoLite2-Country.mmdb.gz".to_string()),
            proxy: None,
            cache_dir: Some("/tmp/test".to_string()),
            update_interval_hours: 24,
        };

        let path = get_cache_path(&config, config.url.as_ref().unwrap());
        assert_eq!(path, PathBuf::from("/tmp/test/GeoLite2-Country.mmdb"));
    }

    #[test]
    #[ignore] // Requires mmdb file
    fn test_geoip_lookup() {
        let geoip = GeoIpDatabase::open("/path/to/GeoLite2-Country.mmdb").unwrap();

        // Cloudflare DNS is in the US
        let country = geoip.lookup_country("1.1.1.1".parse().unwrap());
        println!("1.1.1.1 country: {:?}", country);

        // Test CN detection
        // You would need a known CN IP to test this
    }
}

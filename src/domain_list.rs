//! Domain list loader for v2fly/domain-list-community format.
//!
//! Supports loading domain lists from:
//! - dlc.dat (protobuf format, recommended)
//! - Local text files
//!
//! Format: https://github.com/v2fly/domain-list-community

use anyhow::{Context, Result};
use prost::Message;
use regex::{Regex, RegexSet, RegexSetBuilder};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{debug, info, warn};
use xz2::read::XzDecoder;

// ============================================================================
// Protobuf definitions for v2fly geosite.dat format
// See: https://github.com/v2fly/v2ray-core/blob/master/app/router/routercommon/common.proto
// ============================================================================

/// Domain type in geosite
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum DomainType {
    Plain = 0,  // keyword match
    Regex = 1,  // regex match
    Domain = 2, // domain suffix match
    Full = 3,   // exact match
}

/// Domain entry in geosite
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoDomain {
    #[prost(enumeration = "DomainType", tag = "1")]
    pub domain_type: i32,
    #[prost(string, tag = "2")]
    pub value: String,
    #[prost(message, repeated, tag = "3")]
    pub attribute: Vec<ProtoAttribute>,
}

/// Domain attribute
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoAttribute {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(oneof = "AttributeValue", tags = "2, 3")]
    pub typed_value: Option<AttributeValue>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum AttributeValue {
    #[prost(bool, tag = "2")]
    BoolValue(bool),
    #[prost(int64, tag = "3")]
    IntValue(i64),
}

/// GeoSite entry (one country/category)
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoGeoSite {
    #[prost(string, tag = "1")]
    pub country_code: String,
    #[prost(message, repeated, tag = "2")]
    pub domain: Vec<ProtoDomain>,
}

/// GeoSite list (the entire dat file)
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoGeoSiteList {
    #[prost(message, repeated, tag = "1")]
    pub entry: Vec<ProtoGeoSite>,
}

// ============================================================================
// Domain list structures
// ============================================================================

/// Parsed domain list
#[derive(Debug, Default, Clone)]
pub struct DomainList {
    /// Exact domain matches (full:)
    pub domains: Vec<String>,
    /// Domain suffix matches (domain:)
    pub domain_suffixes: Vec<String>,
    /// Keyword matches (keyword:)
    pub keywords: Vec<String>,
    /// Regex patterns (regexp:) - stored as strings
    pub regexps: Vec<String>,
}

impl DomainList {
    /// Create a new empty domain list
    pub fn new() -> Self {
        Self::default()
    }

    /// Check if the list is empty
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
            && self.domain_suffixes.is_empty()
            && self.keywords.is_empty()
            && self.regexps.is_empty()
    }

    /// Get total count of rules
    pub fn len(&self) -> usize {
        self.domains.len() + self.domain_suffixes.len() + self.keywords.len() + self.regexps.len()
    }

    /// Merge another domain list into this one
    pub fn merge(&mut self, other: DomainList) {
        self.domains.extend(other.domains);
        self.domain_suffixes.extend(other.domain_suffixes);
        self.keywords.extend(other.keywords);
        self.regexps.extend(other.regexps);
    }
}

/// A domain list compiled for matching: names normalized, and keywords and regexps
/// compiled into one set, so a name is searched once for all of them.
pub struct DomainMatcher {
    full: HashSet<String>,
    suffixes: HashSet<String>,
    keywords: Vec<String>,
    /// Each keyword (escaped, in order), then each valid regexp (in order)
    patterns: RegexSet,
}

/// The compiled size `Regex::new` allows one pattern; a set of n patterns may take n times.
const REGEX_SIZE_LIMIT: usize = 10 << 20;

/// Which entry of a `DomainMatcher` a name matched.
pub struct DomainMatch<'a> {
    /// `domain`, `domain_suffix`, `domain_keyword` or `domain_regexp`
    pub kind: &'static str,
    pub value: &'a str,
}

impl DomainMatcher {
    /// Compile a list. Invalid regexps are logged and skipped. Fails only when the set of
    /// keywords and regexps grows past `REGEX_SIZE_LIMIT` for each of them.
    pub fn new(list: &DomainList) -> Result<Self> {
        let keywords: Vec<String> = list.keywords.iter().map(|k| k.to_lowercase()).collect();
        let regexps = list
            .regexps
            .iter()
            .filter(|pattern| match Regex::new(pattern) {
                Ok(_) => true,
                Err(e) => {
                    warn!("Skipping invalid domain regexp '{}': {}", pattern, e);
                    false
                }
            });
        let patterns: Vec<String> = keywords
            .iter()
            .map(|k| regex::escape(k))
            .chain(regexps.cloned())
            .collect();
        let patterns = RegexSetBuilder::new(&patterns)
            .size_limit(REGEX_SIZE_LIMIT.saturating_mul(patterns.len().max(1)))
            .build()
            .context("Failed to compile the domain keywords and regexps")?;
        Ok(Self {
            full: list.domains.iter().map(normalize_name).collect(),
            suffixes: list
                .domain_suffixes
                .iter()
                .map(|s| normalize_name(s.trim_start_matches('.')))
                .collect(),
            keywords,
            patterns,
        })
    }

    /// Match a name already passed through `normalize_name`. Checks exact names, then
    /// suffixes (on label boundaries, so `xbaidu.com` does not match `baidu.com`), then
    /// keywords, then regexps.
    pub fn matches<'a>(&'a self, name: &str) -> Option<DomainMatch<'a>> {
        if let Some(value) = self.full.get(name) {
            return Some(DomainMatch {
                kind: "domain",
                value,
            });
        }
        let mut rest = name;
        loop {
            if let Some(value) = self.suffixes.get(rest) {
                return Some(DomainMatch {
                    kind: "domain_suffix",
                    value,
                });
            }
            match rest.split_once('.') {
                Some((_, parent)) => rest = parent,
                None => break,
            }
        }
        // Most names match nothing: only a match needs the slower search for which one
        if !self.patterns.is_match(name) {
            return None;
        }
        let first = self.patterns.matches(name).iter().next()?;
        Some(match self.keywords.get(first) {
            Some(keyword) => DomainMatch {
                kind: "domain_keyword",
                value: keyword,
            },
            None => DomainMatch {
                kind: "domain_regexp",
                value: &self.patterns.patterns()[first],
            },
        })
    }
}

/// Lowercase a domain name and drop its trailing dot. An owned name is reused: only a
/// name with non-ASCII characters is lowercased into a new String.
pub fn normalize_name(name: impl Into<String>) -> String {
    let mut name = name.into();
    name.truncate(name.trim_end_matches('.').len());
    if name.is_ascii() {
        name.make_ascii_lowercase();
        name
    } else {
        name.to_lowercase()
    }
}

// ============================================================================
// Domain list loader
// ============================================================================

/// Domain list loader with caching support
pub struct DomainListLoader {
    dat_url: String,
    proxy_url: Option<String>,
    cache_dir: PathBuf,
    update_interval: Duration,
    /// Loaded geosite data (lazy loaded)
    geosite_cache: Option<HashMap<String, DomainList>>,
}

impl DomainListLoader {
    /// Create a new loader with dat URL and cache directory
    pub fn new(
        dat_url: String,
        proxy_url: Option<String>,
        cache_dir: PathBuf,
        update_interval_hours: u64,
    ) -> Self {
        Self {
            dat_url,
            proxy_url,
            cache_dir,
            update_interval: Duration::from_secs(update_interval_hours * 3600),
            geosite_cache: None,
        }
    }

    /// Load a domain list by name (e.g., "cn", "google", "geolocation-!cn")
    pub async fn load(&mut self, name: &str) -> Result<DomainList> {
        // Ensure geosite data is loaded
        if self.geosite_cache.is_none() {
            self.load_geosite_dat().await?;
        }

        // Look up in cache
        let name_lower = name.to_lowercase();
        if let Some(cache) = &self.geosite_cache
            && let Some(list) = cache.get(&name_lower)
        {
            debug!(
                "Found domain list '{}': {} domains, {} suffixes, {} keywords",
                name,
                list.domains.len(),
                list.domain_suffixes.len(),
                list.keywords.len()
            );
            return Ok(list.clone());
        }

        // List available names for debugging
        if let Some(cache) = &self.geosite_cache {
            let available: Vec<_> = cache.keys().take(10).collect();
            warn!(
                "Domain list '{}' not found. Available lists (first 10): {:?}",
                name, available
            );
        }

        anyhow::bail!("Domain list '{}' not found in geosite.dat", name)
    }

    /// Load geosite.dat file
    async fn load_geosite_dat(&mut self) -> Result<()> {
        let cache_file = self.cache_dir.join("dlc.dat");

        // Check if cache is fresh
        let need_download = if self.update_interval.as_secs() > 0 && cache_file.exists() {
            if let Ok(metadata) = fs::metadata(&cache_file) {
                if let Ok(modified) = metadata.modified() {
                    if let Ok(elapsed) = modified.elapsed() {
                        elapsed >= self.update_interval
                    } else {
                        true
                    }
                } else {
                    true
                }
            } else {
                true
            }
        } else {
            !cache_file.exists()
        };

        if need_download {
            self.download_geosite_dat(&cache_file).await?;
        } else {
            info!("Using cached geosite.dat: {}", cache_file.display());
        }

        // Parse the dat file
        self.parse_geosite_dat(&cache_file)?;
        Ok(())
    }

    /// Download geosite.dat from URL
    async fn download_geosite_dat(&self, cache_file: &Path) -> Result<()> {
        let proxy_info = self.proxy_url.as_deref().unwrap_or("direct");
        info!(
            "Downloading domain list from: {} via {}",
            self.dat_url, proxy_info
        );

        fs::create_dir_all(&self.cache_dir).context("Failed to create cache directory")?;

        // Build HTTP client with optional proxy
        let client = if let Some(ref proxy_url) = self.proxy_url {
            let proxy = if proxy_url.starts_with("socks5://") {
                // reqwest uses socks5h for DNS resolution through proxy
                let socks_url = proxy_url.replace("socks5://", "socks5h://");
                reqwest::Proxy::all(&socks_url)
                    .with_context(|| format!("Invalid SOCKS5 proxy URL: {}", proxy_url))?
            } else {
                reqwest::Proxy::all(proxy_url)
                    .with_context(|| format!("Invalid proxy URL: {}", proxy_url))?
            };
            reqwest::Client::builder()
                .proxy(proxy)
                .build()
                .context("Failed to create HTTP client with proxy")?
        } else {
            reqwest::Client::new()
        };

        let response = client
            .get(&self.dat_url)
            .send()
            .await
            .with_context(|| format!("Failed to download {}", self.dat_url))?
            .error_for_status()
            .with_context(|| format!("HTTP error downloading {}", self.dat_url))?;

        let content = response.bytes().await?;
        let download_size = content.len();
        info!("Downloaded {} bytes via {}", download_size, proxy_info);

        // Decompress if xz
        let decompressed = if self.dat_url.ends_with(".xz") {
            info!("Decompressing xz archive...");
            let mut decoder = XzDecoder::new(&content[..]);
            let mut decompressed = Vec::new();
            decoder
                .read_to_end(&mut decompressed)
                .context("Failed to decompress xz archive")?;
            info!(
                "Decompressed: {} KB -> {} KB",
                download_size / 1024,
                decompressed.len() / 1024
            );
            decompressed
        } else {
            content.to_vec()
        };

        // Write to cache (atomic write via temp file)
        let temp_file = cache_file.with_extension("tmp");
        fs::write(&temp_file, &decompressed).context("Failed to write temp cache file")?;
        fs::rename(&temp_file, cache_file).context("Failed to rename cache file")?;

        info!("Domain list cached to: {}", cache_file.display());
        Ok(())
    }

    /// Parse geosite.dat protobuf file
    fn parse_geosite_dat(&mut self, path: &Path) -> Result<()> {
        let data = fs::read(path).with_context(|| format!("Failed to read {}", path.display()))?;

        let geosite_list =
            ProtoGeoSiteList::decode(&data[..]).context("Failed to parse geosite.dat protobuf")?;

        let mut cache = HashMap::new();
        for entry in geosite_list.entry {
            let name = entry.country_code.to_lowercase();
            let mut list = DomainList::new();

            for domain in entry.domain {
                let value = domain.value.to_lowercase();
                match DomainType::try_from(domain.domain_type) {
                    Ok(DomainType::Full) => list.domains.push(value),
                    Ok(DomainType::Domain) => list.domain_suffixes.push(value),
                    Ok(DomainType::Plain) => list.keywords.push(value),
                    Ok(DomainType::Regex) => list.regexps.push(domain.value),
                    Err(_) => {} // Unknown type, skip
                }
            }

            cache.insert(name, list);
        }

        info!("Loaded {} domain lists from geosite.dat", cache.len());
        self.geosite_cache = Some(cache);
        Ok(())
    }

    /// Load from a local text file (v2fly format)
    pub fn load_file<P: AsRef<Path>>(&self, path: P) -> Result<DomainList> {
        self.parse_text_file(path.as_ref())
    }

    /// Parse a text format domain list file
    fn parse_text_file(&self, path: &Path) -> Result<DomainList> {
        let file =
            fs::File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
        let reader = BufReader::new(file);
        self.parse_text_reader(reader, path)
    }

    /// Parse from a reader (text format)
    fn parse_text_reader<R: Read>(
        &self,
        reader: BufReader<R>,
        source: &Path,
    ) -> Result<DomainList> {
        let mut list = DomainList::new();
        let base_dir = source.parent().unwrap_or_else(|| Path::new("."));

        for line in reader.lines() {
            let line = line?;
            let line = line.trim();

            // Skip empty lines and comments
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            // Remove inline comments and attributes
            let line = line.split('#').next().unwrap_or(line).trim();
            let line = line.split('@').next().unwrap_or(line).trim();

            if line.is_empty() {
                continue;
            }

            // Parse line
            if let Some(included) = line.strip_prefix("include:") {
                // Include another file
                let include_path = base_dir.join(included.trim());
                if include_path.exists() {
                    match self.parse_text_file(&include_path) {
                        Ok(included_list) => list.merge(included_list),
                        Err(e) => warn!("Failed to include {}: {}", included, e),
                    }
                } else {
                    debug!("Include file not found locally, skipping: {}", included);
                }
            } else if let Some(domain) = line.strip_prefix("full:") {
                list.domains.push(domain.trim().to_lowercase());
            } else if let Some(domain) = line.strip_prefix("domain:") {
                list.domain_suffixes.push(domain.trim().to_lowercase());
            } else if let Some(keyword) = line.strip_prefix("keyword:") {
                list.keywords.push(keyword.trim().to_lowercase());
            } else if let Some(regexp) = line.strip_prefix("regexp:") {
                list.regexps.push(regexp.trim().to_string());
            } else {
                // Default is domain suffix (as per v2fly format)
                list.domain_suffixes.push(line.to_lowercase());
            }
        }

        Ok(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_text_domain_list_format() {
        let content = r#"
# This is a comment
include:another-file
domain:google.com
full:www.example.com
keyword:facebook
regexp:^ads\..*\.com$
baidu.com
taobao.com @cn
"#;

        let loader = DomainListLoader::new(
            "https://example.com/dlc.dat".to_string(),
            None, // No proxy
            PathBuf::from("/tmp"),
            0,
        );

        let reader = BufReader::new(content.as_bytes());
        let list = loader
            .parse_text_reader(reader, Path::new("/tmp/test.txt"))
            .unwrap();

        assert!(list.domain_suffixes.contains(&"google.com".to_string()));
        assert!(list.domain_suffixes.contains(&"baidu.com".to_string()));
        assert!(list.domain_suffixes.contains(&"taobao.com".to_string()));
        assert!(list.domains.contains(&"www.example.com".to_string()));
        assert!(list.keywords.contains(&"facebook".to_string()));
        assert!(list.regexps.contains(&"^ads\\..*\\.com$".to_string()));
    }

    fn matcher(
        domains: &[&str],
        suffixes: &[&str],
        keywords: &[&str],
        regexps: &[&str],
    ) -> DomainMatcher {
        let strings = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
        DomainMatcher::new(&DomainList {
            domains: strings(domains),
            domain_suffixes: strings(suffixes),
            keywords: strings(keywords),
            regexps: strings(regexps),
        })
        .unwrap()
    }

    fn matched(m: &DomainMatcher, name: &str) -> Option<(&'static str, String)> {
        m.matches(&normalize_name(name))
            .map(|hit| (hit.kind, hit.value.to_string()))
    }

    #[test]
    fn test_normalize_name_lowercases_like_to_lowercase() {
        assert_eq!(normalize_name("WWW.Example.COM."), "www.example.com");
        assert_eq!(normalize_name(String::from("Example.com")), "example.com");
        assert_eq!(normalize_name("Bücher.ÄÖ.de."), "bücher.äö.de");
        assert_eq!(normalize_name("."), "");
    }

    #[test]
    fn test_full_matches_only_the_exact_name_ignoring_case_and_trailing_dot() {
        let m = matcher(&["Example.COM"], &[], &[], &[]);
        assert_eq!(
            matched(&m, "example.com."),
            Some(("domain", "example.com".into()))
        );
        assert_eq!(matched(&m, "www.example.com."), None);
    }

    #[test]
    fn test_suffix_matches_itself_and_subdomains_on_label_boundaries() {
        let m = matcher(&[], &[".baidu.com"], &[], &[]);
        assert_eq!(
            matched(&m, "baidu.com."),
            Some(("domain_suffix", "baidu.com".into()))
        );
        assert_eq!(
            matched(&m, "WWW.Baidu.com."),
            Some(("domain_suffix", "baidu.com".into()))
        );
        assert_eq!(matched(&m, "xbaidu.com."), None);
    }

    #[test]
    fn test_keyword_matches_a_substring() {
        let m = matcher(&[], &[], &["GitHub"], &[]);
        assert_eq!(
            matched(&m, "api.github.com."),
            Some(("domain_keyword", "github".into()))
        );
        assert_eq!(matched(&m, "gitlab.com."), None);
    }

    #[test]
    fn test_regexp_matches_and_invalid_patterns_are_skipped() {
        let m = matcher(&[], &[], &[], &["(", r"^ads\..*\.com$"]);
        assert_eq!(
            matched(&m, "ads.tracker.com."),
            Some(("domain_regexp", r"^ads\..*\.com$".into()))
        );
        assert_eq!(matched(&m, "news.tracker.com."), None);
    }

    #[test]
    fn test_the_first_keyword_then_the_first_regexp_in_list_order_wins() {
        let m = matcher(&[], &[], &["zz", "oog", "go"], &["^g", "le"]);
        assert_eq!(
            matched(&m, "google.com"),
            Some(("domain_keyword", "oog".into()))
        );
        let m = matcher(&[], &[], &["zz"], &["le", "^g"]);
        assert_eq!(
            matched(&m, "google.com"),
            Some(("domain_regexp", "le".into()))
        );
        assert_eq!(
            matched(&m, "example.net"),
            Some(("domain_regexp", "le".into()))
        );
        assert_eq!(matched(&m, "yahoo.com"), None);
    }

    #[test]
    fn test_a_keyword_matches_literally() {
        let m = matcher(&[], &[], &["a.b"], &[]);
        assert_eq!(
            matched(&m, "xa.bx.com"),
            Some(("domain_keyword", "a.b".into()))
        );
        assert_eq!(matched(&m, "axb.com"), None);
    }

    #[test]
    fn test_exact_beats_suffix_beats_keyword() {
        let m = matcher(&["a.example.com"], &["example.com"], &["example"], &[]);
        assert_eq!(matched(&m, "a.example.com").unwrap().0, "domain");
        assert_eq!(matched(&m, "b.example.com").unwrap().0, "domain_suffix");
        assert_eq!(matched(&m, "example.org").unwrap().0, "domain_keyword");
    }
}

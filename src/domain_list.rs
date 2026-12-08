//! Domain list loader for v2fly/domain-list-community format.
//!
//! Supports loading domain lists from:
//! - dlc.dat (protobuf format, recommended)
//! - Local text files
//!
//! Format: https://github.com/v2fly/domain-list-community

use anyhow::{Context, Result};
use prost::encoding::{
    DecodeContext, WireType, check_wire_type, decode_key, decode_varint, skip_field,
};
use regex::{Regex, RegexSet, RegexSetBuilder};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::{BuildHasher, RandomState};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{debug, info, warn};
use xz2::read::XzDecoder;

use crate::config::{redact_proxy_url, reqwest_proxy};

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

/// Domain entry in geosite (used in tests to encode fixture `dlc.dat` files)
#[cfg(test)]
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoDomain {
    #[prost(enumeration = "DomainType", tag = "1")]
    pub domain_type: i32,
    #[prost(string, tag = "2")]
    pub value: String,
    #[prost(message, repeated, tag = "3")]
    pub attribute: Vec<ProtoAttribute>,
}

/// Domain attribute (used in tests to encode fixture `dlc.dat` files)
#[cfg(test)]
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoAttribute {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(oneof = "AttributeValue", tags = "2, 3")]
    pub typed_value: Option<AttributeValue>,
}

#[cfg(test)]
#[derive(Clone, PartialEq, prost::Oneof)]
pub enum AttributeValue {
    #[prost(bool, tag = "2")]
    BoolValue(bool),
    #[prost(int64, tag = "3")]
    IntValue(i64),
}

/// GeoSite entry (one country/category, used in tests to encode fixture `dlc.dat` files)
#[cfg(test)]
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtoGeoSite {
    #[prost(string, tag = "1")]
    pub country_code: String,
    #[prost(message, repeated, tag = "2")]
    pub domain: Vec<ProtoDomain>,
}

/// GeoSite list (the entire dat file, used in tests to encode fixture `dlc.dat` files)
#[cfg(test)]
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

#[derive(Clone, Copy, Default)]
struct Slot {
    offset: u32,
    len: u16,
    tag: u16,
}

/// Immutable string set backed by one contiguous UTF-8 buffer and an open-addressed
/// linear-probing slot table (`8` bytes per slot, <= 75% load factor).
struct CompactStringSet {
    buf: Box<str>,
    slots: Box<[Slot]>,
    mask: usize,
    hasher: RandomState,
    contains_empty: bool,
    /// Fallback for entries exceeding `u16::MAX` bytes or when `buf` exceeds `u32::MAX`.
    overflow: Box<[Box<str>]>,
}

impl CompactStringSet {
    fn empty() -> Self {
        Self {
            buf: Box::from(""),
            slots: Box::default(),
            mask: 0,
            hasher: RandomState::new(),
            contains_empty: false,
            overflow: Box::default(),
        }
    }

    fn from_normalized(items: &[String], strip_leading_dot: bool) -> Self {
        if items.is_empty() {
            return Self::empty();
        }

        let hasher = RandomState::new();
        let cap = table_capacity(items.len());
        let mut slots = vec![Slot::default(); cap];
        let mut mask = cap - 1;
        let total_bytes: usize = items.iter().map(String::len).sum();
        let mut buf = String::with_capacity(total_bytes);
        let mut scratch = String::new();
        let mut unique_count = 0usize;
        let mut contains_empty = false;
        let mut overflow: Vec<Box<str>> = Vec::new();

        for raw in items {
            let trimmed = if strip_leading_dot {
                raw.trim_start_matches('.')
            } else {
                raw.as_str()
            }
            .trim_end_matches('.');

            let normalized: &str =
                if trimmed.is_ascii() && !trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
                    trimmed
                } else {
                    scratch.clear();
                    if trimmed.is_ascii() {
                        scratch.push_str(trimmed);
                        scratch.make_ascii_lowercase();
                    } else {
                        scratch.push_str(&trimmed.to_lowercase());
                    }
                    &scratch
                };

            if normalized.is_empty() {
                contains_empty = true;
                continue;
            }

            let (Ok(len), Ok(offset)) = (u16::try_from(normalized.len()), u32::try_from(buf.len()))
            else {
                if !overflow.iter().any(|entry| entry.as_ref() == normalized) {
                    overflow.push(Box::from(normalized));
                }
                continue;
            };

            let hash = hash_str(&hasher, normalized);
            let tag = hash_tag(hash);
            let mut idx = (hash as usize) & mask;
            loop {
                let slot = slots[idx];
                if slot.len == 0 {
                    buf.push_str(normalized);
                    slots[idx] = Slot { offset, len, tag };
                    unique_count += 1;
                    break;
                }
                if slot.tag == tag && slot.len == len && Self::slot_str(&buf, slot) == normalized {
                    break;
                }
                idx = (idx + 1) & mask;
            }
        }

        let ideal_cap = table_capacity(unique_count);
        if ideal_cap == 0 {
            slots = Vec::new();
            mask = 0;
        } else if ideal_cap < slots.len() {
            let mut compact = vec![Slot::default(); ideal_cap];
            let new_mask = ideal_cap - 1;
            for slot in slots {
                if slot.len == 0 {
                    continue;
                }
                let hash = hash_str(&hasher, Self::slot_str(&buf, slot));
                let mut idx = (hash as usize) & new_mask;
                while compact[idx].len != 0 {
                    idx = (idx + 1) & new_mask;
                }
                compact[idx] = slot;
            }
            slots = compact;
            mask = new_mask;
        }

        Self {
            buf: buf.into_boxed_str(),
            slots: slots.into_boxed_slice(),
            mask,
            hasher,
            contains_empty,
            overflow: overflow.into_boxed_slice(),
        }
    }

    fn slot_str(buf: &str, slot: Slot) -> &str {
        let start = slot.offset as usize;
        &buf[start..start + usize::from(slot.len)]
    }

    fn get(&self, needle: &str) -> Option<&str> {
        if needle.is_empty() {
            return self.contains_empty.then_some("");
        }
        if !self.slots.is_empty() && needle.len() <= usize::from(u16::MAX) {
            let hash = hash_str(&self.hasher, needle);
            let tag = hash_tag(hash);
            let mut idx = (hash as usize) & self.mask;
            loop {
                let slot = self.slots[idx];
                if slot.len == 0 {
                    break;
                }
                if slot.tag == tag && usize::from(slot.len) == needle.len() {
                    let candidate = Self::slot_str(&self.buf, slot);
                    if candidate == needle {
                        return Some(candidate);
                    }
                }
                idx = (idx + 1) & self.mask;
            }
        }
        if !self.overflow.is_empty() {
            return self
                .overflow
                .iter()
                .find(|entry| entry.as_ref() == needle)
                .map(Box::as_ref);
        }
        None
    }
}

fn table_capacity(count: usize) -> usize {
    if count == 0 {
        0
    } else {
        // Keep load factor <= 0.75 so at least 25% of slots remain empty.
        count
            .saturating_mul(4)
            .div_ceil(3)
            .next_power_of_two()
            .max(4)
    }
}

fn hash_str(hasher: &RandomState, s: &str) -> u64 {
    hasher.hash_one(s.as_bytes())
}

fn hash_tag(hash: u64) -> u16 {
    (hash >> 48) as u16
}

/// A domain list compiled for matching: names normalized, and keywords and regexps
/// compiled into one set, so a name is searched once for all of them.
pub struct DomainMatcher {
    full: CompactStringSet,
    suffixes: CompactStringSet,
    keywords: Box<[Box<str>]>,
    /// Each keyword (escaped, in order), then each valid regexp (in order).
    /// `None` when there are neither keywords nor valid regexps.
    patterns: Option<RegexSet>,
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
        let keywords: Box<[Box<str>]> = list
            .keywords
            .iter()
            .map(|k| k.to_lowercase().into_boxed_str())
            .collect();
        let patterns = compile_regex_set(&keywords, &list.regexps)?;
        Ok(Self {
            full: CompactStringSet::from_normalized(&list.domains, false),
            suffixes: CompactStringSet::from_normalized(&list.domain_suffixes, true),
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
        let patterns = self.patterns.as_ref()?;
        // Most names match nothing: only a match needs the slower search for which one
        if !patterns.is_match(name) {
            return None;
        }
        let first = patterns.matches(name).iter().next()?;
        Some(match self.keywords.get(first) {
            Some(keyword) => DomainMatch {
                kind: "domain_keyword",
                value: keyword,
            },
            None => DomainMatch {
                kind: "domain_regexp",
                value: &patterns.patterns()[first],
            },
        })
    }
}

fn compile_regex_set(keywords: &[Box<str>], regexps: &[String]) -> Result<Option<RegexSet>> {
    if keywords.is_empty() && regexps.is_empty() {
        return Ok(None);
    }

    let build = |patterns: &[String]| {
        RegexSetBuilder::new(patterns)
            .size_limit(REGEX_SIZE_LIMIT.saturating_mul(patterns.len().max(1)))
            .build()
    };

    let mut patterns: Vec<String> = Vec::with_capacity(keywords.len() + regexps.len());
    patterns.extend(keywords.iter().map(|k| regex::escape(k)));
    patterns.extend(regexps.iter().cloned());

    if let Ok(set) = build(&patterns) {
        return Ok(Some(set));
    }

    // Slow path: filter out invalid regexps individually and rebuild.
    patterns.truncate(keywords.len());
    for pattern in regexps {
        match Regex::new(pattern) {
            Ok(_) => patterns.push(pattern.clone()),
            Err(e) => warn!("Skipping invalid domain regexp '{}': {}", pattern, e),
        }
    }

    if patterns.is_empty() {
        return Ok(None);
    }

    let set = build(&patterns).context("Failed to compile the domain keywords and regexps")?;
    Ok(Some(set))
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
        }
    }

    /// Load a set of domain lists by name in a single pass over `dlc.dat`,
    /// decoding only the requested categories. Keys in the returned map are lowercased.
    pub async fn load_all<I, S>(&self, names: I) -> Result<HashMap<String, DomainList>>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let wanted: HashSet<String> = names
            .into_iter()
            .map(|n| n.as_ref().to_lowercase())
            .collect();
        if wanted.is_empty() {
            return Ok(HashMap::new());
        }

        let cache_file = self.ensure_geosite_dat().await?;
        let loaded = Self::parse_geosite_dat(&cache_file, &wanted)?;
        info!(
            "Loaded {} requested domain list(s) from geosite.dat",
            loaded.len()
        );
        Ok(loaded)
    }

    /// Ensure `dlc.dat` is present and fresh in `cache_dir`, returning its path.
    async fn ensure_geosite_dat(&self) -> Result<PathBuf> {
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

        Ok(cache_file)
    }

    /// Download geosite.dat from URL
    async fn download_geosite_dat(&self, cache_file: &Path) -> Result<()> {
        let proxy_info = self
            .proxy_url
            .as_deref()
            .map_or_else(|| "direct".to_string(), redact_proxy_url);
        info!(
            "Downloading domain list from: {} via {}",
            self.dat_url, proxy_info
        );

        fs::create_dir_all(&self.cache_dir).context("Failed to create cache directory")?;

        // Build HTTP client with bundled webpki-roots and optional proxy
        let mut builder = crate::http_client_builder();
        if let Some(ref proxy_url) = self.proxy_url {
            builder = builder.proxy(reqwest_proxy(proxy_url)?);
        }
        let client = builder.build().context("Failed to create HTTP client")?;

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

    /// Parse `geosite.dat` protobuf file, decoding only categories in `wanted`.
    fn parse_geosite_dat(
        path: &Path,
        wanted: &HashSet<String>,
    ) -> Result<HashMap<String, DomainList>> {
        let data = fs::read(path).with_context(|| format!("Failed to read {}", path.display()))?;
        parse_geosite_bytes(&data, wanted)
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

/// Scan a serialized `ProtoGeoSiteList` and decode only `ProtoGeoSite` entries whose
/// lowercase `country_code` is in `wanted`. Unrequested categories are skipped by wire
/// length prefix without allocating any `ProtoDomain` entries.
fn parse_geosite_bytes(
    mut buf: &[u8],
    wanted: &HashSet<String>,
) -> Result<HashMap<String, DomainList>> {
    let mut loaded: HashMap<String, DomainList> = HashMap::with_capacity(wanted.len());
    let mut sample_names: Vec<&str> = Vec::with_capacity(10);

    while !buf.is_empty() {
        let (tag, wire_type) =
            decode_key(&mut buf).context("Failed to parse geosite.dat protobuf")?;
        if tag == 1 {
            check_wire_type(WireType::LengthDelimited, wire_type)
                .context("Failed to parse geosite.dat protobuf")?;
            let entry_bytes = decode_length_delimited(&mut buf)
                .context("Failed to parse geosite.dat protobuf")?;
            let code =
                peek_country_code(entry_bytes).context("Failed to parse geosite.dat protobuf")?;
            if sample_names.len() < 10 {
                sample_names.push(code);
            }
            if let Some(key) = lookup_wanted(wanted, code) {
                let list = loaded.entry(key.to_string()).or_default();
                decode_geosite_domains(entry_bytes, list)
                    .context("Failed to parse geosite.dat protobuf")?;
            }
        } else {
            skip_field(wire_type, tag, &mut buf, DecodeContext::default())
                .context("Failed to parse geosite.dat protobuf")?;
        }
    }

    if loaded.len() < wanted.len() {
        for missing in wanted.iter().filter(|name| !loaded.contains_key(*name)) {
            warn!(
                "Domain list '{}' not found. Available lists (first 10): {:?}",
                missing, sample_names
            );
        }
    }

    Ok(loaded)
}

fn decode_length_delimited<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = decode_varint(buf)?;
    let len = usize::try_from(len)
        .map_err(|_| anyhow::anyhow!("length-delimited field exceeds usize"))?;
    if len > buf.len() {
        anyhow::bail!("buffer underflow");
    }
    let (head, tail) = buf.split_at(len);
    *buf = tail;
    Ok(head)
}

fn decode_str<'a>(buf: &mut &'a [u8]) -> Result<&'a str> {
    let bytes = decode_length_delimited(buf)?;
    std::str::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("invalid string value: data is not UTF-8 encoded"))
}

/// Peek field 1 (`country_code`) of a `ProtoGeoSite` message without decoding field 2 (`domain`).
fn peek_country_code(mut buf: &[u8]) -> Result<&str> {
    let mut country_code = "";
    while !buf.is_empty() {
        let (tag, wire_type) = decode_key(&mut buf)?;
        if tag == 1 {
            check_wire_type(WireType::LengthDelimited, wire_type)?;
            country_code = decode_str(&mut buf)?;
        } else {
            skip_field(wire_type, tag, &mut buf, DecodeContext::default())?;
        }
    }
    Ok(country_code)
}

/// Match `code` case-insensitively against `wanted` (whose entries are lowercase),
/// avoiding heap allocation for common short ASCII country codes.
fn lookup_wanted<'a>(wanted: &'a HashSet<String>, code: &str) -> Option<&'a str> {
    if code.is_ascii() && code.len() <= 64 {
        let mut lower_buf = [0u8; 64];
        for (dst, &src) in lower_buf.iter_mut().zip(code.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        if let Ok(lower) = std::str::from_utf8(&lower_buf[..code.len()]) {
            return wanted.get(lower).map(String::as_str);
        }
    }
    let lower = code.to_lowercase();
    wanted.get(&lower).map(String::as_str)
}

/// Decode all field 2 (`ProtoDomain`) entries of a matched `ProtoGeoSite` into `list`.
fn decode_geosite_domains(mut buf: &[u8], list: &mut DomainList) -> Result<()> {
    while !buf.is_empty() {
        let (tag, wire_type) = decode_key(&mut buf)?;
        if tag == 2 {
            check_wire_type(WireType::LengthDelimited, wire_type)?;
            let domain_bytes = decode_length_delimited(&mut buf)?;
            decode_proto_domain(domain_bytes, list)?;
        } else {
            skip_field(wire_type, tag, &mut buf, DecodeContext::default())?;
        }
    }
    Ok(())
}

/// Decode one `ProtoDomain` directly into `list`, skipping attributes (field 3) without allocation.
fn decode_proto_domain(mut buf: &[u8], list: &mut DomainList) -> Result<()> {
    let mut domain_type: i32 = 0;
    let mut value = "";

    while !buf.is_empty() {
        let (tag, wire_type) = decode_key(&mut buf)?;
        match tag {
            1 => {
                check_wire_type(WireType::Varint, wire_type)?;
                domain_type = decode_varint(&mut buf)? as i32;
            }
            2 => {
                check_wire_type(WireType::LengthDelimited, wire_type)?;
                value = decode_str(&mut buf)?;
            }
            _ => {
                skip_field(wire_type, tag, &mut buf, DecodeContext::default())?;
            }
        }
    }

    match DomainType::try_from(domain_type) {
        Ok(DomainType::Full) => list.domains.push(value.to_lowercase()),
        Ok(DomainType::Domain) => list.domain_suffixes.push(value.to_lowercase()),
        Ok(DomainType::Plain) => list.keywords.push(value.to_lowercase()),
        Ok(DomainType::Regex) => list.regexps.push(value.to_string()),
        Err(_) => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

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

    struct TestCacheDir(PathBuf);

    impl TestCacheDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "resolute-domain-list-{}-{name}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write_dlc(&self, bytes: &[u8]) {
            fs::write(self.0.join("dlc.dat"), bytes).unwrap();
        }
    }

    impl Drop for TestCacheDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn proto_domain(domain_type: i32, value: &str) -> ProtoDomain {
        ProtoDomain {
            domain_type,
            value: value.to_string(),
            attribute: vec![ProtoAttribute {
                key: "cn".to_string(),
                typed_value: Some(AttributeValue::BoolValue(true)),
            }],
        }
    }

    fn encode_length_delimited_field(out: &mut Vec<u8>, tag: u32, payload: &[u8]) {
        prost::encoding::encode_key(tag, prost::encoding::WireType::LengthDelimited, out);
        prost::encoding::encode_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    #[tokio::test]
    async fn test_load_all_decodes_only_requested_geosite_categories() {
        let cache = TestCacheDir::new("on-demand");

        // Build a valid ProtoGeoSite for "CN" and "Google"
        let cn = ProtoGeoSite {
            country_code: "CN".to_string(),
            domain: vec![
                proto_domain(DomainType::Full as i32, "Exact.CN"),
                proto_domain(DomainType::Domain as i32, "Baidu.COM"),
                proto_domain(DomainType::Plain as i32, "WeChat"),
                proto_domain(DomainType::Regex as i32, r"^Ads[0-9]+\.CN$"),
                proto_domain(99, "ignored-unknown-type.cn"),
            ],
        };
        let google = ProtoGeoSite {
            country_code: "Google".to_string(),
            domain: vec![proto_domain(DomainType::Domain as i32, "google.com")],
        };

        // Build an unrequested category "UNWANTED" whose field 2 (ProtoDomain) contains invalid
        // UTF-8 bytes inside a valid length-delimited wrapper. Eager decoding fails on it, while
        // on-demand scanning skips its domain payload completely.
        let mut unwanted_entry = Vec::new();
        encode_length_delimited_field(&mut unwanted_entry, 1, b"UNWANTED");
        encode_length_delimited_field(&mut unwanted_entry, 2, &[0x12, 0x02, 0xFF, 0xFE]);

        let mut raw = Vec::new();
        // Unknown top-level varint field (tag 9) to ensure unknown fields are skipped cleanly.
        prost::encoding::encode_key(9, prost::encoding::WireType::Varint, &mut raw);
        prost::encoding::encode_varint(42, &mut raw);
        encode_length_delimited_field(&mut raw, 1, &unwanted_entry);
        encode_length_delimited_field(&mut raw, 1, &cn.encode_to_vec());
        encode_length_delimited_field(&mut raw, 1, &google.encode_to_vec());
        cache.write_dlc(&raw);

        let loader = DomainListLoader::new(
            "http://127.0.0.1:1/unused-dlc.dat".to_string(),
            None,
            cache.0.clone(),
            0,
        );
        let loaded = loader.load_all(["cn"]).await.unwrap();

        assert_eq!(loaded.len(), 1);
        let cn_list = loaded.get("cn").unwrap();
        assert_eq!(cn_list.domains, vec!["exact.cn"]);
        assert_eq!(cn_list.domain_suffixes, vec!["baidu.com"]);
        assert_eq!(cn_list.keywords, vec!["wechat"]);
        assert_eq!(cn_list.regexps, vec![r"^Ads[0-9]+\.CN$"]);
        assert!(!loaded.contains_key("google"));
        assert!(!loaded.contains_key("unwanted"));
    }

    #[tokio::test]
    async fn test_load_all_handles_country_code_after_domains_and_empty_request() {
        let cache = TestCacheDir::new("field-order");

        // Empty request must succeed without reading or downloading dlc.dat.
        let loader = DomainListLoader::new(
            "http://127.0.0.1:1/unused-dlc.dat".to_string(),
            None,
            cache.0.clone(),
            0,
        );
        let empty = loader.load_all(std::iter::empty::<&str>()).await.unwrap();
        assert!(empty.is_empty());

        // Encode a ProtoGeoSite where field 2 (domain) precedes field 1 (country_code) and an
        // unknown field (tag 7) appears inside the entry.
        let mut out_of_order_entry = Vec::new();
        let domain_bytes = proto_domain(DomainType::Domain as i32, "Example.ORG").encode_to_vec();
        encode_length_delimited_field(&mut out_of_order_entry, 2, &domain_bytes);
        prost::encoding::encode_key(
            7,
            prost::encoding::WireType::Varint,
            &mut out_of_order_entry,
        );
        prost::encoding::encode_varint(123, &mut out_of_order_entry);
        encode_length_delimited_field(&mut out_of_order_entry, 1, b"Custom-List");

        let mut raw = Vec::new();
        encode_length_delimited_field(&mut raw, 1, &out_of_order_entry);
        cache.write_dlc(&raw);

        let loaded = loader.load_all(["CUSTOM-LIST"]).await.unwrap();
        let list = loaded.get("custom-list").unwrap();
        assert_eq!(list.domain_suffixes, vec!["example.org"]);
    }

    #[tokio::test]
    async fn test_load_all_single_category_and_missing() {
        let cache = TestCacheDir::new("single-load");
        let list = ProtoGeoSiteList {
            entry: vec![
                ProtoGeoSite {
                    country_code: "cn".to_string(),
                    domain: vec![proto_domain(DomainType::Domain as i32, "qq.com")],
                },
                ProtoGeoSite {
                    country_code: "google".to_string(),
                    domain: vec![proto_domain(DomainType::Domain as i32, "google.com")],
                },
            ],
        };
        cache.write_dlc(&list.encode_to_vec());

        let loader = DomainListLoader::new(
            "http://127.0.0.1:1/unused-dlc.dat".to_string(),
            None,
            cache.0.clone(),
            0,
        );
        let cn = loader.load_all(["CN"]).await.unwrap();
        assert_eq!(cn.len(), 1);
        assert_eq!(cn["cn"].domain_suffixes, vec!["qq.com"]);

        // Loading a second category later on the same loader still works.
        let google = loader.load_all(["google"]).await.unwrap();
        assert_eq!(google.len(), 1);
        assert_eq!(google["google"].domain_suffixes, vec!["google.com"]);

        // Missing category is omitted from the result map.
        let missing = loader.load_all(["nonexistent"]).await.unwrap();
        assert!(missing.is_empty());
    }

    #[tokio::test]
    async fn test_load_all_rejects_truncated_protobuf() {
        let cache = TestCacheDir::new("truncated");
        // Tag 1, length-delimited, declares length 100 but provides only 3 bytes.
        cache.write_dlc(&[0x0A, 100, 0x01, 0x02, 0x03]);

        let loader = DomainListLoader::new(
            "http://127.0.0.1:1/unused-dlc.dat".to_string(),
            None,
            cache.0.clone(),
            0,
        );
        assert!(loader.load_all(["cn"]).await.is_err());
    }

    #[tokio::test]
    async fn test_load_all_handles_multiple_categories_duplicates_and_missing() {
        let cache = TestCacheDir::new("multi-dup");
        let list = ProtoGeoSiteList {
            entry: vec![
                ProtoGeoSite {
                    country_code: "CN".to_string(),
                    domain: vec![proto_domain(DomainType::Domain as i32, "baidu.com")],
                },
                ProtoGeoSite {
                    country_code: "Google".to_string(),
                    domain: vec![proto_domain(DomainType::Full as i32, "dns.google")],
                },
            ],
        };
        cache.write_dlc(&list.encode_to_vec());

        let loader = DomainListLoader::new(
            "http://127.0.0.1:1/unused-dlc.dat".to_string(),
            None,
            cache.0.clone(),
            0,
        );
        let loaded = loader
            .load_all(["cn", "CN", "google", "does-not-exist"])
            .await
            .unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded["cn"].domain_suffixes, vec!["baidu.com"]);
        assert_eq!(loaded["google"].domains, vec!["dns.google"]);
    }

    #[test]
    fn test_domain_matcher_large_set_collisions_duplicates_and_edge_cases() {
        let mut domains = Vec::with_capacity(4200);
        let mut suffixes = Vec::with_capacity(4200);
        for i in 0..4000 {
            domains.push(format!("Host-{i}.Exact.TEST."));
            suffixes.push(format!(".Sub-{i}.Suffix.TEST."));
        }
        // Heavy duplicates with mixed case and dots
        for _ in 0..200 {
            domains.push("HOST-0.exact.test".to_string());
            suffixes.push("sub-0.suffix.test.".to_string());
        }
        // Unicode and >65535-byte overflow domain
        domains.push("Bücher.ÄÖ.de.".to_string());
        let long_domain = format!("{}.example.test", "a".repeat(70_000));
        domains.push(long_domain.clone());

        let m = DomainMatcher::new(&DomainList {
            domains,
            domain_suffixes: suffixes,
            keywords: Vec::new(),
            regexps: Vec::new(),
        })
        .unwrap();

        for i in 0..4000 {
            let exact = format!("host-{i}.exact.test");
            assert_eq!(matched(&m, &exact), Some(("domain", exact)));
            let suffix = format!("sub-{i}.suffix.test");
            let child = format!("a.b.{suffix}");
            assert_eq!(matched(&m, &child), Some(("domain_suffix", suffix)));
            assert_eq!(matched(&m, &format!("miss-{i}.other.test")), None);
        }
        assert_eq!(
            matched(&m, "bücher.äö.de."),
            Some(("domain", "bücher.äö.de".into()))
        );
        assert_eq!(matched(&m, &long_domain), Some(("domain", long_domain)));
        assert_eq!(matched(&m, ""), None);
    }

    #[test]
    fn test_domain_matcher_empty_and_empty_string_entry() {
        let empty = matcher(&[], &[], &[], &[]);
        assert_eq!(matched(&empty, "example.com"), None);
        assert_eq!(matched(&empty, ""), None);

        let with_dot = matcher(&["."], &[], &[], &[]);
        assert_eq!(matched(&with_dot, "."), Some(("domain", String::new())));
        assert_eq!(matched(&with_dot, "example.com"), None);
    }

    #[test]
    fn test_compact_string_set_deduplicates_and_compacts_storage() {
        let mut raw = Vec::new();
        for _ in 0..500 {
            raw.push("Example.COM.".to_string());
            raw.push("example.com".to_string());
            raw.push(".baidu.com".to_string());
        }
        let set = CompactStringSet::from_normalized(&raw, true);
        assert_eq!(set.get("example.com"), Some("example.com"));
        assert_eq!(set.get("baidu.com"), Some("baidu.com"));
        assert_eq!(set.get("other.com"), None);
        // Packed buffer holds each unique string exactly once, and the slot table shrunk
        // from 1,500 inputs down to fit just 2 unique entries.
        assert_eq!(set.buf.len(), "example.com".len() + "baidu.com".len());
        assert_eq!(set.slots.len(), 4);
    }

    #[test]
    fn test_empty_or_all_invalid_patterns_skip_building_regex_set() {
        let domain_only = matcher(&["example.com"], &["baidu.com"], &[], &[]);
        assert!(domain_only.patterns.is_none());
        assert_eq!(
            matched(&domain_only, "example.com"),
            Some(("domain", "example.com".into()))
        );
        assert_eq!(matched(&domain_only, "unmatched.test"), None);

        let all_invalid = matcher(&[], &[], &[], &["(", "[unclosed"]);
        assert!(all_invalid.patterns.is_none());
        assert_eq!(matched(&all_invalid, "anything.test"), None);
    }

    #[test]
    fn test_ascii_and_non_ascii_keywords_and_regexps() {
        // Pure ASCII path (uses unicode(false))
        let ascii = matcher(&[], &[], &["cdn", "Track"], &[r"^ads[0-9]+\.example\.com$"]);
        assert!(ascii.patterns.is_some());
        assert_eq!(
            matched(&ascii, "img.cdn.net"),
            Some(("domain_keyword", "cdn".into()))
        );
        assert_eq!(
            matched(&ascii, "ads42.example.com"),
            Some(("domain_regexp", r"^ads[0-9]+\.example\.com$".into()))
        );
        assert_eq!(matched(&ascii, "plain.example.com"), None);

        // Non-ASCII keyword and regexp (keeps unicode(true))
        let unicode = matcher(&[], &[], &["Bücher"], &[r"^测试[0-9]+\.cn$"]);
        assert!(unicode.patterns.is_some());
        assert_eq!(
            matched(&unicode, "shop.bücher.de"),
            Some(("domain_keyword", "bücher".into()))
        );
        assert_eq!(
            matched(&unicode, "测试7.cn"),
            Some(("domain_regexp", r"^测试[0-9]+\.cn$".into()))
        );
        assert_eq!(matched(&unicode, "other.cn"), None);

        // ASCII regexps preserve Unicode semantics (e.g. `\w` matches Greek letters)
        let unicode_word = matcher(&[], &[], &[], &[r"^\w+\.test$"]);
        assert_eq!(
            matched(&unicode_word, "αλφα.test"),
            Some(("domain_regexp", r"^\w+\.test$".into()))
        );

        // ASCII pattern using a Unicode character class must still compile and match.
        let unicode_prop = matcher(&[], &[], &[], &[r"^\p{Greek}+\.test$"]);
        assert!(unicode_prop.patterns.is_some());
        assert_eq!(
            matched(&unicode_prop, "αλφα.test"),
            Some(("domain_regexp", r"^\p{Greek}+\.test$".into()))
        );
        assert_eq!(matched(&unicode_prop, "alpha.test"), None);
    }

    #[test]
    fn test_unicode_context_sensitive_lowercase_matches_normalize_name() {
        // Greek final sigma (`Σ` at end of word -> `ς`, not `σ`) must match query normalization
        let m = matcher(&["example.ΟΣ"], &["sub.ΟΣ"], &[], &[]);
        assert_eq!(
            matched(&m, "example.ος."),
            Some(("domain", "example.ος".into()))
        );
        assert_eq!(
            matched(&m, "example.ΟΣ."),
            Some(("domain", "example.ος".into()))
        );
        assert_eq!(
            matched(&m, "a.sub.ος."),
            Some(("domain_suffix", "sub.ος".into()))
        );
    }

    #[test]
    fn test_invalid_regexp_mixed_with_keywords_and_valid_regexps() {
        let m = matcher(&[], &[], &["keep"], &["(", r"^ok\.test$"]);
        assert_eq!(
            matched(&m, "my.keep.site"),
            Some(("domain_keyword", "keep".into()))
        );
        assert_eq!(
            matched(&m, "ok.test"),
            Some(("domain_regexp", r"^ok\.test$".into()))
        );
        assert_eq!(matched(&m, "miss.test"), None);
    }
}

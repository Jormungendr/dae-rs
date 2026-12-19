// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust zero-dependency V2Ray/Loyalsoldier `geosite.dat` & `geoip.dat` protobuf wire decoder.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use dae_syntax::DomainMatchKind;
use rustc_hash::FxHashMap;
use thiserror::Error;

/// Maximum varint-declared record size (`256 MiB`) guarding against corrupted/hostile `.dat` files.
const MAX_GEO_ENTRY_LEN: usize = 1 << 28;

#[derive(Debug, Error)]
pub enum GeoDataError {
    #[error("failed to read geodata file `{path}`: {message}")]
    Io { path: String, message: String },
    #[error("malformed protobuf wire format in `{path}`: {message}")]
    Wire { path: String, message: String },
    #[error("geodata tag `{code}` not found in `{path}`")]
    TagNotFound { path: String, code: String },
}

/// Network prefix (`IPv4` or `IPv6`) decoded from `geoip.dat` or CIDR literals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpCidr {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

impl IpCidr {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if let Some((ip_str, plen_str)) = s.split_once('/') {
            let addr: IpAddr = ip_str
                .trim()
                .parse()
                .map_err(|_| format!("invalid IP `{ip_str}` in CIDR `{s}`"))?;
            let max_bits = match addr {
                IpAddr::V4(_) => 32u8,
                IpAddr::V6(_) => 128u8,
            };
            let prefix_len: u8 = plen_str
                .trim()
                .parse()
                .map_err(|_| format!("invalid prefix length `{plen_str}` in `{s}`"))?;
            if prefix_len > max_bits {
                return Err(format!(
                    "prefix length {prefix_len} exceeds {max_bits} in `{s}`"
                ));
            }
            Ok(Self { addr, prefix_len })
        } else {
            let addr: IpAddr = s
                .parse()
                .map_err(|_| format!("invalid IP address `{s}`"))?;
            let prefix_len = match addr {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Ok(Self { addr, prefix_len })
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let shift = 32 - self.prefix_len;
                (u32::from(net) >> shift) == (u32::from(cand) >> shift)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let shift = 128 - self.prefix_len;
                (u128::from(net) >> shift) == (u128::from(cand) >> shift)
            }
            _ => false,
        }
    }
}

/// One domain rule decoded from `geosite.dat`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeoDomainRule {
    pub kind: DomainMatchKind,
    pub value: String,
    pub attrs: Vec<String>,
}

/// Caching loader for `geosite.dat` and `geoip.dat` assets.
#[derive(Debug, Default)]
pub struct GeoDataLoader {
    search_dirs: Vec<PathBuf>,
    site_cache: FxHashMap<String, Vec<GeoDomainRule>>,
    ip_cache: FxHashMap<String, Vec<IpCidr>>,
}

impl GeoDataLoader {
    pub fn new() -> Self {
        let mut dirs = Vec::new();
        if let Ok(env_dir) = std::env::var("DAE_LOCATION_ASSET")
            && !env_dir.is_empty()
        {
            dirs.push(PathBuf::from(env_dir));
        }
        for std_dir in [
            "/usr/local/share/dae",
            "/usr/share/dae",
            "/usr/share/v2ray",
            "/usr/local/share/v2ray",
            "/etc/dae",
        ] {
            dirs.push(PathBuf::from(std_dir));
        }
        Self {
            search_dirs: dirs,
            site_cache: FxHashMap::default(),
            ip_cache: FxHashMap::default(),
        }
    }

    pub fn with_search_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.search_dirs.insert(0, dir.into());
        self
    }

    fn locate_asset(&self, filename: &str) -> Option<PathBuf> {
        let p = Path::new(filename);
        if p.is_absolute() && p.is_file() {
            return Some(p.to_path_buf());
        }
        for dir in &self.search_dirs {
            let candidate = dir.join(filename);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    /// Resolves `spec` (e.g. `cn`, `google@ads`, or `custom.dat:tag@attr`) from `geosite.dat`.
    pub fn load_geosite(&mut self, spec: &str) -> Result<Vec<(DomainMatchKind, String)>, GeoDataError> {
        let (file, tag_and_attr) = split_dat_spec(spec, "geosite.dat");
        let (tag, attr_opt) = match tag_and_attr.split_once('@') {
            Some((t, a)) => (t.trim(), Some(a.trim().to_ascii_lowercase())),
            None => (tag_and_attr.trim(), None),
        };
        let cache_key = format!("{}:{}", file.to_ascii_lowercase(), tag.to_ascii_uppercase());

        if !self.site_cache.contains_key(&cache_key) {
            let Some(path) = self.locate_asset(&file) else {
                return Err(GeoDataError::Io {
                    path: file,
                    message: "asset file not found in search paths".to_owned(),
                });
            };
            let bytes = std::fs::read(&path).map_err(|e| GeoDataError::Io {
                path: path.display().to_string(),
                message: e.to_string(),
            })?;
            let decoded = decode_geosite_from_bytes(&bytes, tag, &path.display().to_string())?;
            self.site_cache.insert(cache_key.clone(), decoded);
        }

        let rules = &self.site_cache[&cache_key];
        let filtered = rules
            .iter()
            .filter(|r| match &attr_opt {
                Some(want) => r.attrs.iter().any(|a| a == want),
                None => true,
            })
            .map(|r| (r.kind, r.value.clone()))
            .collect();
        Ok(filtered)
    }

    /// Resolves `spec` (e.g. `private`, `cn`, or `custom.dat:hk`) from `geoip.dat`,
    /// falling back to built-in RFC private/reserved ranges for `geoip:private` when no `.dat` file is installed.
    pub fn load_geoip(&mut self, spec: &str) -> Result<Vec<IpCidr>, GeoDataError> {
        let (file, tag) = split_dat_spec(spec, "geoip.dat");
        let cache_key = format!("{}:{}", file.to_ascii_lowercase(), tag.to_ascii_uppercase());

        if let Some(cached) = self.ip_cache.get(&cache_key) {
            return Ok(cached.clone());
        }

        if let Some(path) = self.locate_asset(&file) {
            let bytes = std::fs::read(&path).map_err(|e| GeoDataError::Io {
                path: path.display().to_string(),
                message: e.to_string(),
            })?;
            let cidrs = decode_geoip_from_bytes(&bytes, tag, &path.display().to_string())?;
            self.ip_cache.insert(cache_key, cidrs.clone());
            return Ok(cidrs);
        }

        if file == "geoip.dat" && tag.eq_ignore_ascii_case("private") {
            let builtin = builtin_private_cidrs();
            self.ip_cache.insert(cache_key, builtin.clone());
            return Ok(builtin);
        }

        Err(GeoDataError::Io {
            path: file,
            message: format!("asset file not found while resolving `geoip:{spec}`"),
        })
    }
}

fn split_dat_spec<'a>(spec: &'a str, default_file: &'static str) -> (String, &'a str) {
    if let Some((lhs, rhs)) = spec.split_once(':') {
        let mut fname = lhs.trim().to_owned();
        if !fname.ends_with(".dat") {
            fname.push_str(".dat");
        }
        (fname, rhs.trim())
    } else {
        (default_file.to_owned(), spec.trim())
    }
}

pub fn builtin_private_cidrs() -> Vec<IpCidr> {
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ]
    .into_iter()
    .filter_map(|s| IpCidr::parse(s).ok())
    .collect()
}

// --- Zero-dependency Protobuf Wire Reader (`varint` = 0, `64-bit` = 1, `len-delimited` = 2, `32-bit` = 5) ---

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let &b = buf.get(*pos)?;
        *pos += 1;
        result |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn read_field<'a>(buf: &'a [u8], pos: &mut usize) -> Option<(u32, u8, &'a [u8], u64)> {
    let tag = read_varint(buf, pos)?;
    let field_num = (tag >> 3) as u32;
    let wire_type = (tag & 0x07) as u8;
    match wire_type {
        0 => {
            let v = read_varint(buf, pos)?;
            Some((field_num, 0, &[], v))
        }
        1 => {
            let end = pos.checked_add(8)?;
            let slice = buf.get(*pos..end)?;
            *pos = end;
            Some((field_num, 1, slice, 0))
        }
        2 => {
            let len = usize::try_from(read_varint(buf, pos)?).ok()?;
            if len > MAX_GEO_ENTRY_LEN {
                return None;
            }
            let end = pos.checked_add(len)?;
            let slice = buf.get(*pos..end)?;
            *pos = end;
            Some((field_num, 2, slice, 0))
        }
        5 => {
            let end = pos.checked_add(4)?;
            let slice = buf.get(*pos..end)?;
            *pos = end;
            Some((field_num, 5, slice, 0))
        }
        _ => None,
    }
}

fn entry_matches_code(entry_bytes: &[u8], target_code: &str, code_field: u32) -> Result<bool, ()> {
    let mut pos = 0;
    while pos < entry_bytes.len() {
        let (fnum, wtype, slice, _) = read_field(entry_bytes, &mut pos).ok_or(())?;
        if (fnum == 1 || fnum == code_field)
            && wtype == 2
            && let Ok(s) = std::str::from_utf8(slice)
            && s.eq_ignore_ascii_case(target_code)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Decodes a single `GeoSite` entry matching `target_code` from a `GeoSiteList` protobuf buffer.
pub fn decode_geosite_from_bytes(
    buf: &[u8],
    target_code: &str,
    path_label: &str,
) -> Result<Vec<GeoDomainRule>, GeoDataError> {
    let wire_err = |msg: &str| GeoDataError::Wire {
        path: path_label.to_owned(),
        message: msg.to_owned(),
    };
    let mut pos = 0;
    while pos < buf.len() {
        let (fnum, wtype, entry_bytes, _) =
            read_field(buf, &mut pos).ok_or_else(|| wire_err("truncated GeoSiteList field"))?;
        if fnum != 1 || wtype != 2 {
            continue;
        }
        if !entry_matches_code(entry_bytes, target_code, 4)
            .map_err(|()| wire_err("invalid GeoSite entry header"))?
        {
            continue;
        }
        let mut out = Vec::new();
        let mut epos = 0;
        while epos < entry_bytes.len() {
            let (ef, ew, dom_bytes, _) = read_field(entry_bytes, &mut epos)
                .ok_or_else(|| wire_err("invalid GeoSite field"))?;
            if ef == 2 && ew == 2 {
                out.push(parse_geo_domain(dom_bytes).ok_or_else(|| wire_err("invalid Domain"))?);
            }
        }
        return Ok(out);
    }
    Err(GeoDataError::TagNotFound {
        path: path_label.to_owned(),
        code: target_code.to_owned(),
    })
}

fn parse_geo_domain(dom_bytes: &[u8]) -> Option<GeoDomainRule> {
    let mut pos = 0;
    let mut dtype = 0u64;
    let mut value = String::new();
    let mut attrs = Vec::new();
    while pos < dom_bytes.len() {
        let (fnum, wtype, slice, v) = read_field(dom_bytes, &mut pos)?;
        match (fnum, wtype) {
            (1, 0) => dtype = v,
            (2, 2) => value = std::str::from_utf8(slice).ok()?.to_owned(),
            (3, 2) => {
                let mut apos = 0;
                while apos < slice.len() {
                    let (af, aw, aslice, _) = read_field(slice, &mut apos)?;
                    if af == 1 && aw == 2 {
                        attrs.push(std::str::from_utf8(aslice).ok()?.to_ascii_lowercase());
                    }
                }
            }
            _ => {}
        }
    }
    let kind = match dtype {
        0 => DomainMatchKind::Keyword,
        1 => DomainMatchKind::Regex,
        2 => DomainMatchKind::Suffix,
        3 => DomainMatchKind::Full,
        _ => DomainMatchKind::Suffix,
    };
    Some(GeoDomainRule { kind, value, attrs })
}

/// Decodes a single `GeoIP` entry matching `target_code` from a `GeoIPList` protobuf buffer.
pub fn decode_geoip_from_bytes(
    buf: &[u8],
    target_code: &str,
    path_label: &str,
) -> Result<Vec<IpCidr>, GeoDataError> {
    let wire_err = |msg: &str| GeoDataError::Wire {
        path: path_label.to_owned(),
        message: msg.to_owned(),
    };
    let mut pos = 0;
    while pos < buf.len() {
        let (fnum, wtype, entry_bytes, _) =
            read_field(buf, &mut pos).ok_or_else(|| wire_err("truncated GeoIPList field"))?;
        if fnum != 1 || wtype != 2 {
            continue;
        }
        if !entry_matches_code(entry_bytes, target_code, 5)
            .map_err(|()| wire_err("invalid GeoIP entry header"))?
        {
            continue;
        }
        let mut out = Vec::new();
        let mut epos = 0;
        while epos < entry_bytes.len() {
            let (ef, ew, cidr_bytes, _) =
                read_field(entry_bytes, &mut epos).ok_or_else(|| wire_err("invalid GeoIP field"))?;
            if ef == 2
                && ew == 2
                && let Some(cidr) = parse_geo_cidr(cidr_bytes)
            {
                out.push(cidr);
            }
        }
        return Ok(out);
    }
    Err(GeoDataError::TagNotFound {
        path: path_label.to_owned(),
        code: target_code.to_owned(),
    })
}

fn parse_geo_cidr(cidr_bytes: &[u8]) -> Option<IpCidr> {
    let mut pos = 0;
    let mut ip_raw: &[u8] = &[];
    let mut prefix = 0u64;
    while pos < cidr_bytes.len() {
        let (fnum, wtype, slice, v) = read_field(cidr_bytes, &mut pos)?;
        match (fnum, wtype) {
            (1, 2) => ip_raw = slice,
            (2, 0) => prefix = v,
            _ => {}
        }
    }
    match ip_raw.len() {
        4 => {
            let addr = IpAddr::V4(Ipv4Addr::new(ip_raw[0], ip_raw[1], ip_raw[2], ip_raw[3]));
            Some(IpCidr {
                addr,
                prefix_len: (prefix as u8).min(32),
            })
        }
        16 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(ip_raw);
            let addr = IpAddr::V6(Ipv6Addr::from(oct));
            Some(IpCidr {
                addr,
                prefix_len: (prefix as u8).min(128),
            })
        }
        _ => None,
    }
}

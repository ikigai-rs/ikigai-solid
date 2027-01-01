//! Pure name mapping for Solid documents and access control lists (ACLs).
//! Mapping a name neither checks existence nor grants access.
//!
//! [`document`] serves a pod's documents, RDF and stored files, one store per pod; [`file`](mod@file)
//! keeps a pod's files' bytes.
//!
//! [`fetch`] reads profiles, issuer discovery and key sets from public addresses only.
#![forbid(unsafe_code)]

pub mod acl;
pub mod address;
pub mod document;
pub mod fetch;
pub mod file;
pub mod storage;
pub mod template;

use oxiri::{Iri, IriRef};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use std::collections::BTreeMap;

const MAX_BYTES: usize = 8192;
const MAX_FOLDERS: usize = 128;
const MAX_SLASHES: usize = MAX_FOLDERS + 4; // Scheme, root and optional pod prefix.

fn bounded(input: &str) -> bool {
    input.len() <= MAX_BYTES && input.matches('/').count() <= MAX_SLASHES
}

fn segment(value: &str) -> bool {
    // Check dot segments before any URL normalization. Keep the original spelling.
    !value.is_empty()
        && !percent_decode_str(value).eq(b".".iter().copied())
        && !percent_decode_str(value).eq(b"..".iter().copied())
}

fn pod_key(pod: &str) -> bool {
    pod.len() <= MAX_BYTES - "urn:solid:document:pod::path:".len()
        && segment(pod)
        && !pod.contains([':', '/'])
        && IriRef::parse(pod).is_ok_and(|iri| iri.path() == pod)
}

fn dns_name(host: &str) -> Option<String> {
    (host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }))
    .then(|| host.to_ascii_lowercase())
}

/// A host table configuration error, suitable for an operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapError {
    InvalidPod(String),
    DuplicatePod(String),
    InvalidHost(String),
    DuplicateHost(String),
    RootTooLong(String),
}

impl std::fmt::Display for MapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPod(pod) => write!(f, "Pod {pod:?} is not a valid pod key."),
            Self::DuplicatePod(pod) => write!(f, "Pod {pod:?} is listed more than once."),
            Self::InvalidHost(host) => write!(f, "Host {host:?} is not a valid DNS name."),
            Self::DuplicateHost(host) => write!(f, "Host {host:?} is listed more than once."),
            Self::RootTooLong(pod) => write!(f, "The address for pod {pod:?} is too long."),
        }
    }
}

impl std::error::Error for MapError {}

/// A validated host table. The reverse index holds the canonical HTTPS root of each pod.
pub struct NameMap {
    hosts: BTreeMap<String, String>,
    roots: BTreeMap<String, String>,
    single_owner: Option<String>,
}

impl NameMap {
    /// Each row holds a pod key, its canonical DNS name and its aliases.
    /// Invalid keys, repeated pods and ambiguous hosts invalidate the whole table.
    pub fn by_host(rows: &[(&str, &str, &[&str])]) -> Result<Self, MapError> {
        let mut hosts = BTreeMap::new();
        let mut roots = BTreeMap::new();
        for &(pod, canonical, aliases) in rows {
            if !pod_key(pod) {
                return Err(MapError::InvalidPod(pod.to_owned()));
            }
            if roots.contains_key(pod) {
                return Err(MapError::DuplicatePod(pod.to_owned()));
            }
            let canonical =
                dns_name(canonical).ok_or_else(|| MapError::InvalidHost(canonical.to_owned()))?;
            if hosts.insert(canonical.clone(), pod.to_owned()).is_some() {
                return Err(MapError::DuplicateHost(canonical));
            }
            for alias in aliases {
                let host =
                    dns_name(alias).ok_or_else(|| MapError::InvalidHost((*alias).to_owned()))?;
                if hosts.insert(host.clone(), pod.to_owned()).is_some() {
                    return Err(MapError::DuplicateHost(host));
                }
            }
            roots.insert(pod.to_owned(), format!("https://{canonical}/"));
        }
        Ok(Self {
            hosts,
            roots,
            single_owner: None,
        })
    }

    /// For pods with one owner, select a configured pod by the first path segment.
    pub fn single_owner(host: &str, pods: &[&str]) -> Result<Self, MapError> {
        let host = dns_name(host).ok_or_else(|| MapError::InvalidHost(host.to_owned()))?;
        let mut roots = BTreeMap::new();
        for &pod in pods {
            if !pod_key(pod) {
                return Err(MapError::InvalidPod(pod.to_owned()));
            }
            let root = format!("https://{host}/{pod}/");
            if !bounded(&root) {
                return Err(MapError::RootTooLong(pod.to_owned()));
            }
            if roots.insert(pod.to_owned(), root).is_some() {
                return Err(MapError::DuplicatePod(pod.to_owned()));
            }
        }
        Ok(Self {
            hosts: BTreeMap::new(),
            roots,
            single_owner: Some(host),
        })
    }

    /// Map an absolute HTTPS address without a query or fragment to a resource name.
    /// Pass the original address before any dot segments have been resolved.
    /// Addresses and names are limited to 8192 bytes and 128 folder levels.
    /// Unknown hosts, unknown pods and malformed addresses all return `None`.
    pub fn name(&self, address: &str) -> Option<String> {
        if !bounded(address) {
            return None;
        }
        let iri = Iri::parse(address).ok()?;
        if !iri.scheme().eq_ignore_ascii_case("https")
            || iri.query().is_some()
            || iri.fragment().is_some()
        {
            return None;
        }
        let authority = iri.authority()?;
        let host = match authority.split_once(':') {
            Some((host, port)) => {
                port.parse::<u16>().ok()?;
                host
            }
            None => authority,
        }
        .to_ascii_lowercase();
        let path = iri.path().strip_prefix('/').unwrap_or_default();
        let (pod, path) = match &self.single_owner {
            Some(shared) if shared == &host => path.split_once('/')?,
            Some(_) => return None,
            None => (self.hosts.get(&host)?.as_str(), path),
        };
        let root = self.roots.get(pod)?;
        if root.len() + path.len() > MAX_BYTES
            || path.matches('/').count() > MAX_FOLDERS
            || !path.split_terminator('/').all(segment)
        {
            return None;
        }
        let (kind, subject) = match path.strip_suffix(".acl") {
            Some(subject) => ("acl", subject),
            None => ("document", path),
        };
        if !subject.split_terminator('/').all(segment) {
            return None;
        }
        if kind == "document"
            && percent_decode_str(path.rsplit('/').next().unwrap_or_default())
                .collect::<Vec<_>>()
                .ends_with(b".acl")
        {
            return None;
        }
        let name = format!("urn:solid:{kind}:pod:{pod}:path:{subject}");
        bounded(&name).then_some(name)
    }

    /// Return the canonical address only for names in the forward map's image.
    pub fn url(&self, name: &str) -> Option<String> {
        if !bounded(name) {
            return None;
        }
        let (kind, rest) = name.strip_prefix("urn:solid:")?.split_once(":pod:")?;
        let (pod, path) = rest.split_once(":path:")?;
        let suffix = match kind {
            "document" => "",
            "acl" => ".acl",
            _ => return None,
        };
        let address = format!("{}{path}{suffix}", self.roots.get(pod)?);
        (self.name(&address)?.as_str() == name).then_some(address)
    }
}

impl NameMap {
    /// The pod's root address, its canonical host name and its other host names, sorted; `None`
    /// for a pod the map does not hold. With one owner per path, the shared host is canonical.
    pub fn hosts(&self, pod: &str) -> Option<(String, String, Vec<String>)> {
        let root = self.roots.get(pod)?.clone();
        let canonical = match &self.single_owner {
            Some(shared) => shared.clone(),
            None => root
                .strip_prefix("https://")
                .and_then(|rest| rest.strip_suffix('/'))
                .unwrap_or_default()
                .to_string(),
        };
        let aliases = self
            .hosts
            .iter()
            .filter(|(host, of)| of.as_str() == pod && **host != canonical)
            .map(|(host, _)| host.clone())
            .collect();
        Some((root, canonical, aliases))
    }
}

/// Encode an absolute WebID IRI as one name segment, preserving its fragment.
/// This is a key encoding only. Identity verification belongs to sign-in.
pub fn webid_key(webid: &str) -> Option<String> {
    const ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    if webid.len() > 512 {
        return None;
    }
    Iri::parse(webid).ok()?;
    Some(utf8_percent_encode(webid, ESCAPE).to_string())
}

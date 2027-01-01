//! A pod's storage record (build item B8, ledger #5436): `urn:solid:storage:pod:{pod}`, the
//! note's "The storage record". It holds the record's format, the pod's owner, the pod's size
//! limit, its root address and host names (one canonical), and the machine and the store that
//! hold it. It is the operator's, written through [`crate::document::Documents::set_owner`] and
//! [`crate::document::Documents::set_limit`], never through the Solid door.
//!
//! **Where it is kept.** One file per pod, `{root}/{pod_directory(pod)}/storage.json`
//! ([`RECORD_FILE`]), beside the pod's store, so its `format` is read before the store is
//! opened, and a pod stored in a newer format than this build knows is refused before anything
//! of it is touched. It is JSON, written by serde_json and read by it (no parser is written
//! here), at most [`MAX_RECORD_BYTES`], checked before it is parsed. It is written whole to a
//! file of its own in the pod's directory and moved into place in one step, so a crash leaves
//! the old record or the new one, never part of either.
//!
//! **A pod stored before this record existed** has a directory and no record: the first time
//! its store is asked for, it is given one with what is known (this format, no owner, the
//! default size limit, the map's host names, this machine, `store`), once, in that one step,
//! and nothing else of the pod changes.
//!
//! **A record that does not read** (not JSON, a field missing or of the wrong kind, another
//! pod's) fails closed: the pod is not served, and the operator is told why in the host's log.

use std::io::{Read, Write};
use std::path::Path;

use ikigai_core::{Error, Result};
use serde_json::{json, Value};

/// Every storage record's name starts with this.
pub const STORAGE_PREFIX: &str = "urn:solid:storage:pod:";

/// The format of the records this build writes, and the newest it reads.
pub const FORMAT: u64 = 1;

/// The record's file in the pod's directory.
pub const RECORD_FILE: &str = "storage.json";

/// The most bytes a record's file may take; a longer one is not read.
pub const MAX_RECORD_BYTES: u64 = 64 << 10;

/// The most bytes an owner's WebID may take: the most a WebID may take in a grant's name
/// ([`crate::webid_key`]), so a longer one could never be granted Control.
pub const MAX_OWNER_BYTES: usize = 512;

/// The store's directory in the pod's directory.
pub const STORE_DIRECTORY: &str = "store";

/// The size limit a pod's record gets when it is first written: 1 GiB.
pub const DEFAULT_POD_BYTES: u64 = 1 << 30;

/// The storage record's name for `pod`.
pub fn record_name(pod: &str) -> String {
    format!("{STORAGE_PREFIX}{pod}")
}

/// One pod's storage record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The record's format, [`FORMAT`] for every record this build writes.
    pub format: u64,
    /// The pod's key.
    pub pod: String,
    /// The owner's WebID, which holds Control on every region of the pod. `None` until the
    /// operator names one: then nobody holds Control but by the pod's access lists.
    pub owner: Option<String>,
    /// The most bytes the pod may hold ([`crate::document`]'s "Size limit").
    pub limit: u64,
    /// The pod's root address.
    pub root: String,
    /// The pod's canonical host name.
    pub canonical: String,
    /// Its other host names, sorted.
    pub aliases: Vec<String>,
    /// The machine that holds the pod.
    pub machine: String,
    /// The store that holds the pod: its directory in the pod's directory.
    pub store: String,
}

impl Record {
    fn to_json(&self) -> Value {
        json!({
            "format": self.format,
            "pod": self.pod,
            "owner": self.owner,
            "limits": { "bytes": self.limit },
            "root": self.root,
            "hosts": { "canonical": self.canonical, "aliases": self.aliases },
            "machine": self.machine,
            "store": self.store,
        })
    }

    fn from_json(value: &Value) -> Option<Self> {
        let text = |value: &Value| value.as_str().map(str::to_string);
        Some(Self {
            format: value.get("format")?.as_u64()?,
            pod: text(value.get("pod")?)?,
            owner: match value.get("owner")? {
                Value::Null => None,
                owner => Some(text(owner)?),
            },
            limit: value.get("limits")?.get("bytes")?.as_u64()?,
            root: text(value.get("root")?)?,
            canonical: text(value.get("hosts")?.get("canonical")?)?,
            aliases: value
                .get("hosts")?
                .get("aliases")?
                .as_array()?
                .iter()
                .map(text)
                .collect::<Option<_>>()?,
            machine: text(value.get("machine")?)?,
            store: text(value.get("store")?)?,
        })
    }
}

/// Refuse an owner's WebID that could never be granted Control: longer than
/// [`MAX_OWNER_BYTES`], or not an absolute IRI. The sentence does not repeat it.
pub fn check_owner(webid: &str) -> Result<()> {
    if webid.len() > MAX_OWNER_BYTES {
        return Err(Error::InvalidArgument {
            name: "owner".to_string(),
            detail: format!(
                "too long: an owner's WebID may take at most {MAX_OWNER_BYTES} bytes, and this \
                 one takes {}, so it could never be granted Control; nothing was recorded",
                webid.len()
            ),
        });
    }
    if crate::webid_key(webid).is_none() {
        return Err(Error::InvalidArgument {
            name: "owner".to_string(),
            detail: "malformed: an owner's WebID is an absolute IRI, and this one is not; \
                     nothing was recorded"
                .to_string(),
        });
    }
    Ok(())
}

/// The sentence for a pod whose record is in a newer format than this build reads.
pub fn newer_format(pod: &str, format: u64) -> Error {
    Error::Unavailable(format!(
        "the pod {pod} is stored in format {format}, and this server reads format {FORMAT} at \
         most; it is not served until the server is upgraded"
    ))
}

/// What a caller is told when a pod's record does not read or cannot be written. The detail
/// goes to the host's log.
pub const RECORD_FAILED: &str =
    "the pod's storage record could not be read or written; tell the operator";

fn failed(pod: &str, what: &str, error: &dyn std::fmt::Display) -> Error {
    tracing::error!(pod, %error, "{what}");
    Error::Unavailable(RECORD_FAILED.to_string())
}

/// The record in the pod's directory `directory`, `None` when there is none. Refused when its
/// `format` is newer than [`FORMAT`], before any other field is read, and when it does not read
/// as a whole record of `pod`.
pub fn read(directory: &Path, pod: &str) -> Result<Option<Record>> {
    let path = directory.join(RECORD_FILE);
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failed(pod, "a pod's storage record did not open", &error)),
    };
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| failed(pod, "a pod's storage record did not read", &e))?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(failed(
            pod,
            "a pod's storage record is too large",
            &format!("more than {MAX_RECORD_BYTES} bytes"),
        ));
    }
    // serde_json refuses nesting deeper than 128 by itself.
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|e| failed(pod, "a pod's storage record is not JSON", &e))?;
    let format = value
        .get("format")
        .and_then(Value::as_u64)
        .filter(|format| *format > 0)
        .ok_or_else(|| {
            failed(
                pod,
                "a pod's storage record has no format",
                &"no whole number of at least 1 at `format`",
            )
        })?;
    if format > FORMAT {
        tracing::error!(
            pod,
            format,
            known = FORMAT,
            "a pod is stored in a newer format"
        );
        return Err(newer_format(pod, format));
    }
    let record = Record::from_json(&value)
        .filter(|record| record.pod == pod)
        .ok_or_else(|| {
            failed(
                pod,
                "a pod's storage record is not whole",
                &"a field is missing, of the wrong kind, or names another pod",
            )
        })?;
    if let Some(owner) = &record.owner {
        check_owner(owner).map_err(|e| failed(pod, "a pod's storage record's owner", &e))?;
    }
    Ok(Some(record))
}

/// Write `record` to the pod's directory `directory` in one step: whole to a file of its own
/// there, flushed to disk, then moved over the old one.
pub fn write(directory: &Path, record: &Record) -> Result<()> {
    let pod = record.pod.as_str();
    let bytes = serde_json::to_vec_pretty(&record.to_json())
        .map_err(|e| failed(pod, "a pod's storage record did not serialize", &e))?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(Error::InvalidArgument {
            name: "record".to_string(),
            detail: format!(
                "too long: a pod's storage record may take at most {MAX_RECORD_BYTES} bytes, and \
                 this one takes {}; nothing was recorded",
                bytes.len()
            ),
        });
    }
    let written = (|| -> std::io::Result<()> {
        std::fs::create_dir_all(directory)?;
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist(directory.join(RECORD_FILE))
            .map_err(|e| e.error)?;
        // The move is kept only once the directory is.
        #[cfg(unix)]
        std::fs::File::open(directory)?.sync_all()?;
        Ok(())
    })();
    written.map_err(|e| failed(pod, "a pod's storage record was not written", &e))
}

/// This crate's own terms that a pod's storage description uses, `urn:solid:term:`, as
/// Turtle: the size limit and the bytes held, and why the pod's access lists give nobody
/// anything (shown, as the bytes held are, only to who controls the root).
pub const TERMS: &str = "@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
<urn:solid:term:size-limit-bytes> a rdf:Property ;
    rdfs:label \"size limit in bytes\" ;
    rdfs:comment \"The most bytes the pod may hold, from its storage record.\" ;
    rdfs:range xsd:integer .
<urn:solid:term:size-used-bytes> a rdf:Property ;
    rdfs:label \"bytes used\" ;
    rdfs:comment \"The bytes the pod holds now, as its size limit counts them.\" ;
    rdfs:range xsd:integer .
<urn:solid:term:access-lists-refused> a rdf:Property ;
    rdfs:label \"why the access lists give nobody anything\" ;
    rdfs:comment \"The sentence that says which access list the server refused and why; shown to the pod's owner only.\" ;
    rdfs:range xsd:string .
";

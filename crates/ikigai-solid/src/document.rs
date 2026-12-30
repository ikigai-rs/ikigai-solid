//! A pod's RDF documents: `Source`, `Sink` and `Delete` on
//! `urn:solid:document:pod:{pod}:path:{path}` (build item B2, part 1: RDF documents only).
//!
//! **One store per pod** (the note's decisions 13 and 19). [`Documents`] owns one ikigai-store
//! [`DurableStore`] per pod as a library value, each in its own directory `{root}/{pod_directory(pod)}` under a
//! root the operator names. A pod's store is opened when a request for it arrives and closed
//! when it has been idle ([`Limits::idle`]), and at most [`Limits::max_open`] are open at once.
//! A pod the [`NameMap`] does not hold is refused before any directory is made, and the map's
//! own rules on pod keys (one segment, no `/`, `:`, `.` or `..`) keep every directory under the
//! root. ikigai-store 0.7.3 leaves an old log behind on each opening (ledger #5439), so a store
//! stays open across requests rather than being opened for each.
//!
//! **One named graph per document**, named by the document's own name. The time of each
//! document's last write is kept beside it in the pod store's default graph, which no request
//! reads or writes, and is what makes a document exist (an empty document has no triples).
//!
//! **Who may** (the note's "Scopes keyed by the governing region"). A request is checked as the
//! (region, mode) pairs it needs, each as the exact scope
//! `urn:cap:solid:{mode}:inherited:{container}` or `urn:cap:solid:{mode}:own:{resource}`. Until
//! access lists are read (ledger #5430), every document is governed by its pod's root container
//! ([`governing_region`] is the one place that decides it). Write includes Append.
//!
//! | Verb | Needs |
//! |---|---|
//! | `Source` | Read on the document |
//! | `Sink`, replacing | Write on the document |
//! | `Sink`, creating | Append on its container and Write on the document |
//! | `Delete` | Write on the document and Write on its container |
//! | `Sink` or `Delete` with `If-Match` or `If-None-Match` listing tags | Read on the document as well |
//!
//! Every check that does not depend on the document's existence runs before the store is
//! opened, so a refusal never says whether the document exists.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use ikigai_core::{
    ActionSpec, ArgRef, ArgSpec, Bindings, Capability, ContentHasher, Description, Endpoint,
    EndpointSpace, Error, FailureClass, Grammar, Invocation, Iri, ReprType, Representation, Result,
    Verb,
};
use ikigai_store::{DurableStore, SharedWriter, StorageError, Store, Transaction};
use oxrdf::{
    GraphName, GraphNameRef, Literal, NamedNode, NamedNodeRef, NamedOrBlankNodeRef, Quad, Term,
    Triple,
};
use oxrdfio::{RdfFormat, RdfParser};

use crate::NameMap;

/// Every document's name starts with this.
pub const DOCUMENT_PREFIX: &str = "urn:solid:document:pod:";

/// The most bytes one document's body may hold: 16 MiB, the note's per-document bound for an
/// RDF document (section 5, "Quotas"). Checked before the body is parsed.
pub const MAX_DOCUMENT_BYTES: usize = 16 << 20;

/// The most terms a JSON-LD body's contexts may define in total, scoped contexts included.
/// Checked before the parse, while serde_json reads the body: each key of a context counts
/// every time it is written, so a repeated `@context`, a repeated term and a repeated member
/// that holds a context all count, and `"\u0040context"` is `@context`. A body serde_json
/// cannot read is refused there and never reaches the parser, which reads as it goes and would
/// expand a context before it reached a later error.
///
/// oxjsonld expands a term whose IRI starts with another term by expanding that term first, one
/// recursion per link, so `{"t0":"t1:x","t1":"t2:x",…}` (two levels deep, which the nesting
/// bound passes) recurses once per term, and an overflow aborts the process. A chain cannot be
/// longer than the count of terms, so bounding the count bounds the chain.
///
/// Measured 2026-12-30 in a debug build (`tests/measure_context_stack.rs`): on the
/// [`ikigai_jsonld::JSON_LD_STACK`] thread (32 MiB), the longest chain that survives is 3,243
/// terms, about 10.3 KiB of stack per term. 768 leaves more than four times that room
/// (768 × 4 = 3,072 < 3,243). Deferred: ikigai-jsonld bounds this at 64 for its own endpoints,
/// in a check that is not public; use that check once it is published.
pub const MAX_CONTEXT_TERMS: usize = 768;

/// The most memory a parsed body may take, as the bytes of its terms plus
/// [`TRIPLE_COST`] per triple: 64 MiB. A body is at most 16 MiB, but a prefix written once is
/// copied into every term that uses it, and a triple costs far more in memory than its few
/// bytes in the body, so a small body can expand far past its size. Counted while the parser
/// runs, and refused as soon as it is passed.
pub const MAX_PARSED_BYTES: usize = 64 << 20;

/// The most a body's declarations may hold before any triple is read: the number of
/// declarations times the bytes of their addresses, the document's own address included,
/// 64 MiB. Checked before the parse, by one rule for both types.
///
/// A declaration is an `@prefix`, `PREFIX`, `@base` or `BASE` in Turtle, and a term, `@vocab` or
/// `@base` in a JSON-LD context. The parser holds each declared name resolved, and a resolved
/// name can be no longer than all those addresses together, so the product bounds what is
/// held. Without it, memory grows with the square of the body: a Turtle body of 46 KB with one
/// long `@base` and 1,500 lines `@prefix p1:<>.` held 30 MB, and 1 MB would hold about 15 GB;
/// 768 JSON-LD terms that share one long prefix do the same. 200 ordinary prefixes, or 700
/// ordinary terms, stay far below the bound.
pub const MAX_DECLARED_BYTES: usize = 64 << 20;

/// The fixed cost counted for each parsed triple, besides its terms' bytes. Measured
/// 2026-12-30 on aarch64: `size_of::<oxrdf::Triple>()` is 144 bytes, and each of a triple's
/// three terms holds its text in an allocation of its own (16 bytes or more of allocator
/// overhead each), so 192 is a floor, not an estimate.
pub const TRIPLE_COST: usize = 192;

/// The Turtle face, the default.
pub const TURTLE: &str = "text/turtle";

/// The JSON-LD face.
pub const JSON_LD: &str = "application/ld+json";

/// The argument naming the face a `Source` serves.
pub const ARG_AS: &str = "as";
/// The argument a `Sink` reads its body from, as ikigai-web 0.8.2 passes it.
pub const ARG_CONTENT: &str = "content";
/// The body's media type, as ikigai-web 0.8.2 passes the `Content-Type` header.
pub const ARG_CONTENT_TYPE: &str = "content-type";
/// `If-Match`: the write goes ahead only while the document's current `ETag`, in some face, is
/// one of these (or, for `*`, while it exists). The name ikigai-fs uses; ikigai-web 0.8.2 passes
/// no condition to an endpoint (it compares at the door, before the write), so the door will
/// need to pass the header's value under this name for the comparison to be part of the write.
pub const ARG_IF_MATCH: &str = "if-match";
/// `If-None-Match`: the write goes ahead only while no face's current `ETag` is one of these
/// (or, for `*`, while the document does not exist).
pub const ARG_IF_NONE_MATCH: &str = "if-none-match";

/// The predicate, in a pod store's default graph, of each document's last write time in
/// milliseconds since 1970 (UTC). The default graph is never served.
const MODIFIED: &str = "urn:solid:term:modified-millis";
const XSD_INTEGER: &str = "http://www.w3.org/2001/XMLSchema#integer";
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

/// A mode of access, as Web Access Control names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Read,
    Append,
    Write,
    Control,
}

impl Mode {
    fn word(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Append => "append",
            Self::Write => "write",
            Self::Control => "control",
        }
    }
}

/// The region of a pod one access list governs: the resource its own list covers, or the
/// container whose list's defaults pass down to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Region {
    /// `acl:accessTo` in the resource's own list.
    Own(String),
    /// `acl:default` in the container's list.
    Inherited(String),
}

impl Region {
    /// The exact scope that grants `mode` on this region.
    pub fn scope(&self, mode: Mode) -> String {
        match self {
            Self::Own(name) => format!("urn:cap:solid:{}:own:{name}", mode.word()),
            Self::Inherited(name) => format!("urn:cap:solid:{}:inherited:{name}", mode.word()),
        }
    }
}

/// The region that governs `name`, a document or container of `pod`.
///
/// Access lists are not read yet (ledger #5430), so every resource of a pod is governed by the
/// pod's root container, `urn:solid:document:pod:{pod}:path:`. #5430 replaces only this.
pub fn governing_region(pod: &str, _name: &str) -> Region {
    Region::Inherited(format!("{DOCUMENT_PREFIX}{pod}:path:"))
}

/// Whether `capability` grants `mode` on `region`. Write includes Append: Web Access Control
/// 1.0.0, section 5.3, "When a request requires an access mode (acl:mode) which is a limitation
/// of another access mode, then access is granted if either mode is allowed by an
/// Authorization. For example, when a request requires acl:Append, then access will be granted
/// to agents having acl:Write."
pub fn permits(capability: &Capability, mode: Mode, region: &Region) -> bool {
    capability.allows(&region.scope(mode))
        || (mode == Mode::Append && capability.allows(&region.scope(Mode::Write)))
}

/// How many pod stores may be open, and how long one may sit idle before it is closed.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// At most this many stores are open at once. Opening one more closes the one idle longest;
    /// when every open store is in use, the request is refused as `Unavailable`.
    pub max_open: usize,
    /// A store unused this long is closed by the next request, or by
    /// [`Documents::close_idle`].
    pub idle: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_open: 64,
            idle: Duration::from_secs(10 * 60),
        }
    }
}

/// The most bytes a pod's directory name may take: 255, the limit of common file systems
/// (APFS, ext4, NTFS in UTF-16 units).
pub const MAX_POD_DIRECTORY_BYTES: usize = 255;

/// The name of `pod`'s directory under the root: the key with every byte outside `a-z`, `0-9`,
/// `-`, `_` and `.` percent-encoded, in upper-case hex. `alice` stays `alice`, and `Alice`
/// becomes `%41lice`.
///
/// Two keys that differ in any byte get two names that differ in letters a file system does not
/// fold: no case-insensitive file system (macOS, Windows) joins `alice` and `Alice`, and no
/// normalizing one (APFS) joins two Unicode spellings of one word, since every name is plain
/// ASCII with no upper-case letter outside an escape, whose hex is always upper-case. Backup and
/// export use this function to find a pod's directory.
///
/// Refused when the name would be longer than [`MAX_POD_DIRECTORY_BYTES`].
pub fn pod_directory(pod: &str) -> Result<String> {
    let mut name = String::with_capacity(pod.len());
    for byte in pod.bytes() {
        if byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        {
            name.push(char::from(byte));
        } else {
            name.push_str(&format!("%{byte:02X}"));
        }
    }
    if name.len() > MAX_POD_DIRECTORY_BYTES {
        return Err(Error::InvalidArgument {
            name: "pod".to_string(),
            detail: format!(
                "too long: the pod {pod} needs a directory name of {} bytes, and a file system \
                 allows at most {MAX_POD_DIRECTORY_BYTES}; the operator must give it a shorter key",
                name.len()
            ),
        });
    }
    Ok(name)
}

/// What a caller is told when a pod's store does not open. The detail goes to the host's log.
pub const STORE_DID_NOT_OPEN: &str =
    "the pod's store could not be opened; try again later, and tell the operator if it lasts";

/// One open pod store.
struct PodStore {
    /// Held so the store is closed only when this is dropped.
    _store: DurableStore,
    writer: SharedWriter,
}

impl PodStore {
    fn handle(&self) -> &Arc<Store> {
        self.writer.store()
    }
}

struct Slot {
    store: Arc<PodStore>,
    used: Instant,
}

struct Inner {
    map: NameMap,
    root: PathBuf,
    limits: Limits,
    open: Mutex<HashMap<String, Slot>>,
}

/// The document mount: a pod's RDF documents, one store per pod. `Clone` shares the stores.
#[derive(Clone)]
pub struct Documents {
    inner: Arc<Inner>,
}

impl Documents {
    /// The documents of the pods `map` holds, each pod's store in `{root}/{pod_directory(pod)}`.
    /// Refused when `root` is not an existing directory.
    pub fn new(map: NameMap, root: impl Into<PathBuf>) -> Result<Self> {
        Self::with_limits(map, root, Limits::default())
    }

    /// [`new`](Self::new) with other [`Limits`]. A `max_open` of 0 is taken as 1.
    ///
    /// Refused when `root` is not an existing directory: a missing disk must not look like
    /// empty pods.
    pub fn with_limits(map: NameMap, root: impl Into<PathBuf>, limits: Limits) -> Result<Self> {
        let root = root.into();
        if !root.is_dir() {
            return Err(Error::InvalidArgument {
                name: "root".to_string(),
                detail: format!(
                    "the document root {} is not an existing directory",
                    root.display()
                ),
            });
        }
        let limits = Limits {
            max_open: limits.max_open.max(1),
            ..limits
        };
        Ok(Self {
            inner: Arc::new(Inner {
                map,
                root,
                limits,
                open: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// The space a host mounts: every name under [`DOCUMENT_PREFIX`].
    pub fn space(&self) -> EndpointSpace {
        EndpointSpace::new().bind(DocumentGrammar, DocumentEndpoint(self.clone()))
    }

    /// How many pod stores are open now.
    pub fn open_count(&self) -> usize {
        self.inner.open.lock().expect("pod stores lock").len()
    }

    /// Close every pod store idle for [`Limits::idle`] or longer and not in use. Returns how
    /// many were closed. A host may call this on a timer; every request also does it.
    pub fn close_idle(&self) -> usize {
        let mut open = self.inner.open.lock().expect("pod stores lock");
        self.sweep(&mut open, Instant::now())
    }

    fn sweep(&self, open: &mut HashMap<String, Slot>, now: Instant) -> usize {
        let before = open.len();
        let idle = self.inner.limits.idle;
        open.retain(|_, slot| {
            Arc::strong_count(&slot.store) > 1 || now.duration_since(slot.used) < idle
        });
        before - open.len()
    }

    /// The pod's store, opened if it is not open. `pod` must be one the map holds.
    fn pod(&self, pod: &str) -> Result<Arc<PodStore>> {
        let now = Instant::now();
        let mut open = self.inner.open.lock().expect("pod stores lock");
        self.sweep(&mut open, now);
        let directory = pod_directory(pod)?;
        if let Some(slot) = open.get_mut(pod) {
            slot.used = now;
            return Ok(Arc::clone(&slot.store));
        }
        if open.len() >= self.inner.limits.max_open {
            let oldest = open
                .iter()
                .filter(|(_, slot)| Arc::strong_count(&slot.store) == 1)
                .min_by_key(|(_, slot)| slot.used)
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    open.remove(&key);
                }
                None => {
                    return Err(Error::Unavailable(format!(
                        "all {} open pod stores are in use; try again shortly",
                        self.inner.limits.max_open
                    )))
                }
            }
        }
        let (store, _handle) = DurableStore::open_shared(self.inner.root.join(&directory))
            .map_err(|error| {
                // The caller gets a fixed sentence; the detail, with the server's path, goes to
                // the host's log.
                tracing::error!(pod, %error, "a pod's store did not open");
                Error::Unavailable(STORE_DID_NOT_OPEN.to_string())
            })?;
        let writer = store
            .shared_writer()
            .ok_or_else(|| Error::Endpoint("the pod's store gave no writer".to_string()))?;
        let store = Arc::new(PodStore {
            _store: store,
            writer,
        });
        open.insert(
            pod.to_string(),
            Slot {
                store: Arc::clone(&store),
                used: now,
            },
        );
        Ok(store)
    }

    /// When the document `name` was last written, for the door's `Last-Modified`. Checked as a
    /// read, before existence is told; `Ok(None)` when it does not exist. A read never changes it.
    pub fn last_modified(&self, capability: &Capability, name: &str) -> Result<Option<SystemTime>> {
        let target = Target::parse(name)?;
        target.require(capability, Mode::Read, &target.region())?;
        self.known(&target)?;
        let pod = self.pod(&target.pod)?;
        Ok(modified(pod.handle(), &target.graph)?.map(|ms| UNIX_EPOCH + Duration::from_millis(ms)))
    }

    /// The canonical `https` address of `target`, which also checks that the map holds its pod
    /// and that its path is one the map would give out. Refused before any store is opened.
    fn known(&self, target: &Target) -> Result<String> {
        self.inner.map.url(&target.name).ok_or_else(|| {
            Error::NotFound(format!(
                "{} names no document this server serves",
                target.name
            ))
        })
    }
}

/// A request's target, split into its pod and path.
struct Target {
    name: String,
    pod: String,
    path: String,
    graph: NamedNode,
}

impl Target {
    fn parse(name: &str) -> Result<Self> {
        let not_a_name = || Error::NotFound(format!("{name} names no document this server serves"));
        let rest = name.strip_prefix(DOCUMENT_PREFIX).ok_or_else(not_a_name)?;
        let (pod, path) = rest.split_once(":path:").ok_or_else(not_a_name)?;
        if pod.is_empty() {
            return Err(not_a_name());
        }
        Ok(Self {
            name: name.to_string(),
            pod: pod.to_string(),
            path: path.to_string(),
            graph: NamedNode::new(name).map_err(|_| not_a_name())?,
        })
    }

    fn is_container(&self) -> bool {
        self.path.is_empty() || self.path.ends_with('/')
    }

    fn region(&self) -> Region {
        governing_region(&self.pod, &self.name)
    }

    /// The container the document is a member of.
    fn container(&self) -> String {
        let trimmed = self.path.trim_end_matches('/');
        let parent = match trimmed.rfind('/') {
            Some(i) => &trimmed[..=i],
            None => "",
        };
        format!("{DOCUMENT_PREFIX}{}:path:{parent}", self.pod)
    }

    fn container_region(&self) -> Region {
        governing_region(&self.pod, &self.container())
    }

    /// Refuse unless `capability` grants `mode` on `region`. The words name the request's own
    /// target and the mode, and nothing about what the pod holds.
    fn require(&self, capability: &Capability, mode: Mode, region: &Region) -> Result<()> {
        if permits(capability, mode, region) {
            Ok(())
        } else {
            Err(Error::Denied(
                format!(
                    "{} needs {} access, which this request does not have",
                    self.name,
                    mode.word()
                )
                .into(),
            ))
        }
    }
}

/// The last write time of `graph`, from the pod store's default graph.
fn modified(store: &Store, graph: &NamedNode) -> Result<Option<u64>> {
    let predicate = NamedNodeRef::new_unchecked(MODIFIED);
    for quad in store.quads_for_pattern(
        Some(graph.as_ref().into()),
        Some(predicate),
        None,
        Some(GraphNameRef::DefaultGraph),
    ) {
        let quad = quad.map_err(storage)?;
        if let Term::Literal(literal) = quad.object {
            return Ok(literal.value().parse().ok());
        }
    }
    Ok(None)
}

fn storage(error: StorageError) -> Error {
    Error::Unavailable(format!("the pod's store failed: {error}"))
}

/// The triples of one document's graph.
fn triples_of(store: &Store, graph: &NamedNode) -> Result<Vec<Triple>> {
    store
        .quads_for_pattern(None, None, None, Some(graph.as_ref().into()))
        .map(|quad| quad.map(Triple::from).map_err(storage))
        .collect()
}

/// The faces this mount serves, by `as`.
fn face(requested: Option<&str>) -> Result<&'static str> {
    match requested.map(media_base).as_deref() {
        None | Some(TURTLE) => Ok(TURTLE),
        Some(JSON_LD) => Ok(JSON_LD),
        Some(other) => Err(Error::InvalidArgument {
            name: ARG_AS.to_string(),
            detail: format!(
                "not acceptable: {other} is not served; a document is served as {TURTLE} or \
                 {JSON_LD}"
            ),
        }),
    }
}

/// A media type without its parameters, in lower case: RFC 9110, section 8.3.1, "The type and
/// subtype tokens are case-insensitive."
fn media_base(media: &str) -> String {
    media
        .split(';')
        .next()
        .unwrap_or(media)
        .trim()
        .to_ascii_lowercase()
}

/// Serialize one document's triples in `face`. The same stored triples give the same bytes:
/// they are sorted first. The blank-node labels are the stored ones, which do not change
/// between writes, so they are kept as they are (`|_| true`): relabeling tied nodes one at a
/// time costs quadratic time in their number, on every read. Sending the same body again
/// stores new labels, and so gives a new `ETag`.
fn serialize(triples: Vec<Triple>, face: &str) -> Result<Vec<u8>> {
    let triples = ikigai_rdf::canonical_triples(triples, |_| true);
    if face == JSON_LD {
        let dataset: oxrdf::Dataset = triples
            .into_iter()
            .map(|t| t.in_graph(GraphName::DefaultGraph))
            .collect();
        ikigai_jsonld::from_rdf(&dataset)
            .map(String::into_bytes)
            .map_err(|e| {
                Error::Endpoint(format!("the document could not be written as JSON-LD: {e}"))
            })
    } else {
        ikigai_rdf::serialize_turtle(triples, &Default::default())
    }
}

/// The strong `ETag` of `bytes` served as `face`: the rule ikigai-web 0.8.2 uses for every
/// answer it serves (`"<hex of blake3(canonical type, 0x00, content id)>"`), so the tag a
/// client was sent is the one a condition is compared with.
pub fn etag(face: &str, bytes: &[u8]) -> String {
    let mut hasher = ContentHasher::new();
    hasher.update(ReprType::new(face).canonical().as_bytes());
    hasher.update(&[0]);
    hasher.update(ikigai_core::ContentId::of(bytes).as_bytes());
    let id = hasher.finish().to_string();
    format!("\"{}\"", id.trim_start_matches("b3:"))
}

/// Parse a body of `content_type` into the triples of a document at `base`. The size is
/// checked by the caller, the nesting here, both before the parser runs.
fn parse(body: &[u8], content_type: &str, base: &str) -> Result<Vec<Triple>> {
    let format = match media_base(content_type).as_str() {
        TURTLE => RdfFormat::Turtle,
        JSON_LD => RdfFormat::from_media_type(JSON_LD).expect("ld+json is a known media type"),
        other => {
            return Err(Error::InvalidArgument {
                name: ARG_CONTENT_TYPE.to_string(),
                detail: format!(
                    "unsupported: a document is written as {TURTLE} or {JSON_LD}, not {other}"
                ),
            })
        }
    };
    if format == RdfFormat::Turtle {
        ikigai_rdf::check_turtle_nesting(&String::from_utf8_lossy(body), ARG_CONTENT)?;
        check_declared_bytes(turtle_declarations(body), base)?;
        return read(body, format, base);
    }
    ikigai_jsonld::check_json_nesting(body, ARG_CONTENT)?;
    let declared = check_context_terms(body)?;
    check_declared_bytes(declared, base)?;
    // JSON-LD's expansion recurses once per nested object, so it runs on a thread with the
    // stack ikigai-jsonld sizes for its bound. No document loader is given to the parser, so
    // a remote context is never fetched: it is refused as a parse error.
    let (body, base) = (body.to_vec(), base.to_string());
    std::thread::Builder::new()
        .name("ikigai-solid-jsonld".into())
        .stack_size(ikigai_jsonld::JSON_LD_STACK)
        .spawn(move || read(&body, format, &base))
        .map_err(|e| Error::Unavailable(format!("no thread to parse the document on: {e}")))?
        .join()
        .map_err(|_| Error::Endpoint("the JSON-LD parser stopped".to_string()))?
}

/// Refuse a JSON-LD body that serde_json cannot read, as unreadable, and one whose `@context`
/// values define more than [`MAX_CONTEXT_TERMS`] terms in total. Returns what the contexts
/// declare, for [`check_declared_bytes`].
///
/// The parser reads as it goes, so it expands a context before it reaches a later error: a
/// body that is not JSON never reaches it. The terms are counted while the body is read, not
/// from a finished map, so a repeated key counts each time it is written, at every depth, and
/// a key written with escapes is the key it spells. The nesting is bounded before this runs.
fn check_context_terms(body: &[u8]) -> Result<Declared> {
    let mut reader = serde_json::Deserializer::from_slice(body);
    let declared = serde::de::DeserializeSeed::deserialize(Walk(Within::Plain), &mut reader)
        .and_then(|declared| reader.end().map(|()| declared))
        .map_err(|e| Error::InvalidArgument {
            name: ARG_CONTENT.to_string(),
            detail: format!("unreadable: the body is not valid JSON: {e}"),
        })?;
    if declared.count > MAX_CONTEXT_TERMS {
        return Err(Error::OverBudget {
            detail: format!(
                "a JSON-LD document's contexts may define at most {MAX_CONTEXT_TERMS} terms, \
                 and this body defines {}; nothing was written",
                declared.count
            ),
        });
    }
    Ok(declared)
}

/// What a body's declarations hold before any triple is read: how many there are, and the
/// bytes of their addresses. In JSON-LD a declaration is a term, `@vocab` or `@base` of a
/// context (every key of a context is counted); in Turtle an `@prefix`, `PREFIX`, `@base` or
/// `BASE`.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
struct Declared {
    count: usize,
    bytes: usize,
}

impl Declared {
    fn add(self, other: Declared) -> Declared {
        Declared {
            count: self.count.saturating_add(other.count),
            bytes: self.bytes.saturating_add(other.bytes),
        }
    }
}

/// Where in a JSON-LD body [`Walk`] is reading.
#[derive(Clone, Copy)]
enum Within {
    /// Outside every context.
    Plain,
    /// A `@context` value: each key of an object is a declaration.
    Context,
    /// Inside a context's term definition: its strings are address bytes, and a `@context`
    /// key in it is a scoped context.
    Definition,
}

/// Counts a JSON-LD body's declarations as serde_json reads it.
struct Walk(Within);

impl<'de> serde::de::DeserializeSeed<'de> for Walk {
    type Value = Declared;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Declared, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for Walk {
    type Value = Declared;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> std::result::Result<Declared, E> {
        Ok(Declared::default())
    }

    fn visit_i64<E>(self, _: i64) -> std::result::Result<Declared, E> {
        Ok(Declared::default())
    }

    fn visit_u64<E>(self, _: u64) -> std::result::Result<Declared, E> {
        Ok(Declared::default())
    }

    fn visit_f64<E>(self, _: f64) -> std::result::Result<Declared, E> {
        Ok(Declared::default())
    }

    fn visit_unit<E>(self) -> std::result::Result<Declared, E> {
        Ok(Declared::default())
    }

    fn visit_str<E>(self, text: &str) -> std::result::Result<Declared, E> {
        // A string in a context is an address (or, at a context's top, a remote context's,
        // which the parser refuses): counted too much rather than too little.
        Ok(match self.0 {
            Within::Plain => Declared::default(),
            Within::Context | Within::Definition => Declared {
                count: 0,
                bytes: text.len(),
            },
        })
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        mut items: A,
    ) -> std::result::Result<Declared, A::Error> {
        let mut declared = Declared::default();
        while let Some(item) = items.next_element_seed(Walk(self.0))? {
            declared = declared.add(item);
        }
        Ok(declared)
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut members: A,
    ) -> std::result::Result<Declared, A::Error> {
        let mut declared = Declared::default();
        // serde_json hands each key unescaped, so `"\u0040context"` is `@context` here.
        while let Some(key) = members.next_key::<String>()? {
            let within = match self.0 {
                Within::Plain if key == "@context" => Within::Context,
                Within::Plain => Within::Plain,
                Within::Context => {
                    declared = declared.add(Declared {
                        count: 1,
                        bytes: key.len(),
                    });
                    // `@context` inside a context is not a term; it is read as one anyway.
                    if key == "@context" {
                        Within::Context
                    } else {
                        Within::Definition
                    }
                }
                Within::Definition => {
                    declared = declared.add(Declared {
                        count: 0,
                        bytes: key.len(),
                    });
                    if key == "@context" {
                        Within::Context
                    } else {
                        Within::Definition
                    }
                }
            };
            declared = declared.add(members.next_value_seed(Walk(within))?);
        }
        Ok(declared)
    }
}

/// Refuse a body whose declarations, with the document's own address, could hold more than
/// [`MAX_DECLARED_BYTES`] once resolved: their number times the bytes of their addresses.
fn check_declared_bytes(declared: Declared, base: &str) -> Result<()> {
    let count = declared.count.saturating_add(1);
    let bytes = declared.bytes.saturating_add(base.len());
    if count.saturating_mul(bytes) > MAX_DECLARED_BYTES {
        return Err(Error::OverBudget {
            detail: format!(
                "a document's declarations may hold at most {MAX_DECLARED_BYTES} bytes once \
                 resolved, and this body's {} declarations of {} address bytes could hold \
                 more; nothing was written",
                declared.count, bytes
            ),
        });
    }
    Ok(())
}

/// The declarations of a Turtle body, found as `ikigai_rdf::check_turtle_nesting` reads it:
/// past comments, strings and addresses. A declaration is the word `prefix` or `base`, in any
/// letter case, with or without `@`, that is not part of a longer name; its address is the next
/// `<…>`, with or without space before it. When in doubt the scan counts too much (a word
/// `base` after a `.` inside a local name counts, and so does a language tag `@base`), never
/// too little.
fn turtle_declarations(body: &[u8]) -> Declared {
    #[derive(Clone, Copy, PartialEq)]
    enum At {
        Code,
        /// After a `\` in code: a local name may escape a quote or a `#` (`p:it\'s`), which
        /// then opens no string and no comment.
        CodeEscaped,
        /// After one `<` in code: a second makes `<<`, anything else starts an address.
        Lt,
        Iri,
        IriEscaped,
        Comment,
        /// After `n` opening quotes `q`.
        Quotes(u8, u8),
        Short(u8),
        ShortEscaped(u8),
        /// A long string closed by three `q`; `run` of them seen so far.
        Long(u8, u8),
        LongEscaped(u8),
    }
    // Bytes that continue a name, so that a word touching them is not a keyword. `.` is not
    // one: `<c>.PREFIX` declares.
    let continues = |b: u8| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'%' | b'\\') || b >= 0x80
    };
    let mut declared = Declared::default();
    // Whether a declaration waits for its address.
    let mut pending = false;
    let mut iri = 0usize;
    let mut at = At::Code;
    let mut i = 0;
    while i < body.len() {
        let b = body[i];
        at = match at {
            At::Code => match b {
                b'\\' => At::CodeEscaped,
                b'<' => At::Lt,
                b'#' => At::Comment,
                b'"' | b'\'' => At::Quotes(b, 1),
                _ => {
                    for word in [&b"prefix"[..], &b"base"[..]] {
                        let end = i + word.len();
                        if end <= body.len()
                            && body[i..end].eq_ignore_ascii_case(word)
                            && (i == 0 || !continues(body[i - 1]))
                            // After an `@` the word ends at the first byte no language tag
                            // may hold, so `@prefixé:<>` declares `é:`.
                            && ((i > 0 && body[i - 1] == b'@')
                                || body.get(end).is_none_or(|&next| !continues(next)))
                        {
                            declared.count = declared.count.saturating_add(1);
                            pending = true;
                        }
                    }
                    At::Code
                }
            },
            At::CodeEscaped => At::Code,
            At::Lt if b == b'<' => At::Code,
            At::Lt | At::Iri | At::IriEscaped if b == b'>' && at != At::IriEscaped => {
                if pending {
                    declared.bytes = declared.bytes.saturating_add(iri);
                    pending = false;
                }
                iri = 0;
                At::Code
            }
            At::Lt | At::Iri | At::IriEscaped => {
                iri += 1;
                if b == b'\\' && at != At::IriEscaped {
                    At::IriEscaped
                } else {
                    At::Iri
                }
            }
            At::Comment if b == b'\n' || b == b'\r' => At::Code,
            At::Comment => At::Comment,
            At::Quotes(q, 1) if b == q => At::Quotes(q, 2),
            At::Quotes(q, 2) if b == q => At::Long(q, 0),
            // Two quotes and something else: an empty string, then code again.
            At::Quotes(_, 2) => {
                at = At::Code;
                continue;
            }
            At::Quotes(q, _) | At::Short(q) if b == b'\\' => At::ShortEscaped(q),
            At::Quotes(q, _) | At::Short(q) if b == q => At::Code,
            At::Quotes(q, _) | At::Short(q) | At::ShortEscaped(q) => At::Short(q),
            At::Long(q, _) if b == b'\\' => At::LongEscaped(q),
            At::Long(q, 2) if b == q => At::Code,
            At::Long(q, run) if b == q => At::Long(q, run + 1),
            At::Long(q, _) | At::LongEscaped(q) => At::Long(q, 0),
        };
        i += 1;
    }
    // An address left open is counted to the end of the body.
    if pending {
        declared.bytes = declared.bytes.saturating_add(iri);
    }
    declared
}

fn read(body: &[u8], format: RdfFormat, base: &str) -> Result<Vec<Triple>> {
    let parser = RdfParser::from_format(format)
        .with_base_iri(base)
        .map_err(|e| Error::Endpoint(format!("the document's address is not a base: {e}")))?;
    let mut triples = Vec::new();
    let mut cost = 0usize;
    for quad in parser.for_slice(body) {
        let quad: Quad = quad.map_err(|e| Error::InvalidArgument {
            name: ARG_CONTENT.to_string(),
            detail: format!("unreadable: the body is not valid RDF: {e}"),
        })?;
        if quad.graph_name != GraphName::DefaultGraph {
            return Err(Error::InvalidArgument {
                name: ARG_CONTENT.to_string(),
                detail: "unsupported: a document holds one graph, and this body names another"
                    .to_string(),
            });
        }
        cost = cost
            .saturating_add(TRIPLE_COST)
            .saturating_add(term_bytes(&quad));
        if cost > MAX_PARSED_BYTES {
            return Err(Error::OverBudget {
                detail: format!(
                    "a document may take at most {MAX_PARSED_BYTES} bytes once read, and this \
                     body takes more; nothing was written"
                ),
            });
        }
        triples.push(Triple::from(quad));
    }
    Ok(triples)
}

/// The bytes of a quad's terms, as they are held once parsed.
fn term_bytes(quad: &Quad) -> usize {
    let subject = match &quad.subject {
        oxrdf::NamedOrBlankNode::NamedNode(node) => node.as_str().len(),
        oxrdf::NamedOrBlankNode::BlankNode(node) => node.as_str().len(),
    };
    let object = match &quad.object {
        Term::NamedNode(node) => node.as_str().len(),
        Term::BlankNode(node) => node.as_str().len(),
        Term::Literal(literal) => {
            literal.value().len()
                + literal.language().map_or(0, str::len)
                + literal.datatype().as_str().len()
        }
        #[allow(unreachable_patterns)]
        _ => quad.object.to_string().len(),
    };
    subject + quad.predicate.as_str().len() + object
}

/// A write condition, as `If-Match` or `If-None-Match` carries it.
enum Condition {
    Any,
    Tags(Vec<EntityTag>),
}

/// One entity tag of a list: whether it is weak, and its opaque part with its quotes.
struct EntityTag {
    weak: bool,
    opaque: String,
}

impl Condition {
    /// RFC 9110, section 13.1.1: `If-Match = "*" / #entity-tag`, and section 8.8.3:
    /// `entity-tag = [ weak ] opaque-tag`, `opaque-tag = DQUOTE *etagc DQUOTE`,
    /// `etagc = %x21 / %x23-7E / obs-text`. A comma may be inside a tag, so the list is read
    /// tag by tag rather than split on commas. `*` inside a list, an unquoted tag and a list
    /// with no tag are refused.
    fn parse(arg: &str, value: &str) -> Result<Self> {
        let malformed = |why: &str| Error::InvalidArgument {
            name: arg.to_string(),
            detail: format!("malformed: {why}; send * or a list of quoted entity tags"),
        };
        if value.trim_matches([' ', '\t']) == "*" {
            return Ok(Self::Any);
        }
        let bytes = value.as_bytes();
        let mut tags = Vec::new();
        let mut i = 0;
        let skip_ows = |i: &mut usize| {
            while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t') {
                *i += 1;
            }
        };
        loop {
            skip_ows(&mut i);
            if i == bytes.len() {
                break;
            }
            if bytes[i] == b',' {
                // RFC 9110, section 5.6.1.2: empty list elements are ignored.
                i += 1;
                continue;
            }
            let weak = bytes[i..].starts_with(b"W/");
            if weak {
                i += 2;
            }
            match bytes.get(i) {
                Some(b'"') => {}
                Some(b'*') => return Err(malformed("* stands alone, never in a list")),
                _ => return Err(malformed("an entity tag is quoted")),
            }
            let open = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if !(bytes[i] == 0x21 || bytes[i] >= 0x23) || bytes[i] == 0x7F {
                    return Err(malformed("an entity tag holds a character it may not"));
                }
                i += 1;
            }
            if i == bytes.len() {
                return Err(malformed("an entity tag is not closed"));
            }
            i += 1;
            tags.push(EntityTag {
                weak,
                opaque: value[open..i].to_string(),
            });
            skip_ows(&mut i);
            match bytes.get(i) {
                None => break,
                Some(b',') => i += 1,
                Some(_) => return Err(malformed("entity tags are separated by commas")),
            }
        }
        if tags.is_empty() {
            return Err(malformed("the list holds no entity tag"));
        }
        Ok(Self::Tags(tags))
    }

    fn lists_tags(&self) -> bool {
        matches!(self, Self::Tags(_))
    }

    /// Whether the current document matches. `If-Match` uses strong comparison (RFC 9110,
    /// section 13.1.1: "An origin server MUST use the strong comparison function when comparing
    /// entity tags for If-Match"), so a weak tag never matches. `If-None-Match` uses weak
    /// comparison (section 13.1.2: "A recipient MUST use the weak comparison function when
    /// comparing entity tags for If-None-Match"), so `W/"<current>"` matches.
    fn matches(&self, current: Option<&[String]>, strong: bool) -> bool {
        match (self, current) {
            (_, None) => false,
            (Self::Any, Some(_)) => true,
            (Self::Tags(tags), Some(current)) => tags
                .iter()
                .any(|tag| (!strong || !tag.weak) && current.contains(&tag.opaque)),
        }
    }
}

struct Conditions {
    if_match: Option<Condition>,
    if_none_match: Option<Condition>,
}

impl Conditions {
    /// No condition, as for a read.
    fn none() -> Self {
        Self {
            if_match: None,
            if_none_match: None,
        }
    }

    fn of(inv: &Invocation<'_>) -> Result<Self> {
        Ok(Self {
            if_match: inv
                .optional_str(ARG_IF_MATCH)?
                .map(|value| Condition::parse(ARG_IF_MATCH, value))
                .transpose()?,
            if_none_match: inv
                .optional_str(ARG_IF_NONE_MATCH)?
                .map(|value| Condition::parse(ARG_IF_NONE_MATCH, value))
                .transpose()?,
        })
    }

    /// Whether a condition lists tags, so the current tags must be built. `*` needs only
    /// whether the document exists.
    fn lists_tags(&self) -> bool {
        [&self.if_match, &self.if_none_match]
            .into_iter()
            .flatten()
            .any(Condition::lists_tags)
    }

    /// Check against the current document's tags, one per face (`None` when it does not exist).
    fn check(&self, name: &str, current: Option<&[String]>) -> Result<()> {
        if let Some(condition) = &self.if_match {
            if !condition.matches(current, true) {
                return Err(Error::Conflict(format!(
                    "{name} has changed or does not exist, so the If-Match condition failed; \
                     nothing was written"
                )));
            }
        }
        if let Some(condition) = &self.if_none_match {
            if condition.matches(current, false) {
                return Err(Error::Conflict(format!(
                    "{name} matches the If-None-Match condition; nothing was written"
                )));
            }
        }
        Ok(())
    }
}

/// An error inside a store transaction: the store's, or the request's own refusal.
enum TxError {
    Storage(StorageError),
    Refused(Error),
}

impl From<StorageError> for TxError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<TxError> for Error {
    fn from(error: TxError) -> Self {
        match error {
            TxError::Storage(error) => storage(error),
            TxError::Refused(error) => error,
        }
    }
}

/// Inside a transaction: whether the document exists, and its current tags when asked.
fn current_in(
    txn: &Transaction<'_>,
    graph: &NamedNode,
    tags: bool,
) -> std::result::Result<Option<Vec<String>>, TxError> {
    let predicate = NamedNodeRef::new_unchecked(MODIFIED);
    let subject: NamedOrBlankNodeRef<'_> = graph.as_ref().into();
    let exists = txn
        .quads_for_pattern(
            Some(subject),
            Some(predicate),
            None,
            Some(GraphNameRef::DefaultGraph),
        )
        .next()
        .transpose()?
        .is_some();
    if !exists {
        return Ok(None);
    }
    if !tags {
        return Ok(Some(Vec::new()));
    }
    let triples = txn
        .quads_for_pattern(None, None, None, Some(graph.as_ref().into()))
        .map(|quad| quad.map(Triple::from))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut current = Vec::new();
    for face in [TURTLE, JSON_LD] {
        let bytes = serialize(triples.clone(), face).map_err(TxError::Refused)?;
        current.push(etag(face, &bytes));
    }
    Ok(Some(current))
}

/// Remove the document's triples and its time, inside a transaction.
fn clear_in(txn: &mut Transaction<'_>, graph: &NamedNode) -> std::result::Result<(), TxError> {
    txn.clear_graph(graph.as_ref())?;
    let predicate = NamedNodeRef::new_unchecked(MODIFIED);
    let subject: NamedOrBlankNodeRef<'_> = graph.as_ref().into();
    let times: Vec<Quad> = txn
        .quads_for_pattern(
            Some(subject),
            Some(predicate),
            None,
            Some(GraphNameRef::DefaultGraph),
        )
        .collect::<std::result::Result<_, _>>()?;
    for quad in &times {
        txn.remove(quad);
    }
    Ok(())
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Matches every name under [`DOCUMENT_PREFIX`], the empty path (a pod's root) included.
struct DocumentGrammar;

impl Grammar for DocumentGrammar {
    fn match_iri(&self, iri: &Iri) -> Option<Bindings> {
        let rest = iri.as_str().strip_prefix(DOCUMENT_PREFIX)?;
        let (pod, path) = rest.split_once(":path:")?;
        let mut bindings = Bindings::new();
        bindings.insert("pod", pod);
        bindings.insert("path", path);
        Some(bindings)
    }

    fn pattern(&self) -> String {
        format!("{DOCUMENT_PREFIX}{{pod}}:path:{{path}}")
    }
}

struct DocumentEndpoint(Documents);

impl DocumentEndpoint {
    fn source(&self, inv: &Invocation<'_>, target: &Target) -> Result<Representation> {
        let face = face(inv.optional_str(ARG_AS)?)?;
        let pod = self.0.pod(&target.pod)?;
        if modified(pod.handle(), &target.graph)?.is_none() {
            return Err(Error::NotFound(format!("{} does not exist", target.name)));
        }
        let bytes = serialize(triples_of(pod.handle(), &target.graph)?, face)?;
        Ok(Representation::new(ReprType::new(face), bytes))
    }

    async fn body(inv: &Invocation<'_>) -> Result<Vec<u8>> {
        let too_large = |seen: usize| Error::OverBudget {
            detail: format!(
                "a document may hold at most {MAX_DOCUMENT_BYTES} bytes, and this body has at \
                 least {seen}; nothing was written"
            ),
        };
        match inv.request.args.get(ARG_CONTENT) {
            Some(ArgRef::Inline(bytes)) if bytes.len() > MAX_DOCUMENT_BYTES => {
                Err(too_large(bytes.len()))
            }
            Some(ArgRef::Inline(bytes)) => Ok(bytes.clone()),
            Some(_) => {
                let body = inv.content_body(ARG_CONTENT).await?;
                match body.collect(MAX_DOCUMENT_BYTES).await {
                    Ok(bytes) => Ok(bytes.to_vec()),
                    Err(Error::OverBudget { .. }) => Err(too_large(MAX_DOCUMENT_BYTES + 1)),
                    Err(other) => Err(other),
                }
            }
            None => Err(Error::MissingArgument(ARG_CONTENT.to_string())),
        }
    }

    async fn sink(
        &self,
        inv: &Invocation<'_>,
        target: &Target,
        base: &str,
        conditions: Conditions,
    ) -> Result<Representation> {
        let body = Self::body(inv).await?;
        // Solid Protocol 0.11.0, section 2.1: "Server MUST reject PUT, POST, and PATCH requests
        // that contain content but lack the Content-Type header field, with a status code of
        // 400." A request with no content and no type writes an empty document.
        let content_type = match inv.optional_str(ARG_CONTENT_TYPE)? {
            Some(content_type) => content_type.to_string(),
            None if body.is_empty() => TURTLE.to_string(),
            None => {
                return Err(Error::InvalidArgument {
                    name: ARG_CONTENT_TYPE.to_string(),
                    detail: format!("missing: say the body's type, {TURTLE} or {JSON_LD}"),
                })
            }
        };
        let triples = parse(&body, &content_type, base)?;
        // A stored document has both faces: build the JSON-LD one before the write, and refuse
        // a body it cannot be built from (an `rdf:JSON` literal that is not JSON, say). The
        // Turtle face is built from any triples.
        serialize(triples.clone(), JSON_LD).map_err(|e| Error::InvalidArgument {
            name: ARG_CONTENT.to_string(),
            detail: format!("unsupported: this body cannot be served as {JSON_LD}: {e}"),
        })?;
        let pod = self.0.pod(&target.pod)?;
        let (graph, name, capability) = (
            target.graph.clone(),
            target.name.clone(),
            inv.capability.clone(),
        );
        let container = target.container_region();
        let check_name = target.name.clone();
        let check = Target::parse(&check_name)?;
        let created = pod
            .writer
            .write(move |txn| -> std::result::Result<bool, TxError> {
                let current = current_in(txn, &graph, conditions.lists_tags())?;
                // Creating needs Append on the container as well (WAC 1.0.0: "Creating a new
                // resource requires acl:Append and/or acl:Write access to the container as well as
                // acl:Write access to the (new) resource"). Write on the document was checked
                // before the store was opened.
                if current.is_none() {
                    check
                        .require(&capability, Mode::Append, &container)
                        .map_err(TxError::Refused)?;
                }
                conditions
                    .check(&name, current.as_deref())
                    .map_err(TxError::Refused)?;
                clear_in(txn, &graph)?;
                let graph_name = GraphName::NamedNode(graph.clone());
                for triple in &triples {
                    txn.insert(&triple.clone().in_graph(graph_name.clone()));
                }
                txn.insert(&Quad::new(
                    graph.clone(),
                    NamedNode::new_unchecked(MODIFIED),
                    Literal::new_typed_literal(
                        now_millis().to_string(),
                        NamedNode::new_unchecked(XSD_INTEGER),
                    ),
                    GraphName::DefaultGraph,
                ));
                Ok(current.is_none())
            })?;
        let verb = if created { "created" } else { "replaced" };
        Ok(ack(format!("{verb} {}", target.name)))
    }

    fn delete(&self, target: &Target, conditions: Conditions) -> Result<Representation> {
        let pod = self.0.pod(&target.pod)?;
        let (graph, name) = (target.graph.clone(), target.name.clone());
        pod.writer
            .write(move |txn| -> std::result::Result<(), TxError> {
                let current = current_in(txn, &graph, conditions.lists_tags())?;
                if current.is_none() {
                    return Err(TxError::Refused(Error::NotFound(format!(
                        "{name} does not exist"
                    ))));
                }
                conditions
                    .check(&name, current.as_deref())
                    .map_err(TxError::Refused)?;
                clear_in(txn, &graph)
            })?;
        Ok(ack(format!("deleted {}", target.name)))
    }
}

fn ack(text: String) -> Representation {
    Representation::new(ReprType::new("text/plain;charset=utf-8"), text.into_bytes())
}

#[async_trait]
impl Endpoint for DocumentEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let target = Target::parse(inv.request.target.as_str())?;
        let verb = inv.request.verb;
        // Every check that does not depend on what the pod holds comes first, in this order:
        // the caller's authority, then whether this server serves the name at all. Neither
        // opens a store, so neither can tell whether the document exists.
        let region = target.region();
        match verb {
            Verb::Source => target.require(inv.capability, Mode::Read, &region)?,
            Verb::Sink => target.require(inv.capability, Mode::Write, &region)?,
            Verb::Delete => {
                target.require(inv.capability, Mode::Write, &region)?;
                target.require(inv.capability, Mode::Write, &target.container_region())?;
            }
            other => {
                return Err(Error::Unsupported {
                    verb: Some(other),
                    detail: format!("a document answers Source, Sink and Delete, not {other:?}"),
                })
            }
        }
        // Write conditions are read for a write and a delete only: a read ignores them, so a
        // malformed one cannot refuse it. A condition that lists tags also needs Read: a tag
        // is a hash of the content, so with Write alone a caller could test guesses with
        // If-Match, free when wrong. `*` tells only whether the document exists, which Write
        // alone may learn.
        let conditions = if verb == Verb::Source {
            Conditions::none()
        } else {
            Conditions::of(inv)?
        };
        if conditions.lists_tags() {
            target.require(inv.capability, Mode::Read, &region)?;
        }
        let base = self.0.known(&target)?;
        if target.is_container() {
            return Err(Error::Unsupported {
                verb: Some(verb),
                detail: format!(
                    "{} is a container, and containers are not served yet (ledger #5429)",
                    target.name
                ),
            });
        }
        match verb {
            Verb::Source => self.source(inv, &target),
            Verb::Sink => self.sink(inv, &target, &base, conditions).await,
            _ => self.delete(&target, conditions),
        }
    }

    fn name(&self) -> &str {
        "solid-document"
    }

    fn describe(&self) -> Description {
        let pod = || {
            ArgSpec::new("pod")
                .summary("the pod's key")
                .class(XSD_STRING)
                .binding()
        };
        let path = || {
            ArgSpec::new("path")
                .summary("the document's path in the pod, percent-encoding kept")
                .class(XSD_STRING)
                .binding()
        };
        let if_match = || {
            ArgSpec::new(ARG_IF_MATCH)
                .summary("write only while the document's ETag, in either face, is one of these (strong comparison; listing tags also needs urn:cap:solid:read); * while it exists")
                .class(XSD_STRING)
                .optional()
        };
        let if_none_match = || {
            ArgSpec::new(ARG_IF_NONE_MATCH)
                .summary(
                    "write only while no face's ETag is one of these (weak comparison; listing \
                     tags also needs urn:cap:solid:read); * while it does not exist",
                )
                .class(XSD_STRING)
                .optional()
        };
        Description::new("solid-document")
            .title("A Solid pod's RDF documents")
            .summary(
                "One named graph per document, one store per pod. Source serves text/turtle (the \
                 default) or application/ld+json; Sink replaces or creates a document from a \
                 body in either, at most 16 MiB; Delete removes it. Scopes are \
                 urn:cap:solid:{mode}:inherited:{container} on the region that governs the \
                 document; Write includes Append.",
            )
            .verb(Verb::Source)
            .verb(Verb::Sink)
            .verb(Verb::Delete)
            .output(TURTLE)
            .output(JSON_LD)
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("read a document")
                    .requires("urn:cap:solid:read:*")
                    .input(pod())
                    .input(path())
                    .input(
                        ArgSpec::new(ARG_AS)
                            .summary("the face: text/turtle (the default) or application/ld+json")
                            .class(XSD_STRING)
                            .one_of([TURTLE, JSON_LD])
                            .optional(),
                    )
                    .output(TURTLE)
                    .output(JSON_LD)
                    .fails(FailureClass::Denied)
                    .fails(FailureClass::Permanent)
                    .fails(FailureClass::Transient),
            )
            .action(
                ActionSpec::new(Verb::Sink)
                    .summary("create or replace a document")
                    // Write on the document always; Append on the container when creating,
                    // which Write also grants, so the family every caller needs is Write's.
                    .requires("urn:cap:solid:write:*")
                    .input(pod())
                    .input(path())
                    .input(
                        ArgSpec::new(ARG_CONTENT)
                            .summary(
                                "the document, text/turtle or application/ld+json, at most 16 MiB",
                            )
                            .class(XSD_STRING),
                    )
                    .input(
                        ArgSpec::new(ARG_CONTENT_TYPE)
                            .summary("the body's media type")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(if_match())
                    .input(if_none_match())
                    .output("text/plain;charset=utf-8")
                    .fails(FailureClass::Denied)
                    .fails(FailureClass::Permanent)
                    .fails(FailureClass::OverBudget)
                    .fails(FailureClass::Transient),
            )
            .action(
                ActionSpec::new(Verb::Delete)
                    .summary("delete a document")
                    .requires("urn:cap:solid:write:*")
                    .input(pod())
                    .input(path())
                    .input(if_match())
                    .input(if_none_match())
                    .output("text/plain;charset=utf-8")
                    .fails(FailureClass::Denied)
                    .fails(FailureClass::Permanent)
                    .fails(FailureClass::Transient),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_set_of_stores_in_use_is_refused_in_plain_words() {
        let dir = tempfile::tempdir().unwrap();
        let map = NameMap::by_host(&[
            ("alice", "alice.pods.example", &[][..]),
            ("bob", "bob.pods.example", &[]),
        ])
        .unwrap();
        let limits = Limits {
            max_open: 1,
            idle: Duration::from_secs(3600),
        };
        let documents = Documents::with_limits(map, dir.path(), limits).unwrap();
        // Holding alice's store is what a request in progress does.
        let _alice = documents.pod("alice").unwrap();
        let refused = documents.pod("bob").err().expect("refused");
        assert_eq!(
            refused.to_string(),
            "unavailable: all 1 open pod stores are in use; try again shortly"
        );
    }
}

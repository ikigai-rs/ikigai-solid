//! A pod's documents and folders: `Source`, `Sink` and `Delete` on
//! `urn:solid:document:pod:{pod}:path:{path}` (build item B2: RDF documents in part 1, stored
//! files in part 2; build item B3, part 1: folders), and `Source` on a folder's list of members,
//! `urn:solid:containment:pod:{pod}:path:{path}`.
//!
//! **One store per pod** (the note's decisions 13 and 19). [`Documents`] owns one ikigai-store
//! [`DurableStore`] per pod as a library value, in `{root}/{pod_directory(pod)}/store` under a
//! root the operator names, and the pod's files' bytes beside it in `content/` ([`crate::file`]). A pod's store is opened when a request for it arrives and closed
//! when it has been idle ([`Limits::idle`]), and at most [`Limits::max_open`] are open at once.
//! A pod the [`NameMap`] does not hold is refused before any directory is made, and the map's
//! own rules on pod keys (one segment, no `/`, `:`, `.` or `..`) keep every directory under the
//! root. ikigai-store 0.7.3 leaves an old log behind on each opening (ledger #5439), so a store
//! stays open across requests rather than being opened for each.
//!
//! **One named graph per RDF document**, named by the document's own name. The time of each
//! document's last write is kept beside it in the pod store's default graph, which no request
//! reads or writes, and is what makes a document exist (an empty document has no triples).
//!
//! **A body that is not RDF is a stored file**: its bytes go to the pod's content store, and
//! the default graph records which bytes, their type and their length, in the same store update
//! as the last write's time. It is served only as the type it was stored with. Replacing a
//! document of one kind with the other removes everything of the old one.
//!
//! **A folder** (a "container" in the Solid documents) is a name whose path is empty (the pod's
//! root) or ends in `/`. Its own triples are stored as an RDF document's are, and are all that
//! is stored of it (the note's "A container is a composition"). Its list of members is worked
//! out from the names in the store when it is read, and is never stored or written. Writing a
//! document creates the folders above it that are missing, in the same store update. The list's
//! golden thread is its own name; a write that creates or deletes a member cuts it through the
//! hook a host gives [`Documents::on_cut`], since an endpoint cannot cut a thread itself. Every
//! write gives that hook the document's own name too, so that every kernel mounting the pods
//! cuts it, not only the one that took the write.
//!
//! **Who may** (the note's "Scopes keyed by the governing region"). A request is checked as the
//! (region, mode) pairs it needs, each as the exact scope
//! `urn:cap:solid:{mode}:inherited:{container}` or `urn:cap:solid:{mode}:own:{resource}`. A
//! resource with its own access list is governed by it, any other by the nearest folder above
//! it with one, else by the root ([`crate::acl::governing_region`], ledger #5432). Each check
//! first runs before any store is opened, on every region that could govern the name, and then
//! on the exact one once the store says which lists it holds. A write or a delete is checked
//! once more with the pod's lock held, since a body may take minutes to arrive and a list may
//! go meanwhile. Write includes Append.
//!
//! | Verb | Needs |
//! |---|---|
//! | `Source` | Read on the document or folder |
//! | `Source` on a folder's list | Read on the folder |
//! | `Sink`, replacing | Write on the document |
//! | `Sink`, creating | Append on the nearest folder that exists, Append on each missing folder above the document, and Write on the document |
//! | `Sink` on `urn:solid:addition:pod:{pod}:path:{folder}` (an HTTP `POST`) | Append on the folder and Append on the name to be created; the folder must exist |
//! | `Delete` | Write on the document and Write on its folder; its access list goes in the same store update |
//! | `Sink` or `Delete` with `If-Match` or `If-None-Match` listing tags | Read on the document as well |
//!
//! Every check that does not depend on the document's existence runs before the store is
//! opened, so a refusal never says whether the document exists.
//!
//! **Adding to a folder** (build item B3, part 2). A `Sink` on the folder's addition name,
//! `urn:solid:addition:pod:{pod}:path:{folder}` ([`addition_name`]), writes a new document
//! under a name the server chooses: the folder's and 128 random bits in lower-case base32, or
//! the `Slug` argument when it is one safe segment, free with and without a final slash, and
//! does not end in `.acl`. A `type` of `ldp:Container` or `ldp:BasicContainer` makes a folder.
//! It answers `created {name}` ([`created_name`]); never replaces a document.
//!
//! **The size limit** (build item B8). Every write and delete is counted in its own store update,
//! before it is committed, with the pod's lock held: the bytes of every quad it changes, a stored
//! file's own bytes, and every folder it makes or touches. A write that would take the pod past
//! the limit its storage record holds ([`crate::storage`]) is refused and writes nothing; a
//! delete gives its room back. The count is worked out from the whole store when it is first
//! needed after the store opens, usually by the pod's first write, and never by a read of a
//! document.
//!
//! **A refusal writes nothing**, and every endpoint says so ([`Invocation::nothing_written`]),
//! so a refused write or delete ends nothing a kernel cached.
//!
//! **Deleting a document deletes its access list**, `urn:solid:acl:pod:{pod}:path:{path}`
//! ([`acl_name`]): its named graph and its records in the default graph, in the same store
//! update, and cuts `urn:solid:acl:pod:{pod}` ([`acl_thread`]).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::StreamExt;
use ikigai_core::{
    media_type_essence, media_types_agree, ActionSpec, ArgRef, ArgSpec, Bindings, Body, Bytes,
    Capability, ContentHasher, ContentId, Description, Endpoint, EndpointSpace, Error,
    FailureClass, Grammar, Invocation, Iri, ReprType, Representation, Result, Verb,
};
use ikigai_store::{DurableStore, QuadIter, SharedWriter, StorageError, Store, Transaction};
use oxrdf::{
    GraphName, GraphNameRef, Literal, NamedNode, NamedNodeRef, NamedOrBlankNode,
    NamedOrBlankNodeRef, Quad, Term, Triple,
};
use oxrdfio::{RdfFormat, RdfParser};

use crate::file::{self, Opened, Staged, MAX_FILE_BYTES, STORED_FILE_HEADERS};
use crate::NameMap;

/// Every storage description's name starts with this: `urn:solid:storage-description:pod:{pod}`.
pub const DESCRIPTION_PREFIX: &str = "urn:solid:storage-description:pod:";

/// The storage description's name for `pod`.
pub fn description_name(pod: &str) -> String {
    format!("{DESCRIPTION_PREFIX}{pod}")
}

/// The `Link` relation to a resource's storage description.
pub const REL_STORAGE_DESCRIPTION: &str = "http://www.w3.org/ns/solid/terms#storageDescription";
/// The `Link` relation from a pod's root to its owner, and the description's property for it.
pub const SOLID_OWNER: &str = "http://www.w3.org/ns/solid/terms#owner";
/// The type of a pod's root.
pub const PIM_STORAGE: &str = "http://www.w3.org/ns/pim/space#Storage";
/// The description's property for the pod's size limit, in bytes.
pub const SIZE_LIMIT: &str = "urn:solid:term:size-limit-bytes";
/// The description's property for the bytes the pod holds.
pub const SIZE_USED: &str = "urn:solid:term:size-used-bytes";
/// The description's property for why the pod's access lists give nobody anything, shown
/// to the owner only.
pub const ACCESS_LISTS_REFUSED: &str = "urn:solid:term:access-lists-refused";

/// Every document's name starts with this.
pub const DOCUMENT_PREFIX: &str = "urn:solid:document:pod:";

/// Every folder's list of members is named with this, then `{pod}:path:{the folder's path}`.
pub const CONTAINMENT_PREFIX: &str = "urn:solid:containment:pod:";

/// The name of the list of members of the folder named `folder`, a document name whose path is
/// empty or ends in `/`; `None` for any other name.
pub fn containment_name(folder: &str) -> Option<String> {
    let rest = folder.strip_prefix(DOCUMENT_PREFIX)?;
    let (_, path) = rest.split_once(":path:")?;
    (path.is_empty() || path.ends_with('/')).then(|| format!("{CONTAINMENT_PREFIX}{rest}"))
}

/// Every folder's addition name is this, then `{pod}:path:{the folder's path}`: a `Sink` on it
/// adds a document to the folder under a name the server chooses (an HTTP `POST`).
pub const ADDITION_PREFIX: &str = "urn:solid:addition:pod:";

/// The name a `POST` to the folder named `folder` is sent to, a document name whose path is
/// empty or ends in `/`; `None` for any other name.
pub fn addition_name(folder: &str) -> Option<String> {
    let rest = folder.strip_prefix(DOCUMENT_PREFIX)?;
    let (_, path) = rest.split_once(":path:")?;
    (path.is_empty() || path.ends_with('/')).then(|| format!("{ADDITION_PREFIX}{rest}"))
}

/// Every access list's name starts with this, then `{pod}:path:{the path it governs}`. A list
/// decides the region that governs its subject ([`crate::acl`]); deleting a document deletes
/// its list.
pub const ACL_PREFIX: &str = "urn:solid:acl:pod:";

/// The name of the access list of the document or folder named `document`; `None` for a name
/// that is not a document's.
pub fn acl_name(document: &str) -> Option<String> {
    let rest = document.strip_prefix(DOCUMENT_PREFIX)?;
    rest.split_once(":path:")?;
    Some(format!("{ACL_PREFIX}{rest}"))
}

/// The golden thread every change to `pod`'s access lists cuts, `urn:solid:acl:pod:{pod}`.
pub fn acl_thread(pod: &str) -> String {
    format!("{ACL_PREFIX}{pod}")
}

/// The answer to an addition is `created {name}`; this is the name, for the door's `Location`.
/// A name holds no space, so it is the rest of the text after `created `.
pub fn created_name(answer: &str) -> Option<&str> {
    answer
        .strip_prefix("created ")
        .filter(|name| !name.is_empty() && !name.contains(char::is_whitespace))
}

/// An addition's hint for the new name, as the door passes the `Slug` header.
pub const ARG_SLUG: &str = "slug";
/// An addition's type for the new resource, as the door passes the target of a `Link` header
/// whose `rel` is `type`. `ldp:Container` or `ldp:BasicContainer` makes a folder.
pub const ARG_TYPE: &str = "type";
/// The most bytes a `Slug` may have to be used.
pub const MAX_SLUG_BYTES: usize = 128;

const LDP_CONTAINS: &str = "http://www.w3.org/ns/ldp#contains";
const LDP_CONTAINER: &str = "http://www.w3.org/ns/ldp#Container";
const LDP_BASIC_CONTAINER: &str = "http://www.w3.org/ns/ldp#BasicContainer";
const LDP_RESOURCE: &str = "http://www.w3.org/ns/ldp#Resource";
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

/// The most bytes one document's body may hold: 16 MiB, the note's per-document bound for an
/// RDF document (section 5, "Quotas"). Checked before the body is parsed.
pub const MAX_DOCUMENT_BYTES: usize = 16 << 20;

/// The most terms a JSON-LD body's contexts may define in total, scoped contexts included.
/// Checked before the parse, while serde_json reads the body: each key of a context counts
/// every time it is written, so a repeated `@context`, a repeated term and a repeated member
/// that holds a context all count, and `"\u0040context"` is `@context`. A body serde_json
/// cannot read is refused there and never reaches the parser.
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
/// `@base` in a JSON-LD context. A resolved name can be no longer than all those addresses
/// together, so the product bounds what the declarations of one body can come to. 200 ordinary
/// prefixes, or 700 ordinary terms, stay far below it.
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
/// The predicate, in the default graph, of a stored file's bytes: the hex digits of their
/// digest, which name them in the pod's content store. A document with one is a stored file.
const CONTENT: &str = "urn:solid:term:content-blake3";
/// The predicate of a stored file's media type, as its writer gave it.
const MEDIA_TYPE: &str = "urn:solid:term:media-type";
/// The predicate of a stored file's length in bytes.
const BYTE_LENGTH: &str = "urn:solid:term:byte-length";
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

/// The region that governs `name`, a document or folder of `pod`, given which access lists the
/// pod's store holds: its own list's, else the nearest folder above it with one, else the
/// root's ([`crate::acl::governing_region`]). A list is held when its name has a last write's
/// time in the store's default graph, as a document's does.
fn governing_region(store: &Store, pod: &str, name: &str) -> Result<Region> {
    with_lists(store, |has_list| {
        crate::acl::governing_region(pod, name, has_list)
    })
}

/// What `decide` answers, given whether `store` holds a list; refused when a lookup fails.
fn with_lists<T>(
    store: &Store,
    decide: impl FnOnce(&mut dyn FnMut(&str) -> bool) -> T,
) -> Result<T> {
    let mut failed = None;
    let decided = decide(&mut |list| {
        exists_in(store, list).unwrap_or_else(|error| {
            // Whatever is decided then is not used: the request fails below.
            failed.get_or_insert(error);
            true
        })
    });
    match failed {
        Some(error) => Err(storage(error)),
        None => Ok(decided),
    }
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
    /// The size limit a pod's storage record gets when it is first written
    /// ([`crate::storage::DEFAULT_POD_BYTES`] by default). The operator changes one pod's with
    /// [`Documents::set_limit`].
    pub pod_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_open: 64,
            idle: Duration::from_secs(10 * 60),
            pod_bytes: crate::storage::DEFAULT_POD_BYTES,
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
    /// The pod's content store, `{pod's directory}/content`.
    content: PathBuf,
    /// Held across every change to the content store and the store update that goes with it, so
    /// bytes are never removed while a record names them. A reader takes it only to read again
    /// what changed under its first read: a write may hold it for seconds, and a reader waiting
    /// here holds a thread that every other pod's requests need.
    lock: Mutex<()>,
    /// The grant compositions worked out from this store ([`Documents::grant`]). They go with
    /// it when it is closed, since anything may change its files then.
    grants: Mutex<Grants>,
    /// The pod's storage record, as its file holds it. Changed only with `lock` held.
    record: Mutex<crate::storage::Record>,
    /// The bytes the pod holds, by [`quad_bytes`]: worked out from the whole store, with `lock`
    /// held, when it is first needed, and moved by each write's own count, with `lock` held,
    /// once its update is committed. Never worked out while the store is opened: that holds the
    /// lock every pod's opening waits for. Never written down, so a crash can leave nothing
    /// wrong in it: it is counted again from what the store holds.
    used: std::sync::OnceLock<std::sync::atomic::AtomicU64>,
}

/// The most scopes the kept grant compositions of one pod may hold in all, each grant counting
/// one more. Anyone who can sign in gets a composition of their own, so nothing else bounds
/// them; past it they are all forgotten and worked out again as they are asked for.
pub const MAX_KEPT_GRANT_SCOPES: usize = 1 << 16;

#[derive(Default)]
struct Grants {
    /// Moves with every write and delete in the pod.
    writes: u64,
    kept: HashMap<String, crate::acl::Grant>,
    scopes: usize,
}

impl PodStore {
    fn grants(&self) -> std::sync::MutexGuard<'_, Grants> {
        self.grants
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Forget every grant composition, after a write or delete in the pod was committed.
    fn forget_grants(&self) {
        let mut grants = self.grants();
        *grants = Grants {
            writes: grants.writes.wrapping_add(1),
            ..Grants::default()
        };
    }

    /// Keep `grant`, worked out from what the store held after `writes` writes, unless there
    /// has been another since: it may hold what that one took away.
    fn keep_grant(&self, writes: u64, key: String, grant: &crate::acl::Grant) {
        let mut grants = self.grants();
        if grants.writes != writes {
            return;
        }
        let scopes = grant.scopes.len() + 1;
        if grants.scopes.saturating_add(scopes) > MAX_KEPT_GRANT_SCOPES {
            grants.kept.clear();
            grants.scopes = 0;
        }
        if scopes <= MAX_KEPT_GRANT_SCOPES && grants.kept.insert(key, grant.clone()).is_none() {
            grants.scopes += scopes;
        }
    }

    fn record(&self) -> crate::storage::Record {
        self.record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// The bytes the pod holds. Takes `lock` when they have not been counted since the store
    /// opened, so it is never called with `lock` held ([`used_locked`](Self::used_locked) is).
    fn used(&self) -> Result<u64> {
        if let Some(used) = self.used.get() {
            return Ok(used.load(std::sync::atomic::Ordering::SeqCst));
        }
        let guard = self.lock();
        let used = self.used_locked(&guard);
        drop(guard);
        used
    }

    /// [`used`](Self::used), with `lock` held, so that no write moves the store under the count.
    fn used_locked(&self, _lock: &std::sync::MutexGuard<'_, ()>) -> Result<u64> {
        #[cfg(test)]
        if start_tests::COUNT_FAILS.with(std::cell::Cell::get) {
            return Err(Error::Unavailable(
                "the count failed, as the test asked".to_string(),
            ));
        }
        if let Some(used) = self.used.get() {
            return Ok(used.load(std::sync::atomic::Ordering::SeqCst));
        }
        let used = usage(self.handle()).map_err(storage)?;
        self.used
            .get_or_init(|| std::sync::atomic::AtomicU64::new(used));
        Ok(used)
    }

    /// Move the count by a committed write's `change`, if the pod has been counted; if not,
    /// the first count finds the write in the store. Called with `lock` held.
    fn count(&self, change: i64) {
        let Some(count) = self.used.get() else {
            return;
        };
        let used = count.load(std::sync::atomic::Ordering::SeqCst);
        let moved = if change < 0 {
            used.saturating_sub(change.unsigned_abs())
        } else {
            used.saturating_add(change.unsigned_abs())
        };
        count.store(moved, std::sync::atomic::Ordering::SeqCst);
    }

    /// The most bytes the pod may hold, from its storage record.
    fn limit(&self) -> u64 {
        self.record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .limit
    }

    fn handle(&self) -> &Arc<Store> {
        self.writer.store()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Remove `hex`'s bytes unless a record still names them. Called with the lock held, after
    /// the update that made them unused was committed or refused. A failure is logged and not
    /// answered, since that outcome stands: the bytes stay, and the next opening removes them.
    fn collect(&self, hex: &str) {
        match named(self.handle(), hex) {
            Ok(true) => return,
            Ok(false) => {}
            Err(error) => {
                tracing::error!(%error, "a pod's unused file was kept: its records did not read");
                return;
            }
        }
        // The store does not wait for the disk when it commits, and a removal here does.
        // Without this, a power cut could keep the removal and lose the update, and the old
        // record would name bytes that are gone.
        if let Err(error) = self.handle().flush() {
            tracing::error!(%error, "a pod's unused file was kept: its store did not flush");
            return;
        }
        file::remove(&self.content, hex);
    }
}

struct Slot {
    store: Arc<PodStore>,
    used: Instant,
}

/// What a host gives [`Documents::on_cut`]: called with each golden thread a write changed,
/// the name it was sent to included, since the kernel cuts that only in itself.
type Cut = Arc<dyn Fn(&str) + Send + Sync>;

struct Inner {
    map: NameMap,
    root: PathBuf,
    limits: Limits,
    /// The machine named in every storage record this mount writes.
    machine: String,
    open: Mutex<HashMap<String, Slot>>,
    cuts: std::sync::RwLock<Vec<Cut>>,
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
        Self::on_machine(map, root, limits, "localhost")
    }

    /// [`with_limits`](Self::with_limits) on the machine named `machine`, a DNS name, which
    /// every storage record this mount writes names as the one that holds the pod.
    pub fn on_machine(
        map: NameMap,
        root: impl Into<PathBuf>,
        limits: Limits,
        machine: &str,
    ) -> Result<Self> {
        let machine = crate::dns_name(machine).ok_or_else(|| Error::InvalidArgument {
            name: "machine".to_string(),
            detail: format!("the machine name {machine:?} is not a valid DNS name"),
        })?;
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
                machine,
                open: Mutex::new(HashMap::new()),
                cuts: std::sync::RwLock::new(Vec::new()),
            }),
        })
    }

    /// The space a host mounts: every name under [`DOCUMENT_PREFIX`], [`CONTAINMENT_PREFIX`],
    /// [`ADDITION_PREFIX`] and [`DESCRIPTION_PREFIX`].
    pub fn space(&self) -> EndpointSpace {
        EndpointSpace::new()
            .bind(DocumentGrammar, DocumentEndpoint(self.clone()))
            .bind(ContainmentGrammar, ContainmentEndpoint(self.clone()))
            .bind(AdditionGrammar, AdditionEndpoint(self.clone()))
            .bind(DescriptionGrammar, DescriptionEndpoint(self.clone()))
    }

    /// Give the mount the host's way to cut a golden thread, usually
    /// `move |thread| kernel.cut(thread)` through a weak reference to the kernel. It is called
    /// once for each name below, after the store update is written and the pod's lock is
    /// released, before the write is answered:
    ///
    /// - every `Sink` that writes, a replace included: the document's own name (for an
    ///   addition, the new document's, not the addition name the `Sink` was sent to); when it
    ///   creates the document, also the list of its nearest folder that existed, the list and
    ///   the name of each folder the write made on the way, and, when the document is a
    ///   folder, its own list;
    /// - every `Delete` that deletes: the list of the document's folder, the document's own
    ///   list when it is a folder, the document's own name, and [`acl_thread`].
    ///
    /// A write that is refused gives nothing. The kernel that took the write cuts the name it
    /// was sent to as well, so a document's own name is cut twice there: the second cut finds
    /// nothing filed since the first but an answer a concurrent read filed in between.
    ///
    /// Call it once for **every** kernel that mounts [`space`](Self::space), a rebuilt one
    /// included: each is cut on every write. Until it is called, a folder and its list are
    /// answered uncached, since nothing could tell a kernel's cache that a list changed.
    pub fn on_cut(&self, cut: impl Fn(&str) + Send + Sync + 'static) {
        self.inner
            .cuts
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(Arc::new(cut));
    }

    fn cut(&self, threads: &[String]) {
        let cuts = self
            .inner
            .cuts
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        for cut in &cuts {
            for thread in threads {
                cut(thread);
            }
        }
    }

    fn caches(&self) -> bool {
        !self
            .inner
            .cuts
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty()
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

    /// The grant composition `urn:solid:grant:pod:{pod}:agent:{webid key}` (or `…:agent:public`):
    /// every access list of `pod`, read from its store, translated for `agent`, with the owner's
    /// Control when `agent` is the WebID the pod's storage record names as its owner
    /// ([`crate::acl::compose`]); a pod with no record yet has no owner. Not served as a
    /// resource yet: the door
    /// calls this, and only for the agent it verified, since it states what that person may
    /// reach. Kept until any write or delete in the pod, and no longer than the pod's store is
    /// open: it depends on `urn:solid:acl:pod:{pod}` and on each group document it read, and a
    /// write may change either.
    pub fn grant(&self, pod: &str, agent: crate::acl::Agent<'_>) -> Result<crate::acl::Grant> {
        use crate::acl::{compose, grant_name, Body, Composition, Group, List};
        let root = format!("{DOCUMENT_PREFIX}{pod}:path:");
        let not_served = || Error::NotFound(format!("{root} names no pod this server serves"));
        self.inner.map.url(&root).ok_or_else(not_served)?;
        let Some(name) = grant_name(pod, &agent) else {
            // A WebID with no key is given nothing but what everyone is.
            return self.grant(pod, crate::acl::Agent::Public);
        };
        if !self.inner.root.join(pod_directory(pod)?).exists() {
            return Ok(compose(pod, &[], agent, false, &|_| Group::Elsewhere));
        }
        let pod_store = self.pod(pod)?;
        let owner = match agent {
            crate::acl::Agent::WebId(webid) => pod_store.record().owner.as_deref() == Some(webid),
            crate::acl::Agent::Public => false,
        };
        let key = format!("{name}{}", if owner { ":owner" } else { "" });
        let writes = {
            let grants = pod_store.grants();
            if let Some(grant) = grants.kept.get(&key) {
                return Ok(grant.clone());
            }
            grants.writes
        };
        let store = pod_store.handle();
        // A group document that does not read is the store's failure, not a reason to refuse
        // the pod's lists: the request fails, and nothing is kept.
        let failed = std::cell::RefCell::new(None);
        let group = |at: &str| -> Group {
            let address = at.split('#').next().unwrap_or(at);
            match self.inner.map.name(address) {
                Some(name) if name.starts_with(&root) => {
                    match graph_triples(store, &name, crate::acl::GROUP_BOUND) {
                        Ok(triples) => Group::Stored { name, triples },
                        Err(error) => {
                            failed.borrow_mut().get_or_insert(error);
                            Group::Elsewhere
                        }
                    }
                }
                _ => Group::Elsewhere,
            }
        };
        // The owner's Control is on every list there is, so only the owner's grant needs the
        // names of those past the bound.
        let most = if owner {
            usize::MAX
        } else {
            crate::acl::MAX_LISTS_PER_POD + 1
        };
        let subjects = list_subjects(store, pod, most)?;
        let mut composition = Composition::new(pod, agent, &group);
        if subjects.len() > crate::acl::MAX_LISTS_PER_POD {
            composition.too_many_lists();
        } else {
            for subject in &subjects {
                let list = acl_name(subject).expect("a document's name has an access list");
                let triples = graph_triples(store, &list, crate::acl::LIST_BOUND)?;
                // A subject the map does not serve has no address its list could name: its
                // list then names another resource, and is refused.
                let iri = self.inner.map.url(subject).unwrap_or_default();
                if !composition.add(&List {
                    subject,
                    subject_iri: &iri,
                    body: Body::Stored(&triples),
                }) {
                    break;
                }
            }
        }
        let grant = composition.finish(owner, subjects.iter().map(String::as_str));
        if let Some(error) = failed.take() {
            return Err(error);
        }
        pod_store.keep_grant(writes, key, &grant);
        Ok(grant)
    }

    /// The region that governs `name` in `pod`. A pod with no directory yet holds no list, so
    /// its root governs everything and nothing is opened or made for it; any other pod's store
    /// is opened to look. `pod` must be one the map holds.
    fn region_of(&self, pod: &str, name: &str) -> Result<Region> {
        let open = self
            .inner
            .open
            .lock()
            .expect("pod stores lock")
            .contains_key(pod);
        if !open && !self.inner.root.join(pod_directory(pod)?).exists() {
            return Ok(crate::acl::governing_region(pod, name, |_| false));
        }
        let store = self.pod(pod)?;
        governing_region(store.handle(), pod, name)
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
        // The caller gets a fixed sentence; the detail, with the server's path, goes to the
        // host's log.
        let did_not_open = |error: &dyn std::fmt::Display| {
            tracing::error!(pod, %error, "a pod's store did not open");
            Error::Unavailable(STORE_DID_NOT_OPEN.to_string())
        };
        let directory = self.inner.root.join(&directory);
        if directory.exists() && !directory.is_dir() {
            return Err(did_not_open(&format!(
                "{} is not a directory",
                directory.display()
            )));
        }
        // The storage record first, before anything else of the pod is read or made: one in a
        // newer format than this build knows is refused here.
        let found = crate::storage::read(&directory, pod)?;
        // A store in the pod's directory itself is one written before stored files, when the
        // store was the whole directory. Opening a new one beside it would make the pod look
        // empty, so it is refused until the operator moves it into `store/`.
        if directory.join("CURRENT").is_file() {
            return Err(did_not_open(&format!(
                "{} holds a store in the layout before stored files; move its files into \
                 store/ inside it (see the upgrade notes)",
                directory.display()
            )));
        }
        let record = match found {
            Some(record) => record,
            None => {
                // A new pod, or one stored before this record existed: it gets one with what is
                // known, in one step, and nothing else of it changes.
                let record = self.first_record(pod)?;
                crate::storage::write(&directory, &record)?;
                tracing::info!(pod, "wrote a pod's first storage record");
                record
            }
        };
        if record.store != crate::storage::STORE_DIRECTORY {
            return Err(did_not_open(&format!(
                "the storage record names the store {:?}, and this server keeps a pod's store in {:?}",
                record.store,
                crate::storage::STORE_DIRECTORY
            )));
        }
        let content = file::prepare(&directory).map_err(|e| did_not_open(&e))?;
        let (store, _handle) = DurableStore::open_shared(file::store_directory(&directory))
            .map_err(|e| did_not_open(&e))?;
        let writer = store
            .shared_writer()
            .ok_or_else(|| Error::Endpoint("the pod's store gave no writer".to_string()))?;
        // Nothing else uses this pod's files yet: the map's lock is held. What a crash left
        // behind (a staged body, bytes no record names) goes now.
        let all_named = named_all(writer.store())?;
        file::sweep(&content, &all_named).map_err(|e| did_not_open(&e))?;
        // A pod written before folders holds documents and no folders: add them now.
        add_missing_folders(&writer, pod).map_err(|e| did_not_open(&e))?;
        let store = Arc::new(PodStore {
            record: Mutex::new(record),
            used: std::sync::OnceLock::new(),
            _store: store,
            writer,
            content,
            lock: Mutex::new(()),
            grants: Mutex::new(Grants::default()),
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
        target.require_any(capability, Mode::Read, target.graph.as_str())?;
        self.known(&target)?;
        let region = self.region_of(&target.pod, target.graph.as_str())?;
        target.require(capability, Mode::Read, &region)?;
        let pod = self.pod(&target.pod)?;
        Ok(modified(pod.handle(), &target.graph)?.map(|ms| UNIX_EPOCH + Duration::from_millis(ms)))
    }

    /// The storage record a pod gets when it has none: this format, no owner, the default size
    /// limit, the map's host names, this machine and the store's directory.
    fn first_record(&self, pod: &str) -> Result<crate::storage::Record> {
        let (root, canonical, aliases) = self.inner.map.hosts(pod).ok_or_else(|| {
            Error::NotFound(format!(
                "{} names no pod this server serves",
                crate::storage::record_name(pod)
            ))
        })?;
        Ok(crate::storage::Record {
            format: crate::storage::FORMAT,
            pod: pod.to_string(),
            owner: None,
            limit: self.inner.limits.pod_bytes,
            root,
            canonical,
            aliases,
            machine: self.inner.machine.clone(),
            store: crate::storage::STORE_DIRECTORY.to_string(),
        })
    }

    /// The operator's view of `pod`'s storage record, `urn:solid:storage:pod:{pod}`, written
    /// first if the pod has none. Never served through the Solid door: it is the operator's.
    pub fn record(&self, pod: &str) -> Result<crate::storage::Record> {
        self.served_pod(pod)?;
        Ok(self.pod(pod)?.record())
    }

    /// The bytes `pod` holds now, as its size limit counts them (`urn:solid:quota:pod:{pod}`).
    pub fn used(&self, pod: &str) -> Result<u64> {
        self.served_pod(pod)?;
        self.pod(pod)?.used()
    }

    /// Name `owner` as `pod`'s owner in its storage record, which gives that WebID Control on
    /// every region of the pod. The operator's, never the Solid door's. Refused, with nothing
    /// recorded, when the WebID is longer than [`crate::storage::MAX_OWNER_BYTES`] or is not an
    /// absolute IRI ([`crate::storage::check_owner`]).
    pub fn set_owner(&self, pod: &str, owner: &str) -> Result<crate::storage::Record> {
        crate::storage::check_owner(owner)?;
        self.change_record(pod, |record| record.owner = Some(owner.to_string()))
    }

    /// Set the most bytes `pod` may hold. A pod that already holds more keeps what it holds:
    /// a write that would grow it is refused, and a delete or a smaller replace is not.
    pub fn set_limit(&self, pod: &str, bytes: u64) -> Result<crate::storage::Record> {
        self.change_record(pod, |record| record.limit = bytes)
    }

    /// The `Link` relations the door puts on an answer about `name` (a document, a folder, an
    /// access list or a folder's list), as (relation, target) pairs, targets as names the door
    /// turns into addresses: every one links its pod's storage description
    /// ([`REL_STORAGE_DESCRIPTION`], to [`description_name`]); the pod's root also says it is a
    /// `pim:Storage` (`type`) and, when the storage record names one, who owns it
    /// ([`SOLID_OWNER`], the WebID itself). The door calls this only for an answer it is
    /// already giving, since the owner is told to whoever may read the root.
    pub fn links(&self, name: &str) -> Result<Vec<(&'static str, String)>> {
        let not_served = || Error::NotFound(format!("{name} names no document this server serves"));
        let rest = [DOCUMENT_PREFIX, ACL_PREFIX, CONTAINMENT_PREFIX]
            .iter()
            .find_map(|prefix| name.strip_prefix(prefix).map(|rest| (*prefix, rest)));
        let Some((prefix, rest)) = rest else {
            return Err(not_served());
        };
        let (pod, path) = rest.split_once(":path:").ok_or_else(not_served)?;
        self.inner
            .map
            .url(&format!("{DOCUMENT_PREFIX}{pod}:path:{path}"))
            .ok_or_else(not_served)?;
        let mut links = vec![(REL_STORAGE_DESCRIPTION, description_name(pod))];
        if prefix == DOCUMENT_PREFIX && path.is_empty() {
            links.push(("type", PIM_STORAGE.to_string()));
            if let Some(owner) = self.pod(pod)?.record().owner {
                links.push((SOLID_OWNER, owner));
            }
        }
        Ok(links)
    }

    fn served_pod(&self, pod: &str) -> Result<()> {
        self.inner.map.hosts(pod).map(|_| ()).ok_or_else(|| {
            Error::NotFound(format!(
                "{} names no pod this server serves",
                crate::storage::record_name(pod)
            ))
        })
    }

    /// Change `pod`'s record with the pod's lock held, refreshing its host names from the map
    /// and its machine from this mount, and write it in one step. Every grant worked out from
    /// the old one is forgotten.
    fn change_record(
        &self,
        pod: &str,
        change: impl FnOnce(&mut crate::storage::Record),
    ) -> Result<crate::storage::Record> {
        self.served_pod(pod)?;
        let pod_store = self.pod(pod)?;
        let guard = pod_store.lock();
        let mut record = pod_store.record();
        change(&mut record);
        if let Some((root, canonical, aliases)) = self.inner.map.hosts(pod) {
            (record.root, record.canonical, record.aliases) = (root, canonical, aliases);
        }
        record.machine.clone_from(&self.inner.machine);
        let directory = self.inner.root.join(pod_directory(pod)?);
        crate::storage::write(&directory, &record)?;
        *pod_store
            .record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = record.clone();
        pod_store.forget_grants();
        drop(guard);
        // The owner is in every grant composition and in the storage description.
        self.cut(&[acl_thread(pod), description_name(pod)]);
        Ok(record)
    }

    /// Start `pod` for `owner` from `template` (build item B13, ledger #5443): name `owner` in
    /// the pod's storage record and write every document and access list of the template, and
    /// the folders above them, in one store update. The operator's, never the Solid door's.
    ///
    /// Every body is parsed, and every path checked, before the pod's store is opened. Refused,
    /// with nothing written and the record as it was, when the pod already holds anything but
    /// its empty root (`conflict:`), when the template does not fit the pod's size limit
    /// (`over budget:`), or when the update fails part way: a failure leaves no pod.
    pub fn start_pod(
        &self,
        pod: &str,
        owner: &str,
        template: &crate::template::Template,
    ) -> Result<crate::storage::Record> {
        self.served_pod(pod)?;
        template.check()?;
        crate::storage::check_owner(owner)?;
        let owner_node = NamedNode::new(owner).map_err(|_| Error::InvalidArgument {
            name: "owner".to_string(),
            detail: "malformed: an owner's WebID is an absolute IRI, and this one is not; \
                     nothing was recorded"
                .to_string(),
        })?;
        let root = format!("{DOCUMENT_PREFIX}{pod}:path:");
        let root_address =
            self.inner.map.url(&root).ok_or_else(|| {
                Error::NotFound(format!("{root} names no pod this server serves"))
            })?;
        let bad_path = |path: &str, why: &str| Error::InvalidArgument {
            name: "template".to_string(),
            detail: format!("the template's path {path:?} {why}; nothing was written"),
        };
        // Everything of the template, parsed, before the store is opened.
        let mut graphs: Vec<(NamedNode, Vec<Triple>)> = Vec::new();
        let mut paths = std::collections::BTreeSet::new();
        let mut lists = Vec::new();
        for entry in &template.documents {
            if entry.turtle.len() > MAX_DOCUMENT_BYTES {
                return Err(bad_path(
                    &entry.path,
                    "holds a body over the size of a document",
                ));
            }
            let address = format!("{root_address}{}", entry.path);
            let name = self
                .inner
                .map
                .name(&address)
                .filter(|name| self.inner.map.url(name).as_deref() == Some(address.as_str()))
                .ok_or_else(|| bad_path(&entry.path, "names nothing this pod can hold"))?;
            let triples = parse(entry.turtle.as_bytes(), TURTLE, &address).map_err(|e| {
                bad_path(
                    &entry.path,
                    &format!("does not hold Turtle this server reads: {e}"),
                )
            })?;
            let triples = crate::template::with_owner(triples, &owner_node);
            if triples.iter().any(crate::template::holds_placeholder) {
                return Err(bad_path(
                    &entry.path,
                    &format!(
                        "still holds the owner's placeholder <{}> where it is not replaced",
                        crate::template::OWNER
                    ),
                ));
            }
            let folder = containment_name(&name)
                .is_some()
                .then_some(address.as_str());
            match check_body(&triples, folder) {
                Ok(()) => {}
                Err(BodyFault::Contains) => {
                    return Err(bad_path(
                        &entry.path,
                        "says ldp:contains about a folder, whose members the server lists",
                    ))
                }
                Err(BodyFault::NotJsonLd(e)) => {
                    return Err(bad_path(
                        &entry.path,
                        &format!("cannot be served as {JSON_LD}: {e}"),
                    ))
                }
            }
            match name.strip_prefix(&format!("{ACL_PREFIX}{pod}:path:")) {
                Some(subject) => {
                    lists.push((entry.path.clone(), subject.to_string(), graphs.len()))
                }
                None => {
                    paths.insert(entry.path.clone());
                }
            }
            graphs.push((NamedNode::new_unchecked(name), triples));
        }
        let mut folders = std::collections::BTreeSet::new();
        for path in &paths {
            folders.extend(folders_above(path).into_iter().map(str::to_string));
        }
        folders.insert(String::new());
        // Solid Protocol 0.11.0, section 3.1: "If two URIs differ only in the trailing slash,
        // and the server has associated a resource with one of them, then the other URI MUST
        // NOT correspond to another resource." Nor may a document have members.
        for path in paths.iter().chain(folders.iter()) {
            if let Some(twin) = twin_path(path) {
                if paths.contains(&twin) || folders.contains(&twin) {
                    return Err(bad_path(
                        path,
                        "is also written with or without a final slash",
                    ));
                }
            }
        }
        for (path, subject, _) in &lists {
            if !paths.contains(subject) && !folders.contains(subject) {
                return Err(bad_path(
                    path,
                    "is the access list of nothing the template holds",
                ));
            }
        }
        self.check_template_lists(pod, owner, &root, &lists, &graphs)?;
        let folder_names: Vec<NamedNode> = folders
            .iter()
            .filter(|path| !paths.contains(*path))
            .map(|path| NamedNode::new_unchecked(format!("{root}{path}")))
            .collect();

        let pod_store = self.pod(pod)?;
        let guard = pod_store.lock();
        let started = || {
            Error::Conflict(format!(
                "the pod {pod} has been started already: it holds more than its empty root; \
                 nothing was written"
            ))
        };
        if holds_more_than_root(pod_store.handle().as_ref(), &root).map_err(storage)? {
            return Err(started());
        }
        // Everything that can fail before the update is worked out before the record is
        // written, so that only the update's own failure has a record to put back.
        let (limit, used) = (pod_store.limit(), pod_store.used_locked(&guard)?);
        // The record first, so that the documents never stand without their owner; put back as
        // it was when the update fails.
        let before = pod_store.record();
        let mut record = before.clone();
        record.owner = Some(owner.to_string());
        if let Some((root, canonical, aliases)) = self.inner.map.hosts(pod) {
            (record.root, record.canonical, record.aliases) = (root, canonical, aliases);
        }
        record.machine.clone_from(&self.inner.machine);
        let directory = self.inner.root.join(pod_directory(pod)?);
        crate::storage::write(&directory, &record)?;
        let names: Vec<NamedNode> = graphs
            .iter()
            .map(|(name, _)| name.clone())
            .chain(folder_names.iter().cloned())
            .collect();
        let pod_key = pod.to_string();
        let written = pod_store
            .writer
            .write(move |txn| -> std::result::Result<i64, TxError> {
                if holds_more_than_root(txn, &format!("{DOCUMENT_PREFIX}{pod_key}:path:"))? {
                    return Err(TxError::Refused(Error::Conflict(format!(
                        "the pod {pod_key} has been started already: it holds more than its \
                         empty root; nothing was written"
                    ))));
                }
                let whole: Vec<&NamedNode> = names.iter().collect();
                let before = footprints(txn, &whole, &[])?;
                for name in &names {
                    clear_in(txn, name)?;
                    txn.insert(&modified_quad(name));
                }
                for (name, triples) in &graphs {
                    for triple in triples {
                        txn.insert(&triple.clone().in_graph(name.clone()));
                    }
                }
                let grown = change(before, footprints(txn, &whole, &[])?);
                if !fits(limit, used, grown) {
                    return Err(TxError::Refused(too_large_for_the_pod(
                        &pod_key,
                        limit,
                        used,
                        grown.unsigned_abs(),
                    )));
                }
                Ok(grown)
            });
        let grown = match written {
            Ok(grown) => grown,
            Err(error) => {
                if let Err(put_back) = crate::storage::write(&directory, &before) {
                    tracing::error!(pod, %put_back, "a pod's storage record was not put back after its start failed");
                }
                return Err(error.into());
            }
        };
        pod_store.count(grown);
        *pod_store
            .record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = record.clone();
        pod_store.forget_grants();
        drop(guard);
        let mut threads = vec![acl_thread(pod), description_name(pod)];
        for path in paths.iter().chain(folders.iter()) {
            let name = format!("{root}{path}");
            threads.extend(containment_name(&name));
            threads.push(name);
        }
        self.cut(&threads);
        Ok(record)
    }

    /// Run a template's access lists through the composition a pod's grant is made by, for
    /// `owner` and without the Control the storage record gives, so that a start never leaves
    /// a pod whose lists the server refuses, or whose root list gives the owner no Control.
    /// It does not check that the owner can read or write: an operator may leave that to the
    /// owner, who has the Control to add it. `lists` holds each list's template path, the path
    /// it governs and its index in `graphs`. A group document is read from the template; one
    /// in this pod that the template does not hold has no members yet, as in a running pod.
    fn check_template_lists(
        &self,
        pod: &str,
        owner: &str,
        root: &str,
        lists: &[(String, String, usize)],
        graphs: &[(NamedNode, Vec<Triple>)],
    ) -> Result<()> {
        use crate::acl::{Agent, Body, Composition, Group, List};
        let group = |at: &str| -> Group {
            let address = at.split('#').next().unwrap_or(at);
            self.inner
                .map
                .name(address)
                .filter(|name| name.starts_with(root))
                .map_or(Group::Elsewhere, |name| {
                    let triples = graphs
                        .iter()
                        .find(|(graph, _)| graph.as_str() == name)
                        .map(|(_, triples)| triples.clone())
                        .unwrap_or_default();
                    Group::Stored { name, triples }
                })
        };
        let mut composition = Composition::new(pod, Agent::WebId(owner), &group);
        let mut root_list = None;
        let mut subjects = Vec::with_capacity(lists.len());
        for (path, subject, index) in lists {
            let subject_name = format!("{root}{subject}");
            let subject_iri = self.inner.map.url(&subject_name).unwrap_or_default();
            let added = composition.add(&List {
                subject: &subject_name,
                subject_iri: &subject_iri,
                body: Body::Stored(&graphs[*index].1),
            });
            if !added {
                let refusal = composition
                    .finish(false, std::iter::empty())
                    .refused
                    .map(|refusal| refusal.to_string())
                    .unwrap_or_default();
                return Err(Error::InvalidArgument {
                    name: "template".to_string(),
                    detail: format!(
                        "the template's path {path:?} is an access list this server refuses: \
                         {refusal}; nothing was written"
                    ),
                });
            }
            if subject.is_empty() {
                root_list = Some(path);
            }
            subjects.push(subject_name);
        }
        let Some(root_list) = root_list else {
            return Err(Error::InvalidArgument {
                name: "template".to_string(),
                detail: "the template holds no access list for the pod's root, \".acl\"; \
                         nothing was written"
                    .to_string(),
            });
        };
        let grant = composition.finish(false, subjects.iter().map(String::as_str));
        if !grant
            .scopes
            .contains(&Region::Own(root.to_string()).scope(Mode::Control))
        {
            return Err(Error::InvalidArgument {
                name: "template".to_string(),
                detail: format!(
                    "the template's path {root_list:?} does not give the owner Control of the \
                     pod's root; nothing was written"
                ),
            });
        }
        Ok(())
    }

    /// The canonical `https` address of `target`, which also checks that the map holds its pod
    /// and that its path is one the map would give out. Refused before any store is opened.
    fn known(&self, target: &Target) -> Result<String> {
        self.inner
            .map
            .url(target.graph.as_str())
            .ok_or_else(|| target.not_served())
    }
}

/// A request's target, split into its pod and path. For a folder's list, `name` is the list's
/// and `graph` the folder's own.
struct Target {
    name: String,
    pod: String,
    path: String,
    graph: NamedNode,
    /// Whether `name` is a folder's list of members.
    list: bool,
}

impl Target {
    fn parse(name: &str) -> Result<Self> {
        Self::parse_as(name, DOCUMENT_PREFIX)
    }

    /// A folder's list's name, `urn:solid:containment:pod:{pod}:path:{path}`.
    fn parse_list(name: &str) -> Result<Self> {
        let target = Self::parse_as(name, CONTAINMENT_PREFIX)?;
        if !target.is_container() {
            return Err(target.not_served());
        }
        Ok(target)
    }

    fn parse_as(name: &str, prefix: &str) -> Result<Self> {
        let list = prefix != DOCUMENT_PREFIX;
        let not_a_name = || {
            Error::NotFound(if list {
                format!("{name} names no folder this server serves")
            } else {
                format!("{name} names no document this server serves")
            })
        };
        let rest = name.strip_prefix(prefix).ok_or_else(not_a_name)?;
        let (pod, path) = rest.split_once(":path:").ok_or_else(not_a_name)?;
        if pod.is_empty() {
            return Err(not_a_name());
        }
        Ok(Self {
            name: name.to_string(),
            pod: pod.to_string(),
            path: path.to_string(),
            graph: NamedNode::new(format!("{DOCUMENT_PREFIX}{rest}")).map_err(|_| not_a_name())?,
            list,
        })
    }

    fn not_served(&self) -> Error {
        Error::NotFound(if self.list {
            format!("{} names no folder this server serves", self.name)
        } else {
            format!("{} names no document this server serves", self.name)
        })
    }

    fn is_container(&self) -> bool {
        self.path.is_empty() || self.path.ends_with('/')
    }

    fn is_root(&self) -> bool {
        self.path.is_empty()
    }

    /// The region that governs this target, from what `store` holds.
    fn region(&self, store: &Store) -> Result<Region> {
        governing_region(store, &self.pod, self.graph.as_str())
    }

    /// Refuse, before any store is opened, unless `capability` grants `mode` on some region
    /// that could govern `name`. The exact region is checked once the store is open.
    fn require_any(&self, capability: &Capability, mode: Mode, name: &str) -> Result<()> {
        if crate::acl::candidate_regions(&self.pod, name)
            .iter()
            .any(|region| permits(capability, mode, region))
        {
            Ok(())
        } else {
            self.require(
                capability,
                mode,
                &crate::acl::candidate_regions(&self.pod, name)[0],
            )
        }
    }

    /// The container the document is a member of.
    fn container(&self) -> String {
        format!(
            "{DOCUMENT_PREFIX}{}:path:{}",
            self.pod,
            parent_path(&self.path)
        )
    }

    /// The name of a document or folder of the same pod at `path`.
    fn sibling(&self, path: &str) -> String {
        format!("{DOCUMENT_PREFIX}{}:path:{path}", self.pod)
    }

    /// Refuse unless `capability` grants `mode` on `region`. The words name the request's own
    /// target and the mode, and nothing about what the pod holds.
    fn require(&self, capability: &Capability, mode: Mode, region: &Region) -> Result<()> {
        require(&self.name, capability, mode, region)
    }
}

/// [`Target::require`], in the words of the target named `name`.
fn require(name: &str, capability: &Capability, mode: Mode, region: &Region) -> Result<()> {
    if permits(capability, mode, region) {
        Ok(())
    } else {
        Err(Error::Denied(
            format!(
                "{name} needs {} access, which this request does not have",
                mode.word()
            )
            .into(),
        ))
    }
}

/// What each access list `pod`'s store holds governs, by its document name, at most `most`.
fn list_subjects(store: &Store, pod: &str, most: usize) -> Result<Vec<String>> {
    let prefix = format!("{ACL_PREFIX}{pod}:path:");
    let mut subjects = Vec::new();
    for quad in store.quads_for_pattern(
        None,
        Some(NamedNodeRef::new_unchecked(MODIFIED)),
        None,
        Some(GraphNameRef::DefaultGraph),
    ) {
        let quad = quad.map_err(storage)?;
        if let NamedOrBlankNode::NamedNode(subject) = &quad.subject {
            if let Some(path) = subject.as_str().strip_prefix(&prefix) {
                subjects.push(format!("{DOCUMENT_PREFIX}{pod}:path:{path}"));
                if subjects.len() >= most {
                    break;
                }
            }
        }
    }
    Ok(subjects)
}

/// The triples of the named graph `name`, at most one past `bound`.
fn graph_triples(store: &Store, name: &str, bound: crate::acl::Bound) -> Result<Vec<Triple>> {
    let graph = NamedNodeRef::new_unchecked(name);
    let mut read = crate::acl::Bounded::new(bound);
    for quad in store.quads_for_pattern(None, None, None, Some(graph.into())) {
        if !read.push(Triple::from(quad.map_err(storage)?)) {
            break;
        }
    }
    Ok(read.triples)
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

/// What a document is, from its record in the default graph.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    Rdf,
    File {
        hex: String,
        media_type: String,
        len: u64,
    },
}

impl Kind {
    /// The kind recorded by `quads`, the default-graph quads whose subject is the document;
    /// `None` when it does not exist. A file's record that is not whole is refused: the pod's
    /// store was changed by something other than this mount.
    fn of(
        quads: impl Iterator<Item = std::result::Result<Quad, StorageError>>,
    ) -> Result<Option<Self>> {
        let (mut exists, mut hex, mut media_type, mut len) = (false, None, None, None);
        for quad in quads {
            let quad = quad.map_err(storage)?;
            let Term::Literal(literal) = quad.object else {
                continue;
            };
            match quad.predicate.as_str() {
                MODIFIED => exists = true,
                CONTENT => hex = Some(literal.value().to_string()),
                MEDIA_TYPE => media_type = Some(literal.value().to_string()),
                BYTE_LENGTH => len = literal.value().parse::<u64>().ok(),
                _ => {}
            }
        }
        if !exists {
            return Ok(None);
        }
        match (hex, media_type, len) {
            (None, None, None) => Ok(Some(Self::Rdf)),
            (Some(hex), Some(media_type), Some(len)) if file::is_hex_name(&hex) => {
                Ok(Some(Self::File {
                    hex,
                    media_type,
                    len,
                }))
            }
            _ => Err(Error::Endpoint(
                "a stored file's record in the pod's store is not whole".to_string(),
            )),
        }
    }
}

/// The kind of the document `graph`, read from `store`.
fn kind(store: &Store, graph: &NamedNode) -> Result<Option<Kind>> {
    Kind::of(store.quads_for_pattern(
        Some(graph.as_ref().into()),
        None,
        None,
        Some(GraphNameRef::DefaultGraph),
    ))
}

fn hex_literal(hex: &str) -> Literal {
    Literal::new_simple_literal(hex)
}

/// Whether a record in `store` names the bytes `hex`.
fn named(store: &Store, hex: &str) -> Result<bool> {
    let object = Term::Literal(hex_literal(hex));
    Ok(store
        .quads_for_pattern(
            None,
            Some(NamedNodeRef::new_unchecked(CONTENT)),
            Some(object.as_ref()),
            Some(GraphNameRef::DefaultGraph),
        )
        .next()
        .transpose()
        .map_err(storage)?
        .is_some())
}

/// Every set of bytes a record in `store` names.
fn named_all(store: &Store) -> Result<std::collections::HashSet<String>> {
    let mut all = std::collections::HashSet::new();
    for quad in store.quads_for_pattern(
        None,
        Some(NamedNodeRef::new_unchecked(CONTENT)),
        None,
        Some(GraphNameRef::DefaultGraph),
    ) {
        if let Term::Literal(literal) = quad.map_err(storage)?.object {
            all.insert(literal.value().to_string());
        }
    }
    Ok(all)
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

/// The path of the folder `path` is a direct member of. The root's is the root itself.
fn parent_path(path: &str) -> &str {
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    match trimmed.rfind('/') {
        Some(i) => &trimmed[..=i],
        None => "",
    }
}

/// The paths of the folders above `path`, from the pod's root down to the one it is a direct
/// member of; none above the root.
fn folders_above(path: &str) -> Vec<&str> {
    if path.is_empty() {
        return Vec::new();
    }
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    let mut folders = vec![""];
    for (i, byte) in trimmed.bytes().enumerate() {
        if byte == b'/' {
            folders.push(&trimmed[..=i]);
        }
    }
    folders
}

/// The same path with its final slash added or taken away; none for the root.
fn twin_path(path: &str) -> Option<String> {
    match path.strip_suffix('/') {
        _ if path.is_empty() => None,
        Some(document) => Some(document.to_string()),
        None => Some(format!("{path}/")),
    }
}

/// Whether `rest`, a path after a folder's own, names a direct member of it: one segment, or
/// one segment and a slash.
fn is_direct(rest: &str) -> bool {
    match rest.find('/') {
        None => !rest.is_empty(),
        Some(i) => i > 0 && i + 1 == rest.len(),
    }
}

/// What reads a pod's store: the store itself, or a transaction on it.
trait Reads {
    fn quads(
        &self,
        subject: Option<NamedOrBlankNodeRef<'_>>,
        predicate: Option<NamedNodeRef<'_>>,
        graph: Option<GraphNameRef<'_>>,
    ) -> QuadIter<'_>;
}

impl Reads for Store {
    fn quads(
        &self,
        subject: Option<NamedOrBlankNodeRef<'_>>,
        predicate: Option<NamedNodeRef<'_>>,
        graph: Option<GraphNameRef<'_>>,
    ) -> QuadIter<'_> {
        self.quads_for_pattern(subject, predicate, None, graph)
    }
}

impl Reads for Transaction<'_> {
    fn quads(
        &self,
        subject: Option<NamedOrBlankNodeRef<'_>>,
        predicate: Option<NamedNodeRef<'_>>,
        graph: Option<GraphNameRef<'_>>,
    ) -> QuadIter<'_> {
        self.quads_for_pattern(subject, predicate, None, graph)
    }
}

/// Whether a pod's store holds anything but its empty root `root`: another document, folder
/// or access list, or triples of the root's own.
fn holds_more_than_root(reads: &impl Reads, root: &str) -> std::result::Result<bool, StorageError> {
    let root = NamedNodeRef::new_unchecked(root);
    for quad in reads.quads(
        None,
        Some(NamedNodeRef::new_unchecked(MODIFIED)),
        Some(GraphNameRef::DefaultGraph),
    ) {
        if quad?.subject.as_ref() != NamedOrBlankNodeRef::from(root) {
            return Ok(true);
        }
    }
    Ok(reads
        .quads(None, None, Some(GraphNameRef::NamedNode(root)))
        .next()
        .transpose()?
        .is_some())
}

/// Whether the document or folder `name` exists: whether it has a last write's time.
fn exists_in(reads: &impl Reads, name: &str) -> std::result::Result<bool, StorageError> {
    let subject = NamedNodeRef::new_unchecked(name);
    Ok(reads
        .quads(
            Some(subject.into()),
            Some(NamedNodeRef::new_unchecked(MODIFIED)),
            Some(GraphNameRef::DefaultGraph),
        )
        .next()
        .transpose()?
        .is_some())
}

/// The paths of the direct members of the folder at `folder` in `pod`, sorted, worked out from
/// the names in the store: every name with a last write's time is read once. With `first`,
/// the scan stops at the first member found.
fn members_in(
    reads: &impl Reads,
    pod: &str,
    folder: &str,
    first: bool,
) -> std::result::Result<Vec<String>, StorageError> {
    let prefix = format!("{DOCUMENT_PREFIX}{pod}:path:{folder}");
    let mut found = Vec::new();
    for quad in reads.quads(
        None,
        Some(NamedNodeRef::new_unchecked(MODIFIED)),
        Some(GraphNameRef::DefaultGraph),
    ) {
        let quad = quad?;
        let NamedOrBlankNode::NamedNode(subject) = &quad.subject else {
            continue;
        };
        if let Some(rest) = subject.as_str().strip_prefix(&prefix) {
            if is_direct(rest) {
                found.push(format!("{folder}{rest}"));
                if first {
                    break;
                }
            }
        }
    }
    found.sort();
    Ok(found)
}

/// A folder as it is served: where it is, so its list can be worked out and written.
#[derive(Clone)]
struct FolderView {
    /// The folder's `https` address, which its own triples were read against.
    base: String,
    pod: String,
    path: String,
}

impl FolderView {
    /// One `ldp:contains` triple per direct member.
    fn contains(&self, reads: &impl Reads) -> std::result::Result<Vec<Triple>, StorageError> {
        let folder = NamedNode::new_unchecked(self.base.clone());
        let contains = NamedNode::new_unchecked(LDP_CONTAINS);
        Ok(members_in(reads, &self.pod, &self.path, false)?
            .into_iter()
            .map(|member| {
                let address = format!("{}{}", self.base, &member[self.path.len()..]);
                Triple::new(
                    folder.clone(),
                    contains.clone(),
                    NamedNode::new_unchecked(address),
                )
            })
            .collect())
    }

    /// The folder's own triples joined with its list and the types the Protocol asks for.
    fn served(
        &self,
        reads: &impl Reads,
        own: Vec<Triple>,
    ) -> std::result::Result<Vec<Triple>, StorageError> {
        let folder = NamedNode::new_unchecked(self.base.clone());
        let mut triples = own;
        for kind in [LDP_CONTAINER, LDP_BASIC_CONTAINER, LDP_RESOURCE] {
            let typed = Triple::new(
                folder.clone(),
                NamedNode::new_unchecked(RDF_TYPE),
                NamedNode::new_unchecked(kind),
            );
            if !triples.contains(&typed) {
                triples.push(typed);
            }
        }
        triples.extend(self.contains(reads)?);
        Ok(triples)
    }
}

/// Add every folder a pod's documents are in and the store does not hold, and the pod's root,
/// in one store update. A pod written before folders holds documents and no folders; any other
/// pod holds them all, and nothing is written.
fn add_missing_folders(writer: &SharedWriter, pod: &str) -> Result<usize> {
    let prefix = format!("{DOCUMENT_PREFIX}{pod}:path:");
    let mut held = std::collections::HashSet::new();
    for quad in writer.store().quads(
        None,
        Some(NamedNodeRef::new_unchecked(MODIFIED)),
        Some(GraphNameRef::DefaultGraph),
    ) {
        let quad = quad.map_err(storage)?;
        if let NamedOrBlankNode::NamedNode(subject) = &quad.subject {
            if let Some(path) = subject.as_str().strip_prefix(&prefix) {
                held.insert(path.to_string());
            }
        }
    }
    let mut missing = std::collections::BTreeSet::new();
    if !held.contains("") {
        missing.insert(String::new());
    }
    for path in &held {
        for folder in folders_above(path) {
            if !held.contains(folder) {
                missing.insert(folder.to_string());
            }
        }
    }
    if missing.is_empty() {
        return Ok(0);
    }
    let names: Vec<NamedNode> = missing
        .iter()
        .map(|path| NamedNode::new_unchecked(format!("{prefix}{path}")))
        .collect();
    let count = names.len();
    writer.write(move |txn| -> std::result::Result<(), TxError> {
        insert_folders(txn, &names);
        Ok(())
    })?;
    tracing::info!(
        pod,
        count,
        "added the folders a pod written before folders did not hold"
    );
    Ok(count)
}

/// Make each of `folders` exist, empty, as of now.
fn insert_folders(txn: &mut Transaction<'_>, folders: &[NamedNode]) {
    for folder in folders {
        txn.insert(&modified_quad(folder));
    }
}

/// Set the last write's time of the existing folder `folder` to now: its list changed.
fn touch_in(txn: &mut Transaction<'_>, folder: &NamedNode) -> std::result::Result<(), TxError> {
    let subject: NamedOrBlankNodeRef<'_> = folder.as_ref().into();
    let old: Vec<Quad> = txn
        .quads_for_pattern(
            Some(subject),
            Some(NamedNodeRef::new_unchecked(MODIFIED)),
            None,
            Some(GraphNameRef::DefaultGraph),
        )
        .collect::<std::result::Result<_, _>>()?;
    if old.is_empty() {
        return Ok(());
    }
    for quad in &old {
        txn.remove(quad);
    }
    txn.insert(&modified_quad(folder));
    Ok(())
}

/// Whether `target`'s name exists, with or without its final slash.
fn taken(store: &Store, target: &Target) -> Result<bool> {
    if exists_in(store, target.graph.as_str()).map_err(storage)? {
        return Ok(true);
    }
    match twin_path(&target.path) {
        Some(twin) => exists_in(store, &target.sibling(&twin)).map_err(storage),
        None => Ok(false),
    }
}

/// What a caller is told when the folder an addition names does not exist.
fn folder_missing(folder: &str) -> Error {
    Error::NotFound(format!("{folder} does not exist; nothing was added"))
}

/// Whether `slug` may be used as a new member's name: one segment of at most
/// [`MAX_SLUG_BYTES`] bytes, of letters, digits, `-`, `.`, `_` and `~` only (so nothing in it
/// is percent-encoded or reserved), not `.` or `..`, and not ending in `.acl`, which names an
/// access list.
fn safe_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= MAX_SLUG_BYTES
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        && slug != "."
        && slug != ".."
        && !slug.to_ascii_lowercase().ends_with(".acl")
}

/// A new member's name chosen by the server: 128 random bits from the system's generator, in
/// lower-case base32 without padding (26 letters and digits).
fn minted_id() -> Result<String> {
    let mut bits = [0u8; 16];
    getrandom::fill(&mut bits)
        .map_err(|e| Error::Unavailable(format!("no random name could be made: {e}")))?;
    Ok(data_encoding::BASE32_NOPAD
        .encode(&bits)
        .to_ascii_lowercase())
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
/// client was sent is the one a condition is compared with. A stored file's tag is this rule on
/// its bytes and the type it was stored with.
pub fn etag(face: &str, bytes: &[u8]) -> String {
    etag_of(face, &ContentId::of(bytes))
}

fn etag_of(face: &str, id: &ContentId) -> String {
    let mut hasher = ContentHasher::new();
    hasher.update(ReprType::new(face).canonical().as_bytes());
    hasher.update(&[0]);
    hasher.update(id.as_bytes());
    format!("\"{}\"", file::hex(&hasher.finish()))
}

/// The headers the door must add to a `Source` answer of this mount served as `media_type`
/// (the note's decision 23, "Uploaded files cannot act as their reader"). Every stored file
/// gets [`STORED_FILE_HEADERS`], whatever type its writer claimed: the type is only the
/// writer's word, so HTML, SVG and XML sent as anything else are covered too. The RDF faces,
/// which this server writes itself, get none.
pub fn answer_headers(media_type: &str) -> &'static [(&'static str, &'static str)] {
    match media_base(media_type).as_str() {
        TURTLE | JSON_LD => &[],
        _ => &STORED_FILE_HEADERS,
    }
}

/// Whether a stored file of `stored` type may be served for the requested `as`: the same
/// type, `*/*`, or `{its type}/*`.
fn serves(stored: &str, requested: &str) -> bool {
    let requested_base = media_base(requested);
    let stored_base = media_base(stored);
    requested_base == "*/*"
        || requested_base
            .strip_suffix("/*")
            .is_some_and(|top| stored_base.split('/').next() == Some(top))
        || media_types_agree(stored, requested)
}

/// RDF types this server does not read. A body in one of them is refused, not kept as a file:
/// it would never be served as Turtle or JSON-LD, which Solid Protocol 0.11.0, section 5.5,
/// requires of an RDF document.
const OTHER_RDF: [&str; 5] = [
    "application/n-quads",
    "application/n-triples",
    "application/rdf+xml",
    "application/trig",
    "text/n3",
];

fn unsupported_rdf(media: &str) -> Error {
    Error::InvalidArgument {
        name: ARG_CONTENT_TYPE.to_string(),
        detail: format!("unsupported: a document is written as {TURTLE} or {JSON_LD}, not {media}"),
    }
}

/// The most bytes a stored file's media type may take, its parameters included.
const MAX_MEDIA_TYPE_BYTES: usize = 255;

/// Check the media type a stored file is written with, by the vetted parser. A wildcard is not
/// a type a file can be served as.
fn file_media_type(content_type: &str) -> Result<String> {
    if content_type.len() > MAX_MEDIA_TYPE_BYTES {
        return Err(Error::InvalidArgument {
            name: ARG_CONTENT_TYPE.to_string(),
            detail: format!(
                "too long: a file's media type may take at most {MAX_MEDIA_TYPE_BYTES} bytes, \
                 and this one takes {}",
                content_type.len()
            ),
        });
    }
    let refused = || Error::InvalidArgument {
        name: ARG_CONTENT_TYPE.to_string(),
        detail: format!(
            "malformed: {content_type} is not a media type a file can be stored as; say the \
             body's type, for example image/png"
        ),
    };
    let parsed: mime::Mime = content_type.trim().parse().map_err(|_| refused())?;
    if parsed.type_() == mime::STAR || parsed.subtype() == mime::STAR {
        return Err(refused());
    }
    Ok(content_type.trim().to_string())
}

/// Why an RDF body cannot be stored, whoever writes it.
enum BodyFault {
    /// A folder's body says `ldp:contains` about the folder.
    Contains,
    /// The body's JSON-LD face cannot be built.
    NotJsonLd(Error),
}

/// The checks made on an RDF body before it is stored, by the door and by a pod's start alike.
/// `folder` is the folder's own address when the body is a folder's.
fn check_body(triples: &[Triple], folder: Option<&str>) -> std::result::Result<(), BodyFault> {
    // Solid Protocol 0.11.0, section 5.3: "Servers MUST NOT allow HTTP PUT or PATCH on a
    // container to update its containment triples; if the server receives such a request,
    // it MUST respond with a 409 status code."
    if let Some(base) = folder {
        if triples.iter().any(|triple| {
            triple.predicate.as_str() == LDP_CONTAINS
                && matches!(&triple.subject, NamedOrBlankNode::NamedNode(s) if s.as_str() == base)
        }) {
            return Err(BodyFault::Contains);
        }
    }
    // A stored document has both faces: build the JSON-LD one before the write, and refuse
    // a body it cannot be built from (an `rdf:JSON` literal that is not JSON, say). The
    // Turtle face is built from any triples.
    serialize(triples.to_vec(), JSON_LD).map_err(BodyFault::NotJsonLd)?;
    Ok(())
}

/// Parse a body of `content_type` into the triples of a document at `base`. The size is
/// checked by the caller, the nesting here, both before the parser runs.
fn parse(body: &[u8], content_type: &str, base: &str) -> Result<Vec<Triple>> {
    let format = match media_base(content_type).as_str() {
        TURTLE => RdfFormat::Turtle,
        JSON_LD => RdfFormat::from_media_type(JSON_LD).expect("ld+json is a known media type"),
        other => return Err(unsupported_rdf(other)),
    };
    if format == RdfFormat::Turtle {
        ikigai_rdf::check_turtle_nesting(&String::from_utf8_lossy(body), ARG_CONTENT)?;
        check_declared_bytes(turtle_declarations(body), base)?;
        return read(body, format, base);
    }
    ikigai_jsonld::check_json_nesting(body, ARG_CONTENT)?;
    let declared = check_context_terms(body)?;
    // ikigai-rdf's check: the nesting again, and how long a chain of context terms may be
    // (`ikigai_rdf::MAX_JSON_LD_CONTEXT_DEPTH`).
    ikigai_rdf::check_json_nesting(body, ARG_CONTENT)?;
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
        cost = cost.saturating_add(TRIPLE_COST).saturating_add(term_bytes(
            &quad.subject,
            &quad.predicate,
            &quad.object,
        ));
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

/// What one parsed triple takes in memory: its terms' bytes and [`TRIPLE_COST`].
pub(crate) fn triple_cost(triple: &Triple) -> usize {
    TRIPLE_COST.saturating_add(term_bytes(
        &triple.subject,
        &triple.predicate,
        &triple.object,
    ))
}

/// Whether a Turtle body's declarations, with `base`, could hold at most `most` bytes once
/// resolved: [`check_declared_bytes`]'s rule, with a bound of the caller's.
pub(crate) fn declares_at_most(turtle: &[u8], base: &str, most: usize) -> bool {
    let declared = turtle_declarations(turtle);
    let count = declared.count.saturating_add(1);
    count.saturating_mul(declared.bytes.saturating_add(base.len())) <= most
}

/// The bytes of a triple's terms, as they are held once parsed.
fn term_bytes(subject: &NamedOrBlankNode, predicate: &NamedNode, object: &Term) -> usize {
    let subject = match subject {
        NamedOrBlankNode::NamedNode(node) => node.as_str().len(),
        NamedOrBlankNode::BlankNode(node) => node.as_str().len(),
    };
    let object = match object {
        Term::NamedNode(node) => node.as_str().len(),
        Term::BlankNode(node) => node.as_str().len(),
        Term::Literal(literal) => {
            literal.value().len()
                + literal.language().map_or(0, str::len)
                + literal.datatype().as_str().len()
        }
        #[allow(unreachable_patterns)]
        other => other.to_string().len(),
    };
    subject + predicate.as_str().len() + object
}

/// The bytes one stored quad counts for against the pod's size limit: its four terms as
/// [`term_bytes`] counts them, and, for a stored file's length, the file's bytes too. That
/// length is in the default graph, which only this mount writes; the same predicate in a
/// document's own triples is only a triple.
fn quad_bytes(quad: &Quad) -> u64 {
    let graph = match &quad.graph_name {
        GraphName::NamedNode(node) => node.as_str().len(),
        GraphName::BlankNode(node) => node.as_str().len(),
        GraphName::DefaultGraph => 0,
    };
    let file = match &quad.object {
        Term::Literal(literal)
            if quad.predicate.as_str() == BYTE_LENGTH && quad.graph_name.is_default_graph() =>
        {
            literal.value().parse::<u64>().unwrap_or(0)
        }
        _ => 0,
    };
    let terms = term_bytes(&quad.subject, &quad.predicate, &quad.object) + graph;
    (terms as u64).saturating_add(file)
}

/// What the document, folder or access list `name` holds against the pod's size limit: every
/// quad of its graph and [`record_bytes`].
fn footprint(reads: &impl Reads, name: &NamedNode) -> std::result::Result<u64, StorageError> {
    let mut total = record_bytes(reads, name)?;
    for quad in reads.quads(None, None, Some(GraphNameRef::NamedNode(name.as_ref()))) {
        total = total.saturating_add(quad_bytes(&quad?));
    }
    Ok(total)
}

/// What the records of `name` in the default graph hold against the pod's size limit: its last
/// write's time, a stored file's record and that file's bytes.
fn record_bytes(reads: &impl Reads, name: &NamedNode) -> std::result::Result<u64, StorageError> {
    let mut total = 0u64;
    for quad in reads.quads(
        Some(name.as_ref().into()),
        None,
        Some(GraphNameRef::DefaultGraph),
    ) {
        total = total.saturating_add(quad_bytes(&quad?));
    }
    Ok(total)
}

/// What one update changes, against the pod's size limit: everything of each of `whole`, and
/// the records of each of `folders`. An update that adds or removes a member changes a folder's
/// records only, and the folder's own triples may be many, so they are not read.
fn footprints(
    reads: &impl Reads,
    whole: &[&NamedNode],
    folders: &[NamedNode],
) -> std::result::Result<u64, StorageError> {
    let mut total = 0u64;
    for name in whole {
        total = total.saturating_add(footprint(reads, name)?);
    }
    for folder in folders {
        total = total.saturating_add(record_bytes(reads, folder)?);
    }
    Ok(total)
}

/// Every byte the pod's store counts against its size limit: [`quad_bytes`] of every quad.
/// Worked out from what the store holds, so it is right after any crash.
fn usage(store: &Store) -> std::result::Result<u64, StorageError> {
    let mut total = 0u64;
    for quad in store.quads_for_pattern(None, None, None, None) {
        total = total.saturating_add(quad_bytes(&quad?));
    }
    Ok(total)
}

/// The change from `before` to `after` bytes, as a signed count.
fn change(before: u64, after: u64) -> i64 {
    let change = i128::from(after) - i128::from(before);
    i64::try_from(change).unwrap_or(if change < 0 { i64::MIN } else { i64::MAX })
}

/// Refuse a write that would take the pod past its size limit: `limit` bytes, `used` held,
/// and this write needs `needs` more, or more than that when its body was not read to the end.
fn too_large_for_the_pod(pod: &str, limit: u64, used: u64, needs: u64) -> Error {
    Error::OverBudget {
        detail: format!(
            "the write is too large for the pod {pod}, which may hold {limit} bytes and holds \
             {used}; this write needs at least {needs} more; nothing was written"
        ),
    }
}

/// Refuse a stored file of `len` bytes, or of at least `len` when more of it is still to come,
/// that cannot fit `target`'s pod now; a replace gives back what the document holds. A check
/// before the write and without the pod's lock, so that a body that cannot fit is not received:
/// the update counts exactly.
fn file_may_fit(pod: &PodStore, target: &Target, len: u64) -> Result<()> {
    let (limit, used) = (pod.limit(), pod.used()?);
    // What the document holds is read only when it decides.
    if used.saturating_add(len) <= limit {
        return Ok(());
    }
    let held = footprint(pod.handle().as_ref(), &target.graph).map_err(storage)?;
    let grown = change(held, len);
    if fits(limit, used, grown) {
        return Ok(());
    }
    Err(too_large_for_the_pod(
        &target.pod,
        limit,
        used,
        grown.unsigned_abs(),
    ))
}

/// Whether a write of `change` bytes fits a pod that may hold `limit` and holds `used`. A
/// write that frees room or keeps the size always fits.
fn fits(limit: u64, used: u64, change: i64) -> bool {
    change <= 0 || used.saturating_add(change.unsigned_abs()) <= limit
}

/// A write condition, as `If-Match` or `If-None-Match` carries it.
#[derive(Clone)]
enum Condition {
    Any,
    Tags(Vec<EntityTag>),
}

/// One entity tag of a list: whether it is weak, and its opaque part with its quotes.
#[derive(Clone)]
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

#[derive(Clone)]
struct Conditions {
    if_match: Option<Condition>,
    if_none_match: Option<Condition>,
    /// An addition's own rule: the document must not exist yet, so a name chosen from a `Slug`
    /// and taken since is refused rather than replaced.
    create_only: bool,
    /// An addition's own rule: this folder must exist when the document is written.
    within: Option<NamedNode>,
}

impl Conditions {
    /// No condition, as for a read.
    fn none() -> Self {
        Self {
            if_match: None,
            if_none_match: None,
            create_only: false,
            within: None,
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
            create_only: false,
            within: None,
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
        if self.create_only && current.is_some() {
            return Err(Error::Conflict(format!(
                "{name} was taken while this was being added; nothing was written; send it again"
            )));
        }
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
    folder: Option<&FolderView>,
) -> std::result::Result<Option<Vec<String>>, TxError> {
    let subject: NamedOrBlankNodeRef<'_> = graph.as_ref().into();
    let kind = Kind::of(txn.quads_for_pattern(
        Some(subject),
        None,
        None,
        Some(GraphNameRef::DefaultGraph),
    ))
    .map_err(TxError::Refused)?;
    let Some(kind) = kind else {
        return Ok(None);
    };
    if !tags {
        return Ok(Some(Vec::new()));
    }
    if let Kind::File {
        hex, media_type, ..
    } = kind
    {
        let id = ContentId::parse(&format!("b3:{hex}")).map_err(|e| {
            TxError::Refused(Error::Endpoint(format!("a stored file's digest: {e}")))
        })?;
        return Ok(Some(vec![etag_of(&media_type, &id)]));
    }
    let mut triples = txn
        .quads_for_pattern(None, None, None, Some(graph.as_ref().into()))
        .map(|quad| quad.map(Triple::from))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if let Some(folder) = folder {
        triples = folder.served(txn, triples)?;
    }
    let mut current = Vec::new();
    for face in [TURTLE, JSON_LD] {
        let bytes = serialize(triples.clone(), face).map_err(TxError::Refused)?;
        current.push(etag(face, &bytes));
    }
    Ok(Some(current))
}

/// Remove everything of the document, inside a transaction: its triples, its time and a stored
/// file's record. Returns the bytes the record named, which the caller removes once the update
/// is written and no other record names them.
fn clear_in(
    txn: &mut Transaction<'_>,
    graph: &NamedNode,
) -> std::result::Result<Option<String>, TxError> {
    txn.clear_graph(graph.as_ref())?;
    let subject: NamedOrBlankNodeRef<'_> = graph.as_ref().into();
    let record: Vec<Quad> = txn
        .quads_for_pattern(Some(subject), None, None, Some(GraphNameRef::DefaultGraph))
        .collect::<std::result::Result<_, _>>()?;
    let mut old = None;
    for quad in &record {
        if quad.predicate.as_str() == CONTENT {
            if let Term::Literal(literal) = &quad.object {
                old = Some(literal.value().to_string());
            }
        }
        txn.remove(quad);
    }
    Ok(old)
}

fn modified_quad(graph: &NamedNode) -> Quad {
    Quad::new(
        graph.clone(),
        NamedNode::new_unchecked(MODIFIED),
        Literal::new_typed_literal(
            now_millis().to_string(),
            NamedNode::new_unchecked(XSD_INTEGER),
        ),
        GraphName::DefaultGraph,
    )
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
    async fn source(
        &self,
        inv: &Invocation<'_>,
        target: &Target,
        folder: Option<&FolderView>,
    ) -> Result<Representation<Body>> {
        let requested = inv.optional_str(ARG_AS)?;
        let pod = self.0.pod(&target.pod)?;
        // No lock is taken at first: a write holds it for as long as its update takes, and a
        // reader waiting for it would hold a thread every other pod needs. A document that
        // changed under the read (an RDF document found empty, a file's bytes gone) is read
        // again under the lock, where neither can happen.
        match self.read(&pod, target, requested, folder)? {
            Some(answer) => Ok(answer),
            None => {
                let _guard = pod.lock();
                self.read(&pod, target, requested, folder)?
                    .ok_or_else(|| file::failed("a file could not be read", "its bytes are gone"))
            }
        }
    }

    /// The document as it is now; `None` when it may have changed while it was read. A folder
    /// is its own triples joined with its list, and a list is the list alone.
    fn read(
        &self,
        pod: &PodStore,
        target: &Target,
        requested: Option<&str>,
        folder: Option<&FolderView>,
    ) -> Result<Option<Representation<Body>>> {
        let found = kind(pod.handle(), &target.graph)?
            .ok_or_else(|| Error::NotFound(format!("{} does not exist", target.name)))?;
        match found {
            Kind::Rdf => {
                let face = face(requested)?;
                let triples = if target.list {
                    Vec::new()
                } else {
                    triples_of(pod.handle(), &target.graph)?
                };
                // One read of a graph is one state of it, so only an empty one is in doubt.
                if triples.is_empty() && kind(pod.handle(), &target.graph)? != Some(Kind::Rdf) {
                    return Ok(None);
                }
                let Some(folder) = folder else {
                    let bytes = serialize(triples, face)?;
                    return Ok(Some(
                        Representation::new(ReprType::new(face), bytes).into_body(),
                    ));
                };
                let triples = if target.list {
                    folder.contains(pod.handle().as_ref())
                } else {
                    folder.served(pod.handle().as_ref(), triples)
                }
                .map_err(storage)?;
                let list =
                    containment_name(target.graph.as_str()).expect("a folder's name has a list");
                let mut answer =
                    Representation::new(ReprType::new(face), serialize(triples, face)?)
                        .depends_on(list.as_str())
                        // Which list governs the folder decided who may read this answer. The
                        // kernel keeps it by capability, and a list may change what the same
                        // capability reaches.
                        .depends_on(acl_thread(&target.pod).as_str());
                if !target.list {
                    answer = answer.depends_on(target.graph.as_str());
                }
                // Cached only when a write can cut the list's thread.
                if self.0.caches() {
                    answer = answer.cacheable();
                }
                Ok(Some(answer.into_body()))
            }
            Kind::File {
                hex,
                media_type,
                len,
            } => {
                if let Some(requested) = requested.filter(|r| !serves(&media_type, r)) {
                    return Err(Error::InvalidArgument {
                        name: ARG_AS.to_string(),
                        detail: format!(
                            "not acceptable: {} is not served; {} is served as {media_type}",
                            media_type_essence(requested),
                            target.name
                        ),
                    });
                }
                if !pod.content.join(&hex).is_file() {
                    return Ok(None);
                }
                let id = ContentId::parse(&format!("b3:{hex}"))
                    .map_err(|e| Error::Endpoint(format!("a stored file's digest: {e}")))?;
                let Ok(opened) = Opened::open(&pod.content, id, len) else {
                    return Ok(None);
                };
                Ok(Some(Representation::from_body(
                    ReprType::new(media_type),
                    Body::replay(opened),
                )))
            }
        }
    }

    /// An RDF body, at most [`MAX_DOCUMENT_BYTES`].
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

    /// `own` is an addition's second name, the server's own with its address: used when
    /// `target`, chosen from a `Slug`, was taken while the body arrived.
    async fn sink(
        &self,
        inv: &Invocation<'_>,
        target: &Target,
        base: &str,
        conditions: Conditions,
        own: Option<(&Target, &str)>,
    ) -> Result<Representation> {
        let content_type = inv.optional_str(ARG_CONTENT_TYPE)?;
        // A body whose type is not RDF is a stored file. Solid Protocol 0.11.0, section 2.1:
        // "Server MUST reject PUT, POST, and PATCH requests that contain content but lack the
        // Content-Type header field, with a status code of 400." A body with no type is read
        // as RDF, and refused below unless it is empty.
        if let Some(content_type) = content_type {
            let media = media_base(content_type);
            if OTHER_RDF.contains(&media.as_str()) {
                return Err(unsupported_rdf(&media));
            }
            if !matches!(media.as_str(), TURTLE | JSON_LD) && target.is_container() {
                return Err(Error::InvalidArgument {
                    name: ARG_CONTENT_TYPE.to_string(),
                    detail: format!(
                        "unsupported: {} is a folder, and a folder holds RDF only: send \
                         {TURTLE} or {JSON_LD}, not {media}",
                        target.name
                    ),
                });
            }
            if !matches!(media.as_str(), TURTLE | JSON_LD) {
                let media_type = file_media_type(content_type)?;
                let own = own.map(|(own, _)| own);
                return self
                    .sink_file(inv, target, media_type, conditions, own)
                    .await;
            }
        }
        let body = Self::body(inv).await?;
        // A request with no content and no type writes an empty document.
        let content_type = match content_type {
            Some(content_type) => content_type.to_string(),
            None if body.is_empty() => TURTLE.to_string(),
            None => {
                return Err(Error::InvalidArgument {
                    name: ARG_CONTENT_TYPE.to_string(),
                    detail: format!(
                        "missing: say the body's type: {TURTLE} or {JSON_LD} for RDF, or the \
                         file's own type"
                    ),
                })
            }
        };
        let Some((own, own_base)) = own else {
            return self.sink_rdf(inv, target, base, conditions, &content_type, &body);
        };
        let first = self.sink_rdf(inv, target, base, conditions.clone(), &content_type, &body);
        match first {
            // Read again under the own name, since a body's relative addresses depend on it.
            Err(Error::Conflict(_)) if taken(self.0.pod(&target.pod)?.handle(), target)? => {
                self.sink_rdf(inv, own, own_base, conditions, &content_type, &body)
            }
            answer => answer,
        }
    }

    /// Read an RDF body as `target`'s and write it.
    fn sink_rdf(
        &self,
        inv: &Invocation<'_>,
        target: &Target,
        base: &str,
        conditions: Conditions,
        content_type: &str,
        body: &[u8],
    ) -> Result<Representation> {
        let folder = target.is_container().then(|| FolderView {
            base: base.to_string(),
            pod: target.pod.clone(),
            path: target.path.clone(),
        });
        let triples = parse(body, content_type, base)?;
        match check_body(&triples, folder.is_some().then_some(base)) {
            Ok(()) => {}
            Err(BodyFault::Contains) => {
                return Err(Error::Conflict(format!(
                    "{} is a folder, and the server lists its members: a body may not say \
                     ldp:contains about it; nothing was written",
                    target.name
                )))
            }
            Err(BodyFault::NotJsonLd(e)) => {
                return Err(Error::InvalidArgument {
                    name: ARG_CONTENT.to_string(),
                    detail: format!("unsupported: this body cannot be served as {JSON_LD}: {e}"),
                })
            }
        }
        let pod = self.0.pod(&target.pod)?;
        let graph = target.graph.clone();
        let created = self.write(&pod, inv, target, conditions, folder, None, move |txn| {
            let graph_name = GraphName::NamedNode(graph.clone());
            for triple in &triples {
                txn.insert(&triple.clone().in_graph(graph_name.clone()));
            }
        })?;
        let verb = if created { "created" } else { "replaced" };
        Ok(ack(format!("{verb} {}", target.name)))
    }

    /// Store a body that is not RDF as a file of `media_type`. The body goes to the pod's
    /// `content/incoming/` as it is read, and is refused, with nothing kept, as soon as it
    /// passes [`MAX_FILE_BYTES`].
    async fn sink_file(
        &self,
        inv: &Invocation<'_>,
        target: &Target,
        media_type: String,
        conditions: Conditions,
        own: Option<&Target>,
    ) -> Result<Representation> {
        // A length known before reading (an inline body, a stored one) is checked before the
        // pod's store is opened; any other is counted as it is read.
        let body = inv.content_body(ARG_CONTENT).await?;
        if let Some(len) = body.len_hint().filter(|len| *len > MAX_FILE_BYTES) {
            return Err(file::too_large(len));
        }
        let pod = self.0.pod(&target.pod)?;
        // The size limit, before the body is read when its length is known, and as it is read
        // when it is not: no more of a body is received than the pod has room for.
        if let Some(len) = body.len_hint() {
            file_may_fit(&pod, target, len)?;
        }
        let mut staged = Staged::new(&pod.content)?;
        let mut chunks = body.into_stream();
        // What was last found to fit. Asked again each megabyte, since a replace of a large
        // document in a full pod reads that document each time.
        let mut may_hold = 0;
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk?;
            let len = staged.len().saturating_add(chunk.len() as u64);
            if len > may_hold && len <= MAX_FILE_BYTES {
                file_may_fit(&pod, target, len)?;
                may_hold = len.saturating_add(1 << 20);
            }
            staged.push(&chunk)?;
        }
        drop(chunks);
        let len = staged.len();
        let guard = pod.lock();
        // Every write to the pod holds this lock, so a name free here is free in the update.
        let target = match own {
            Some(own) if taken(pod.handle(), target)? => own,
            _ => target,
        };
        let id = staged.keep(&pod.content)?;
        let hex = file::hex(&id);
        let graph = target.graph.clone();
        let record_hex = hex.clone();
        let written = self.write_locked(
            &guard,
            &pod,
            inv,
            target,
            conditions,
            None,
            Some(&hex),
            move |txn| {
                for (predicate, object) in [
                    (CONTENT, hex_literal(&record_hex)),
                    (MEDIA_TYPE, Literal::new_simple_literal(media_type.clone())),
                    (
                        BYTE_LENGTH,
                        Literal::new_typed_literal(
                            len.to_string(),
                            NamedNode::new_unchecked(XSD_INTEGER),
                        ),
                    ),
                ] {
                    txn.insert(&Quad::new(
                        graph.clone(),
                        NamedNode::new_unchecked(predicate),
                        object,
                        GraphName::DefaultGraph,
                    ));
                }
            },
        );
        drop(guard);
        let (created, threads) = written?;
        self.0.cut(&threads);
        let verb = if created { "created" } else { "replaced" };
        Ok(ack(format!("{verb} {}", target.name)))
    }

    /// [`write_locked`](Self::write_locked), taking the pod's content lock.
    // One write's facts, passed once: a struct for them would only name them twice.
    #[allow(clippy::too_many_arguments)]
    fn write(
        &self,
        pod: &PodStore,
        inv: &Invocation<'_>,
        target: &Target,
        conditions: Conditions,
        folder: Option<FolderView>,
        new: Option<&str>,
        record: impl FnOnce(&mut Transaction<'_>) + Send + 'static,
    ) -> Result<bool> {
        let guard = pod.lock();
        let written = self.write_locked(&guard, pod, inv, target, conditions, folder, new, record);
        drop(guard);
        let (created, threads) = written?;
        self.0.cut(&threads);
        Ok(created)
    }

    /// One store update that replaces or creates the document: when creating, Append on the
    /// nearest folder that exists and on each missing one, the folders that are missing, and
    /// the refusal of a name whose twin with or without a final slash exists or that is under
    /// a document; the conditions; the removal of everything of the old document, `record`'s
    /// new content and the last write's time. Then the old bytes, or the new ones `new` names
    /// when the update was refused, are removed unless a record names them. Returns whether the
    /// document was created, and the golden threads the caller cuts once it has released the
    /// pod's content lock, which is held here.
    // One write's facts, passed once: a struct for them would only name them twice.
    #[allow(clippy::too_many_arguments)]
    fn write_locked(
        &self,
        lock: &std::sync::MutexGuard<'_, ()>,
        pod: &PodStore,
        inv: &Invocation<'_>,
        target: &Target,
        conditions: Conditions,
        folder: Option<FolderView>,
        new: Option<&str>,
        record: impl FnOnce(&mut Transaction<'_>) + Send + 'static,
    ) -> Result<(bool, Vec<String>)> {
        let (graph, name, capability) = (
            target.graph.clone(),
            target.name.clone(),
            inv.capability.clone(),
        );
        // The folders above the document, from the root down, each with its region and the
        // document that would have its name without the slash.
        let folders = folders_above(&target.path);
        let regions = with_lists(pod.handle(), |has_list| {
            crate::acl::governing_regions(&target.pod, &folders, has_list)
        })?;
        let above: Vec<(NamedNode, Region, Option<String>)> = folders
            .into_iter()
            .zip(regions)
            .map(|(path, region)| {
                let folder = NamedNode::new_unchecked(target.sibling(path));
                (
                    folder,
                    region,
                    twin_path(path).map(|twin| target.sibling(&twin)),
                )
            })
            .collect();
        // The document's own region again: its body may have taken minutes to arrive, and a
        // delete since then takes a list, and the access it gave, with it. A change to a list
        // holds the pod's content lock, as this does.
        let region = target.region(pod.handle())?;
        let mut again = vec![if conditions.create_only {
            Mode::Append
        } else {
            Mode::Write
        }];
        if conditions.lists_tags() {
            again.push(Mode::Read);
        }
        // Refused in the words of the request's own target, never a name chosen for it.
        let asked = inv.request.target.as_str().to_string();
        let twin = twin_path(&target.path).map(|twin| target.sibling(&twin));
        let check = Target::parse(&target.name)?;
        // The size limit counts everything this update changes: the document, and of the
        // folders above it the ones it makes and the one whose time it moves. Counted in the
        // update, before it is committed, with the pod's lock held, so no other write moves the
        // count meanwhile.
        let (limit, used) = (pod.limit(), pod.used_locked(lock)?);
        let pod_key = target.pod.clone();
        type Written = (bool, Option<String>, Vec<String>, i64);
        let written = pod
            .writer
            .write(move |txn| -> std::result::Result<Written, TxError> {
                if let Some(within) = &conditions.within {
                    if !exists_in(txn, within.as_str())? {
                        return Err(TxError::Refused(folder_missing(within.as_str())));
                    }
                }
                for mode in again {
                    require(&asked, &capability, mode, &region).map_err(TxError::Refused)?;
                }
                let current = current_in(txn, &graph, conditions.lists_tags(), folder.as_ref())?;
                let creating = current.is_none();
                let mut changed = Vec::new();
                let mut missing = Vec::new();
                if creating {
                    // Creating needs Append on the container as well (WAC 1.0.0: "Creating a
                    // new resource requires acl:Append and/or acl:Write access to the container
                    // as well as acl:Write access to the (new) resource"), and each missing
                    // folder is a resource created as a member (the note's "The verbs and the
                    // modes they need"). Write on the document was checked before the store
                    // was opened.
                    let mut nearest = None;
                    for (folder, region, _) in above.iter().rev() {
                        if exists_in(txn, folder.as_str())? {
                            nearest = Some((folder, region));
                            break;
                        }
                        missing.push(folder.clone());
                    }
                    for (folder, region, _) in above.iter().rev() {
                        if nearest.is_some_and(|(nearest, _)| nearest == folder)
                            || missing.contains(folder)
                        {
                            check
                                .require(&capability, Mode::Append, region)
                                .map_err(TxError::Refused)?;
                        }
                    }
                    // Solid Protocol 0.11.0, section 3.1: "If two URIs differ only in the
                    // trailing slash, and the server has associated a resource with one of
                    // them, then the other URI MUST NOT correspond to another resource."
                    if let Some(twin) = &twin {
                        if exists_in(txn, twin)? {
                            return Err(TxError::Refused(Error::Conflict(format!(
                                "{name} cannot be created, because {twin} exists, and a name \
                                 with and without a final slash is one name; nothing was \
                                 written"
                            ))));
                        }
                    }
                    for (_, _, document) in &above {
                        if let Some(document) = document {
                            if exists_in(txn, document)? {
                                return Err(TxError::Refused(Error::Conflict(format!(
                                    "{name} cannot be created, because {document} is a \
                                     document, and a document cannot have members; nothing \
                                     was written"
                                ))));
                            }
                        }
                    }
                    if let Some((nearest, _)) = nearest {
                        changed.push(nearest.as_str().to_string());
                    }
                    changed.extend(missing.iter().map(|folder| folder.as_str().to_string()));
                }
                conditions
                    .check(&name, current.as_deref())
                    .map_err(TxError::Refused)?;
                let folders: Vec<NamedNode> =
                    changed.iter().map(NamedNode::new_unchecked).collect();
                let before = footprints(txn, &[&graph], &folders)?;
                let old = clear_in(txn, &graph)?;
                record(txn);
                txn.insert(&modified_quad(&graph));
                if let Some(nearest) = changed.first() {
                    touch_in(txn, &NamedNode::new_unchecked(nearest.clone()))?;
                }
                insert_folders(txn, &missing);
                let grown = change(before, footprints(txn, &[&graph], &folders)?);
                if !fits(limit, used, grown) {
                    return Err(TxError::Refused(too_large_for_the_pod(
                        &pod_key,
                        limit,
                        used,
                        grown.unsigned_abs(),
                    )));
                }
                Ok((creating, old, changed, grown))
            });
        match written {
            Ok((created, old, changed, grown)) => {
                pod.count(grown);
                pod.forget_grants();
                if let Some(old) = old.filter(|old| Some(old.as_str()) != new) {
                    pod.collect(&old);
                }
                // The nearest folder that existed, whose list changed, comes first; the others
                // were made by this write, so an answer that hangs on their absence goes too.
                let mut threads: Vec<String> = changed
                    .iter()
                    .filter_map(|folder| containment_name(folder))
                    .collect();
                threads.extend(changed.into_iter().skip(1));
                if created {
                    threads.extend(containment_name(target.graph.as_str()));
                }
                // The kernel cuts the name a `Sink` was sent to only in itself, and an addition
                // is sent to the folder's addition name: the document's own name is given to
                // every kernel here (ledger #5544).
                threads.push(target.graph.as_str().to_string());
                Ok((created, threads))
            }
            Err(error) => {
                if let Some(new) = new {
                    pod.collect(new);
                }
                Err(error.into())
            }
        }
    }

    fn delete(
        &self,
        inv: &Invocation<'_>,
        target: &Target,
        conditions: Conditions,
        folder: Option<FolderView>,
    ) -> Result<Representation> {
        let pod = self.0.pod(&target.pod)?;
        let (graph, name) = (target.graph.clone(), target.name.clone());
        let parent = NamedNode::new_unchecked(target.container());
        let acl = NamedNode::new_unchecked(
            acl_name(target.graph.as_str()).expect("a document's name has an access list"),
        );
        let guard = pod.lock();
        // Checked again with the lock held, as a write's is.
        for name in [target.graph.as_str(), parent.as_str()] {
            let region = governing_region(pod.handle(), &target.pod, name)?;
            target.require(inv.capability, Mode::Write, &region)?;
        }
        if conditions.lists_tags() {
            target.require(inv.capability, Mode::Read, &target.region(pod.handle())?)?;
        }
        let (old, freed) = pod.writer.write(
            move |txn| -> std::result::Result<(Vec<String>, i64), TxError> {
                let current = current_in(txn, &graph, conditions.lists_tags(), folder.as_ref())?;
                if current.is_none() {
                    return Err(TxError::Refused(Error::NotFound(format!(
                        "{name} does not exist"
                    ))));
                }
                // Solid Protocol 0.11.0, section 5.4: "When a DELETE request targets a
                // container, the server MUST delete the container if it contains no resources.
                // If the container contains resources, the server MUST respond with the 409
                // status code and response body describing the error."
                if let Some(folder) = &folder {
                    if !members_in(txn, &folder.pod, &folder.path, true)?.is_empty() {
                        return Err(TxError::Refused(Error::Conflict(format!(
                            "{name} is a folder that still has members; delete them first; \
                             nothing was deleted"
                        ))));
                    }
                }
                conditions
                    .check(&name, current.as_deref())
                    .map_err(TxError::Refused)?;
                let folders = [parent.clone()];
                let before = footprints(txn, &[&graph, &acl], &folders)?;
                let old = clear_in(txn, &graph)?;
                // Solid Protocol 0.11.0, section 5.4: "When a contained resource is deleted,
                // the server MUST also delete the associated auxiliary resources". Its access
                // list goes in the same update, so a document created again at this name is
                // never governed by it.
                let old_acl = clear_in(txn, &acl)?;
                touch_in(txn, &parent)?;
                // A delete gives its room back: never refused for the size limit.
                let freed = change(before, footprints(txn, &[&graph, &acl], &folders)?);
                Ok((old.into_iter().chain(old_acl).collect(), freed))
            },
        )?;
        pod.count(freed);
        pod.forget_grants();
        for old in &old {
            pod.collect(old);
        }
        drop(guard);
        let mut threads: Vec<String> = [target.container(), target.graph.as_str().to_string()]
            .iter()
            .filter_map(|folder| containment_name(folder))
            .collect();
        // The kernel cuts the name a `Delete` was sent to only in itself: every kernel is
        // given it here (ledger #5544).
        threads.push(target.graph.as_str().to_string());
        // Every cached composition of the pod's access lists is worked out again.
        threads.push(acl_thread(&target.pod));
        self.0.cut(&threads);
        Ok(ack(format!("deleted {}", target.name)))
    }

    /// Every verb's answer, a stored file's as a body read from disk as it is served.
    async fn answer(&self, inv: &Invocation<'_>) -> Result<Representation<Body>> {
        let target = Target::parse(inv.request.target.as_str())?;
        let verb = inv.request.verb;
        // Every check that does not depend on what the pod holds comes first, in this order:
        // the caller's authority, then whether this server serves the name at all. Neither
        // opens a store, so neither can tell whether the document exists.
        // The exact governing region depends on which lists the pod holds, so here it is checked
        // on every region that could govern the name; the exact one is checked below, once
        // the name is known to be served and the store is open.
        let needs: &[(Mode, bool)] = match verb {
            Verb::Source => &[(Mode::Read, false)],
            Verb::Sink => &[(Mode::Write, false)],
            Verb::Delete => &[(Mode::Write, false), (Mode::Write, true)],
            _ => &[],
        };
        let container = target.container();
        let of = |on_container: bool| -> &str {
            if on_container {
                &container
            } else {
                target.graph.as_str()
            }
        };
        match verb {
            Verb::Source | Verb::Sink | Verb::Delete => {
                for (mode, on_container) in needs {
                    target.require_any(inv.capability, *mode, of(*on_container))?;
                }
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
            target.require_any(inv.capability, Mode::Read, target.graph.as_str())?;
        }
        let base = self.0.known(&target)?;
        // The exact checks, on the regions the pod's lists make govern.
        for (mode, on_container) in needs {
            let region = self.0.region_of(&target.pod, of(*on_container))?;
            target.require(inv.capability, *mode, &region)?;
        }
        if conditions.lists_tags() {
            let region = self.0.region_of(&target.pod, target.graph.as_str())?;
            target.require(inv.capability, Mode::Read, &region)?;
        }
        // Solid Protocol 0.11.0, section 5.4: "When a DELETE request targets storage's root
        // container or its associated ACL resource, the server MUST respond with the 405 status
        // code."
        if verb == Verb::Delete && target.is_root() {
            return Err(Error::Unsupported {
                verb: Some(verb),
                detail: format!(
                    "{} is the pod's root folder, which cannot be deleted",
                    target.name
                ),
            });
        }
        let folder = target.is_container().then(|| FolderView {
            base: base.clone(),
            pod: target.pod.clone(),
            path: target.path.clone(),
        });
        match verb {
            Verb::Source => self.source(inv, &target, folder.as_ref()).await,
            Verb::Sink => Ok(self
                .sink(inv, &target, &base, conditions, None)
                .await?
                .into_body()),
            _ => Ok(self.delete(inv, &target, conditions, folder)?.into_body()),
        }
    }
}

/// Every refusal of a `Sink` or a `Delete` happens before its store update commits, or is
/// that update's own refusal, so it wrote nothing: the kernel is told, and keeps what it cached
/// on the name (ledger #5436).
fn wrote_nothing_if_refused<T>(inv: &Invocation<'_>, answer: Result<T>) -> Result<T> {
    if answer.is_err() {
        inv.nothing_written();
    }
    answer
}

fn ack(text: String) -> Representation {
    Representation::new(ReprType::new("text/plain;charset=utf-8"), text.into_bytes())
}

#[async_trait]
impl Endpoint for DocumentEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        // The bytes path: a stored file is read whole, at most MAX_FILE_BYTES. A door reads
        // through `invoke_body` instead, and holds one chunk at a time.
        let mut answer = wrote_nothing_if_refused(inv, self.answer(inv).await)?;
        let body = std::mem::replace(&mut answer.bytes, Body::Bytes(Bytes::new()));
        let bytes = body
            .collect(usize::try_from(MAX_FILE_BYTES).unwrap_or(usize::MAX))
            .await?;
        Ok(answer.map_body(|_| bytes.to_vec()))
    }

    async fn invoke_body(&self, inv: &Invocation<'_>) -> Result<Representation<Body>> {
        wrote_nothing_if_refused(inv, self.answer(inv).await)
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
            .title("A Solid pod's documents: RDF and stored files")
            .summary(
                "One named graph per RDF document, one store per pod, and a pod's files' bytes \
                 in a content store of its own. Source serves an RDF document as text/turtle \
                 (the default) or application/ld+json, and a stored file only as the type it \
                 was stored with; Sink replaces or creates a document from an RDF body of at \
                 most 16 MiB or, for any other type, a file of at most 256 MiB; Delete removes \
                 it. A path that is empty or ends in / is a folder: Source joins its own \
                 triples with its members, Sink replaces its own triples (RDF only), and Delete \
                 refuses one with members and the pod's root. Scopes are urn:cap:solid:{mode}:inherited:{container} on the region that \
                 governs the document; Write includes Append.",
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
                            .summary(
                                "the face: text/turtle (the default) or application/ld+json for \
                                 an RDF document; a stored file is served only as its own type",
                            )
                            .class(XSD_STRING)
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
                                "the document: text/turtle or application/ld+json, at most \
                                 16 MiB, or a file of any other type, at most 256 MiB",
                            )
                            .class(XSD_STRING)
                            // A file is read as it arrives, never collected whole by the kernel.
                            .reads_body(),
                    )
                    .input(
                        ArgSpec::new(ARG_CONTENT_TYPE)
                            .summary(
                                "the body's media type: an RDF type is parsed, any other is \
                                 stored as a file and served only as that type",
                            )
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

/// Matches every name under [`CONTAINMENT_PREFIX`].
struct ContainmentGrammar;

impl Grammar for ContainmentGrammar {
    fn match_iri(&self, iri: &Iri) -> Option<Bindings> {
        let rest = iri.as_str().strip_prefix(CONTAINMENT_PREFIX)?;
        let (pod, path) = rest.split_once(":path:")?;
        let mut bindings = Bindings::new();
        bindings.insert("pod", pod);
        bindings.insert("path", path);
        Some(bindings)
    }

    fn pattern(&self) -> String {
        format!("{CONTAINMENT_PREFIX}{{pod}}:path:{{path}}")
    }
}

/// A folder's list of members: a view worked out from the names in the pod's store, never
/// stored and never written. Reading it needs Read on the folder.
struct ContainmentEndpoint(Documents);

impl ContainmentEndpoint {
    async fn answer(&self, inv: &Invocation<'_>) -> Result<Representation<Body>> {
        let target = Target::parse_list(inv.request.target.as_str())?;
        let verb = inv.request.verb;
        // Read on the folder first, for every verb, so a refusal never says whether it exists.
        target.require_any(inv.capability, Mode::Read, target.graph.as_str())?;
        if verb != Verb::Source {
            return Err(Error::Unsupported {
                verb: Some(verb),
                detail: format!(
                    "{} is the list of a folder's members, which the server works out from the \
                     names in the pod; it cannot be written",
                    target.name
                ),
            });
        }
        let base = self.0.known(&target)?;
        let region = self.0.region_of(&target.pod, target.graph.as_str())?;
        target.require(inv.capability, Mode::Read, &region)?;
        let folder = FolderView {
            base,
            pod: target.pod.clone(),
            path: target.path.clone(),
        };
        DocumentEndpoint(self.0.clone())
            .source(inv, &target, Some(&folder))
            .await
    }
}

#[async_trait]
impl Endpoint for ContainmentEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        // A list is built in memory, so its body is already whole.
        let mut answer = wrote_nothing_if_refused(inv, self.answer(inv).await)?;
        let body = std::mem::replace(&mut answer.bytes, Body::Bytes(Bytes::new()));
        let bytes = body.collect(usize::MAX).await?;
        Ok(answer.map_body(|_| bytes.to_vec()))
    }

    async fn invoke_body(&self, inv: &Invocation<'_>) -> Result<Representation<Body>> {
        wrote_nothing_if_refused(inv, self.answer(inv).await)
    }

    fn name(&self) -> &str {
        "solid-containment"
    }

    fn describe(&self) -> Description {
        Description::new("solid-containment")
            .title("The members of a Solid pod's folder")
            .summary(
                "One ldp:contains triple per direct member of a folder, worked out from the \
                 names in the pod when it is read; never stored and never written. Source \
                 serves it as text/turtle (the default) or application/ld+json, and needs \
                 urn:cap:solid:read on the region that governs the folder.",
            )
            .verb(Verb::Source)
            .output(TURTLE)
            .output(JSON_LD)
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("list a folder's members")
                    .requires("urn:cap:solid:read:*")
                    .input(
                        ArgSpec::new("pod")
                            .summary("the pod's key")
                            .class(XSD_STRING)
                            .binding(),
                    )
                    .input(
                        ArgSpec::new("path")
                            .summary(
                                "the folder's path in the pod, empty for the root or ending in \
                                 /, percent-encoding kept",
                            )
                            .class(XSD_STRING)
                            .binding(),
                    )
                    .input(
                        ArgSpec::new(ARG_AS)
                            .summary("the face: text/turtle (the default) or application/ld+json")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .output(TURTLE)
                    .output(JSON_LD)
                    .fails(FailureClass::Denied)
                    .fails(FailureClass::Permanent)
                    .fails(FailureClass::Transient),
            )
    }
}

/// Matches every name under [`DESCRIPTION_PREFIX`].
struct DescriptionGrammar;

impl Grammar for DescriptionGrammar {
    fn match_iri(&self, iri: &Iri) -> Option<Bindings> {
        let pod = iri.as_str().strip_prefix(DESCRIPTION_PREFIX)?;
        let mut bindings = Bindings::new();
        bindings.insert("pod", pod);
        Some(bindings)
    }

    fn pattern(&self) -> String {
        format!("{DESCRIPTION_PREFIX}{{pod}}")
    }
}

/// A pod's storage description (the note's "The storage description"): a view of the pod's
/// root, its owner and its size limit, worked out when it is read, never stored and never
/// written. Reading it needs Read on the region that governs the pod's root, or Control on both
/// of the root's regions: while the pod's access lists are refused its owner holds Control and
/// nothing else, and is the one who must be told why.
struct DescriptionEndpoint(Documents);

impl DescriptionEndpoint {
    async fn answer(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let name = inv.request.target.as_str();
        let pod = name.strip_prefix(DESCRIPTION_PREFIX).unwrap_or_default();
        let not_served = || Error::NotFound(format!("{name} names no pod this server serves"));
        let root =
            Target::parse(&format!("{DOCUMENT_PREFIX}{pod}:path:")).map_err(|_| not_served())?;
        // Refused in the description's own words, before any store is opened, so a refusal
        // never says whether the pod is served or what it holds.
        let asked = Target {
            name: name.to_string(),
            ..Target::parse(root.graph.as_str())?
        };
        // Control on the root's regions is the owner's (or that of someone the lists give it to,
        // while no refusal stands: `acl::compose` leaves only the owner's when one does).
        let controls = [
            Region::Own(root.graph.as_str().to_string()),
            Region::Inherited(root.graph.as_str().to_string()),
        ]
        .iter()
        .all(|region| permits(inv.capability, Mode::Control, region));
        if !controls {
            asked.require_any(inv.capability, Mode::Read, root.graph.as_str())?;
        }
        let verb = inv.request.verb;
        if verb != Verb::Source {
            return Err(Error::Unsupported {
                verb: Some(verb),
                detail: format!(
                    "{name} is a pod's storage description, which the server works out from the \
                     pod's record; it cannot be written"
                ),
            });
        }
        let base = self.0.known(&root).map_err(|_| not_served())?;
        let face = face(inv.optional_str(ARG_AS)?)?;
        if !controls {
            let region = self.0.region_of(pod, root.graph.as_str())?;
            asked.require(inv.capability, Mode::Read, &region)?;
        }
        let store = self.0.pod(pod)?;
        let record = store.record();
        let storage = NamedNode::new_unchecked(base);
        let mut triples = vec![Triple::new(
            storage.clone(),
            NamedNode::new_unchecked(RDF_TYPE),
            NamedNode::new_unchecked(PIM_STORAGE),
        )];
        if let Some(owner) = &record.owner {
            if let Ok(owner) = NamedNode::new(owner.clone()) {
                triples.push(Triple::new(
                    storage.clone(),
                    NamedNode::new_unchecked(SOLID_OWNER),
                    owner,
                ));
            }
        }
        let number = |value: u64| {
            Literal::new_typed_literal(value.to_string(), NamedNode::new_unchecked(XSD_INTEGER))
        };
        triples.push(Triple::new(
            storage.clone(),
            NamedNode::new_unchecked(SIZE_LIMIT),
            number(record.limit),
        ));
        // What the pod holds moves by the exact size of each write, so it would tell a reader of
        // the root when a document they may not read was written, and how long it is. Why the
        // pod's lists give nobody anything names the lists. Both are for who controls the root.
        if controls {
            triples.push(Triple::new(
                storage.clone(),
                NamedNode::new_unchecked(SIZE_USED),
                number(store.used()?),
            ));
        }
        drop(store);
        if controls {
            if let Some(refusal) = self.0.grant(pod, crate::acl::Agent::Public)?.refused {
                triples.push(Triple::new(
                    storage,
                    NamedNode::new_unchecked(ACCESS_LISTS_REFUSED),
                    Literal::new_simple_literal(refusal.to_string()),
                ));
            }
        }
        // Not cached: what the pod holds moves with every write.
        Ok(Representation::new(
            ReprType::new(face),
            serialize(triples, face)?,
        ))
    }
}

#[async_trait]
impl Endpoint for DescriptionEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        wrote_nothing_if_refused(inv, self.answer(inv).await)
    }

    fn name(&self) -> &str {
        "solid-storage-description"
    }

    fn describe(&self) -> Description {
        Description::new("solid-storage-description")
            .title("A Solid pod's storage description")
            .summary(
                "The pod's root as a pim:Storage, its owner (solid:owner) and its size limit, \
                 worked out when it is read; never stored and never written. For a caller with \
                 Control on the pod's root, also the bytes it holds, and why the pod's access \
                 lists give nobody anything, when they do not. Source serves it as text/turtle \
                 (the default) or application/ld+json, and needs urn:cap:solid:read on the region \
                 that governs the pod's root, or urn:cap:solid:control on the root.",
            )
            .verb(Verb::Source)
            .output(TURTLE)
            .output(JSON_LD)
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("describe a pod's storage")
                    // Read or Control. A kernel's floor cannot say "either", so the family is
                    // the one both share, as an addition's is; the mount checks the modes.
                    .requires("urn:cap:solid:*")
                    .input(
                        ArgSpec::new("pod")
                            .summary("the pod's key")
                            .class(XSD_STRING)
                            .binding(),
                    )
                    .input(
                        ArgSpec::new(ARG_AS)
                            .summary("the face: text/turtle (the default) or application/ld+json")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .output(TURTLE)
                    .output(JSON_LD)
                    .fails(FailureClass::Denied)
                    .fails(FailureClass::Permanent)
                    .fails(FailureClass::Transient),
            )
    }
}

/// Matches every name under [`ADDITION_PREFIX`].
struct AdditionGrammar;

impl Grammar for AdditionGrammar {
    fn match_iri(&self, iri: &Iri) -> Option<Bindings> {
        let rest = iri.as_str().strip_prefix(ADDITION_PREFIX)?;
        let (pod, path) = rest.split_once(":path:")?;
        let mut bindings = Bindings::new();
        bindings.insert("pod", pod);
        bindings.insert("path", path);
        Some(bindings)
    }

    fn pattern(&self) -> String {
        format!("{ADDITION_PREFIX}{{pod}}:path:{{path}}")
    }
}

/// Adding to a folder under a name the server chooses (an HTTP `POST` to the folder).
struct AdditionEndpoint(Documents);

impl AdditionEndpoint {
    async fn answer(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let folder = Target::parse_as(inv.request.target.as_str(), ADDITION_PREFIX)?;
        if !folder.is_container() {
            return Err(folder.not_served());
        }
        let verb = inv.request.verb;
        // Append on the folder and Append on the name to be created, before anything is read,
        // so a refusal never says whether the folder exists. A name that does not exist has no
        // access list of its own (deleting a document deletes its list), so the region that
        // governs it is the folder's: it is checked again on the chosen name below.
        //
        // Web Access Control 1.0.0, section 5.3: "When an operation requests to create a
        // resource as a member of a container resource, the server MUST match an Authorization
        // allowing the acl:Append or acl:Write access privilege (as needed by the operation)
        // on the resource to be created."
        folder.require_any(inv.capability, Mode::Append, folder.graph.as_str())?;
        let placeholder = format!("{}{}", folder.graph.as_str(), "new");
        folder.require_any(inv.capability, Mode::Append, &placeholder)?;
        if verb != Verb::Sink {
            return Err(Error::Unsupported {
                verb: Some(verb),
                detail: format!(
                    "{} adds a document to a folder with Sink; it cannot be read or deleted",
                    folder.name
                ),
            });
        }
        self.0.known(&folder)?;
        let slug = inv.optional_str(ARG_SLUG)?.map(str::to_string);
        // Solid Protocol 0.10.0 (2022-12-31), section 5.3: "Servers MUST create a container with
        // URI path ending /{id}/ in container / for requests including the HTTP Link header with
        // rel="type" targeting a valid LDP container type." Version 0.11.0 removed this rule;
        // it is kept here because clients still send it. Any other type makes a document.
        let container = matches!(
            inv.optional_str(ARG_TYPE)?,
            Some(LDP_CONTAINER | LDP_BASIC_CONTAINER)
        );
        let region = self.0.region_of(&folder.pod, folder.graph.as_str())?;
        folder.require(inv.capability, Mode::Append, &region)?;
        let pod = self.0.pod(&folder.pod)?;
        let suffix = if container { "/" } else { "" };
        if !exists_in(pod.handle().as_ref(), folder.graph.as_str()).map_err(storage)? {
            return Err(folder_missing(folder.graph.as_str()));
        }
        // A `Slug` is a hint: used only when it is safe and free, with and without a final
        // slash, and the name map serves it. It may be taken before the body has arrived, so
        // the server's own name goes along and is used then.
        let mut hinted = None;
        if let Some(slug) = slug.as_deref().filter(|slug| safe_slug(slug)) {
            let name = Target::parse(&folder.sibling(&format!("{}{slug}{suffix}", folder.path)))?;
            if !taken(pod.handle(), &name)? {
                hinted = self
                    .0
                    .inner
                    .map
                    .url(name.graph.as_str())
                    .map(|url| (name, url));
            }
        }
        let own =
            Target::parse(&folder.sibling(&format!("{}{}{suffix}", folder.path, minted_id()?)))?;
        // Refused in the words of the request's own target, never the chosen name.
        for name in hinted.iter().map(|(name, _)| name).chain([&own]) {
            folder.require(inv.capability, Mode::Append, &name.region(pod.handle())?)?;
        }
        drop(pod);
        // None when the own name would be longer than the name map serves; a short `Slug` may
        // still fit.
        let own_base = self.0.inner.map.url(own.graph.as_str());
        let conditions = Conditions {
            if_match: None,
            if_none_match: None,
            create_only: true,
            within: Some(folder.graph.clone()),
        };
        let documents = DocumentEndpoint(self.0.clone());
        match (&hinted, own_base.as_deref()) {
            (Some((name, base)), own_base) => {
                let own = own_base.map(|own_base| (&own, own_base));
                documents.sink(inv, name, base, conditions, own).await
            }
            (None, Some(own_base)) => documents.sink(inv, &own, own_base, conditions, None).await,
            (None, None) => Err(own.not_served()),
        }
    }
}

#[async_trait]
impl Endpoint for AdditionEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        wrote_nothing_if_refused(inv, self.answer(inv).await)
    }

    fn name(&self) -> &str {
        "solid-addition"
    }

    fn describe(&self) -> Description {
        Description::new("solid-addition")
            .title("Adding to a Solid pod's folder under a name the server chooses")
            .summary(
                "Sink adds a document to an existing folder, as an HTTP POST does: the new name \
                 is the folder's and a random 128-bit id in lower-case base32, or the Slug when \
                 it is one safe segment, free and not ending in .acl. A type of ldp:Container or \
                 ldp:BasicContainer makes a folder. The answer is `created {name}`. Needs \
                 urn:cap:solid:append (or write) on the folder and on the name to be created; Write \
                 includes Append.",
            )
            .verb(Verb::Sink)
            .action(
                ActionSpec::new(Verb::Sink)
                    .summary("add a document or folder to a folder")
                    // Append or Write, both on the folder and on the new name: Web Access
                    // Control lets Write stand for Append. A kernel's floor is one presence test
                    // per declared family and cannot say "either", so the family is the one both
                    // share; the mount checks the exact modes.
                    .requires("urn:cap:solid:*")
                    .input(
                        ArgSpec::new("pod")
                            .summary("the pod's key")
                            .class(XSD_STRING)
                            .binding(),
                    )
                    .input(
                        ArgSpec::new("path")
                            .summary(
                                "the folder's path in the pod, empty for the root or ending in \
                                 /, percent-encoding kept",
                            )
                            .class(XSD_STRING)
                            .binding(),
                    )
                    .input(
                        ArgSpec::new(ARG_CONTENT)
                            .summary(
                                "the document: text/turtle or application/ld+json, at most \
                                 16 MiB, or a file of any other type, at most 256 MiB",
                            )
                            .class(XSD_STRING)
                            .reads_body(),
                    )
                    .input(
                        ArgSpec::new(ARG_CONTENT_TYPE)
                            .summary("the body's media type")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new(ARG_SLUG)
                            .summary("a hint for the new name, as the Slug header gives it")
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .input(
                        ArgSpec::new(ARG_TYPE)
                            .summary(
                                "the new resource's type, as a Link header with rel=type gives \
                                 it; ldp:Container or ldp:BasicContainer makes a folder",
                            )
                            .class(XSD_STRING)
                            .optional(),
                    )
                    .output("text/plain;charset=utf-8")
                    .fails(FailureClass::Denied)
                    .fails(FailureClass::Permanent)
                    .fails(FailureClass::OverBudget)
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
            ..Limits::default()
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

    /// Opening a store holds the lock every pod's opening waits for, so what the pod holds is
    /// not counted then: a read leaves it uncounted, and the first write counts it.
    #[test]
    fn a_read_does_not_count_what_the_pod_holds() {
        let dir = tempfile::tempdir().unwrap();
        let map = NameMap::by_host(&[("alice", "alice.pods.example", &[][..])]).unwrap();
        let documents = Documents::new(map, dir.path()).unwrap();
        let kernel = ikigai_core::Kernel::new(Arc::new(documents.space()));
        let issue = |request| {
            let runtime = tokio::runtime::Builder::new_current_thread().build();
            let owner = Capability::root();
            let answer = kernel.issue(request, &owner);
            runtime.unwrap().block_on(answer).unwrap()
        };
        let name = |path: &str| Iri::parse(format!("{DOCUMENT_PREFIX}alice:path:{path}")).unwrap();
        issue(ikigai_core::Request::new(Verb::Source, name("")));
        let pod = documents.pod("alice").unwrap();
        assert!(pod.used.get().is_none());
        issue(
            ikigai_core::Request::new(Verb::Sink, name("card"))
                .with_arg(ARG_CONTENT, ArgRef::Inline(b"<#a> <#b> <#c> .".to_vec()))
                .with_arg(ARG_CONTENT_TYPE, ArgRef::Inline(TURTLE.into())),
        );
        assert!(pod.used.get().is_some());
        assert_eq!(pod.used().unwrap(), usage(pod.handle()).unwrap());
    }

    /// A write holds the pod's lock for as long as its update takes. A reader that waited for
    /// it would hold a thread that every other pod's requests need.
    #[test]
    fn a_read_does_not_wait_for_a_write_to_its_pod() {
        let dir = tempfile::tempdir().unwrap();
        let map = NameMap::by_host(&[("alice", "alice.pods.example", &[][..])]).unwrap();
        let documents = Documents::new(map, dir.path()).unwrap();
        let kernel = Arc::new(ikigai_core::Kernel::new(Arc::new(documents.space())));
        let bodies = [
            ("card", TURTLE, &b"<#a> <#b> <#c> ."[..]),
            ("cat.png", "image/png", &b"a picture"[..]),
        ];
        let request = |verb, path: &str| {
            let name = format!("urn:solid:document:pod:alice:path:{path}");
            ikigai_core::Request::new(verb, Iri::parse(name).unwrap())
        };
        fn wait<T>(work: impl std::future::Future<Output = T>) -> T {
            let runtime = tokio::runtime::Builder::new_current_thread().build();
            runtime.unwrap().block_on(work)
        }
        for (path, media, body) in bodies {
            let put = request(Verb::Sink, path)
                .with_arg(ARG_CONTENT, ArgRef::Inline(body.to_vec()))
                .with_arg(ARG_CONTENT_TYPE, ArgRef::Inline(media.into()));
            wait(kernel.issue(put, &Capability::root())).unwrap();
        }
        let pod = documents.pod("alice").unwrap();
        let _write_in_progress = pod.lock();
        // The two documents, the root folder, and its list.
        let names = ["card", "cat.png", ""]
            .map(|path| format!("urn:solid:document:pod:alice:path:{path}"))
            .into_iter()
            .chain([format!("{CONTAINMENT_PREFIX}alice:path:")]);
        for name in names {
            let path = name.clone();
            let (kernel, get) = (
                kernel.clone(),
                ikigai_core::Request::new(Verb::Source, Iri::parse(name).unwrap()),
            );
            let (done, read) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = done.send(wait(kernel.issue(get, &Capability::root())).is_ok());
            });
            assert_eq!(
                read.recv_timeout(Duration::from_secs(20)),
                Ok(true),
                "{path}"
            );
        }
    }
}

#[cfg(test)]
mod start_tests {
    use super::*;

    thread_local! {
        /// Makes [`PodStore::used_locked`] fail on this thread, as a store that does not read.
        pub(super) static COUNT_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn open(path: &std::path::Path) -> Documents {
        Documents::on_machine(
            crate::NameMap::by_host(&[("alice", "a.example", &[][..])]).unwrap(),
            path,
            Limits::default(),
            "m.example",
        )
        .unwrap()
    }

    /// A start that fails before its update, here on the pod's byte count, leaves the storage
    /// record as it was, on disk and in memory: the limit and the count are worked out before
    /// the record is written.
    #[test]
    fn a_start_that_cannot_count_leaves_the_record() {
        let dir = tempfile::tempdir().unwrap();
        let documents = open(dir.path());
        documents.record("alice").unwrap();
        COUNT_FAILS.with(|fails| fails.set(true));
        let refused = documents.start_pod(
            "alice",
            "https://alice.example/#me",
            &crate::template::Template::standard(),
        );
        COUNT_FAILS.with(|fails| fails.set(false));
        assert!(refused.is_err());
        assert_eq!(documents.record("alice").unwrap().owner, None);
        drop(documents);
        assert_eq!(open(dir.path()).record("alice").unwrap().owner, None);
    }
}

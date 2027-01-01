//! The document mount's stored files (build item B2, part 2): a body that is not RDF is kept as
//! bytes in the pod's own content store and served only as the type it was stored with.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt;
use ikigai_core::{
    ArgRef, Body, Bytes, Capability, ContentId, Endpoint, Error, Exact, Invocation, Iri, Kernel,
    Replay, ReprType, Representation, Request, Result, Verb,
};
use ikigai_solid::document::{answer_headers, etag, Documents, Limits, Mode, Region, TURTLE};
use ikigai_solid::file::{CHUNK_BYTES, CONTENT_FAILED, MAX_FILE_BYTES, STORED_FILE_HEADERS};
use ikigai_solid::NameMap;

const ALICE_ROOT: &str = "urn:solid:document:pod:alice:path:";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe";
const CARD: &str = "@prefix foaf: <http://xmlns.com/foaf/0.1/> .\n<#me> foaf:name \"Alice\" .\n";
const UPLOAD: &str = "urn:test:upload";

fn map() -> NameMap {
    NameMap::by_host(&[
        ("alice", "alice.pods.example", &[][..]),
        ("bob", "bob.pods.example", &[]),
    ])
    .unwrap()
}

fn mount(root: &Path) -> (Documents, Kernel) {
    mount_with(root, Limits::default())
}

fn mount_with(root: &Path, limits: Limits) -> (Documents, Kernel) {
    let documents = Documents::with_limits(map(), root, limits).unwrap();
    let kernel = Kernel::new(Arc::new(documents.space()));
    (documents, kernel)
}

/// Every scope there is on pod `alice`'s root.
fn alice_all() -> Capability {
    Capability::scoped(
        [Mode::Read, Mode::Append, Mode::Write, Mode::Control]
            .iter()
            .flat_map(|mode| {
                [
                    Region::Inherited(ALICE_ROOT.to_string()).scope(*mode),
                    Region::Own(ALICE_ROOT.to_string()).scope(*mode),
                ]
            })
            .collect::<Vec<_>>(),
    )
}

fn doc(pod: &str, path: &str) -> String {
    format!("urn:solid:document:pod:{pod}:path:{path}")
}

fn request(verb: Verb, name: &str) -> Request {
    Request::new(verb, Iri::parse(name).unwrap())
}

fn arg(request: Request, name: &str, value: &[u8]) -> Request {
    request.with_arg(name, ArgRef::Inline(value.to_vec()))
}

async fn put(
    kernel: &Kernel,
    cap: &Capability,
    name: &str,
    content_type: &str,
    body: &[u8],
    extra: &[(&str, &str)],
) -> std::result::Result<Representation, Error> {
    let mut req = arg(request(Verb::Sink, name), "content", body);
    req = arg(req, "content-type", content_type.as_bytes());
    for (k, v) in extra {
        req = arg(req, k, v.as_bytes());
    }
    kernel.issue(req, cap).await
}

async fn get(
    kernel: &Kernel,
    cap: &Capability,
    name: &str,
    face: Option<&str>,
) -> std::result::Result<Representation, Error> {
    let mut req = request(Verb::Source, name);
    if let Some(face) = face {
        req = arg(req, "as", face.as_bytes());
    }
    kernel.issue(req, cap).await
}

async fn delete(
    kernel: &Kernel,
    cap: &Capability,
    name: &str,
    extra: &[(&str, &str)],
) -> std::result::Result<Representation, Error> {
    let mut req = request(Verb::Delete, name);
    for (k, v) in extra {
        req = arg(req, k, v.as_bytes());
    }
    kernel.issue(req, cap).await
}

fn text(repr: &Representation) -> String {
    String::from_utf8(repr.bytes.to_vec()).unwrap()
}

fn content_dir(root: &Path, pod: &str) -> PathBuf {
    root.join(pod).join("content")
}

/// The names of the bytes in a pod's content store, staged bodies left out.
fn stored(root: &Path, pod: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(content_dir(root, pod))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .filter(|n| n != "incoming")
        .collect();
    names.sort();
    names
}

fn staged(root: &Path, pod: &str) -> usize {
    std::fs::read_dir(content_dir(root, pod).join("incoming"))
        .unwrap()
        .count()
}

fn hex_of(bytes: &[u8]) -> String {
    ContentId::of(bytes)
        .to_string()
        .trim_start_matches("b3:")
        .to_string()
}

#[tokio::test]
async fn a_file_is_stored_replaced_and_deleted() {
    // Solid Protocol 0.11.0, section 2.1: "Server MUST generate a Content-Type header field in
    // a message that contains content." A stored file's answer carries the type it was stored
    // with, for the door's Content-Type.
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "photos/cat.png");
    let answer = put(&kernel, &owner, &name, "image/png", PNG, &[])
        .await
        .unwrap();
    assert_eq!(text(&answer), format!("created {name}"));
    let served = get(&kernel, &owner, &name, None).await.unwrap();
    assert_eq!(served.repr_type, ReprType::new("image/png"));
    assert_eq!(served.bytes, PNG);
    // The bytes are in alice's own directory, named by their digest, and the store beside them.
    assert_eq!(stored(dir.path(), "alice"), vec![hex_of(PNG)]);
    assert!(dir.path().join("alice").join("store").is_dir());

    // Replaced, with another type: the new bytes are served, and the old ones are gone.
    let pdf = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let answer = put(&kernel, &owner, &name, "application/pdf", &pdf, &[])
        .await
        .unwrap();
    assert_eq!(text(&answer), format!("replaced {name}"));
    let served = get(&kernel, &owner, &name, None).await.unwrap();
    assert_eq!(served.repr_type, ReprType::new("application/pdf"));
    assert_eq!(served.bytes, pdf);
    assert_eq!(stored(dir.path(), "alice"), vec![hex_of(&pdf)]);

    // Solid Protocol 0.11.0, section 5.4: "Servers MUST support the HTTP DELETE method
    // [RFC9110]." Deleting removes the bytes.
    let answer = delete(&kernel, &owner, &name, &[]).await.unwrap();
    assert_eq!(text(&answer), format!("deleted {name}"));
    assert!(matches!(
        get(&kernel, &owner, &name, None).await,
        Err(Error::NotFound(_))
    ));
    assert!(stored(dir.path(), "alice").is_empty());
    assert_eq!(staged(dir.path(), "alice"), 0);
}

#[tokio::test]
async fn replacing_rdf_with_a_file_and_back_leaves_nothing_of_the_old_one() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "card");
    put(&kernel, &owner, &name, TURTLE, CARD.as_bytes(), &[])
        .await
        .unwrap();

    // RDF to a file: no triple is left, so neither RDF face is served.
    put(&kernel, &owner, &name, "text/plain", b"just words", &[])
        .await
        .unwrap();
    let served = get(&kernel, &owner, &name, None).await.unwrap();
    assert_eq!(served.repr_type, ReprType::new("text/plain"));
    assert_eq!(text(&served), "just words");
    for face in [TURTLE, "application/ld+json"] {
        let refused = get(&kernel, &owner, &name, Some(face)).await.unwrap_err();
        assert!(
            matches!(refused, Error::InvalidArgument { .. }),
            "{refused}"
        );
    }

    // A file to RDF: the bytes are removed, and only the triples are served.
    put(&kernel, &owner, &name, TURTLE, CARD.as_bytes(), &[])
        .await
        .unwrap();
    assert!(stored(dir.path(), "alice").is_empty());
    let served = get(&kernel, &owner, &name, None).await.unwrap();
    assert_eq!(served.repr_type, ReprType::new(TURTLE));
    assert!(text(&served).contains("Alice"));
    let refused = get(&kernel, &owner, &name, Some("text/plain"))
        .await
        .unwrap_err();
    assert!(
        matches!(refused, Error::InvalidArgument { .. }),
        "{refused}"
    );
}

#[tokio::test]
async fn a_file_is_served_only_as_the_type_it_was_stored_with() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "cat");
    put(&kernel, &owner, &name, "image/png", PNG, &[])
        .await
        .unwrap();
    for asked in ["image/png", "IMAGE/PNG", "image/*", "*/*"] {
        let served = get(&kernel, &owner, &name, Some(asked)).await.unwrap();
        assert_eq!(served.bytes, PNG, "{asked}");
    }
    for asked in [
        "image/jpeg",
        "text/turtle",
        "text/*",
        "application/octet-stream",
    ] {
        let refused = get(&kernel, &owner, &name, Some(asked)).await.unwrap_err();
        assert_eq!(
            refused.to_string(),
            format!(
                "invalid argument `as`: not acceptable: {} is not served; {name} is served as \
                 image/png",
                asked.to_ascii_lowercase()
            )
        );
    }
}

#[tokio::test]
async fn a_media_type_that_is_not_one_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "odd");
    for claimed in ["image/*", "*/*", "png", "image/png\r\nx: y", "", "a b/c"] {
        let refused = put(&kernel, &owner, &name, claimed, PNG, &[])
            .await
            .unwrap_err();
        assert!(
            matches!(refused, Error::InvalidArgument { ref name, .. } if name == "content-type"),
            "{claimed:?}: {refused}"
        );
    }
    assert!(matches!(
        get(&kernel, &owner, &name, None).await,
        Err(Error::NotFound(_))
    ));
}

#[tokio::test]
async fn stored_bytes_are_named_by_their_digest_whatever_the_path_holds() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let paths = [
        "a%2F..%2F..%2Fescape",
        "back%5C..%5Cslash",
        "Cat.png",
        "cat.png",
        "caf%C3%A9",
        "cafe%CC%81",
    ];
    for (i, path) in paths.iter().enumerate() {
        put(
            &kernel,
            &owner,
            &doc("alice", path),
            "application/octet-stream",
            format!("file {i}").as_bytes(),
            &[],
        )
        .await
        .unwrap();
    }
    let mut expected: Vec<String> = (0..paths.len())
        .map(|i| hex_of(format!("file {i}").as_bytes()))
        .collect();
    expected.sort();
    assert_eq!(stored(dir.path(), "alice"), expected);
    // Nothing was written outside alice's directory.
    let mut top: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    top.sort();
    assert_eq!(top, vec!["alice"]);
    // Names that differ only in letter case are two documents.
    for (i, path) in paths.iter().enumerate() {
        let served = get(&kernel, &owner, &doc("alice", path), None)
            .await
            .unwrap();
        assert_eq!(text(&served), format!("file {i}"));
    }
}

#[tokio::test]
async fn two_documents_with_the_same_bytes_share_them_until_both_are_gone() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let (one, two) = (doc("alice", "one.png"), doc("alice", "two.png"));
    for name in [&one, &two] {
        put(&kernel, &owner, name, "image/png", PNG, &[])
            .await
            .unwrap();
    }
    assert_eq!(stored(dir.path(), "alice"), vec![hex_of(PNG)]);
    delete(&kernel, &owner, &one, &[]).await.unwrap();
    assert_eq!(get(&kernel, &owner, &two, None).await.unwrap().bytes, PNG);
    // Replacing the second with other bytes removes the shared ones too.
    put(&kernel, &owner, &two, "image/png", b"other", &[])
        .await
        .unwrap();
    assert_eq!(stored(dir.path(), "alice"), vec![hex_of(b"other")]);
}

#[tokio::test]
async fn a_crash_leaves_the_old_document_or_the_new_one() {
    // The store update is the commit: bytes that reached the content store without it (a crash
    // between moving them in and the update), a body still being received, and old bytes not
    // yet removed after it are all gone when the pod's store next opens, and the document is
    // whole.
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        max_open: 4,
        idle: Duration::ZERO,
        ..Limits::default()
    };
    let (documents, kernel) = mount_with(dir.path(), limits);
    let owner = Capability::root();
    let name = doc("alice", "cat.png");
    put(&kernel, &owner, &name, "image/png", PNG, &[])
        .await
        .unwrap();
    let content = content_dir(dir.path(), "alice");
    std::fs::write(content.join(hex_of(b"never recorded")), b"never recorded").unwrap();
    std::fs::write(content.join("incoming").join(".tmpCRASH"), b"half a bo").unwrap();
    std::fs::write(content.join("operator-notes.txt"), b"not ours").unwrap();
    assert_eq!(documents.close_idle(), 1);

    let served = get(&kernel, &owner, &name, None).await.unwrap();
    assert_eq!(served.bytes, PNG);
    assert_eq!(
        stored(dir.path(), "alice"),
        vec![hex_of(PNG), "operator-notes.txt".to_string()]
    );
    assert_eq!(staged(dir.path(), "alice"), 0);

    // A write that is refused in the update (here by its condition) keeps none of its bytes.
    let refused = put(
        &kernel,
        &owner,
        &name,
        "image/png",
        b"new bytes",
        &[("if-match", "\"stale\"")],
    )
    .await
    .unwrap_err();
    assert!(matches!(refused, Error::Conflict(_)), "{refused}");
    assert_eq!(get(&kernel, &owner, &name, None).await.unwrap().bytes, PNG);
    assert_eq!(
        stored(dir.path(), "alice"),
        vec![hex_of(PNG), "operator-notes.txt".to_string()]
    );
}

#[tokio::test]
async fn a_power_cut_never_leaves_a_record_without_its_bytes() {
    // The store's commit reaches the write-ahead log without waiting for the disk, so a power
    // cut may lose the log. Here every log is emptied, as the worst case, after a change that
    // removes a file's bytes: the change itself must be on disk by then.
    let owner = Capability::root();
    let name = doc("alice", "thesis.pdf");
    for change in ["replace", "to RDF", "delete"] {
        let dir = tempfile::tempdir().unwrap();
        {
            let (_documents, kernel) = mount(dir.path());
            let first = put(&kernel, &owner, &name, "application/pdf", b"first", &[]).await;
            first.unwrap();
        }
        {
            // Opening the store again puts the first write in its tables, out of the log.
            let (_documents, kernel) = mount(dir.path());
            get(&kernel, &owner, &name, None).await.unwrap();
            match change {
                "replace" => put(&kernel, &owner, &name, "application/pdf", b"second", &[]).await,
                "to RDF" => put(&kernel, &owner, &name, TURTLE, CARD.as_bytes(), &[]).await,
                _ => delete(&kernel, &owner, &name, &[]).await,
            }
            .unwrap();
        }
        for entry in std::fs::read_dir(dir.path().join("alice/store")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|extension| extension == "log") {
                std::fs::write(path, b"").unwrap();
            }
        }
        let (_documents, kernel) = mount(dir.path());
        let read = get(&kernel, &owner, &name, None).await;
        match change {
            "replace" => assert_eq!(read.unwrap().bytes, b"second"),
            "to RDF" => assert!(text(&read.unwrap()).contains("Alice")),
            _ => assert!(matches!(read, Err(Error::NotFound(_))), "{change}"),
        }
    }
}

#[tokio::test]
async fn rdf_in_a_type_this_server_does_not_read_is_refused_not_kept() {
    // Solid Protocol 0.11.0, section 5.5, asks for Turtle and JSON-LD of every RDF document. A
    // body kept as a file is served only as its own type, so these are refused.
    let dir = tempfile::tempdir().unwrap();
    let (_documents, kernel) = mount(dir.path());
    let name = doc("alice", "data");
    for media in [
        "application/n-triples",
        "application/n-quads",
        "application/rdf+xml",
        "application/trig",
        "text/n3",
        "Text/N3; charset=utf-8",
    ] {
        let refused = put(&kernel, &Capability::root(), &name, media, b"x", &[])
            .await
            .unwrap_err();
        let base = media.split(';').next().unwrap().to_ascii_lowercase();
        assert_eq!(
            refused.to_string(),
            format!(
                "invalid argument `content-type`: unsupported: a document is written as \
                 text/turtle or application/ld+json, not {base}"
            )
        );
    }
    let long = format!("text/plain;a={}", "x".repeat(300));
    let refused = put(&kernel, &Capability::root(), &name, &long, b"x", &[])
        .await
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "invalid argument `content-type`: too long: a file's media type may take at most 255 \
         bytes, and this one takes 313"
    );
    let missing = get(&kernel, &Capability::root(), &name, None).await;
    assert!(matches!(missing, Err(Error::NotFound(_))));
}

#[tokio::test]
async fn the_bytes_cannot_be_staged_gives_a_fixed_sentence_without_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    put(
        &kernel,
        &owner,
        &doc("alice", "first"),
        "text/plain",
        b"x",
        &[],
    )
    .await
    .unwrap();
    // The pod is open; its staging directory is taken away underneath it.
    let incoming = content_dir(dir.path(), "alice").join("incoming");
    std::fs::remove_dir(&incoming).unwrap();
    std::fs::write(&incoming, b"not a directory").unwrap();
    let refused = put(
        &kernel,
        &owner,
        &doc("alice", "second"),
        "text/plain",
        b"y",
        &[],
    )
    .await
    .unwrap_err();
    assert_eq!(
        refused.to_string(),
        format!("unavailable: {CONTENT_FAILED}")
    );
    let path = dir.path().to_string_lossy().to_string();
    assert!(!refused.to_string().contains(&path), "{refused}");
}

/// A body streamed to the mount, as a door hands an upload over: `chunks` of `chunk` bytes,
/// counting how many were taken.
struct Upload {
    chunk: usize,
    chunks: u64,
    taken: Arc<AtomicU64>,
    len_hint: Option<u64>,
    opened: Arc<AtomicU64>,
}

struct Hinted {
    len: u64,
    opened: Arc<AtomicU64>,
}

impl Replay for Hinted {
    fn open(&self) -> ikigai_core::ByteStream {
        self.opened.fetch_add(1, Ordering::SeqCst);
        Box::pin(futures_util::stream::empty())
    }

    fn len_hint(&self) -> Option<u64> {
        Some(self.len)
    }
}

#[async_trait]
impl Endpoint for Upload {
    async fn invoke(&self, _inv: &Invocation<'_>) -> Result<Representation> {
        Err(Error::Endpoint("read as a body only".to_string()))
    }

    async fn invoke_body(&self, _inv: &Invocation<'_>) -> Result<Representation<Body>> {
        let kind = ReprType::new("application/octet-stream");
        if let Some(len) = self.len_hint {
            return Ok(Representation::from_body(
                kind,
                Body::replay(Hinted {
                    len,
                    opened: Arc::clone(&self.opened),
                }),
            ));
        }
        let chunk = Bytes::from(vec![7u8; self.chunk]);
        let taken = Arc::clone(&self.taken);
        let stream = futures_util::stream::iter(0..self.chunks).map(move |_| {
            taken.fetch_add(1, Ordering::SeqCst);
            Ok(chunk.clone())
        });
        Ok(Representation::from_body(kind, Body::once(stream)))
    }
}

fn mount_with_upload(root: &Path, upload: Upload) -> Kernel {
    let documents = Documents::new(map(), root).unwrap();
    Kernel::new(Arc::new(documents.space().bind(Exact::new(UPLOAD), upload)))
}

fn streamed_put(name: &str) -> Request {
    request(Verb::Sink, name)
        .with_arg("content", ArgRef::Reference(Iri::parse(UPLOAD).unwrap()))
        .with_arg("content-type", ArgRef::Inline(b"video/mp4".to_vec()))
}

#[tokio::test]
async fn a_body_over_256_mib_is_refused_while_it_is_read_and_nothing_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let taken = Arc::new(AtomicU64::new(0));
    let chunk = 1 << 20;
    // 300 MiB offered, with no length known before reading.
    let kernel = mount_with_upload(
        dir.path(),
        Upload {
            chunk,
            chunks: 300,
            taken: Arc::clone(&taken),
            len_hint: None,
            opened: Arc::default(),
        },
    );
    let name = doc("alice", "film.mp4");
    let refused = kernel
        .issue(streamed_put(&name), &Capability::root())
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::OverBudget { .. }), "{refused}");
    assert_eq!(
        refused.to_string(),
        "over budget: a file may hold at most 268435456 bytes, and this body has at least \
         269484032; nothing was written"
    );
    // Refused at the first chunk past the bound: the rest was never read.
    assert_eq!(
        taken.load(Ordering::SeqCst),
        MAX_FILE_BYTES / chunk as u64 + 1
    );
    assert_eq!(staged(dir.path(), "alice"), 0);
    assert!(stored(dir.path(), "alice").is_empty());
    assert!(matches!(
        get(&kernel, &Capability::root(), &name, None).await,
        Err(Error::NotFound(_))
    ));
}

#[tokio::test]
async fn a_body_of_exactly_256_mib_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let taken = Arc::new(AtomicU64::new(0));
    let chunk = 1 << 20;
    let kernel = mount_with_upload(
        dir.path(),
        Upload {
            chunk,
            chunks: MAX_FILE_BYTES / chunk as u64,
            taken: Arc::clone(&taken),
            len_hint: None,
            opened: Arc::default(),
        },
    );
    let name = doc("alice", "film.mp4");
    kernel
        .issue(streamed_put(&name), &Capability::root())
        .await
        .unwrap();
    let served = kernel
        .issue_body(request(Verb::Source, &name), &Capability::root())
        .await
        .unwrap();
    assert_eq!(served.bytes.len_hint(), Some(MAX_FILE_BYTES));
}

#[tokio::test]
async fn a_body_known_to_be_too_long_is_refused_before_it_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let opened = Arc::new(AtomicU64::new(0));
    let kernel = mount_with_upload(
        dir.path(),
        Upload {
            chunk: 0,
            chunks: 0,
            taken: Arc::default(),
            len_hint: Some(MAX_FILE_BYTES + 1),
            opened: Arc::clone(&opened),
        },
    );
    let refused = kernel
        .issue(streamed_put(&doc("alice", "film.mp4")), &Capability::root())
        .await
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "over budget: a file may hold at most 268435456 bytes, and this body has at least \
         268435457; nothing was written"
    );
    assert_eq!(opened.load(Ordering::SeqCst), 0);
    // Refused before the pod's store was opened: no directory was made for it.
    assert!(!dir.path().join("alice").exists());
}

#[tokio::test]
async fn reading_a_file_holds_one_chunk_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "big.bin");
    let bytes: Vec<u8> = (0..(3 * CHUNK_BYTES + 17))
        .map(|i| (i % 251) as u8)
        .collect();
    put(
        &kernel,
        &owner,
        &name,
        "application/octet-stream",
        &bytes,
        &[],
    )
    .await
    .unwrap();
    let served = kernel
        .issue_body(request(Verb::Source, &name), &owner)
        .await
        .unwrap();
    // A body read from disk as it is served: nothing of it is held, and its validator is the
    // digest of its bytes, so a door's ETag is the one `etag` gives.
    let Body::Replay(replay) = &served.bytes else {
        panic!("a stored file is served as a body read from disk");
    };
    assert_eq!(replay.resident_bytes(), Some(0));
    assert_eq!(replay.len_hint(), Some(bytes.len() as u64));
    assert_eq!(replay.validator(), Some(ContentId::of(&bytes)));
    let mut chunks = replay.open();
    let mut read = Vec::new();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.unwrap();
        assert!(chunk.len() <= CHUNK_BYTES);
        read.extend_from_slice(&chunk);
    }
    assert_eq!(read, bytes);
    // Seekable, so a door may answer a range.
    let mut tail = replay.open_at(bytes.len() as u64 - 17).unwrap();
    assert_eq!(
        tail.next().await.unwrap().unwrap(),
        &bytes[bytes.len() - 17..]
    );

    // A reader that opened the file keeps it whole while the document is deleted.
    delete(&kernel, &owner, &name, &[]).await.unwrap();
    let mut chunks = replay.open();
    let mut again = Vec::new();
    while let Some(chunk) = chunks.next().await {
        again.extend_from_slice(&chunk.unwrap());
    }
    #[cfg(unix)]
    assert_eq!(again, bytes);
}

#[tokio::test]
async fn uploaded_files_cannot_act_as_their_reader() {
    // The note's decision 23: "HTML, SVG and XML are served with Content-Security-Policy:
    // sandbox and nosniff, whatever type the client claimed." The headers are the door's
    // (build item B7); `answer_headers` is the one place it takes them from.
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let page = b"<html><script>fetch('/private')</script></html>";
    for claimed in [
        "text/html",
        "TEXT/HTML; charset=utf-8",
        "application/xhtml+xml",
        "image/svg+xml",
        "application/xml",
        "text/xml",
        // HTML claimed as something else.
        "text/plain",
        "image/png",
        "application/octet-stream",
    ] {
        let name = doc("alice", "page");
        put(&kernel, &owner, &name, claimed, page, &[])
            .await
            .unwrap();
        let served = get(&kernel, &owner, &name, None).await.unwrap();
        assert_eq!(
            answer_headers(&served.repr_type.media_type),
            &STORED_FILE_HEADERS,
            "{claimed}"
        );
    }
    assert_eq!(
        STORED_FILE_HEADERS,
        [
            ("Content-Security-Policy", "sandbox"),
            ("X-Content-Type-Options", "nosniff"),
        ]
    );
    // The RDF faces are written by this server, not by a pod's writer.
    assert!(answer_headers(TURTLE).is_empty());
    assert!(answer_headers("application/ld+json").is_empty());
}

#[tokio::test]
async fn etag_conditions_and_last_write_follow_a_file() {
    // Solid Protocol 0.11.0, section 5.3: "Servers MAY use the HTTP ETag header field with a
    // strong validator for RDF bearing representations in order to encourage clients to opt-in
    // to using the If-Match header field in their requests." A stored file has one too: the
    // tag of its bytes in the type it was stored with.
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "cat.png");
    put(
        &kernel,
        &owner,
        &name,
        "image/png",
        PNG,
        &[("if-none-match", "*")],
    )
    .await
    .unwrap();
    let again = put(
        &kernel,
        &owner,
        &name,
        "image/png",
        b"x",
        &[("if-none-match", "*")],
    )
    .await
    .unwrap_err();
    assert!(matches!(again, Error::Conflict(_)), "{again}");
    let tag = etag("image/png", PNG);
    // If-None-Match compares weakly, so the weak form of the current tag matches too.
    for current in [tag.clone(), format!("W/{tag}")] {
        let refused = put(
            &kernel,
            &owner,
            &name,
            "image/png",
            b"x",
            &[("if-none-match", &current)],
        )
        .await
        .unwrap_err();
        assert!(matches!(refused, Error::Conflict(_)), "{refused}");
    }
    // If-Match compares strongly: a stale or weak tag fails and changes nothing.
    for stale in [
        etag("image/png", b"x"),
        format!("W/{tag}"),
        etag("image/gif", PNG),
    ] {
        let refused = put(
            &kernel,
            &owner,
            &name,
            "image/png",
            b"x",
            &[("if-match", &stale)],
        )
        .await
        .unwrap_err();
        assert!(matches!(refused, Error::Conflict(_)), "{refused}");
    }
    assert_eq!(get(&kernel, &owner, &name, None).await.unwrap().bytes, PNG);

    // Solid Protocol 0.12.0 (Editor's Draft, 2026-09-09), section 2.1: "Server MUST generate a
    // Last-Modified header field in response to GET and HEAD requests." (the note's decision
    // 22). The last write's time is kept; a read does not change it.
    let first = documents.last_modified(&owner, &name).unwrap().unwrap();
    get(&kernel, &owner, &name, None).await.unwrap();
    assert_eq!(documents.last_modified(&owner, &name).unwrap(), Some(first));
    tokio::time::sleep(Duration::from_millis(5)).await;
    put(
        &kernel,
        &owner,
        &name,
        "image/png",
        b"x",
        &[("if-match", &tag)],
    )
    .await
    .unwrap();
    let second = documents.last_modified(&owner, &name).unwrap().unwrap();
    assert!(second > first);

    // A delete with a stale tag deletes nothing; with the current one, the document and its
    // bytes go.
    let refused = delete(&kernel, &owner, &name, &[("if-match", &tag)])
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::Conflict(_)), "{refused}");
    delete(
        &kernel,
        &owner,
        &name,
        &[("if-match", &etag("image/png", b"x"))],
    )
    .await
    .unwrap();
    assert_eq!(documents.last_modified(&owner, &name).unwrap(), None);
    assert!(stored(dir.path(), "alice").is_empty());
}

#[tokio::test]
async fn a_condition_listing_tags_on_a_file_needs_read() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let name = doc("alice", "cat.png");
    put(&kernel, &Capability::root(), &name, "image/png", PNG, &[])
        .await
        .unwrap();
    let writer = Capability::scoped([Region::Inherited(ALICE_ROOT.to_string()).scope(Mode::Write)]);
    let refused = put(
        &kernel,
        &writer,
        &name,
        "image/png",
        b"x",
        &[("if-match", &etag("image/png", PNG))],
    )
    .await
    .unwrap_err();
    assert!(matches!(refused, Error::Denied(_)), "{refused}");
    // `*` needs Write alone.
    put(
        &kernel,
        &writer,
        &name,
        "image/png",
        b"x",
        &[("if-match", "*")],
    )
    .await
    .unwrap();
}

async fn refusals_on_bob(kernel: &Kernel, name: &str) -> Vec<String> {
    let all = alice_all();
    let mut words = Vec::new();
    for result in [
        get(kernel, &all, name, None).await,
        get(kernel, &all, name, Some("image/png")).await,
        put(kernel, &all, name, "image/png", PNG, &[]).await,
        put(
            kernel,
            &all,
            name,
            "image/png",
            PNG,
            &[("if-none-match", "*")],
        )
        .await,
        delete(kernel, &all, name, &[]).await,
    ] {
        let error = result.unwrap_err();
        assert!(matches!(error, Error::Denied(_)), "{error}");
        words.push(error.to_string());
    }
    words
}

/// AGENTS.md, "One pod never reaches another": a caller holding every scope of pod `alice` is
/// refused on a file of pod `bob`, in the same words whether it exists or not.
#[tokio::test]
async fn every_scope_of_alice_reaches_no_file_of_bob() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let name = doc("bob", "photo.png");
    let before = refusals_on_bob(&kernel, &name).await;
    put(&kernel, &Capability::root(), &name, "image/png", PNG, &[])
        .await
        .unwrap();
    let after = refusals_on_bob(&kernel, &name).await;
    assert_eq!(before, after);
    assert_eq!(
        get(&kernel, &Capability::root(), &name, None)
            .await
            .unwrap()
            .bytes,
        PNG
    );
    // Bob's bytes are in bob's directory alone.
    assert_eq!(stored(dir.path(), "bob"), vec![hex_of(PNG)]);
    assert!(!dir.path().join("alice").exists());
}

#[tokio::test]
async fn a_pod_directory_in_the_older_layout_is_refused_not_shown_empty() {
    // Part 1 kept the store in the pod's directory itself. A pod in that layout is refused
    // with the fixed sentence until the operator moves the store into `store/`; then its
    // documents are served again.
    let dir = tempfile::tempdir().unwrap();
    let name = doc("alice", "card");
    {
        let (documents, kernel) = mount(dir.path());
        put(
            &kernel,
            &Capability::root(),
            &name,
            TURTLE,
            CARD.as_bytes(),
            &[],
        )
        .await
        .unwrap();
        drop(kernel);
        drop(documents);
    }
    // Put alice's directory back in the older layout.
    let pod = dir.path().join("alice");
    std::fs::remove_dir_all(pod.join("content")).unwrap();
    for entry in std::fs::read_dir(pod.join("store")).unwrap() {
        let entry = entry.unwrap();
        std::fs::rename(entry.path(), pod.join(entry.file_name())).unwrap();
    }
    std::fs::remove_dir(pod.join("store")).unwrap();
    assert!(pod.join("CURRENT").is_file());

    let (_, kernel) = mount(dir.path());
    let refused = get(&kernel, &Capability::root(), &name, None)
        .await
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        format!(
            "unavailable: {}",
            ikigai_solid::document::STORE_DID_NOT_OPEN
        )
    );
    assert!(!pod.join("store").exists() && !pod.join("content").exists());
    drop(kernel);

    // The upgrade step: move every file of the directory into `store/`. A step that stopped
    // after making `store/` is still refused, not shown empty.
    std::fs::create_dir(pod.join("store")).unwrap();
    {
        let (_, kernel) = mount(dir.path());
        let halfway = get(&kernel, &Capability::root(), &name, None).await;
        assert!(matches!(halfway, Err(Error::Unavailable(_))));
        let write = put(&kernel, &Capability::root(), &name, TURTLE, b"", &[]).await;
        assert!(matches!(write, Err(Error::Unavailable(_))));
    }
    for entry in std::fs::read_dir(&pod).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name() != "store" {
            std::fs::rename(entry.path(), pod.join("store").join(entry.file_name())).unwrap();
        }
    }
    let (_, kernel) = mount(dir.path());
    let served = get(&kernel, &Capability::root(), &name, None)
        .await
        .unwrap();
    assert!(text(&served).contains("Alice"));
}

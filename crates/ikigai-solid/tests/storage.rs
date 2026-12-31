//! A pod's storage record, its size limit and its storage description (build item B8, ledger
//! #5436).
//!
//! The Solid document quoted here: Solid Protocol, Version 0.11.0 (2024-05-12,
//! <https://solidproject.org/TR/2024/protocol-20240512>), section 4.1, "Storage Resource".

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures_util::StreamExt;
use ikigai_core::{
    ArgRef, Body, Bytes, Capability, Endpoint, Error, Exact, Invocation, Iri, Kernel, ReprType,
    Representation, Request, Verb,
};
use ikigai_solid::acl::{Agent, Refusal};
use ikigai_solid::document::{
    acl_name, addition_name, description_name, Documents, Limits, Mode, Region,
    ACCESS_LISTS_REFUSED, PIM_STORAGE, REL_STORAGE_DESCRIPTION, SIZE_LIMIT, SIZE_USED, SOLID_OWNER,
    TURTLE,
};
use ikigai_solid::storage::{self, Record, DEFAULT_POD_BYTES, FORMAT, MAX_OWNER_BYTES};
use ikigai_solid::NameMap;
use oxrdf::{GraphName, Literal, NamedNode, Quad};
use oxrdfio::{RdfFormat, RdfParser};

const ALICE_ID: &str = "https://alice.example/profile/card#me";
const BOB_ID: &str = "https://bob.example/profile/card#me";
const CARD: &str = "<#me> <http://xmlns.com/foaf/0.1/name> \"Alice\" .\n";
const MODIFIED: &str = "urn:solid:term:modified-millis";

fn map() -> NameMap {
    NameMap::by_host(&[
        ("alice", "alice.pods.example", &["alice.example"][..]),
        ("bob", "bob.pods.example", &[]),
    ])
    .unwrap()
}

fn wired(root: &Path) -> (Documents, Arc<Kernel>, Arc<Mutex<Vec<String>>>) {
    let documents =
        Documents::on_machine(map(), root, Limits::default(), "pods-1.example").unwrap();
    let kernel = Arc::new(Kernel::new(Arc::new(documents.space())));
    let cuts = Arc::new(Mutex::new(Vec::new()));
    let (weak, seen) = (Arc::downgrade(&kernel), Arc::clone(&cuts));
    documents.on_cut(move |thread| {
        seen.lock().unwrap().push(thread.to_string());
        if let Some(kernel) = weak.upgrade() {
            kernel.cut(thread);
        }
    });
    (documents, kernel, cuts)
}

fn doc(pod: &str, path: &str) -> String {
    format!("urn:solid:document:pod:{pod}:path:{path}")
}

fn every_mode(pod: &str) -> Capability {
    let root = doc(pod, "");
    Capability::scoped(
        [Mode::Read, Mode::Append, Mode::Write, Mode::Control]
            .iter()
            .flat_map(|mode| {
                [
                    Region::Inherited(root.clone()).scope(*mode),
                    Region::Own(root.clone()).scope(*mode),
                ]
            })
            .collect::<Vec<_>>(),
    )
}

fn readers(pod: &str) -> Capability {
    let root = doc(pod, "");
    Capability::scoped([
        Region::Inherited(root.clone()).scope(Mode::Read),
        Region::Own(root).scope(Mode::Read),
    ])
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
) -> Result<Representation, Error> {
    let req = arg(request(Verb::Sink, name), "content", body);
    kernel
        .issue(arg(req, "content-type", content_type.as_bytes()), cap)
        .await
}

async fn get(kernel: &Kernel, cap: &Capability, name: &str) -> Result<Representation, Error> {
    kernel.issue(request(Verb::Source, name), cap).await
}

async fn delete(kernel: &Kernel, cap: &Capability, name: &str) -> Result<Representation, Error> {
    kernel.issue(request(Verb::Delete, name), cap).await
}

fn said(result: Result<Representation, Error>) -> String {
    match result {
        Ok(repr) => String::from_utf8(repr.bytes.to_vec()).unwrap(),
        Err(error) => error.to_string(),
    }
}

fn triples(repr: &Representation) -> Vec<(String, String, String)> {
    RdfParser::from_format(RdfFormat::Turtle)
        .for_slice(&repr.bytes)
        .map(|quad| {
            let quad = quad.unwrap();
            (
                quad.subject.to_string(),
                quad.predicate.as_str().to_string(),
                quad.object.to_string(),
            )
        })
        .collect()
}

/// Write `triples` into `pod`'s store as the graph `name`, with a last write's time, the way
/// a pod written by another tool, or a future access-list writer, would hold it.
fn put_graph(root: &Path, pod: &str, name: &str, triples: &[(&str, &str, &str)]) {
    let (store, _handle) =
        ikigai_store::DurableStore::open_shared(root.join(pod).join("store")).unwrap();
    std::fs::create_dir_all(root.join(pod).join("content")).unwrap();
    let writer = store.shared_writer().unwrap();
    let name = NamedNode::new(name).unwrap();
    let triples: Vec<(String, String, String)> = triples
        .iter()
        .map(|(s, p, o)| (s.to_string(), p.to_string(), o.to_string()))
        .collect();
    writer
        .write(move |txn| -> Result<(), ikigai_store::StorageError> {
            txn.insert(&Quad::new(
                name.clone(),
                NamedNode::new_unchecked(MODIFIED),
                Literal::new_typed_literal(
                    "1767225600000",
                    NamedNode::new_unchecked("http://www.w3.org/2001/XMLSchema#integer"),
                ),
                GraphName::DefaultGraph,
            ));
            for (s, p, o) in &triples {
                txn.insert(&Quad::new(
                    NamedNode::new_unchecked(s),
                    NamedNode::new_unchecked(p),
                    NamedNode::new_unchecked(o),
                    GraphName::NamedNode(name.clone()),
                ));
            }
            Ok(())
        })
        .unwrap();
}

/// Point 1: a new pod gets its record, with the format, the map's host names (one canonical),
/// the machine and the store; a pod stored before the record existed gets one once, in one
/// step, with what is known, and nothing else of it changes.
#[tokio::test]
async fn a_pod_gets_its_storage_record_once_with_what_is_known() {
    let dir = tempfile::tempdir().unwrap();
    let alice = every_mode("alice");
    {
        let (documents, kernel, _) = wired(dir.path());
        put(
            &kernel,
            &alice,
            &doc("alice", "card"),
            TURTLE,
            CARD.as_bytes(),
        )
        .await
        .unwrap();
        assert_eq!(
            documents.record("alice").unwrap(),
            Record {
                format: FORMAT,
                pod: "alice".to_string(),
                owner: None,
                limit: DEFAULT_POD_BYTES,
                root: "https://alice.pods.example/".to_string(),
                canonical: "alice.pods.example".to_string(),
                aliases: vec!["alice.example".to_string()],
                machine: "pods-1.example".to_string(),
                store: "store".to_string(),
            }
        );
    }
    let file = dir.path().join("alice").join(storage::RECORD_FILE);
    let written = std::fs::read(&file).unwrap();
    assert_eq!(FORMAT, 1);
    assert!(String::from_utf8_lossy(&written).contains("\"format\": 1"));

    // As a pod stored before this record existed: the record goes, the documents stay.
    std::fs::remove_file(&file).unwrap();
    let store_files = |root: &Path| {
        let mut names: Vec<String> = std::fs::read_dir(root.join("alice"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        names
    };
    assert_eq!(store_files(dir.path()), ["content", "store"]);
    let (documents, kernel, _) = wired(dir.path());
    assert!(said(get(&kernel, &alice, &doc("alice", "card")).await).contains("Alice"));
    assert_eq!(
        store_files(dir.path()),
        ["content", "storage.json", "store"]
    );
    assert_eq!(std::fs::read(&file).unwrap(), written);
    // Once: opened again, the record is read, not written.
    let before = std::fs::metadata(&file).unwrap().modified().unwrap();
    drop((documents, kernel));
    let (documents, _kernel, _) = wired(dir.path());
    assert_eq!(documents.record("alice").unwrap().format, FORMAT);
    assert_eq!(
        std::fs::metadata(&file).unwrap().modified().unwrap(),
        before
    );
}

/// Point 1: a pod whose record is in a newer format than this build knows is refused, with a
/// sentence naming both formats, before its store is opened or made.
#[tokio::test]
async fn a_newer_format_is_refused_before_the_store_is_opened() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("alice")).unwrap();
    std::fs::write(
        dir.path().join("alice").join(storage::RECORD_FILE),
        br#"{"format": 2, "something": "this build does not know"}"#,
    )
    .unwrap();
    let (documents, kernel, _) = wired(dir.path());
    let refused = get(&kernel, &every_mode("alice"), &doc("alice", "card"))
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::Unavailable(_)), "{refused}");
    assert_eq!(
        refused.to_string(),
        "unavailable: the pod alice is stored in format 2, and this server reads format 1 at \
         most; it is not served until the server is upgraded"
    );
    assert!(!dir.path().join("alice").join("store").exists());
    assert!(!dir.path().join("alice").join("content").exists());
    assert_eq!(
        documents.record("alice").unwrap_err().to_string(),
        refused.to_string()
    );
    // The record is left as it was found.
    assert!(
        std::fs::read_to_string(dir.path().join("alice").join(storage::RECORD_FILE))
            .unwrap()
            .contains("this build does not know")
    );
}

/// A record that does not read, or names another pod, fails closed: the pod is not served.
#[tokio::test]
async fn a_record_that_does_not_read_is_not_served() {
    for (case, body) in [
        ("not JSON", b"{ not json".to_vec()),
        ("another pod's", br#"{"format":1,"pod":"bob","owner":null,"limits":{"bytes":1},"root":"https://bob.pods.example/","hosts":{"canonical":"bob.pods.example","aliases":[]},"machine":"m","store":"store"}"#.to_vec()),
        ("format 0", br#"{"format":0,"pod":"alice","owner":null,"limits":{"bytes":1},"root":"https://alice.pods.example/","hosts":{"canonical":"alice.pods.example","aliases":[]},"machine":"m","store":"store"}"#.to_vec()),
        ("too large", vec![b' '; storage::MAX_RECORD_BYTES as usize + 1]),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("alice")).unwrap();
        std::fs::write(dir.path().join("alice").join(storage::RECORD_FILE), body).unwrap();
        let (_documents, kernel, _) = wired(dir.path());
        assert_eq!(
            said(get(&kernel, &every_mode("alice"), &doc("alice", "card")).await),
            format!("unavailable: {}", storage::RECORD_FAILED),
            "{case}"
        );
        assert!(!dir.path().join("alice").join("store").exists(), "{case}");
    }
}

/// Point 2: the owner comes from the record. Solid Protocol 0.11.0, section 4.1: "Servers MUST
/// keep track of at least one owner of a storage in an implementation defined way."
#[tokio::test]
async fn the_owner_comes_from_the_record() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, _kernel, cuts) = wired(dir.path());
    let root_control = Region::Own(doc("alice", "")).scope(Mode::Control);
    let control = |agent| {
        documents
            .grant("alice", agent)
            .unwrap()
            .scopes
            .contains(&root_control)
    };
    assert!(!control(Agent::WebId(ALICE_ID)));
    cuts.lock().unwrap().clear();
    let record = documents.set_owner("alice", ALICE_ID).unwrap();
    assert_eq!(record.owner.as_deref(), Some(ALICE_ID));
    // Every grant composition and the description depend on it.
    assert_eq!(
        cuts.lock().unwrap().as_slice(),
        [
            "urn:solid:acl:pod:alice".to_string(),
            description_name("alice")
        ]
    );
    assert!(control(Agent::WebId(ALICE_ID)));
    assert!(!control(Agent::WebId(BOB_ID)));
    assert!(!control(Agent::Public));
    // Bob owning his own pod gives him nothing in alice's.
    documents.set_owner("bob", BOB_ID).unwrap();
    assert!(!control(Agent::WebId(BOB_ID)));
    // Kept on disk, in the record's file.
    let kept = storage::read(&dir.path().join("alice"), "alice")
        .unwrap()
        .unwrap();
    assert_eq!(kept.owner.as_deref(), Some(ALICE_ID));
    // A pod the map does not hold has no record to write.
    assert_eq!(
        said(Err(documents.set_owner("nobody", ALICE_ID).unwrap_err())),
        "not found: urn:solid:storage:pod:nobody names no pod this server serves"
    );
}

/// Point 2: a WebID over 512 bytes is refused when it is recorded, in a sentence, since a
/// longer one could never be granted Control; one of 512 bytes is recorded.
#[tokio::test]
async fn an_owner_over_512_bytes_is_refused_when_it_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, _kernel, _) = wired(dir.path());
    let webid = |len: usize| {
        let start = "https://alice.example/";
        format!("{start}{}", "a".repeat(len - start.len()))
    };
    assert_eq!(MAX_OWNER_BYTES, 512);
    let refused = documents.set_owner("alice", &webid(513)).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "invalid argument `owner`: too long: an owner's WebID may take at most 512 bytes, and \
         this one takes 513, so it could never be granted Control; nothing was recorded"
    );
    assert_eq!(
        said(Err(documents.set_owner("alice", "not an iri").unwrap_err())),
        "invalid argument `owner`: malformed: an owner's WebID is an absolute IRI, and this one \
         is not; nothing was recorded"
    );
    // Refused before anything is made for the pod.
    assert!(!dir.path().join("alice").exists());
    let longest = webid(512);
    documents.set_owner("alice", &longest).unwrap();
    assert!(documents
        .grant("alice", Agent::WebId(&longest))
        .unwrap()
        .scopes
        .contains(&Region::Own(doc("alice", "")).scope(Mode::Control)));
}

/// Point 3: a write that would take the pod past its limit is refused before it is applied,
/// in a sentence that says the limit and what is used; a delete gives the room back; and the
/// count is worked out again from the store when it is opened, so it is right after a crash.
#[tokio::test]
async fn the_size_limit_is_counted_before_the_write_and_a_delete_gives_it_back() {
    let dir = tempfile::tempdir().unwrap();
    let alice = every_mode("alice");
    let (documents, kernel, cuts) = wired(dir.path());
    put(
        &kernel,
        &alice,
        &doc("alice", "card"),
        TURTLE,
        CARD.as_bytes(),
    )
    .await
    .unwrap();
    let used = documents.used("alice").unwrap();
    assert!(used > 0);
    documents.set_limit("alice", used + 300).unwrap();

    // A document of more than 300 bytes is refused, and nothing of it is kept.
    let long = format!(
        "<#me> <http://xmlns.com/foaf/0.1/name> \"{}\" .\n",
        "x".repeat(400)
    );
    cuts.lock().unwrap().clear();
    let refused = said(
        put(
            &kernel,
            &alice,
            &doc("alice", "long"),
            TURTLE,
            long.as_bytes(),
        )
        .await,
    );
    let start = format!(
        "over budget: the write is too large for the pod alice, which may hold {} bytes and \
         holds {used}; this write needs ",
        used + 300
    );
    assert!(refused.starts_with(&start), "{refused}");
    assert!(refused.ends_with(" more; nothing was written"), "{refused}");
    assert!(cuts.lock().unwrap().is_empty());
    assert_eq!(documents.used("alice").unwrap(), used);
    assert_eq!(
        said(get(&kernel, &alice, &doc("alice", "long")).await),
        "not found: urn:solid:document:pod:alice:path:long does not exist"
    );

    // A stored file whose length is known is refused before its bytes are read.
    let refused = said(
        put(
            &kernel,
            &alice,
            &doc("alice", "photo"),
            "image/png",
            &[7; 1000],
        )
        .await,
    );
    assert!(refused.starts_with(&start), "{refused}");
    assert_eq!(
        std::fs::read_dir(dir.path().join("alice").join("content").join("incoming"))
            .unwrap()
            .count(),
        0
    );

    // A smaller one fits; deleting it gives back exactly what it took.
    put(&kernel, &alice, &doc("alice", "small"), TURTLE, b"")
        .await
        .unwrap();
    let with_small = documents.used("alice").unwrap();
    assert!(with_small > used);
    delete(&kernel, &alice, &doc("alice", "small"))
        .await
        .unwrap();
    assert_eq!(documents.used("alice").unwrap(), used);

    // Over the limit (lowered below what is held), a delete and a smaller replace still go.
    documents.set_limit("alice", 1).unwrap();
    put(&kernel, &alice, &doc("alice", "card"), TURTLE, b"")
        .await
        .unwrap();
    let smaller = documents.used("alice").unwrap();
    assert!(smaller < used);

    // As after a crash: a new mount counts from the store, and gets the same.
    drop((documents, kernel));
    let (documents, _kernel, _) = wired(dir.path());
    assert_eq!(documents.used("alice").unwrap(), smaller);
}

/// Point 3, from the folders review: an empty document 125 folders deep, with a 7.6 KB name,
/// stores every folder's name. Those are counted before the write: in a pod with 100 KB of
/// room it is refused and makes nothing; with room, what it holds is counted.
#[tokio::test]
async fn the_folders_a_write_makes_count_against_the_limit() {
    let path = format!("{}x", format!("{}/", "f".repeat(59)).repeat(125));
    let name = doc("alice", &path);
    assert!(name.len() > 7_500 && name.len() < 8_192, "{}", name.len());
    let alice = every_mode("alice");

    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel, _) = wired(dir.path());
    documents.set_limit("alice", 100_000).unwrap();
    let used = documents.used("alice").unwrap();
    let refused = said(put(&kernel, &alice, &name, TURTLE, b"").await);
    assert!(
        refused.starts_with(&format!(
            "over budget: the write is too large for the pod alice, which may hold 100000 bytes \
             and holds {used}; this write needs "
        )),
        "{refused}"
    );
    assert_eq!(documents.used("alice").unwrap(), used);
    let first = doc("alice", &format!("{}/", "f".repeat(59)));
    assert!(said(get(&kernel, &alice, &first).await).starts_with("not found:"));

    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel, _) = wired(dir.path());
    let used = documents.used("alice").unwrap();
    put(&kernel, &alice, &name, TURTLE, b"").await.unwrap();
    let grown = documents.used("alice").unwrap() - used;
    // 125 folder names averaging about 3.8 KB, and the document's own.
    assert!(grown > 480_000, "{grown}");
}

/// Point 3: an access list the store holds counts against the limit, and goes, with its room,
/// when its document is deleted.
#[tokio::test]
async fn an_access_list_counts_and_goes_with_its_document() {
    let dir = tempfile::tempdir().unwrap();
    let alice = every_mode("alice");
    {
        let (_documents, kernel, _) = wired(dir.path());
        put(&kernel, &alice, &doc("alice", "notes/"), TURTLE, b"")
            .await
            .unwrap();
        put(
            &kernel,
            &alice,
            &doc("alice", "notes/x"),
            TURTLE,
            CARD.as_bytes(),
        )
        .await
        .unwrap();
    }
    let (documents, kernel, _) = wired(dir.path());
    let without = documents.used("alice").unwrap();
    drop((documents, kernel));
    let auth = "https://alice.pods.example/notes/x.acl#owner";
    put_graph(
        dir.path(),
        "alice",
        &acl_name(&doc("alice", "notes/x")).unwrap(),
        &[
            (
                auth,
                "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
                "http://www.w3.org/ns/auth/acl#Authorization",
            ),
            (auth, "http://www.w3.org/ns/auth/acl#agent", ALICE_ID),
            (
                auth,
                "http://www.w3.org/ns/auth/acl#accessTo",
                "https://alice.pods.example/notes/x",
            ),
            (
                auth,
                "http://www.w3.org/ns/auth/acl#mode",
                "http://www.w3.org/ns/auth/acl#Read",
            ),
        ],
    );
    let (documents, kernel, _) = wired(dir.path());
    let with = documents.used("alice").unwrap();
    assert!(with > without + 200, "{with} {without}");
    // The list grants nothing to these scopes, so the owner's own capability deletes.
    let owner = Capability::scoped(
        [Mode::Write, Mode::Read]
            .iter()
            .flat_map(|mode| {
                [
                    Region::Own(doc("alice", "notes/x")).scope(*mode),
                    Region::Inherited(doc("alice", "")).scope(*mode),
                    Region::Own(doc("alice", "notes/")).scope(*mode),
                ]
            })
            .collect::<Vec<_>>(),
    );
    delete(&kernel, &owner, &doc("alice", "notes/x"))
        .await
        .unwrap();
    let after = documents.used("alice").unwrap();
    drop((documents, kernel));
    let (documents, _kernel, _) = wired(dir.path());
    assert_eq!(documents.used("alice").unwrap(), after);
    assert!(after < without, "{after} {without}");
}

/// Point 4: the storage description, and the links to it.
///
/// Solid Protocol 0.11.0, section 4.1: "Servers MUST include the Link header field with
/// rel="http://www.w3.org/ns/solid/terms#storageDescription" targeting the URI of the storage
/// description resource in the response of HTTP GET, HEAD and OPTIONS requests targeting a
/// resource in a storage." "Servers MUST advertise the storage resource by including the HTTP
/// Link header field with rel="type" targeting http://www.w3.org/ns/pim/space#Storage when
/// responding to storage's request URI." "When a server wants to advertise the owner of a
/// storage, the server MUST include the Link header field with
/// rel="http://www.w3.org/ns/solid/terms#owner" targeting the URI of the owner in the response
/// of HTTP HEAD or GET requests targeting the root container."
#[tokio::test]
async fn the_description_and_its_links() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel, _) = wired(dir.path());
    let description = description_name("alice");
    let to_description = (REL_STORAGE_DESCRIPTION, description.clone());
    assert_eq!(
        documents.links(&doc("alice", "notes/x")).unwrap(),
        vec![to_description.clone()]
    );
    assert_eq!(
        documents
            .links("urn:solid:acl:pod:alice:path:notes/x")
            .unwrap(),
        vec![to_description.clone()]
    );
    assert_eq!(
        documents
            .links("urn:solid:containment:pod:alice:path:notes/")
            .unwrap(),
        vec![to_description.clone()]
    );
    assert_eq!(
        documents.links(&doc("alice", "")).unwrap(),
        vec![to_description.clone(), ("type", PIM_STORAGE.to_string())]
    );
    documents.set_owner("alice", ALICE_ID).unwrap();
    assert_eq!(
        documents.links(&doc("alice", "")).unwrap(),
        vec![
            to_description,
            ("type", PIM_STORAGE.to_string()),
            (SOLID_OWNER, ALICE_ID.to_string()),
        ]
    );
    assert_eq!(
        said(Err(documents.links(&doc("nobody", "")).unwrap_err())),
        "not found: urn:solid:document:pod:nobody:path: names no document this server serves"
    );

    // Solid Protocol 0.11.0, section 4.1: "Servers MUST include statements about the storage
    // as part of the storage description resource." "Storage description statements include
    // the properties: rdf:type A class whose URI is http://www.w3.org/ns/pim/space#Storage."
    let answer = get(&kernel, &readers("alice"), &description).await.unwrap();
    let controlled = get(&kernel, &every_mode("alice"), &description)
        .await
        .unwrap();
    let storage = "<https://alice.pods.example/>".to_string();
    let used = documents.used("alice").unwrap();
    let number = |n: u64| format!("\"{n}\"^^<http://www.w3.org/2001/XMLSchema#integer>");
    let mut expected = vec![
        (
            storage.clone(),
            "http://www.w3.org/1999/02/22-rdf-syntax-ns#type".to_string(),
            format!("<{PIM_STORAGE}>"),
        ),
        (
            storage.clone(),
            SOLID_OWNER.to_string(),
            format!("<{ALICE_ID}>"),
        ),
        (
            storage.clone(),
            SIZE_LIMIT.to_string(),
            number(DEFAULT_POD_BYTES),
        ),
    ];
    let sorted = |mut triples: Vec<(String, String, String)>| {
        triples.sort();
        triples
    };
    assert_eq!(sorted(triples(&answer)), sorted(expected.clone()));
    // What the pod holds is told only to who controls the root.
    expected.push((storage.clone(), SIZE_USED.to_string(), number(used)));
    assert_eq!(sorted(triples(&controlled)), sorted(expected));
    // A view: it cannot be written.
    assert_eq!(
        said(put(&kernel, &every_mode("alice"), &description, TURTLE, b"").await),
        format!(
            "unsupported: {description} is a pod's storage description, which the server works \
             out from the pod's record; it cannot be written"
        )
    );
}

/// One pod never reaches another: another pod's owner is refused alice's description in the
/// same words as a pod that is not served, so the refusal says nothing of what exists.
#[tokio::test]
async fn another_pods_owner_is_refused_the_description_without_learning_what_exists() {
    let dir = tempfile::tempdir().unwrap();
    let (_documents, kernel, _) = wired(dir.path());
    let bob = every_mode("bob");
    for pod in ["alice", "nobody"] {
        let name = description_name(pod);
        assert_eq!(
            said(get(&kernel, &bob, &name).await),
            format!("denied: {name} needs read access, which this request does not have"),
        );
    }
    // Nothing was made for alice by asking.
    assert!(!dir.path().join("alice").exists());
}

/// Point 4: why an access list is refused names lists, so the description says it to the
/// owner only (Control on the pod's root, which only the owner holds while a refusal stands).
#[tokio::test]
async fn a_refused_access_list_is_described_to_the_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    {
        let (_documents, kernel, _) = wired(dir.path());
        put(
            &kernel,
            &every_mode("alice"),
            &doc("alice", "notes/"),
            TURTLE,
            b"",
        )
        .await
        .unwrap();
    }
    let auth = "https://alice.pods.example/notes/.acl#friends";
    put_graph(
        dir.path(),
        "alice",
        &acl_name(&doc("alice", "notes/")).unwrap(),
        &[
            (
                auth,
                "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
                "http://www.w3.org/ns/auth/acl#Authorization",
            ),
            (auth, "http://www.w3.org/ns/auth/acl#agent", BOB_ID),
            (
                auth,
                "http://www.w3.org/ns/auth/acl#accessTo",
                "https://alice.pods.example/notes/",
            ),
            (
                auth,
                "http://www.w3.org/ns/auth/acl#mode",
                "http://www.w3.org/ns/auth/acl#Read",
            ),
            (
                auth,
                "http://www.w3.org/ns/auth/acl#condition",
                "https://alice.pods.example/notes/.acl#c",
            ),
        ],
    );
    let (documents, kernel, _) = wired(dir.path());
    documents.set_owner("alice", ALICE_ID).unwrap();
    let grant = documents.grant("alice", Agent::WebId(ALICE_ID)).unwrap();
    let refusal: Refusal = grant.refused.clone().unwrap();
    // The owner's grant: Control on every region, and nothing else, while the refusal stands.
    let owner = Capability::scoped(grant.scopes.iter().cloned().collect::<Vec<_>>());
    let refused_in = |repr: &Representation| {
        triples(repr)
            .into_iter()
            .filter(|(_, p, _)| p == ACCESS_LISTS_REFUSED)
            .map(|(_, _, o)| o)
            .collect::<Vec<_>>()
    };
    let description = description_name("alice");
    // The owner's grant has no Read while the pod fails closed, and the owner reads it so.
    assert!(!grant.scopes.iter().any(|scope| scope.contains(":read:")));
    let answer = get(&kernel, &owner, &description).await.unwrap();
    let sentence = refusal.to_string();
    assert!(sentence.contains("acl:condition"), "{sentence}");
    assert_eq!(refused_in(&answer), vec![format!("{sentence:?}")]);
    // Read alone: the description, without the reason.
    let answer = get(&kernel, &readers("alice"), &description).await.unwrap();
    assert!(refused_in(&answer).is_empty());
    assert!(!said(Ok(answer)).contains("acl"));
}

/// The operator's sentence for a machine name the record cannot hold.
#[test]
fn a_machine_name_must_be_a_dns_name() {
    let dir = tempfile::tempdir().unwrap();
    let refused = Documents::on_machine(map(), dir.path(), Limits::default(), "bad host")
        .err()
        .expect("refused");
    assert_eq!(
        refused.to_string(),
        "invalid argument `machine`: the machine name \"bad host\" is not a valid DNS name"
    );
}

/// What a reader of the root learns does not move with a write they may not read: neither when
/// it was made nor how long it is.
#[tokio::test]
async fn a_reader_of_the_root_learns_nothing_of_a_write_they_may_not_read() {
    let dir = tempfile::tempdir().unwrap();
    let (_documents, kernel, _) = wired(dir.path());
    let description = description_name("alice");
    let before = said(get(&kernel, &readers("alice"), &description).await);
    put(
        &kernel,
        &every_mode("alice"),
        &doc("alice", "private/diary"),
        "text/plain",
        &[b'x'; 12_345],
    )
    .await
    .unwrap();
    let after = said(get(&kernel, &readers("alice"), &description).await);
    assert!(before.contains("size-limit-bytes"), "{before}");
    assert_eq!(before, after);
}

/// Only a stored file's own record counts a file's bytes: the same predicate among a document's
/// triples counts as a triple, before and after the store is opened again.
#[tokio::test]
async fn a_documents_own_triples_count_only_as_triples() {
    let dir = tempfile::tempdir().unwrap();
    let alice = every_mode("alice");
    let body = b"<#a> <urn:solid:term:byte-length> 1000000 .";
    let (documents, kernel, _) = wired(dir.path());
    put(&kernel, &alice, &doc("alice", "n"), TURTLE, body)
        .await
        .unwrap();
    let used = documents.used("alice").unwrap();
    assert!(used < 1_000, "{used}");
    drop((documents, kernel));
    let (documents, _kernel, _) = wired(dir.path());
    assert_eq!(documents.used("alice").unwrap(), used);
}

/// Every record this mount writes names its own machine, a pod's that came from another
/// machine included.
#[test]
fn a_changed_record_names_this_machine() {
    let dir = tempfile::tempdir().unwrap();
    let on = |machine| Documents::on_machine(map(), dir.path(), Limits::default(), machine);
    let first = on("pods-1.example").unwrap().record("alice").unwrap();
    assert_eq!(first.machine, "pods-1.example");
    let changed = on("pods-2.example")
        .unwrap()
        .set_owner("alice", ALICE_ID)
        .unwrap();
    assert_eq!(changed.machine, "pods-2.example");
}

const UPLOAD: &str = "urn:x:upload";

/// An upload of 100 MiB whose length is not known before it is read, counting the MiB taken.
struct Upload(Arc<AtomicU64>);

#[async_trait]
impl Endpoint for Upload {
    async fn invoke(&self, _inv: &Invocation<'_>) -> ikigai_core::Result<Representation> {
        Err(Error::Endpoint("read as a body only".to_string()))
    }

    async fn invoke_body(
        &self,
        _inv: &Invocation<'_>,
    ) -> ikigai_core::Result<Representation<Body>> {
        let taken = Arc::clone(&self.0);
        let stream = futures_util::stream::iter(0..100).map(move |_| {
            taken.fetch_add(1, Ordering::SeqCst);
            Ok(Bytes::from(vec![7u8; 1 << 20]))
        });
        Ok(Representation::from_body(
            ReprType::new("application/octet-stream"),
            Body::once(stream),
        ))
    }
}

/// A stored file whose length is not known is refused once it has more than the pod has room
/// for, and not after all of it was received.
#[tokio::test]
async fn a_file_of_unknown_length_is_read_no_further_than_the_room_there_is() {
    let dir = tempfile::tempdir().unwrap();
    let documents = Documents::new(map(), dir.path()).unwrap();
    let taken = Arc::new(AtomicU64::new(0));
    let space = documents
        .space()
        .bind(Exact::new(UPLOAD), Upload(Arc::clone(&taken)));
    let kernel = Kernel::new(Arc::new(space));
    documents.set_limit("alice", 2 << 20).unwrap();
    let film = request(Verb::Sink, &doc("alice", "film"))
        .with_arg("content", ArgRef::Reference(Iri::parse(UPLOAD).unwrap()));
    let refused = kernel
        .issue(
            arg(film, "content-type", b"video/mp4"),
            &every_mode("alice"),
        )
        .await;
    assert!(said(refused).starts_with("over budget: the write is too large for the pod alice,"));
    let taken = taken.load(Ordering::SeqCst);
    assert!(taken < 5, "{taken} MiB read");
}

/// One caller's writes, deletes and additions, chosen by `seed`.
async fn many_writes(kernel: &Kernel, seed: u64) {
    let alice = every_mode("alice");
    let names = [
        "", "a", "a/", "a/b", "a/b/", "a/b/c", "d/", "d/e", "d/f/g/h", "x",
    ];
    let mut state = seed;
    let mut next = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % n as u64).unwrap()
    };
    for _ in 0..80 {
        let name = doc("alice", names[next(names.len())]);
        let size = next(400);
        let triples = format!("<#a> <urn:x:p> \"{}\", \"b\", \"b\" .", "z".repeat(size));
        // Refusals (a conflict, a pod that is full) are part of what is tried.
        let _ = match next(4) {
            0 => put(kernel, &alice, &name, "image/png", &vec![1; size * 7]).await,
            1 => delete(kernel, &alice, &name).await,
            2 => match addition_name(&name) {
                Some(name) => put(kernel, &alice, &name, TURTLE, triples.as_bytes()).await,
                None => continue,
            },
            _ => put(kernel, &alice, &name, TURTLE, triples.as_bytes()).await,
        };
    }
}

/// After many writes at once, refused ones included, the count a pod keeps is the one worked
/// out from its store, and it never passes the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_count_kept_is_the_count_of_the_store() {
    for limit in [DEFAULT_POD_BYTES, 9_000] {
        let dir = tempfile::tempdir().unwrap();
        let (documents, kernel, _) = wired(dir.path());
        documents.set_limit("alice", limit).unwrap();
        let tasks: Vec<_> = (1..=4)
            .map(|seed| {
                let kernel = Arc::clone(&kernel);
                tokio::spawn(async move { many_writes(&kernel, seed * 7919).await })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }
        let kept = documents.used("alice").unwrap();
        assert!(kept <= limit, "{kept}");
        drop((documents, kernel));
        let (documents, _kernel, _) = wired(dir.path());
        assert_eq!(documents.used("alice").unwrap(), kept);
    }
}

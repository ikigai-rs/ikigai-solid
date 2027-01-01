//! Folders ("containers" in the Solid documents) and their lists of members (build item B3,
//! part 1).
//!
//! The Solid documents quoted here: Solid Protocol, Version 0.11.0 (2024-05-12,
//! <https://solidproject.org/TR/2024/protocol-20240512>), and the Solid Protocol Editor's Draft
//! of 2026-09-09 (0.12, <https://solidproject.org/ED/protocol>), which the note's decision 22
//! follows on `Last-Modified`.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ikigai_core::{ArgRef, Capability, Error, Iri, Kernel, Representation, Request, Verb};
use ikigai_solid::document::{containment_name, Documents, Limits, Mode, Region, JSON_LD, TURTLE};
use ikigai_solid::NameMap;
use oxrdfio::{RdfFormat, RdfParser};

const ALICE_ROOT: &str = "urn:solid:document:pod:alice:path:";
const ALICE: &str = "https://alice.pods.example/";
const LDP: &str = "http://www.w3.org/ns/ldp#";
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const CARD: &str = "<#me> <http://xmlns.com/foaf/0.1/name> \"Alice\" .\n";

fn map() -> NameMap {
    NameMap::by_host(&[
        ("alice", "alice.pods.example", &[][..]),
        ("bob", "bob.pods.example", &[]),
    ])
    .unwrap()
}

fn mount(root: &Path) -> (Documents, Arc<Kernel>) {
    let documents = Documents::with_limits(map(), root, Limits::default()).unwrap();
    let kernel = Arc::new(Kernel::new(Arc::new(documents.space())));
    (documents, kernel)
}

/// A mount whose writes cut the kernel's threads, as a host wires it, and a record of each cut.
fn wired(root: &Path) -> (Documents, Arc<Kernel>, Arc<Mutex<Vec<String>>>) {
    let (documents, kernel) = mount(root);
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

fn scopes(modes: &[Mode], root: &str) -> Vec<String> {
    modes
        .iter()
        .flat_map(|mode| {
            [
                Region::Inherited(root.to_string()).scope(*mode),
                Region::Own(root.to_string()).scope(*mode),
            ]
        })
        .collect()
}

fn alice(modes: &[Mode]) -> Capability {
    Capability::scoped(scopes(modes, ALICE_ROOT))
}

fn alice_all() -> Capability {
    alice(&[Mode::Read, Mode::Append, Mode::Write, Mode::Control])
}

fn doc(pod: &str, path: &str) -> String {
    format!("urn:solid:document:pod:{pod}:path:{path}")
}

fn list(pod: &str, path: &str) -> String {
    format!("urn:solid:containment:pod:{pod}:path:{path}")
}

fn request(verb: Verb, name: &str) -> Request {
    Request::new(verb, Iri::parse(name).unwrap())
}

fn arg(request: Request, name: &str, value: &str) -> Request {
    request.with_arg(name, ArgRef::Inline(value.as_bytes().to_vec()))
}

async fn put(
    kernel: &Kernel,
    cap: &Capability,
    name: &str,
    content_type: &str,
    body: &str,
) -> Result<Representation, Error> {
    let req = arg(request(Verb::Sink, name), "content", body);
    kernel
        .issue(arg(req, "content-type", content_type), cap)
        .await
}

async fn get(
    kernel: &Kernel,
    cap: &Capability,
    name: &str,
    face: Option<&str>,
) -> Result<Representation, Error> {
    let mut req = request(Verb::Source, name);
    if let Some(face) = face {
        req = arg(req, "as", face);
    }
    kernel.issue(req, cap).await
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

/// The triples of an answer, read back by the vetted parser, as (subject, predicate, object)
/// strings with full IRIs.
fn triples(repr: &Representation) -> Vec<(String, String, String)> {
    let format = if repr.repr_type.to_string() == JSON_LD {
        RdfFormat::from_media_type(JSON_LD).unwrap()
    } else {
        RdfFormat::Turtle
    };
    RdfParser::from_format(format)
        .for_slice(&repr.bytes)
        .map(|quad| {
            let quad = quad.unwrap();
            let term = |t: String| t.trim_start_matches('<').trim_end_matches('>').to_string();
            (
                term(quad.subject.to_string()),
                term(quad.predicate.to_string()),
                term(quad.object.to_string()),
            )
        })
        .collect()
}

/// The members an answer lists for the folder at `address`, sorted.
fn members(repr: &Representation, address: &str) -> Vec<String> {
    let mut found: Vec<String> = triples(repr)
        .into_iter()
        .filter(|(s, p, _)| s == address && p == &format!("{LDP}contains"))
        .map(|(_, _, o)| o)
        .collect();
    found.sort();
    found
}

fn at(path: &str) -> String {
    format!("{ALICE}{path}")
}

#[tokio::test]
async fn a_folder_is_served_with_its_types_and_its_direct_members() {
    // Solid Protocol 0.11.0, section 4.2: "The representation and behaviour of containers in
    // Solid corresponds to LDP Basic Container and MUST be supported by server." And "There is
    // a 1-1 correspondence between containment triples and relative reference within the path
    // name hierarchy."
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();

    // The root always exists, in a pod nobody has written to.
    let root = get(&kernel, &owner, ALICE_ROOT, None).await.unwrap();
    assert_eq!(root.repr_type.to_string(), TURTLE);
    assert!(members(&root, ALICE).is_empty());

    for path in ["notes/a", "notes/b/c", "notes/d/", "other"] {
        put(&kernel, &owner, &doc("alice", path), TURTLE, CARD)
            .await
            .unwrap();
    }
    for face in [TURTLE, JSON_LD] {
        let folder = get(&kernel, &owner, &doc("alice", "notes/"), Some(face))
            .await
            .unwrap();
        assert_eq!(folder.repr_type.to_string(), face);
        // Direct members only: a document, a folder made for `b/c`, and a folder written.
        assert_eq!(
            members(&folder, &at("notes/")),
            vec![at("notes/a"), at("notes/b/"), at("notes/d/")]
        );
        let all = triples(&folder);
        for kind in ["Container", "BasicContainer", "Resource"] {
            assert!(
                all.contains(&(at("notes/"), RDF_TYPE.into(), format!("{LDP}{kind}"))),
                "{face} lacks ldp:{kind}: {all:?}"
            );
        }
    }
    let root = get(&kernel, &owner, ALICE_ROOT, None).await.unwrap();
    assert_eq!(members(&root, ALICE), vec![at("notes/"), at("other")]);
}

#[tokio::test]
async fn a_list_is_a_name_of_its_own_read_with_read_on_the_folder_and_never_written() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    put(
        &kernel,
        &owner,
        &doc("alice", "notes/"),
        TURTLE,
        "<> <urn:x:title> \"Notes\" .",
    )
    .await
    .unwrap();
    put(&kernel, &owner, &doc("alice", "notes/a"), TURTLE, CARD)
        .await
        .unwrap();
    assert_eq!(
        containment_name(&doc("alice", "notes/")).as_deref(),
        Some(list("alice", "notes/").as_str())
    );
    assert_eq!(containment_name(&doc("alice", "notes")), None);

    // The list alone: one ldp:contains per member, none of the folder's own triples.
    for face in [TURTLE, JSON_LD] {
        let listed = get(
            &kernel,
            &alice(&[Mode::Read]),
            &list("alice", "notes/"),
            Some(face),
        )
        .await
        .unwrap();
        assert_eq!(
            triples(&listed),
            vec![(at("notes/"), format!("{LDP}contains"), at("notes/a"))]
        );
    }
    // Read on the folder is what it needs.
    let refused = get(
        &kernel,
        &alice(&[Mode::Write]),
        &list("alice", "notes/"),
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(refused, Error::Denied(_)), "{refused}");
    // It is never written, by anyone.
    for verb in [Verb::Sink, Verb::Delete] {
        let req = arg(
            arg(request(verb, &list("alice", "notes/")), "content", ""),
            "content-type",
            TURTLE,
        );
        let refused = kernel.issue(req, &owner).await.unwrap_err();
        assert!(!matches!(refused, Error::Denied(_)), "{refused}");
    }
    assert_eq!(
        members(
            &get(&kernel, &owner, &list("alice", "notes/"), None)
                .await
                .unwrap(),
            &at("notes/")
        ),
        vec![at("notes/a")]
    );
    // A folder that does not exist has no list, and a document is not a folder.
    let absent = get(&kernel, &owner, &list("alice", "none/"), None)
        .await
        .unwrap_err();
    assert!(matches!(absent, Error::NotFound(_)), "{absent}");
    let document = get(&kernel, &owner, &list("alice", "notes/a"), None)
        .await
        .unwrap_err();
    assert!(matches!(document, Error::NotFound(_)), "{document}");
}

#[tokio::test]
async fn creating_and_deleting_a_member_cut_the_list_and_replacing_it_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel, cuts) = wired(dir.path());
    let owner = Capability::root();
    let folder = doc("alice", "notes/");
    let thread = list("alice", "notes/");
    put(&kernel, &owner, &folder, TURTLE, "").await.unwrap();
    let reads = || {
        [
            request(Verb::Source, &thread),
            request(Verb::Source, &folder),
        ]
    };
    let fill = || async {
        for read in reads() {
            kernel.issue(read, &owner).await.unwrap();
        }
    };
    let cached = || {
        reads()
            .iter()
            .map(|r| kernel.is_cached(r, &owner))
            .collect::<Vec<_>>()
    };

    // Creating a member cuts the list's thread: the list and the folder are read again.
    fill().await;
    assert_eq!(cached(), vec![true, true]);
    cuts.lock().unwrap().clear();
    put(&kernel, &owner, &doc("alice", "notes/a"), TURTLE, CARD)
        .await
        .unwrap();
    assert_eq!(
        cuts.lock().unwrap().as_slice(),
        [thread.clone(), doc("alice", "notes/a")]
    );
    assert_eq!(cached(), vec![false, false]);
    assert_eq!(
        members(
            &kernel.issue(reads()[0].clone(), &owner).await.unwrap(),
            &at("notes/")
        ),
        vec![at("notes/a")]
    );

    // Replacing it does not: the list and the folder stay cached. Only the document's own
    // name is given, for every kernel to cut (ledger #5544).
    fill().await;
    cuts.lock().unwrap().clear();
    put(&kernel, &owner, &doc("alice", "notes/a"), TURTLE, "")
        .await
        .unwrap();
    assert_eq!(cuts.lock().unwrap().as_slice(), [doc("alice", "notes/a")]);
    assert_eq!(cached(), vec![true, true]);

    // Deleting it does, and cuts the document's own name and the pod's access lists' thread
    // too: its access list went with it (build item B3, part 2).
    cuts.lock().unwrap().clear();
    delete(&kernel, &owner, &doc("alice", "notes/a"))
        .await
        .unwrap();
    assert_eq!(
        cuts.lock().unwrap().as_slice(),
        [
            thread.clone(),
            doc("alice", "notes/a"),
            "urn:solid:acl:pod:alice".to_string()
        ]
    );
    assert_eq!(cached(), vec![false, false]);
    assert!(members(
        &kernel.issue(reads()[0].clone(), &owner).await.unwrap(),
        &at("notes/")
    )
    .is_empty());

    // Creating a document two folders down cuts each list that changed: the nearest folder
    // that exists, and the folder made in between, whose own name is cut too.
    cuts.lock().unwrap().clear();
    put(&kernel, &owner, &doc("alice", "notes/x/y"), TURTLE, CARD)
        .await
        .unwrap();
    assert_eq!(
        cuts.lock().unwrap().as_slice(),
        [
            thread.clone(),
            list("alice", "notes/x/"),
            doc("alice", "notes/x/"),
            doc("alice", "notes/x/y")
        ]
    );
}

/// Answers whether a folder is there, and is cached: what any resource built on a folder does.
struct IsThere(String);

#[async_trait::async_trait]
impl ikigai_core::Endpoint for IsThere {
    async fn invoke(&self, inv: &ikigai_core::Invocation<'_>) -> Result<Representation, Error> {
        let there = match inv.source(&Iri::parse(self.0.clone()).unwrap()).await {
            Ok(_) => "yes",
            Err(Error::NotFound(_)) => "no",
            Err(other) => return Err(other),
        };
        let plain = ikigai_core::ReprType::new("text/plain");
        Ok(Representation::new(plain, there.as_bytes().to_vec()).cacheable())
    }

    fn name(&self) -> &str {
        "is-there"
    }
}

/// A folder and its list, absent and then made (by a deep write or by name), then deleted:
/// a cached answer that hung on them follows each time.
#[tokio::test]
async fn what_hangs_on_a_folder_follows_when_it_is_made_and_deleted() {
    let owner = Capability::root();
    for (made_by, read) in [
        ("a/b/c", doc("alice", "a/b/")),
        ("a/b/c", list("alice", "a/b/")),
        ("a/b/", doc("alice", "a/b/")),
        ("a/b/", list("alice", "a/b/")),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let documents = Documents::new(map(), dir.path()).unwrap();
        let space = documents.space().bind(
            ikigai_core::Exact::new("urn:x:is-there"),
            IsThere(read.clone()),
        );
        let kernel = Arc::new(Kernel::new(Arc::new(space)));
        let weak = Arc::downgrade(&kernel);
        documents.on_cut(move |thread| {
            if let Some(kernel) = weak.upgrade() {
                kernel.cut(thread);
            }
        });
        let ask = || async { said(get(&kernel, &owner, "urn:x:is-there", None).await) };
        assert_eq!(ask().await, "no");
        assert!(kernel.is_cached(&request(Verb::Source, "urn:x:is-there"), &owner));
        put(&kernel, &owner, &doc("alice", made_by), TURTLE, "")
            .await
            .unwrap();
        assert_eq!(ask().await, "yes", "{made_by} made {read}");
        if made_by != "a/b/" {
            delete(&kernel, &owner, &doc("alice", made_by))
                .await
                .unwrap();
        }
        assert_eq!(ask().await, "yes");
        delete(&kernel, &owner, &doc("alice", "a/b/"))
            .await
            .unwrap();
        assert_eq!(ask().await, "no", "{read} after its folder was deleted");
    }
}

/// A host that rebuilds its kernel, or mounts two, wires each: none keeps an old list.
#[tokio::test]
async fn every_wired_kernel_is_cut() {
    let dir = tempfile::tempdir().unwrap();
    let owner = Capability::root();
    let (documents, first, _) = wired(dir.path());
    let second = Arc::new(Kernel::new(Arc::new(documents.space())));
    let weak = Arc::downgrade(&second);
    documents.on_cut(move |thread| {
        if let Some(kernel) = weak.upgrade() {
            kernel.cut(thread);
        }
    });
    for kernel in [&first, &second] {
        get(kernel, &owner, ALICE_ROOT, None).await.unwrap();
    }
    put(&second, &owner, &doc("alice", "new"), TURTLE, CARD)
        .await
        .unwrap();
    for kernel in [&first, &second] {
        let root = get(kernel, &owner, ALICE_ROOT, None).await.unwrap();
        assert_eq!(members(&root, ALICE), vec![at("new")]);
    }
}

/// The cut is called with the pod's lock released: one that writes to the same pod returns.
#[test]
fn a_cut_may_write_to_the_pod() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = mount(dir.path());
    let weak = Arc::downgrade(&kernel);
    let write = |kernel: Arc<Kernel>, path: &str| {
        let name = doc("alice", path);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            runtime
                .block_on(put(&kernel, &Capability::root(), &name, TURTLE, ""))
                .unwrap();
        })
    };
    let once = std::sync::atomic::AtomicBool::new(false);
    documents.on_cut(move |_| {
        if !once.swap(true, std::sync::atomic::Ordering::SeqCst) {
            write(weak.upgrade().unwrap(), "log").join().unwrap();
        }
    });
    let (done, finished) = std::sync::mpsc::channel();
    let first = write(kernel, "x");
    std::thread::spawn(move || done.send(first.join().is_ok()));
    assert_eq!(finished.recv_timeout(Duration::from_secs(20)), Ok(true));
}

#[tokio::test]
async fn a_mount_with_no_cut_answers_folders_uncached() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let read = request(Verb::Source, &list("alice", ""));
    kernel.issue(read.clone(), &owner).await.unwrap();
    assert!(!kernel.is_cached(&read, &owner));
}

#[tokio::test]
async fn a_folder_write_replaces_its_own_triples_and_never_its_list() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let folder = doc("alice", "notes/");
    put(&kernel, &owner, &doc("alice", "notes/a"), TURTLE, CARD)
        .await
        .unwrap();
    let answer = put(
        &kernel,
        &owner,
        &folder,
        TURTLE,
        "<> <urn:x:title> \"Notes\" .",
    )
    .await
    .unwrap();
    assert_eq!(said(Ok(answer)), format!("replaced {folder}"));
    put(
        &kernel,
        &owner,
        &folder,
        JSON_LD,
        r#"{"@id":"","urn:x:title":"Mine"}"#,
    )
    .await
    .unwrap();
    let served = triples(&get(&kernel, &owner, &folder, None).await.unwrap());
    assert!(
        served.contains(&(at("notes/"), "urn:x:title".into(), "\"Mine\"".into())),
        "{served:?}"
    );
    assert!(!served.iter().any(|(_, _, o)| o == "\"Notes\""));

    // Solid Protocol 0.11.0, section 5.3: "Servers MUST NOT allow HTTP PUT or PATCH on a
    // container to update its containment triples; if the server receives such a request, it
    // MUST respond with a 409 status code."
    let containment = format!("<> <{LDP}contains> <a>, <z> .");
    let refused = put(&kernel, &owner, &folder, TURTLE, &containment)
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::Conflict(_)), "{refused}");
    assert_eq!(
        refused.to_string(),
        format!(
            "conflict: {folder} is a folder, and the server lists its members: a body may not \
             say ldp:contains about it; nothing was written"
        )
    );
    // The same said in JSON-LD, from the member's side.
    let reversed = format!(r#"{{"@id":"a","@reverse":{{"{LDP}contains":{{"@id":""}}}}}}"#);
    let refused = put(&kernel, &owner, &folder, JSON_LD, &reversed)
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::Conflict(_)), "{refused}");
    // ldp:contains about something else is the writer's own data.
    put(
        &kernel,
        &owner,
        &folder,
        TURTLE,
        &format!("<#x> <{LDP}contains> <#y> ."),
    )
    .await
    .unwrap();

    // A folder is RDF only: a stored file's type is refused.
    let refused = put(&kernel, &owner, &folder, "image/png", "png")
        .await
        .unwrap_err();
    assert!(
        matches!(refused, Error::InvalidArgument { .. }),
        "{refused}"
    );
    assert_eq!(
        refused.to_string(),
        format!(
            "invalid argument `content-type`: unsupported: {folder} is a folder, and a folder \
             holds RDF only: send text/turtle or application/ld+json, not image/png"
        )
    );
    // The list is the same as before every refusal.
    let listed = get(&kernel, &owner, &folder, None).await.unwrap();
    assert_eq!(members(&listed, &at("notes/")), vec![at("notes/a")]);
}

#[tokio::test]
async fn writing_a_document_makes_the_missing_folders_above_it() {
    // Solid Protocol 0.11.0, section 5.3: "Servers MUST create intermediate containers and
    // include corresponding containment triples in container representations derived from the
    // URI path component of PUT and PATCH requests."
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "a/b/c.ttl");

    // Creating needs Append on the folders and Write on the document; Append alone is not it.
    let refused = put(
        &kernel,
        &alice(&[Mode::Append, Mode::Read]),
        &name,
        TURTLE,
        CARD,
    )
    .await
    .unwrap_err();
    assert!(matches!(refused, Error::Denied(_)), "{refused}");
    for folder in ["a/", "a/b/"] {
        assert_eq!(
            documents
                .last_modified(&owner, &doc("alice", folder))
                .unwrap(),
            None
        );
    }
    put(&kernel, &alice(&[Mode::Write]), &name, TURTLE, CARD)
        .await
        .unwrap();
    for (folder, member) in [("", "a/"), ("a/", "a/b/"), ("a/b/", "a/b/c.ttl")] {
        let served = get(&kernel, &owner, &doc("alice", folder), None)
            .await
            .unwrap();
        assert_eq!(members(&served, &at(folder)), vec![at(member)], "{folder}");
    }
}

#[tokio::test]
async fn a_failed_write_makes_no_folder() {
    // The folders are made in the same store update as the document, so a write refused in
    // that update (here by its condition) leaves none behind.
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = mount(dir.path());
    let owner = Capability::root();
    let req = arg(
        arg(
            arg(request(Verb::Sink, &doc("alice", "p/q/r")), "content", CARD),
            "content-type",
            TURTLE,
        ),
        "if-match",
        "*",
    );
    let refused = kernel.issue(req, &owner).await.unwrap_err();
    assert!(matches!(refused, Error::Conflict(_)), "{refused}");
    for folder in ["p/", "p/q/"] {
        assert_eq!(
            documents
                .last_modified(&owner, &doc("alice", folder))
                .unwrap(),
            None
        );
    }
    assert!(members(
        &get(&kernel, &owner, ALICE_ROOT, None).await.unwrap(),
        ALICE
    )
    .is_empty());
}

#[tokio::test]
async fn deleting_needs_write_and_an_empty_folder_and_never_takes_the_root() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let folder = doc("alice", "box/");
    put(&kernel, &owner, &doc("alice", "box/item"), TURTLE, CARD)
        .await
        .unwrap();

    // Write on the target and Write on its folder.
    let refused = delete(&kernel, &alice(&[Mode::Read, Mode::Append]), &folder)
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::Denied(_)), "{refused}");

    // Solid Protocol 0.11.0, section 5.4: "When a DELETE request targets a container, the
    // server MUST delete the container if it contains no resources. If the container contains
    // resources, the server MUST respond with the 409 status code and response body describing
    // the error."
    let refused = delete(&kernel, &owner, &folder).await.unwrap_err();
    assert!(matches!(refused, Error::Conflict(_)), "{refused}");
    assert_eq!(
        refused.to_string(),
        format!(
            "conflict: {folder} is a folder that still has members; delete them first; nothing \
             was deleted"
        )
    );
    delete(&kernel, &owner, &doc("alice", "box/item"))
        .await
        .unwrap();
    assert_eq!(
        said(delete(&kernel, &alice(&[Mode::Write]), &folder).await),
        format!("deleted {folder}")
    );
    assert!(members(
        &get(&kernel, &owner, ALICE_ROOT, None).await.unwrap(),
        ALICE
    )
    .is_empty());
    assert!(matches!(
        get(&kernel, &owner, &folder, None).await,
        Err(Error::NotFound(_))
    ));

    // Solid Protocol 0.11.0, section 5.4: "When a DELETE request targets storage's root
    // container or its associated ACL resource, the server MUST respond with the 405 status
    // code."
    let refused = delete(&kernel, &owner, ALICE_ROOT).await.unwrap_err();
    assert!(matches!(refused, Error::Unsupported { .. }), "{refused}");
    assert_eq!(
        refused.to_string(),
        format!("unsupported: {ALICE_ROOT} is the pod's root folder, which cannot be deleted")
    );
    get(&kernel, &owner, ALICE_ROOT, None).await.unwrap();
}

#[tokio::test]
async fn a_name_with_and_without_the_slash_is_one_name() {
    // Solid Protocol 0.11.0, section 3.1: "If two URIs differ only in the trailing slash, and
    // the server has associated a resource with one of them, then the other URI MUST NOT
    // correspond to another resource."
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    put(&kernel, &owner, &doc("alice", "a/"), TURTLE, "")
        .await
        .unwrap();
    put(&kernel, &owner, &doc("alice", "d"), TURTLE, CARD)
        .await
        .unwrap();
    let pairs = [
        (
            said(put(&kernel, &owner, &doc("alice", "a"), TURTLE, CARD).await),
            format!(
                "conflict: {} cannot be created, because {} exists, and a name with and without \
                 a final slash is one name; nothing was written",
                doc("alice", "a"),
                doc("alice", "a/")
            ),
        ),
        (
            said(put(&kernel, &owner, &doc("alice", "d/"), TURTLE, "").await),
            format!(
                "conflict: {} cannot be created, because {} exists, and a name with and without \
                 a final slash is one name; nothing was written",
                doc("alice", "d/"),
                doc("alice", "d")
            ),
        ),
        // A document cannot have members (section 4.2: "it is not possible to create orphan
        // resources", and `d/` cannot be made while `d` exists).
        (
            said(put(&kernel, &owner, &doc("alice", "d/e"), TURTLE, CARD).await),
            format!(
                "conflict: {} cannot be created, because {} is a document, and a document cannot \
                 have members; nothing was written",
                doc("alice", "d/e"),
                doc("alice", "d")
            ),
        ),
        // A stored file is refused the same way.
        (
            said(put(&kernel, &owner, &doc("alice", "a"), "image/png", "png").await),
            format!(
                "conflict: {} cannot be created, because {} exists, and a name with and without \
                 a final slash is one name; nothing was written",
                doc("alice", "a"),
                doc("alice", "a/")
            ),
        ),
    ];
    for (said, expected) in pairs {
        assert_eq!(said, expected);
    }
    let root = get(&kernel, &owner, ALICE_ROOT, None).await.unwrap();
    assert_eq!(members(&root, ALICE), vec![at("a/"), at("d")]);
    // Replacing what exists is still allowed.
    put(&kernel, &owner, &doc("alice", "d"), TURTLE, "")
        .await
        .unwrap();
    put(&kernel, &owner, &doc("alice", "a/"), TURTLE, "")
        .await
        .unwrap();
}

#[tokio::test]
async fn a_folder_was_last_written_when_its_triples_or_its_list_changed() {
    // Solid Protocol Editor's Draft (0.12), 2026-09-09, section "Resource Containment":
    // "Servers can determine the field value of the HTTP Last-Modified header field in response
    // to HEAD and GET requests targeting a container based on changes to containment triples."
    // And its note: "The Last-Modified of a container will not change when other parts of the
    // container changes."
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = mount(dir.path());
    let owner = Capability::root();
    let folder = doc("alice", "notes/");
    let when = || documents.last_modified(&owner, &folder).unwrap().unwrap();
    let tick = || tokio::time::sleep(Duration::from_millis(5));
    put(&kernel, &owner, &folder, TURTLE, "").await.unwrap();
    let created = when();

    tick().await;
    put(&kernel, &owner, &doc("alice", "notes/a"), TURTLE, CARD)
        .await
        .unwrap();
    let member_created = when();
    assert!(member_created > created);

    tick().await;
    put(&kernel, &owner, &doc("alice", "notes/a"), TURTLE, "")
        .await
        .unwrap();
    put(
        &kernel,
        &owner,
        &doc("alice", "notes/a"),
        "image/png",
        "png",
    )
    .await
    .unwrap();
    assert_eq!(
        when(),
        member_created,
        "a member's content is not the folder's"
    );

    tick().await;
    put(
        &kernel,
        &owner,
        &folder,
        TURTLE,
        "<> <urn:x:title> \"Notes\" .",
    )
    .await
    .unwrap();
    let own = when();
    assert!(own > member_created);

    tick().await;
    delete(&kernel, &owner, &doc("alice", "notes/a"))
        .await
        .unwrap();
    assert!(when() > own);
}

#[tokio::test]
async fn a_pod_three_folders_deep() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    for path in ["x/y/z/one", "x/y/z/two", "x/y/side", "x/top"] {
        put(&kernel, &owner, &doc("alice", path), TURTLE, CARD)
            .await
            .unwrap();
    }
    let expected = [
        ("", vec!["x/"]),
        ("x/", vec!["x/top", "x/y/"]),
        ("x/y/", vec!["x/y/side", "x/y/z/"]),
        ("x/y/z/", vec!["x/y/z/one", "x/y/z/two"]),
    ];
    for (folder, want) in &expected {
        let served = get(&kernel, &owner, &list("alice", folder), None)
            .await
            .unwrap();
        let want: Vec<String> = want.iter().map(|p| at(p)).collect();
        assert_eq!(members(&served, &at(folder)), want, "{folder}");
    }
    // Emptied from the bottom up, every folder can go but the root.
    for path in [
        "x/y/z/one",
        "x/y/z/two",
        "x/y/z/",
        "x/y/side",
        "x/y/",
        "x/top",
        "x/",
    ] {
        delete(&kernel, &owner, &doc("alice", path)).await.unwrap();
    }
    assert!(members(
        &get(&kernel, &owner, ALICE_ROOT, None).await.unwrap(),
        ALICE
    )
    .is_empty());
}

async fn refusals_on_bob(kernel: &Kernel, folder: &str) -> Vec<String> {
    let all = alice_all();
    let mut words = Vec::new();
    let names = [doc("bob", folder), list("bob", folder)];
    for name in &names {
        for result in [
            get(kernel, &all, name, None).await,
            get(kernel, &all, name, Some(JSON_LD)).await,
            put(kernel, &all, name, TURTLE, "").await,
            put(kernel, &all, name, "image/png", "png").await,
            delete(kernel, &all, name).await,
        ] {
            let error = result.unwrap_err();
            words.push(error.to_string());
        }
    }
    words
}

/// AGENTS.md, "One pod never reaches another": a caller holding every scope of pod `alice` is
/// refused on pod `bob`'s folders and lists, for each verb, in the same words whether the
/// folder exists or not.
#[tokio::test]
async fn every_scope_of_alice_reaches_no_folder_or_list_of_bob() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    for folder in ["box/", ""] {
        let before = refusals_on_bob(&kernel, folder).await;
        if !folder.is_empty() {
            put(
                &kernel,
                &Capability::root(),
                &doc("bob", "box/item"),
                TURTLE,
                CARD,
            )
            .await
            .unwrap();
        }
        let after = refusals_on_bob(&kernel, folder).await;
        assert_eq!(before, after, "{folder:?}");
        // Every read and every write of the folder is refused as denied; the list's writes are
        // refused whoever asks.
        for (i, words) in after.iter().enumerate() {
            if i < 5 || i % 5 < 2 {
                assert!(words.starts_with("denied:"), "{i}: {words}");
            }
        }
    }
    let listed = get(&kernel, &Capability::root(), &list("bob", "box/"), None)
        .await
        .unwrap();
    assert_eq!(
        members(&listed, "https://bob.pods.example/box/"),
        vec!["https://bob.pods.example/box/item".to_string()]
    );
}

/// The sentences a folder adds, exactly, as `ACCESSIBILITY.md` lists them.
#[tokio::test]
async fn folder_sentences_are_plain_words() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let listing = list("alice", "notes/");
    let stranger = Capability::scoped([Region::Inherited(doc("alice", "x/")).scope(Mode::Read)]);
    let pairs = [
        (
            said(get(&kernel, &owner, &list("alice", "notes"), None).await),
            format!(
                "not found: {} names no folder this server serves",
                list("alice", "notes")
            ),
        ),
        (
            said(get(&kernel, &owner, &list("carol", ""), None).await),
            format!(
                "not found: {} names no folder this server serves",
                list("carol", "")
            ),
        ),
        (
            said(get(&kernel, &owner, &listing, None).await),
            format!("not found: {listing} does not exist"),
        ),
        (
            // Read on another folder passes the kernel's floor; the mount refuses it.
            said(get(&kernel, &stranger, &listing, None).await),
            format!("denied: {listing} needs read access, which this request does not have"),
        ),
        (
            said(kernel.issue(request(Verb::Delete, &listing), &owner).await),
            format!(
                "unsupported: {listing} is the list of a folder's members, which the server \
                 works out from the names in the pod; it cannot be written"
            ),
        ),
    ];
    for (said, expected) in pairs {
        assert_eq!(said, expected);
    }
}

#[tokio::test]
async fn a_pod_written_before_folders_gets_them_once_and_whole() {
    let dir = tempfile::tempdir().unwrap();
    let owner = Capability::root();
    let paths = ["top", "a/one", "a/b/two", "c/d/e/three"];
    let folders = ["", "a/", "a/b/", "c/", "c/d/", "c/d/e/"];
    {
        let (documents, kernel) = mount(dir.path());
        for path in paths {
            put(&kernel, &owner, &doc("alice", path), TURTLE, CARD)
                .await
                .unwrap();
        }
        drop((documents, kernel));
    }
    // Put the pod back as a version before folders wrote it: documents, and no folders.
    {
        let (store, _handle) =
            ikigai_store::DurableStore::open_shared(dir.path().join("alice").join("store"))
                .unwrap();
        let writer = store.shared_writer().unwrap();
        let names: Vec<String> = folders.iter().map(|f| doc("alice", f)).collect();
        writer
            .write(move |txn| -> Result<(), ikigai_store::StorageError> {
                for name in &names {
                    let subject = oxrdf::NamedNode::new(name.clone()).unwrap();
                    let quads: Vec<oxrdf::Quad> = txn
                        .quads_for_pattern(Some(subject.as_ref().into()), None, None, None)
                        .collect::<Result<_, _>>()?;
                    assert!(!quads.is_empty(), "{name} was a folder");
                    for quad in &quads {
                        txn.remove(quad);
                    }
                }
                Ok(())
            })
            .unwrap();
    }
    let (documents, kernel) = mount(dir.path());
    // Opening the store adds every folder, the root's included.
    let root = get(&kernel, &owner, ALICE_ROOT, None).await.unwrap();
    assert_eq!(members(&root, ALICE), vec![at("a/"), at("c/"), at("top")]);
    let deep = get(&kernel, &owner, &doc("alice", "c/d/e/"), None)
        .await
        .unwrap();
    assert_eq!(members(&deep, &at("c/d/e/")), vec![at("c/d/e/three")]);
    let times: Vec<_> = folders
        .iter()
        .map(|f| {
            documents
                .last_modified(&owner, &doc("alice", f))
                .unwrap()
                .unwrap()
        })
        .collect();
    drop((documents, kernel));

    // A second opening changes nothing.
    tokio::time::sleep(Duration::from_millis(5)).await;
    let (documents, _kernel) = mount(dir.path());
    let again: Vec<_> = folders
        .iter()
        .map(|f| {
            documents
                .last_modified(&owner, &doc("alice", f))
                .unwrap()
                .unwrap()
        })
        .collect();
    assert_eq!(times, again);
}

/// Answers what a document holds, or "absent", and is cached: any resource built on a
/// document.
struct Shows(String);

#[async_trait::async_trait]
impl ikigai_core::Endpoint for Shows {
    async fn invoke(&self, inv: &ikigai_core::Invocation<'_>) -> Result<Representation, Error> {
        let held = match inv.source(&Iri::parse(self.0.clone()).unwrap()).await {
            Ok(repr) => repr.bytes.to_vec(),
            Err(Error::NotFound(_)) => b"absent".to_vec(),
            Err(other) => return Err(other),
        };
        let plain = ikigai_core::ReprType::new("text/plain");
        Ok(Representation::new(plain, held).cacheable())
    }

    fn name(&self) -> &str {
        "shows"
    }
}

/// Two kernels mount one set of pods, each wired. A write by a document's own name through
/// one ends what the other cached on that name (ledger #5544): a document's absence, a folder
/// before its own triples are replaced, and a folder before it is deleted. A document that is
/// not a folder is answered uncached, so only its absence can be cached.
#[tokio::test]
async fn a_write_through_one_kernel_ends_what_another_cached() {
    let owner = Capability::root();
    let titled = |title: &str| format!("<> <urn:x:title> \"{title}\" .");
    let mut stale = Vec::new();
    for (case, path, before, after) in [
        ("a cached absence", "notes/x", None, Some(CARD.to_string())),
        (
            "a cached folder after a replace",
            "notes/",
            Some(titled("Notes")),
            Some(titled("Old notes")),
        ),
        (
            "a cached folder after a delete",
            "notes/",
            Some(titled("Notes")),
            None,
        ),
    ] {
        let name = doc("alice", path);
        let dir = tempfile::tempdir().unwrap();
        let documents = Documents::new(map(), dir.path()).unwrap();
        let kernel = || {
            let space = documents
                .space()
                .bind(ikigai_core::Exact::new("urn:x:shows"), Shows(name.clone()));
            let kernel = Arc::new(Kernel::new(Arc::new(space)));
            let weak = Arc::downgrade(&kernel);
            documents.on_cut(move |thread| {
                if let Some(kernel) = weak.upgrade() {
                    kernel.cut(thread);
                }
            });
            kernel
        };
        let (a, b) = (kernel(), kernel());
        if let Some(body) = &before {
            put(&b, &owner, &name, TURTLE, body).await.unwrap();
        }
        let shows = |kernel: Arc<Kernel>| {
            let owner = owner.clone();
            async move { said(get(&kernel, &owner, "urn:x:shows", None).await) }
        };
        let cached = shows(a.clone()).await;
        assert!(
            a.is_cached(&request(Verb::Source, "urn:x:shows"), &owner),
            "{case}: kernel A cached what it showed"
        );
        match &after {
            Some(body) => drop(put(&b, &owner, &name, TURTLE, body).await.unwrap()),
            None => drop(delete(&b, &owner, &name).await.unwrap()),
        }
        let fresh = shows(b.clone()).await;
        // Kernel B cut the name twice, once as the kernel and once through the hook: what it
        // answers next is filed after both, and cached as usual where it can be (a document
        // that is not a folder is answered uncached).
        let can_cache = path.ends_with('/') || after.is_none();
        assert_eq!(
            b.is_cached(&request(Verb::Source, "urn:x:shows"), &owner),
            can_cache,
            "{case}: kernel B caches again after its own write"
        );
        assert_ne!(cached, fresh, "{case}: the write changed what is shown");
        let seen = shows(a.clone()).await;
        if seen != fresh {
            stale.push(format!(
                "{case}: kernel A still shows {seen:?}, not {fresh:?}"
            ));
        }
    }
    assert!(stale.is_empty(), "{stale:#?}");
}

/// A refused write wrote nothing, so it ends nothing cached (the folders review, ledger #5436):
/// another pod's owner refused on Alice's folder, by a write, a delete or a containment write,
/// leaves Alice's cached answer for the folder and its list in place, and the next read costs no
/// scan.
#[tokio::test]
async fn a_refused_write_leaves_the_folders_answer_cached() {
    let dir = tempfile::tempdir().unwrap();
    let (_documents, kernel, cuts) = wired(dir.path());
    let owner = alice_all();
    put(&kernel, &owner, &doc("alice", "notes/a"), TURTLE, CARD)
        .await
        .unwrap();
    let bob = Capability::scoped(scopes(
        &[Mode::Read, Mode::Append, Mode::Write, Mode::Control],
        "urn:solid:document:pod:bob:path:",
    ));
    let folder = doc("alice", "notes/");
    let reads = || {
        [
            request(Verb::Source, &list("alice", "notes/")),
            request(Verb::Source, &folder),
        ]
    };
    for read in reads() {
        kernel.issue(read, &owner).await.unwrap();
    }
    let cached = || {
        reads()
            .iter()
            .map(|r| kernel.is_cached(r, &owner))
            .collect::<Vec<_>>()
    };
    assert_eq!(cached(), vec![true, true]);
    cuts.lock().unwrap().clear();
    let refusals = [
        put(&kernel, &bob, &folder, TURTLE, "").await,
        delete(&kernel, &bob, &folder).await,
        delete(&kernel, &owner, &folder).await,
        put(&kernel, &owner, &list("alice", "notes/"), TURTLE, "").await,
    ];
    for refused in refusals {
        assert!(refused.is_err(), "{}", said(refused));
    }
    assert!(cuts.lock().unwrap().is_empty());
    assert_eq!(cached(), vec![true, true]);
}

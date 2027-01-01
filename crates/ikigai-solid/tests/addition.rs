//! Adding to a folder under a name the server chooses (an HTTP `POST`), and deleting a
//! document's access list with it (build item B3, part 2).
//!
//! The Solid documents quoted here: Solid Protocol, Version 0.11.0 (2024-05-12,
//! <https://solidproject.org/TR/2024/protocol-20240512>), one rule 0.11.0 removed from Version
//! 0.10.0 (2022-12-31, <https://solidproject.org/TR/2022/protocol-20221231>), and Web Access
//! Control, Version 1.0.0 (2024-05-12, <https://solidproject.org/TR/2024/wac-20240512>).

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ikigai_core::{ArgRef, Capability, Error, Iri, Kernel, Representation, Request, Verb};
use ikigai_solid::document::{
    acl_name, acl_thread, addition_name, containment_name, created_name, Documents, Limits, Mode,
    Region, ARG_SLUG, ARG_TYPE, TURTLE,
};
use ikigai_solid::NameMap;
use oxrdf::{GraphName, Literal, NamedNode, NamedOrBlankNodeRef, Quad};

const ALICE_ROOT: &str = "urn:solid:document:pod:alice:path:";
const LDP: &str = "http://www.w3.org/ns/ldp#";
const CARD: &str = "<#me> <http://xmlns.com/foaf/0.1/name> \"Alice\" .\n";
const MODIFIED: &str = "urn:solid:term:modified-millis";

fn map() -> NameMap {
    NameMap::by_host(&[
        ("alice", "alice.pods.example", &[][..]),
        ("bob", "bob.pods.example", &[]),
    ])
    .unwrap()
}

/// A mount whose writes cut the kernel's threads, as a host wires it, and a record of each cut.
fn wired(root: &Path, limits: Limits) -> (Documents, Arc<Kernel>, Arc<Mutex<Vec<String>>>) {
    let documents = Documents::with_limits(map(), root, limits).unwrap();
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

fn alice(modes: &[Mode]) -> Capability {
    Capability::scoped(modes.iter().flat_map(|mode| {
        [
            Region::Inherited(ALICE_ROOT.to_string()).scope(*mode),
            Region::Own(ALICE_ROOT.to_string()).scope(*mode),
        ]
    }))
}

fn alice_all() -> Capability {
    alice(&[Mode::Read, Mode::Append, Mode::Write, Mode::Control])
}

fn doc(pod: &str, path: &str) -> String {
    format!("urn:solid:document:pod:{pod}:path:{path}")
}

fn add_to(pod: &str, folder: &str) -> String {
    addition_name(&doc(pod, folder)).unwrap()
}

fn arg(request: Request, name: &str, value: &str) -> Request {
    request.with_arg(name, ArgRef::Inline(value.as_bytes().to_vec()))
}

/// A `POST` as the door sends it: `Sink` on the folder's addition name.
async fn post(
    kernel: &Kernel,
    cap: &Capability,
    folder: &str,
    hints: &[(&str, &str)],
    body: &str,
) -> Result<Representation, Error> {
    let mut req = Request::new(Verb::Sink, Iri::parse(folder).unwrap());
    req = arg(req, "content", body);
    req = arg(req, "content-type", TURTLE);
    for (name, value) in hints {
        req = arg(req, name, value);
    }
    kernel.issue(req, cap).await
}

async fn put(kernel: &Kernel, name: &str, body: &str) -> Result<Representation, Error> {
    let req = arg(
        arg(
            Request::new(Verb::Sink, Iri::parse(name).unwrap()),
            "content",
            body,
        ),
        "content-type",
        TURTLE,
    );
    kernel.issue(req, &Capability::root()).await
}

async fn get(kernel: &Kernel, name: &str) -> Result<Representation, Error> {
    kernel
        .issue(
            Request::new(Verb::Source, Iri::parse(name).unwrap()),
            &Capability::root(),
        )
        .await
}

fn text(repr: &Representation) -> String {
    String::from_utf8(repr.bytes.to_vec()).unwrap()
}

/// The name an addition's answer gives.
fn created(repr: &Representation) -> String {
    created_name(&text(repr)).unwrap().to_string()
}

/// Whether `id` is 128 bits in lower-case base32 without padding: 26 characters.
fn is_minted(id: &str) -> bool {
    id.len() == 26
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

fn listed(kernel_answer: &Representation) -> String {
    text(kernel_answer)
}

#[tokio::test]
async fn an_addition_gets_a_name_the_server_chooses() {
    // Solid Protocol 0.11.0, section 5.3: "Servers MUST allow creation of new resources by a
    // POST request to a URI path ending with /. Servers MUST create resources with URI paths
    // ending with /{id} in container /."
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel, cuts) = wired(dir.path(), Limits::default());
    put(&kernel, &doc("alice", "notes/"), "").await.unwrap();
    let list = containment_name(&doc("alice", "notes/")).unwrap();
    get(&kernel, &list).await.unwrap();
    cuts.lock().unwrap().clear();

    let answer = post(&kernel, &alice_all(), &add_to("alice", "notes/"), &[], CARD)
        .await
        .unwrap();
    let name = created(&answer);
    let id = name.strip_prefix(&doc("alice", "notes/")).unwrap();
    assert!(is_minted(id), "{name}");
    assert!(text(&get(&kernel, &name).await.unwrap()).contains("Alice"));
    assert!(listed(&get(&kernel, &list).await.unwrap())
        .contains(&format!("https://alice.pods.example/notes/{id}")));
    assert!(cuts.lock().unwrap().contains(&list));

    // A second addition gets a second name; the root folder takes additions as well.
    let again = created(
        &post(&kernel, &alice_all(), &add_to("alice", "notes/"), &[], CARD)
            .await
            .unwrap(),
    );
    assert_ne!(again, name);
    let at_root = created(
        &post(&kernel, &alice_all(), &add_to("alice", ""), &[], CARD)
            .await
            .unwrap(),
    );
    assert!(
        is_minted(at_root.strip_prefix(ALICE_ROOT).unwrap()),
        "{at_root}"
    );
}

#[tokio::test]
async fn an_addition_needs_append_on_the_folder_and_on_the_new_name() {
    // Web Access Control 1.0.0, section 5.3: "When an operation requests to create a resource
    // as a member of a container resource, the server MUST match an Authorization allowing the
    // acl:Append or acl:Write access privilege (as needed by the operation) on the resource to
    // be created." And: "when a request requires acl:Append, then access will be granted to
    // agents having acl:Write."
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel, _) = wired(dir.path(), Limits::default());
    let folder = add_to("alice", "");
    post(&kernel, &alice(&[Mode::Append]), &folder, &[], CARD)
        .await
        .unwrap();
    for refused in [
        alice(&[Mode::Read]),
        alice(&[Mode::Read, Mode::Control]),
        Capability::scoped([Region::Inherited(doc("alice", "x/")).scope(Mode::Append)]),
    ] {
        let error = post(&kernel, &refused, &folder, &[], CARD)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Denied(_)), "{error}");
    }
    // Write includes Append.
    post(&kernel, &alice(&[Mode::Write]), &folder, &[], CARD)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_addition_needs_its_folder_to_exist() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel, _) = wired(dir.path(), Limits::default());
    let error = post(
        &kernel,
        &alice_all(),
        &add_to("alice", "missing/"),
        &[],
        CARD,
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "not found: {} does not exist; nothing was added",
            doc("alice", "missing/")
        )
    );
    assert!(matches!(
        get(&kernel, &doc("alice", "missing/")).await,
        Err(Error::NotFound(_))
    ));
    // A document's name is not a folder's.
    put(&kernel, &doc("alice", "card"), CARD).await.unwrap();
    let not_folder = "urn:solid:addition:pod:alice:path:card";
    let error = post(&kernel, &alice_all(), not_folder, &[], CARD)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("not found: {not_folder} names no folder this server serves")
    );
}

#[tokio::test]
async fn a_slug_is_a_hint_used_only_when_safe_and_free() {
    // Solid Protocol 0.11.0, section 3.1: "If two URIs differ only in the trailing slash, and
    // the server has associated a resource with one of them, then the other URI MUST NOT
    // correspond to another resource."
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel, _) = wired(dir.path(), Limits::default());
    let notes = doc("alice", "notes/");
    put(&kernel, &notes, "").await.unwrap();
    let folder = add_to("alice", "notes/");
    let owner = alice_all();

    let used = created(
        &post(&kernel, &owner, &folder, &[(ARG_SLUG, "today.ttl")], CARD)
            .await
            .unwrap(),
    );
    assert_eq!(used, doc("alice", "notes/today.ttl"));

    // Taken (as it is, or with a final slash), unsafe, or naming an access list: the server
    // chooses instead, and nothing taken is replaced.
    put(&kernel, &doc("alice", "notes/box/"), "").await.unwrap();
    for slug in [
        "today.ttl",
        "box",
        "",
        ".",
        "..",
        "a/b",
        "a%2Fb",
        "a b",
        "x:y",
        "today.ttl.acl",
        ".acl",
        "SHOUT.ACL",
        "été",
    ] {
        let name = created(
            &post(&kernel, &owner, &folder, &[(ARG_SLUG, slug)], CARD)
                .await
                .unwrap(),
        );
        let id = name.strip_prefix(&notes).unwrap();
        assert!(is_minted(id), "{slug:?} gave {name}");
    }
    let long = "a".repeat(129);
    let name = created(
        &post(&kernel, &owner, &folder, &[(ARG_SLUG, &long)], CARD)
            .await
            .unwrap(),
    );
    assert!(is_minted(name.strip_prefix(&notes).unwrap()), "{name}");
    assert!(text(&get(&kernel, &used).await.unwrap()).contains("Alice"));
}

#[tokio::test]
async fn an_addition_with_a_container_type_makes_a_folder() {
    // Solid Protocol 0.10.0, section 5.3: "Servers MUST create a container with URI path
    // ending /{id}/ in container / for requests including the HTTP Link header with rel="type"
    // targeting a valid LDP container type." Version 0.11.0 removed the rule.
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel, _) = wired(dir.path(), Limits::default());
    let owner = alice_all();
    for kind in ["BasicContainer", "Container"] {
        let name = created(
            &post(
                &kernel,
                &owner,
                &add_to("alice", ""),
                &[(ARG_TYPE, &format!("{LDP}{kind}"))],
                "",
            )
            .await
            .unwrap(),
        );
        let id = name.strip_prefix(ALICE_ROOT).unwrap();
        assert!(is_minted(id.strip_suffix('/').unwrap()), "{name}");
        let folder = text(&get(&kernel, &name).await.unwrap());
        assert!(folder.contains("BasicContainer"), "{folder}");
    }
    let named = created(
        &post(
            &kernel,
            &owner,
            &add_to("alice", ""),
            &[
                (ARG_TYPE, &format!("{LDP}BasicContainer")),
                (ARG_SLUG, "photos"),
            ],
            "",
        )
        .await
        .unwrap(),
    );
    assert_eq!(named, doc("alice", "photos/"));
    // A Slug naming a folder that exists without its slash as a document is not used.
    put(&kernel, &doc("alice", "card"), CARD).await.unwrap();
    let twin = created(
        &post(
            &kernel,
            &owner,
            &add_to("alice", ""),
            &[(ARG_TYPE, &format!("{LDP}Container")), (ARG_SLUG, "card")],
            "",
        )
        .await
        .unwrap(),
    );
    assert_ne!(twin, doc("alice", "card/"));
    // Any other type makes a document.
    let plain = created(
        &post(
            &kernel,
            &owner,
            &add_to("alice", ""),
            &[(ARG_TYPE, &format!("{LDP}Resource"))],
            CARD,
        )
        .await
        .unwrap(),
    );
    assert!(!plain.ends_with('/'), "{plain}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thousand_additions_at_once_get_a_thousand_names_all_listed() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel, _) = wired(dir.path(), Limits::default());
    put(&kernel, &doc("alice", "inbox/"), "").await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let kernel = Arc::clone(&kernel);
        tasks.push(tokio::spawn(async move {
            let mut names = Vec::new();
            for _ in 0..125 {
                let answer = post(&kernel, &alice_all(), &add_to("alice", "inbox/"), &[], CARD)
                    .await
                    .unwrap();
                names.push(created(&answer));
            }
            names
        }));
    }
    let mut names = Vec::new();
    for task in tasks {
        names.extend(task.await.unwrap());
    }
    let distinct: HashSet<&String> = names.iter().collect();
    assert_eq!(names.len(), 1_000);
    assert_eq!(distinct.len(), 1_000);
    let list = listed(
        &get(&kernel, &containment_name(&doc("alice", "inbox/")).unwrap())
            .await
            .unwrap(),
    );
    for name in &names {
        let id = name.strip_prefix(&doc("alice", "inbox/")).unwrap();
        assert!(list.contains(&format!("inbox/{id}>")), "{id} is not listed");
    }
    // The folder itself, once, and its 1,000 members.
    assert_eq!(list.matches("pods.example/inbox/").count(), 1_001);
}

async fn refusals_on_bob(kernel: &Kernel, folder: &str) -> Vec<String> {
    let all = alice_all();
    let mut words = Vec::new();
    for hints in [
        &[][..],
        &[(ARG_SLUG, "x")][..],
        &[(ARG_TYPE, "http://www.w3.org/ns/ldp#BasicContainer")][..],
    ] {
        let error = post(kernel, &all, &add_to("bob", folder), hints, CARD)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Denied(_)), "{error}");
        words.push(error.to_string());
    }
    for verb in [Verb::Source, Verb::Delete] {
        let req = Request::new(verb, Iri::parse(add_to("bob", folder)).unwrap());
        words.push(kernel.issue(req, &all).await.unwrap_err().to_string());
    }
    words
}

/// AGENTS.md, "One pod never reaches another": a caller holding every scope of pod `alice` is
/// refused an addition to pod `bob`'s folders, in the same words whether the folder exists.
#[tokio::test]
async fn every_scope_of_alice_adds_nothing_to_bob() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel, _) = wired(dir.path(), Limits::default());
    for folder in ["box/", ""] {
        let before = refusals_on_bob(&kernel, folder).await;
        put(&kernel, &doc("bob", "box/item"), CARD).await.unwrap();
        let after = refusals_on_bob(&kernel, folder).await;
        assert_eq!(before, after, "{folder:?}");
    }
    let list = listed(
        &get(&kernel, &containment_name(&doc("bob", "box/")).unwrap())
            .await
            .unwrap(),
    );
    // The folder itself and its one member.
    assert_eq!(list.matches("pods.example/box/").count(), 2, "{list}");
}

/// Write `paths` into `pod`'s store directly as documents, and an access list for each of
/// `acls`, as the access-list space will store one: a named graph of the list's own name and
/// its last write's time. Access lists cannot be written through the mount yet (ledger #5432).
fn fill(root: &Path, pod: &str, paths: &[&str], acls: &[&str]) {
    let (store, _handle) =
        ikigai_store::DurableStore::open_shared(root.join(pod).join("store")).unwrap();
    std::fs::create_dir_all(root.join(pod).join("content")).unwrap();
    let writer = store.shared_writer().unwrap();
    let names: Vec<(String, bool)> = paths
        .iter()
        .map(|path| (doc(pod, path), false))
        .chain(
            acls.iter()
                .map(|path| (acl_name(&doc(pod, path)).unwrap(), true)),
        )
        .collect();
    writer
        .write(move |txn| -> Result<(), ikigai_store::StorageError> {
            for (name, _) in &names {
                let name = NamedNode::new(name.clone()).unwrap();
                txn.insert(&Quad::new(
                    name.clone(),
                    NamedNode::new_unchecked(MODIFIED),
                    Literal::new_typed_literal(
                        "1767225600000",
                        NamedNode::new_unchecked("http://www.w3.org/2001/XMLSchema#integer"),
                    ),
                    GraphName::DefaultGraph,
                ));
                txn.insert(&Quad::new(
                    NamedNode::new_unchecked("urn:x:s"),
                    NamedNode::new_unchecked("urn:x:p"),
                    Literal::new_simple_literal("v"),
                    GraphName::NamedNode(name),
                ));
            }
            Ok(())
        })
        .unwrap();
}

/// How many quads the pod's store holds in `name`'s graph or about `name` in the default graph.
fn held(root: &Path, pod: &str, name: &str) -> usize {
    let (store, _handle) =
        ikigai_store::DurableStore::open_shared(root.join(pod).join("store")).unwrap();
    let store = store.shared_writer().unwrap().store().clone();
    let node = NamedNode::new(name).unwrap();
    let in_graph = store
        .quads_for_pattern(None, None, None, Some(node.as_ref().into()))
        .count();
    let about: NamedOrBlankNodeRef<'_> = node.as_ref().into();
    let record = store
        .quads_for_pattern(
            Some(about),
            None,
            None,
            Some(oxrdf::GraphNameRef::DefaultGraph),
        )
        .count();
    in_graph + record
}

#[tokio::test]
async fn deleting_a_resource_deletes_its_acl_and_cuts_the_acl_thread() {
    // Solid Protocol 0.11.0, section 5.4: "When a contained resource is deleted, the server
    // MUST also delete the associated auxiliary resources (see the Auxiliary Resources
    // section)."
    let dir = tempfile::tempdir().unwrap();
    fill(
        dir.path(),
        "alice",
        &["notes/a", "notes/b/"],
        &["notes/a", "notes/b/", "notes/c"],
    );
    for (path, acl) in [("notes/a", true), ("notes/b/", true), ("notes/c", true)] {
        assert_eq!(
            held(dir.path(), "alice", &acl_name(&doc("alice", path)).unwrap()) > 0,
            acl
        );
    }
    let limits = Limits {
        idle: Duration::ZERO,
        ..Limits::default()
    };
    let (documents, kernel, cuts) = wired(dir.path(), limits);
    // Since ledger #5432 a document with its own list is governed by it (`own:`), so the root's
    // `inherited:` Write no longer reaches `notes/a` or `notes/b/`: the delete runs with Write
    // on their own regions as well, as their lists would grant it.
    let can_delete = Capability::scoped(
        [Mode::Read, Mode::Append, Mode::Write, Mode::Control]
            .iter()
            .flat_map(|mode| {
                [
                    Region::Inherited(ALICE_ROOT.to_string()).scope(*mode),
                    Region::Own(ALICE_ROOT.to_string()).scope(*mode),
                    Region::Own(doc("alice", "notes/a")).scope(*mode),
                    Region::Own(doc("alice", "notes/b/")).scope(*mode),
                ]
            }),
    );
    for path in ["notes/a", "notes/b/"] {
        cuts.lock().unwrap().clear();
        kernel
            .issue(
                Request::new(Verb::Delete, Iri::parse(doc("alice", path)).unwrap()),
                &can_delete,
            )
            .await
            .unwrap();
        assert!(
            cuts.lock().unwrap().contains(&acl_thread("alice")),
            "{path}"
        );
    }
    assert_eq!(documents.close_idle(), 1);
    assert_eq!(
        held(
            dir.path(),
            "alice",
            &acl_name(&doc("alice", "notes/a")).unwrap()
        ),
        0
    );
    assert_eq!(
        held(
            dir.path(),
            "alice",
            &acl_name(&doc("alice", "notes/b/")).unwrap()
        ),
        0
    );
    // Another document's list is not touched.
    assert!(
        held(
            dir.path(),
            "alice",
            &acl_name(&doc("alice", "notes/c")).unwrap()
        ) > 0
    );

    // Created again at the same name, the document has no list from before.
    put(&kernel, &doc("alice", "notes/a"), CARD).await.unwrap();
    assert_eq!(documents.close_idle(), 1);
    assert_eq!(
        held(
            dir.path(),
            "alice",
            &acl_name(&doc("alice", "notes/a")).unwrap()
        ),
        0
    );
    assert!(held(dir.path(), "alice", &doc("alice", "notes/a")) > 0);
}

/// The sentences an addition adds, exactly, as `ACCESSIBILITY.md` lists them.
#[tokio::test]
async fn addition_sentences_are_plain_words() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel, _) = wired(dir.path(), Limits::default());
    let owner = alice_all();
    let answer = post(
        &kernel,
        &owner,
        &add_to("alice", ""),
        &[(ARG_SLUG, "card")],
        CARD,
    )
    .await
    .unwrap();
    assert_eq!(text(&answer), format!("created {}", doc("alice", "card")));
    let missing = post(&kernel, &owner, &add_to("alice", "gone/"), &[], CARD)
        .await
        .unwrap_err();
    assert_eq!(
        missing.to_string(),
        format!(
            "not found: {} does not exist; nothing was added",
            doc("alice", "gone/")
        )
    );
    let refused = post(
        &kernel,
        &alice(&[Mode::Read]),
        &add_to("alice", ""),
        &[],
        CARD,
    )
    .await
    .unwrap_err();
    assert_eq!(
        refused.to_string(),
        format!(
            "denied: {} needs append access, which this request does not have",
            add_to("alice", "")
        )
    );
    let read = kernel
        .issue(
            Request::new(Verb::Source, Iri::parse(add_to("alice", "")).unwrap()),
            &owner,
        )
        .await
        .unwrap_err();
    assert_eq!(
        read.to_string(),
        format!(
            "unsupported: {} adds a document to a folder with Sink; it cannot be read or deleted",
            add_to("alice", "")
        )
    );
}

/// Answers whether a name is there, and is cached: what any resource built on it does.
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

/// The kernel cuts the name a `Sink` was sent to, which is the folder's addition name, so the
/// mount cuts the new document's: an answer cached on its absence follows.
#[tokio::test]
async fn what_hangs_on_the_new_names_absence_follows() {
    for (kind, made) in [("Resource", "notes/x"), ("BasicContainer", "notes/x/")] {
        let dir = tempfile::tempdir().unwrap();
        let documents = Documents::new(map(), dir.path()).unwrap();
        let space = documents.space().bind(
            ikigai_core::Exact::new("urn:x:is-there"),
            IsThere(doc("alice", made)),
        );
        let kernel = Arc::new(Kernel::new(Arc::new(space)));
        let weak = Arc::downgrade(&kernel);
        documents.on_cut(move |thread| {
            if let Some(kernel) = weak.upgrade() {
                kernel.cut(thread);
            }
        });
        put(&kernel, &doc("alice", "notes/"), "").await.unwrap();
        assert_eq!(text(&get(&kernel, "urn:x:is-there").await.unwrap()), "no");
        let hints = [(ARG_SLUG, "x"), (ARG_TYPE, &format!("{LDP}{kind}"))];
        let folder = add_to("alice", "notes/");
        let answer = post(&kernel, &alice_all(), &folder, &hints, "").await;
        assert_eq!(created(&answer.unwrap()), doc("alice", made));
        assert_eq!(text(&get(&kernel, "urn:x:is-there").await.unwrap()), "yes");
    }
}

/// A body that waits, once it has begun, until the test lets it go.
struct Slow(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);

#[async_trait::async_trait]
impl ikigai_core::Endpoint for Slow {
    async fn invoke(&self, _: &ikigai_core::Invocation<'_>) -> Result<Representation, Error> {
        Err(Error::Endpoint("read as a body only".to_string()))
    }

    async fn invoke_body(
        &self,
        _: &ikigai_core::Invocation<'_>,
    ) -> Result<Representation<ikigai_core::Body>, Error> {
        let (begun, go) = (Arc::clone(&self.0), Arc::clone(&self.1));
        let whole = futures_util::stream::once(async move {
            begun.notify_one();
            go.notified().await;
            Ok(ikigai_core::Bytes::from_static(b"<> <urn:x:p> \"slow\" ."))
        });
        Ok(Representation::from_body(
            ikigai_core::ReprType::new("application/octet-stream"),
            ikigai_core::Body::once(Box::pin(whole)),
        ))
    }
}

/// A `Slug` is a hint to the end: when another write takes its name while this body arrives,
/// with or without the final slash, the document gets the server's own name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slug_taken_while_the_body_arrives_gives_the_servers_name() {
    for (media, other) in [(TURTLE, "in/x"), (TURTLE, "in/x/"), ("image/png", "in/x")] {
        let dir = tempfile::tempdir().unwrap();
        let documents = Documents::new(map(), dir.path()).unwrap();
        let (begun, go) = <(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>::default();
        let slow = Slow(Arc::clone(&begun), Arc::clone(&go));
        let space = documents
            .space()
            .bind(ikigai_core::Exact::new("urn:x:slow"), slow);
        let kernel = Arc::new(Kernel::new(Arc::new(space)));
        put(&kernel, &doc("alice", "in/"), "").await.unwrap();
        let add = Request::new(Verb::Sink, Iri::parse(add_to("alice", "in/")).unwrap()).with_arg(
            "content",
            ArgRef::Reference(Iri::parse("urn:x:slow").unwrap()),
        );
        let add = arg(arg(add, "content-type", media), ARG_SLUG, "x");
        let adding = Arc::clone(&kernel);
        let adding = tokio::spawn(async move { adding.issue(add, &alice_all()).await });
        begun.notified().await;
        put(&kernel, &doc("alice", other), CARD).await.unwrap();
        go.notify_one();
        let name = created(&adding.await.unwrap().unwrap());
        let id = name.strip_prefix(&doc("alice", "in/")).unwrap();
        assert!(is_minted(id), "{media} beside {other}: {name}");
        let body = text(&get(&kernel, &name).await.unwrap());
        assert!(body.contains("slow"), "{body}");
        if media == TURTLE {
            // Its relative addresses are read against the name it was given.
            assert!(body.contains(id), "{body}");
        }
        let kept = text(&get(&kernel, &doc("alice", other)).await.unwrap());
        assert!(kept.contains("Alice"), "{kept}");
    }
}

/// The folder must exist when the document is written, not only when the body begins: one
/// deleted meanwhile is not made again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_deleted_while_the_body_arrives_is_not_made_again() {
    let dir = tempfile::tempdir().unwrap();
    let documents = Documents::new(map(), dir.path()).unwrap();
    let (begun, go) = <(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>::default();
    let slow = Slow(Arc::clone(&begun), Arc::clone(&go));
    let space = documents
        .space()
        .bind(ikigai_core::Exact::new("urn:x:slow"), slow);
    let kernel = Arc::new(Kernel::new(Arc::new(space)));
    let folder = doc("alice", "in/");
    put(&kernel, &folder, "").await.unwrap();
    let add = Request::new(Verb::Sink, Iri::parse(add_to("alice", "in/")).unwrap()).with_arg(
        "content",
        ArgRef::Reference(Iri::parse("urn:x:slow").unwrap()),
    );
    let add = arg(add, "content-type", TURTLE);
    let adding = Arc::clone(&kernel);
    let adding = tokio::spawn(async move { adding.issue(add, &alice_all()).await });
    begun.notified().await;
    let delete = Request::new(Verb::Delete, Iri::parse(folder.clone()).unwrap());
    kernel.issue(delete, &alice_all()).await.unwrap();
    go.notify_one();
    assert_eq!(
        adding.await.unwrap().unwrap_err().to_string(),
        format!("not found: {folder} does not exist; nothing was added")
    );
    assert!(matches!(
        get(&kernel, &folder).await,
        Err(Error::NotFound(_))
    ));
}

/// Ledger #5432: a list put into the pod's store (as `fill` does, since nothing writes one
/// through the server yet) makes its subject's region govern it and what lies below it.
/// Web Access Control 1.0.0, "Access Objects": "The acl:default predicate denotes the container
/// resource whose Authorization can be applied to a resource lower in the collection
/// hierarchy."
#[tokio::test]
async fn a_list_in_the_store_decides_the_governing_region() {
    let dir = tempfile::tempdir().unwrap();
    fill(
        dir.path(),
        "alice",
        &["notes/", "notes/x", "pics/y"],
        &["notes/"],
    );
    let (_documents, kernel, _cuts) = wired(dir.path(), Limits::default());
    let read = |region: Region| Capability::scoped([region.scope(Mode::Read)]);
    let root_read = read(Region::Inherited(ALICE_ROOT.to_string()));
    let notes_read = read(Region::Inherited(doc("alice", "notes/")));
    let source = |path: &str| Request::new(Verb::Source, Iri::parse(doc("alice", path)).unwrap());
    // The root's inherited Read stops at `notes/`, which has its own list.
    assert!(matches!(
        kernel.issue(source("notes/x"), &root_read).await,
        Err(Error::Denied(_))
    ));
    assert!(kernel.issue(source("pics/y"), &root_read).await.is_ok());
    // `notes/`'s inherited Read reaches what is in it, and not the folder itself or `pics/`.
    assert!(kernel.issue(source("notes/x"), &notes_read).await.is_ok());
    assert!(matches!(
        kernel.issue(source("pics/y"), &notes_read).await,
        Err(Error::Denied(_))
    ));
    // Another pod's owner is refused in the same words whether the document exists or not,
    // and nothing of alice's pod is opened for the refusal.
    let bob = Capability::scoped(
        [Mode::Read, Mode::Append, Mode::Write, Mode::Control]
            .iter()
            .flat_map(|mode| {
                let root = doc("bob", "");
                [
                    Region::Inherited(root.clone()).scope(*mode),
                    Region::Own(root).scope(*mode),
                ]
            }),
    );
    for (there, missing) in [("notes/x", "notes/nothing"), ("pics/y", "pics/nothing")] {
        let a = kernel
            .issue(source(there), &bob)
            .await
            .unwrap_err()
            .to_string();
        let b = kernel
            .issue(source(missing), &bob)
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(a.replace(there, "_"), b.replace(missing, "_"));
        assert!(!a.contains("exist"), "{a}");
    }
}

const BOB_ID: &str = "https://bob.example/profile/card#me";
const CAROL_ID: &str = "https://carol.example/profile/card#me";

/// Put `triples` into `pod`'s store as the document or access list `name`, with its last
/// write's time, as the access-list space will store a list. Nothing writes one through the
/// server yet (ledger #5432, part 1), so this is how a test gives a pod a list.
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

fn notes_list(
    extra: &[(&'static str, &'static str, &'static str)],
) -> Vec<(&'static str, &'static str, &'static str)> {
    const AUTH: &str = "https://alice.pods.example/notes/.acl#friends";
    const NOTES: &str = "https://alice.pods.example/notes/";
    let mut out = vec![
        (
            AUTH,
            "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
            "http://www.w3.org/ns/auth/acl#Authorization",
        ),
        (
            AUTH,
            "http://www.w3.org/ns/auth/acl#agentGroup",
            "https://alice.pods.example/groups/friends#it",
        ),
        (AUTH, "http://www.w3.org/ns/auth/acl#accessTo", NOTES),
        (AUTH, "http://www.w3.org/ns/auth/acl#default", NOTES),
        (
            AUTH,
            "http://www.w3.org/ns/auth/acl#mode",
            "http://www.w3.org/ns/auth/acl#Read",
        ),
    ];
    out.extend_from_slice(extra);
    out
}

/// Ledger #5432, deliverable 3: the grant composition read from the pod's store, with a group
/// in the same pod, cached until a write in the pod. WAC 1.0.0, "Access Subjects": "The object
/// of an acl:agentGroup statement is an instance of vcard:Group, where the members of the
/// group are specified with the vcard:hasMember predicate."
#[tokio::test]
async fn the_grant_composition_is_read_from_the_store_and_forgotten_on_a_write() {
    use ikigai_solid::acl::Agent;
    let dir = tempfile::tempdir().unwrap();
    fill(dir.path(), "alice", &["notes/x", "groups/"], &[]);
    put_graph(
        dir.path(),
        "alice",
        &acl_name(&doc("alice", "notes/")).unwrap(),
        &notes_list(&[]),
    );
    put_graph(
        dir.path(),
        "alice",
        &doc("alice", "groups/friends"),
        &[(
            "https://alice.pods.example/groups/friends#it",
            "http://www.w3.org/2006/vcard/ns#hasMember",
            BOB_ID,
        )],
    );
    let (documents, kernel, _cuts) = wired(dir.path(), Limits::default());
    let notes_read = Region::Inherited(doc("alice", "notes/")).scope(Mode::Read);
    let bob = documents.grant("alice", Agent::WebId(BOB_ID)).unwrap();
    assert!(bob.refused.is_none(), "{:?}", bob.refused);
    assert!(bob.scopes.contains(&notes_read));
    assert!(bob.depends_on.contains(&doc("alice", "groups/friends")));
    assert!(bob.depends_on.contains(&acl_thread("alice")));
    assert!(documents
        .grant("alice", Agent::WebId(CAROL_ID))
        .unwrap()
        .scopes
        .is_empty());
    assert!(documents
        .grant("alice", Agent::Public)
        .unwrap()
        .scopes
        .is_empty());
    // A pod the map does not hold: refused in words that do not depend on what any pod holds.
    assert_eq!(
        documents
            .grant("nobody", Agent::WebId(BOB_ID))
            .unwrap_err()
            .to_string(),
        "not found: urn:solid:document:pod:nobody:path: names no pod this server serves"
    );
    // Bob as the owner of his own pod, by its storage record, gets nothing in alice's from it.
    documents.set_owner("bob", BOB_ID).unwrap();
    assert!(documents
        .grant("bob", Agent::WebId(BOB_ID))
        .unwrap()
        .scopes
        .iter()
        .all(|s| !s.contains("pod:alice")));
    // The owner the storage record names holds Control on every region, and no Read from the
    // lists.
    documents
        .set_owner("alice", "https://alice.example/#me")
        .unwrap();
    let alice_grant = documents
        .grant("alice", Agent::WebId("https://alice.example/#me"))
        .unwrap();
    assert!(alice_grant
        .scopes
        .contains(&Region::Own(doc("alice", "notes/")).scope(Mode::Control)));
    assert!(!alice_grant.scopes.contains(&notes_read));
    // A write to the group in the same pod: bob's grant is worked out again, without him.
    put(
        &kernel,
        &doc("alice", "groups/friends"),
        &format!("<#it> <http://www.w3.org/2006/vcard/ns#hasMember> <{CAROL_ID}> ."),
    )
    .await
    .unwrap();
    assert!(!documents
        .grant("alice", Agent::WebId(BOB_ID))
        .unwrap()
        .scopes
        .contains(&notes_read));
    assert!(documents
        .grant("alice", Agent::WebId(CAROL_ID))
        .unwrap()
        .scopes
        .contains(&notes_read));
}

/// Ledger #5432, deliverable 4: a stored list with any `acl:condition` gives nobody anything
/// in the pod, until part 3 honors two kinds of condition; the owner keeps Control.
#[tokio::test]
async fn a_stored_condition_fails_the_pod_closed() {
    use ikigai_solid::acl::Agent;
    let dir = tempfile::tempdir().unwrap();
    fill(dir.path(), "alice", &["notes/x"], &[]);
    put_graph(
        dir.path(),
        "alice",
        &acl_name(&doc("alice", "notes/")).unwrap(),
        &notes_list(&[(
            "https://alice.pods.example/notes/.acl#friends",
            "http://www.w3.org/ns/auth/acl#condition",
            "https://alice.pods.example/notes/.acl#c",
        )]),
    );
    put_graph(
        dir.path(),
        "alice",
        &doc("alice", "groups/friends"),
        &[(
            "https://alice.pods.example/groups/friends#it",
            "http://www.w3.org/2006/vcard/ns#hasMember",
            BOB_ID,
        )],
    );
    let (documents, _kernel, _cuts) = wired(dir.path(), Limits::default());
    let bob = documents.grant("alice", Agent::WebId(BOB_ID)).unwrap();
    assert!(bob.scopes.is_empty());
    let refused = bob.refused.unwrap().to_string();
    assert!(refused.contains("acl:condition"), "{refused}");
    assert!(!refused.contains(BOB_ID), "{refused}");
    documents
        .set_owner("alice", "https://alice.example/#me")
        .unwrap();
    let owner = documents
        .grant("alice", Agent::WebId("https://alice.example/#me"))
        .unwrap();
    assert!(owner
        .scopes
        .iter()
        .all(|s| s.starts_with("urn:cap:solid:control:")));
    assert!(!owner.scopes.is_empty());
}

/// Limits under which every store is closed again by the next request, so a test can write a
/// pod's store directly between two requests.
fn closing() -> Limits {
    Limits {
        idle: Duration::ZERO,
        ..Limits::default()
    }
}

fn put_group(root: &Path, members: &[&str]) {
    let triples: Vec<(&str, &str, &str)> = members
        .iter()
        .map(|member| {
            (
                "https://alice.pods.example/groups/friends#it",
                "http://www.w3.org/2006/vcard/ns#hasMember",
                *member,
            )
        })
        .collect();
    put_graph(root, "alice", &doc("alice", "groups/friends"), &triples);
}

/// A folder's answer is cached, and which list governs the folder decided who may read it: a
/// list put on the folder, which cuts the pod's access-list thread, stops a caller the kernel
/// answered before, whose capability is the same one.
#[tokio::test]
async fn a_cached_folder_is_checked_again_when_the_pods_lists_change() {
    for list in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        fill(dir.path(), "alice", &["", "notes/", "notes/x"], &[]);
        let (documents, kernel, _cuts) = wired(dir.path(), closing());
        let caller =
            Capability::scoped([Region::Inherited(ALICE_ROOT.to_string()).scope(Mode::Read)]);
        let folder = doc("alice", "notes/");
        let name = if list {
            containment_name(&folder).unwrap()
        } else {
            folder.clone()
        };
        let read = || Request::new(Verb::Source, Iri::parse(name.clone()).unwrap());
        assert!(kernel.issue(read(), &caller).await.is_ok());
        documents.close_idle();
        // What part 2's write of a list will do: store it, and cut the pod's thread.
        fill(dir.path(), "alice", &[], &["notes/"]);
        kernel.cut(acl_thread("alice").as_str());
        assert!(
            matches!(kernel.issue(read(), &caller).await, Err(Error::Denied(_))),
            "{name} was served from the cache after its list changed"
        );
    }
}

/// A body may take minutes to arrive. A caller whose Write came from a document's own list
/// has none once the document and its list are deleted, and the body then writes nothing: not
/// over the document its owner made at that name since.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_is_checked_again_when_its_body_has_arrived() {
    for media in [TURTLE, "image/png"] {
        let dir = tempfile::tempdir().unwrap();
        fill(
            dir.path(),
            "alice",
            &["", "notes/", "notes/a"],
            &["notes/a"],
        );
        let documents = Documents::new(map(), dir.path()).unwrap();
        let (begun, go) = <(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>::default();
        let slow = Slow(Arc::clone(&begun), Arc::clone(&go));
        let space = documents
            .space()
            .bind(ikigai_core::Exact::new("urn:x:slow"), slow);
        let kernel = Arc::new(Kernel::new(Arc::new(space)));
        let name = doc("alice", "notes/a");
        let guest = Capability::scoped([
            Region::Own(name.clone()).scope(Mode::Write),
            "urn:cap:x:slow".to_string(),
        ]);
        let write = Request::new(Verb::Sink, Iri::parse(name.clone()).unwrap()).with_arg(
            "content",
            ArgRef::Reference(Iri::parse("urn:x:slow").unwrap()),
        );
        let write = arg(write, "content-type", media);
        let writing = Arc::clone(&kernel);
        let writing = tokio::spawn(async move { writing.issue(write, &guest).await });
        begun.notified().await;
        kernel
            .issue(
                Request::new(Verb::Delete, Iri::parse(name.clone()).unwrap()),
                &Capability::root(),
            )
            .await
            .unwrap();
        put(&kernel, &name, CARD).await.unwrap();
        go.notify_one();
        let answer = writing.await.unwrap();
        assert!(
            matches!(answer, Err(Error::Denied(_))),
            "{media}: {:?}",
            answer.map(|a| text(&a))
        );
        assert!(text(&get(&kernel, &name).await.unwrap()).contains("Alice"));
    }
}

/// The owner's Control reaches every list a pod holds, also when there are too many for the
/// pod to be translated: that pod is the one that needs its owner.
#[tokio::test]
async fn the_owner_can_repair_a_pod_with_too_many_lists() {
    use ikigai_solid::acl::{Agent, MAX_LISTS_PER_POD};
    let dir = tempfile::tempdir().unwrap();
    let paths: Vec<String> = (0..MAX_LISTS_PER_POD + 200)
        .map(|i| format!("d{i}"))
        .collect();
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    fill(dir.path(), "alice", &paths, &paths);
    let (documents, _kernel, _cuts) = wired(dir.path(), Limits::default());
    documents
        .set_owner("alice", "https://alice.example/#me")
        .unwrap();
    let owner = documents
        .grant("alice", Agent::WebId("https://alice.example/#me"))
        .unwrap();
    assert!(owner.refused.is_some());
    let without = paths
        .iter()
        .filter(|path| {
            !owner
                .scopes
                .contains(&Region::Own(doc("alice", path)).scope(Mode::Control))
        })
        .count();
    assert_eq!(without, 0, "lists the owner has no Control on");
}

/// A caller who holds a mode on a region that could govern a name, and not on the one that
/// does, is refused before anything of a pod nobody has written to is made on disk.
#[tokio::test]
async fn a_refusal_makes_nothing_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel, _cuts) = wired(dir.path(), Limits::default());
    let folder = doc("alice", "notes/");
    let guest = Capability::scoped(
        [Mode::Read, Mode::Append].map(|mode| Region::Own(folder.clone()).scope(mode)),
    );
    let made = || dir.path().join("alice").exists();
    assert!(matches!(
        documents.last_modified(&guest, &folder),
        Err(Error::Denied(_))
    ));
    assert!(!made(), "last_modified");
    let list = Request::new(
        Verb::Source,
        Iri::parse(containment_name(&folder).unwrap()).unwrap(),
    );
    assert!(matches!(
        kernel.issue(list, &guest).await,
        Err(Error::Denied(_))
    ));
    assert!(!made(), "a folder's list");
    let guest = Capability::scoped([
        Region::Own(folder.clone()).scope(Mode::Append),
        Region::Inherited(folder.clone()).scope(Mode::Append),
    ]);
    assert!(matches!(
        post(&kernel, &guest, &add_to("alice", "notes/"), &[], CARD).await,
        Err(Error::Denied(_))
    ));
    assert!(!made(), "an addition");
}

/// A grant worked out while a write was under way is never kept past it.
#[test]
fn a_grant_worked_out_during_a_write_is_not_kept() {
    use ikigai_solid::acl::Agent;
    use std::sync::atomic::{AtomicBool, Ordering};
    const LISTS: usize = 60;
    let dir = tempfile::tempdir().unwrap();
    fill(dir.path(), "alice", &["", "groups/"], &[]);
    // Enough lists naming the group that working out a grant takes longer than a write.
    for i in 0..LISTS {
        let folder = format!("https://alice.pods.example/n{i}/");
        let auth = format!("{folder}.acl#friends");
        let acl = |local: &str| format!("http://www.w3.org/ns/auth/acl#{local}");
        let triples = [
            (
                "http://www.w3.org/1999/02/22-rdf-syntax-ns#type".to_string(),
                acl("Authorization"),
            ),
            (
                acl("agentGroup"),
                "https://alice.pods.example/groups/friends#it".to_string(),
            ),
            (acl("default"), folder.clone()),
            (acl("mode"), acl("Read")),
        ];
        let triples: Vec<(&str, &str, &str)> = triples
            .iter()
            .map(|(p, o)| (auth.as_str(), p.as_str(), o.as_str()))
            .collect();
        let name = acl_name(&doc("alice", &format!("n{i}/"))).unwrap();
        put_graph(dir.path(), "alice", &name, &triples);
    }
    put_group(dir.path(), &[]);
    let (documents, kernel, _cuts) = wired(dir.path(), Limits::default());
    let held = || {
        let grant = documents.grant("alice", Agent::WebId(BOB_ID));
        grant.unwrap().scopes.len()
    };
    let write = |path: &str, body: &str| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime
            .block_on(put(&kernel, &doc("alice", path), body))
            .unwrap();
    };
    let stop = AtomicBool::new(false);
    let mut stale = 0;
    std::thread::scope(|threads| {
        for _ in 0..3 {
            threads.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    held();
                }
            });
        }
        for round in 0..100u64 {
            // Any write makes the grants be worked out again, so one is under way when the
            // group is written, a little later each round.
            write("other", CARD);
            std::thread::sleep(Duration::from_micros(round * 40));
            let member = if round % 2 == 0 { BOB_ID } else { CAROL_ID };
            write(
                "groups/friends",
                &format!("<#it> <http://www.w3.org/2006/vcard/ns#hasMember> <{member}> ."),
            );
            // Every grant that was being worked out during the write has ended by now.
            std::thread::sleep(Duration::from_millis(50));
            if held() != if member == BOB_ID { LISTS } else { 0 } {
                stale += 1;
            }
        }
        stop.store(true, Ordering::Relaxed);
    });
    assert_eq!(stale, 0, "of 100 writes left a stale grant in the cache");
}

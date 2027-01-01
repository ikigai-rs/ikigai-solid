//! A new pod's first files, from a template (build item B13, ledger #5443). Quotes are from
//! Type Indexes, Version 1.0.0, Editor's Draft, 2023-03-13
//! (https://solid.github.io/type-indexes/), and Web Access Control, version 1.0.0, 2024-05-12
//! (https://solidproject.org/TR/2024/wac-20240512).

use std::path::Path;
use std::sync::Arc;

use ikigai_core::{ArgRef, Capability, Error, Iri, Kernel, Representation, Request, Verb};
use ikigai_solid::acl::Agent;
use ikigai_solid::document::{Documents, Limits, Mode, Region};
use ikigai_solid::template::{Template, MAX_TEMPLATE_BYTES, STANDARD};
use ikigai_solid::NameMap;
use oxrdfio::{RdfFormat, RdfParser};

const ALICE_ID: &str = "https://alice.pods.example/profile/card#me";
const BOB_ID: &str = "https://bob.pods.example/profile/card#me";
const SOLID: &str = "http://www.w3.org/ns/solid/terms#";

fn map() -> NameMap {
    NameMap::by_host(&[
        ("alice", "alice.pods.example", &[][..]),
        ("bob", "bob.pods.example", &[]),
    ])
    .unwrap()
}

fn wired(root: &Path) -> (Documents, Arc<Kernel>) {
    let documents =
        Documents::on_machine(map(), root, Limits::default(), "pods-1.example").unwrap();
    let kernel = Arc::new(Kernel::new(Arc::new(documents.space())));
    let weak = Arc::downgrade(&kernel);
    documents.on_cut(move |thread| {
        if let Some(kernel) = weak.upgrade() {
            kernel.cut(thread);
        }
    });
    (documents, kernel)
}

fn doc(pod: &str, path: &str) -> String {
    format!("urn:solid:document:pod:{pod}:path:{path}")
}

/// What `agent` may do in `pod`, as the door would ask for it.
fn capability(documents: &Documents, pod: &str, agent: Agent<'_>) -> Capability {
    Capability::scoped(documents.grant(pod, agent).unwrap().scopes)
}

async fn get(kernel: &Kernel, cap: &Capability, name: &str) -> Result<Representation, Error> {
    kernel
        .issue(Request::new(Verb::Source, Iri::parse(name).unwrap()), cap)
        .await
}

async fn put(kernel: &Kernel, cap: &Capability, name: &str, turtle: &str) -> Result<(), Error> {
    let request = Request::new(Verb::Sink, Iri::parse(name).unwrap())
        .with_arg("content", ArgRef::Inline(turtle.as_bytes().to_vec()))
        .with_arg("content-type", ArgRef::Inline(b"text/turtle".to_vec()));
    kernel.issue(request, cap).await.map(|_| ())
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

fn has(repr: &Representation, subject: &str, predicate: &str, object: &str) -> bool {
    triples(repr).iter().any(|(s, p, o)| {
        s == &format!("<{subject}>") && p == predicate && o == &format!("<{object}>")
    })
}

/// Type Indexes 1.0.0, section 2: "In these loaded documents one can find triples where the
/// WebID is the subject and predicates can be: ... for the Public Type Index document a
/// `solid:publicTypeIndex` predicate, and for the Private Type Index document a
/// `solid:privateTypeIndex` predicate." Section 3: the public index's "pointer to it MUST be
/// placed in the WebID Profile Document", and the private one's "MUST be placed in the
/// Preferences Document." One call writes them all, and names the owner.
#[tokio::test]
async fn a_started_pod_has_a_profile_preferences_and_both_type_indexes() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = wired(dir.path());
    let record = documents
        .start_pod("alice", ALICE_ID, &Template::standard())
        .unwrap();
    assert_eq!(record.owner.as_deref(), Some(ALICE_ID));
    let alice = capability(&documents, "alice", Agent::WebId(ALICE_ID));
    let card = get(&kernel, &alice, &doc("alice", "profile/card"))
        .await
        .unwrap();
    let base = "https://alice.pods.example/";
    assert!(has(
        &card,
        ALICE_ID,
        &format!("{SOLID}publicTypeIndex"),
        &format!("{base}settings/publicTypeIndex.ttl")
    ));
    assert!(has(
        &card,
        ALICE_ID,
        "http://www.w3.org/ns/pim/space#preferencesFile",
        &format!("{base}settings/prefs.ttl")
    ));
    assert!(has(
        &card,
        ALICE_ID,
        "http://www.w3.org/ns/pim/space#storage",
        base
    ));
    let prefs = get(&kernel, &alice, &doc("alice", "settings/prefs.ttl"))
        .await
        .unwrap();
    assert!(has(
        &prefs,
        ALICE_ID,
        &format!("{SOLID}privateTypeIndex"),
        &format!("{base}settings/privateTypeIndex.ttl")
    ));
    // Type Indexes 1.0.0, 2.1 and 2.2: "Public Type Index that is a Listed Document",
    // "Private Type Index that is an Unlisted Document."
    let rdf_type = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
    for (path, listing) in [
        ("settings/publicTypeIndex.ttl", "ListedDocument"),
        ("settings/privateTypeIndex.ttl", "UnlistedDocument"),
    ] {
        let index = get(&kernel, &alice, &doc("alice", path)).await.unwrap();
        let me = format!("{base}{path}");
        assert!(
            has(&index, &me, rdf_type, &format!("{SOLID}TypeIndex")),
            "{path}"
        );
        assert!(
            has(&index, &me, rdf_type, &format!("{SOLID}{listing}")),
            "{path}"
        );
    }
    // The folders above them exist, and list them.
    let settings = get(
        &kernel,
        &alice,
        "urn:solid:containment:pod:alice:path:settings/",
    )
    .await
    .unwrap();
    assert_eq!(
        triples(&settings)
            .iter()
            .filter(|(_, p, _)| p == "http://www.w3.org/ns/ldp#contains")
            .count(),
        3
    );
}

/// Type Indexes 1.0.0, section 3: "The Private Type Index SHOULD be readable and writeable
/// only by the WebID owner". The preferences file, which points to it, is kept as private.
/// Another pod's owner, and anyone, is refused in words that do not say whether it exists.
#[tokio::test]
async fn the_private_index_and_the_preferences_are_the_owners_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = wired(dir.path());
    documents
        .start_pod("alice", ALICE_ID, &Template::standard())
        .unwrap();
    documents
        .start_pod("bob", BOB_ID, &Template::standard())
        .unwrap();
    let alice = capability(&documents, "alice", Agent::WebId(ALICE_ID));
    let bob = capability(&documents, "alice", Agent::WebId(BOB_ID));
    let public = capability(&documents, "alice", Agent::Public);
    for path in ["settings/prefs.ttl", "settings/privateTypeIndex.ttl"] {
        let name = doc("alice", path);
        assert!(get(&kernel, &alice, &name).await.is_ok(), "{path}");
        for (who, cap) in [("bob", &bob), ("public", &public)] {
            let refused = said(get(&kernel, cap, &name).await);
            assert_eq!(
                refused,
                format!("denied: {name} needs read access, which this request does not have"),
                "{who} {path}"
            );
            // The same words for a name that holds nothing.
            let missing = doc("alice", "settings/nothing.ttl");
            assert_eq!(
                said(get(&kernel, cap, &missing).await).replace(&missing, &name),
                refused,
                "{who} {path}"
            );
            assert!(put(&kernel, cap, &name, "<#x> <#y> <#z>.").await.is_err());
        }
    }
    // The profile and the public index are anyone's to read, and only the owner's to write.
    // Type Indexes 1.0.0, section 3: "The Public Type Index document SHOULD be publicly
    // readable, writable by the user".
    for path in ["profile/card", "settings/publicTypeIndex.ttl"] {
        let name = doc("alice", path);
        assert!(get(&kernel, &public, &name).await.is_ok(), "{path}");
        assert!(get(&kernel, &bob, &name).await.is_ok(), "{path}");
        assert!(put(&kernel, &bob, &name, "<#x> <#y> <#z>.").await.is_err());
        assert!(put(&kernel, &public, &name, "<#x> <#y> <#z>.")
            .await
            .is_err());
    }
    // Bob's own pod is his: owning it gives him nothing in alice's, and alice nothing in his.
    let in_bobs = capability(&documents, "bob", Agent::WebId(ALICE_ID));
    assert!(get(&kernel, &in_bobs, &doc("bob", "settings/prefs.ttl"))
        .await
        .is_err());
}

/// Type Indexes 1.0.0, section 2: "A Type Index is a document containing statements that link
/// specific types of data to specific locations." and 2.1: "These registration entries are not
/// necessarily accessible to all applications or users." A registration in the public index
/// says where the data is; who may read the data is still the data's own access list's.
#[tokio::test]
async fn registering_a_kind_of_data_in_the_public_index_does_not_make_it_public() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = wired(dir.path());
    documents
        .start_pod("alice", ALICE_ID, &Template::standard())
        .unwrap();
    let alice = capability(&documents, "alice", Agent::WebId(ALICE_ID));
    let bookmark = doc("alice", "bookmarks/one");
    put(
        &kernel,
        &alice,
        &bookmark,
        "<#it> a <http://www.w3.org/2002/01/bookmark#Bookmark>.",
    )
    .await
    .unwrap();
    // Type Indexes 1.0.0, 2.1, Example 1, with the container renamed.
    let index = doc("alice", "settings/publicTypeIndex.ttl");
    put(
        &kernel,
        &alice,
        &index,
        "@prefix solid: <http://www.w3.org/ns/solid/terms#>.
         @prefix bk: <http://www.w3.org/2002/01/bookmark#>.
         <> a solid:TypeIndex, solid:ListedDocument.
         <#bq1r5e> a solid:TypeRegistration;
           solid:forClass bk:Bookmark;
           solid:instanceContainer </bookmarks/>.",
    )
    .await
    .unwrap();
    let public = capability(&documents, "alice", Agent::Public);
    let listed = get(&kernel, &public, &index).await.unwrap();
    assert!(has(
        &listed,
        "https://alice.pods.example/settings/publicTypeIndex.ttl#bq1r5e",
        &format!("{SOLID}instanceContainer"),
        "https://alice.pods.example/bookmarks/"
    ));
    assert_eq!(
        said(get(&kernel, &public, &bookmark).await),
        format!("denied: {bookmark} needs read access, which this request does not have")
    );
    assert!(get(
        &kernel,
        &public,
        "urn:solid:containment:pod:alice:path:bookmarks/"
    )
    .await
    .is_err());
    let bob = capability(&documents, "alice", Agent::WebId(BOB_ID));
    assert!(get(&kernel, &bob, &bookmark).await.is_err());
}

/// Starting a pod that has been started is refused, and changes nothing: not the documents,
/// not the owner.
#[tokio::test]
async fn starting_a_pod_twice_is_refused_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, _kernel) = wired(dir.path());
    documents
        .start_pod("alice", ALICE_ID, &Template::standard())
        .unwrap();
    let used = documents.used("alice").unwrap();
    let again = documents
        .start_pod("alice", BOB_ID, &Template::standard())
        .unwrap_err();
    assert_eq!(
        again.to_string(),
        "conflict: the pod alice has been started already: it holds more than its empty root; \
         nothing was written"
    );
    assert_eq!(
        documents.record("alice").unwrap().owner.as_deref(),
        Some(ALICE_ID)
    );
    assert_eq!(documents.used("alice").unwrap(), used);
    let alice = capability(&documents, "alice", Agent::WebId(ALICE_ID));
    assert!(alice.allows(&Region::Own(doc("alice", "")).scope(Mode::Control)));
}

/// The same refusal for a pod written to before it was started, whose record is untouched.
#[tokio::test]
async fn a_pod_that_holds_a_document_is_not_started() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = wired(dir.path());
    documents.set_owner("bob", BOB_ID).unwrap();
    let full = Capability::scoped(
        [Mode::Read, Mode::Append, Mode::Write]
            .iter()
            .map(|mode| Region::Inherited(doc("bob", "")).scope(*mode))
            .collect::<Vec<_>>(),
    );
    put(&kernel, &full, &doc("bob", "notes/a"), "<#a> <#b> <#c>.")
        .await
        .unwrap();
    assert!(documents
        .start_pod("bob", ALICE_ID, &Template::standard())
        .unwrap_err()
        .to_string()
        .starts_with("conflict: the pod bob has been started already"));
    assert_eq!(
        documents.record("bob").unwrap().owner.as_deref(),
        Some(BOB_ID)
    );
    assert!(get(&kernel, &full, &doc("bob", "profile/card"))
        .await
        .is_err());
}

/// A failure part way leaves no pod: the template is written in one store update, and when
/// that update is refused after every document is in it (here, by the pod's size limit), none
/// of it stays, and neither does the owner. The pod can then be started.
#[tokio::test]
async fn a_failure_part_way_leaves_no_pod() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = wired(dir.path());
    let used = documents.used("alice").unwrap();
    documents.set_limit("alice", used + 64).unwrap();
    let refused = documents
        .start_pod("alice", ALICE_ID, &Template::standard())
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .starts_with("over budget: the write is too large for the pod alice"),
        "{refused}"
    );
    assert_eq!(documents.used("alice").unwrap(), used);
    assert_eq!(documents.record("alice").unwrap().owner, None);
    let all = Capability::scoped(
        [Mode::Read]
            .iter()
            .flat_map(|mode| {
                [
                    Region::Inherited(doc("alice", "")).scope(*mode),
                    Region::Own(doc("alice", "profile/card")).scope(*mode),
                    Region::Own(doc("alice", "settings/publicTypeIndex.ttl")).scope(*mode),
                ]
            })
            .collect::<Vec<_>>(),
    );
    for path in ["profile/card", "settings/prefs.ttl", "settings/"] {
        assert!(
            said(get(&kernel, &all, &doc("alice", path)).await).starts_with("not found"),
            "{path}"
        );
    }
    assert!(documents
        .grant("alice", Agent::Public)
        .unwrap()
        .scopes
        .is_empty());
    // Nothing was left that would refuse a second try.
    documents.set_limit("alice", 1 << 20).unwrap();
    documents
        .start_pod("alice", ALICE_ID, &Template::standard())
        .unwrap();
}

/// A template whose last document does not parse writes nothing: every body is read before
/// the store is.
#[tokio::test]
async fn a_template_that_does_not_read_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, _kernel) = wired(dir.path());
    let mut template = Template::standard();
    template.documents.push(ikigai_solid::template::Entry {
        path: "settings/broken.ttl".to_string(),
        turtle: "<#a> <#b> .".to_string(),
    });
    let refused = documents
        .start_pod("alice", ALICE_ID, &template)
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("\"settings/broken.ttl\" does not hold Turtle"),
        "{refused}"
    );
    assert!(!dir.path().join("alice").exists());
    // An access list of nothing the template holds, and a name with and without a slash.
    for (path, turtle) in [("elsewhere/doc.acl", ""), ("settings", "<#a> <#b> <#c>.")] {
        let mut template = Template::standard();
        template.documents.push(ikigai_solid::template::Entry {
            path: path.to_string(),
            turtle: turtle.to_string(),
        });
        assert!(
            documents.start_pod("alice", ALICE_ID, &template).is_err(),
            "{path}"
        );
    }
    assert!(!dir.path().join("alice").exists());
}

/// The template is data: an operator's own is read from JSON, bounded before it is parsed.
#[tokio::test]
async fn an_operators_template_is_read_from_json() {
    let mine = br#"{ "format": 1, "documents": [
        { "path": ".acl", "turtle": "@prefix acl: <http://www.w3.org/ns/auth/acl#>. <#o> a acl:Authorization; acl:agent <urn:solid:template:owner>; acl:accessTo <./>; acl:default <./>; acl:mode acl:Read, acl:Write, acl:Control." },
        { "path": "welcome", "turtle": "<> <http://purl.org/dc/terms/title> \"Welcome\"." } ] }"#;
    let template = Template::from_json(mine).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = wired(dir.path());
    documents.start_pod("alice", ALICE_ID, &template).unwrap();
    let alice = capability(&documents, "alice", Agent::WebId(ALICE_ID));
    assert!(said(get(&kernel, &alice, &doc("alice", "welcome")).await).contains("Welcome"));
    assert!(get(&kernel, &alice, &doc("alice", "profile/card"))
        .await
        .is_err());
    assert_eq!(
        Template::from_json(STANDARD.as_bytes()).unwrap(),
        Template::standard()
    );
    let too_long = vec![b' '; MAX_TEMPLATE_BYTES + 1];
    assert!(Template::from_json(&too_long)
        .unwrap_err()
        .to_string()
        .contains("too long"));
    assert!(Template::from_json(br#"{"format": 2, "documents": []}"#)
        .unwrap_err()
        .to_string()
        .contains("format 2"));
}

/// Every sentence the operator is told, word for word.
#[tokio::test]
async fn the_template_sentences() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, _kernel) = wired(dir.path());
    let refused = |path: &str, turtle: &str| {
        let mut template = Template::standard();
        template.documents.push(ikigai_solid::template::Entry {
            path: path.to_string(),
            turtle: turtle.to_string(),
        });
        documents
            .start_pod("alice", ALICE_ID, &template)
            .unwrap_err()
            .to_string()
    };
    assert_eq!(
        refused("settings", ""),
        "invalid argument `template`: the template's path \"settings\" is also written with or \
         without a final slash; nothing was written"
    );
    assert_eq!(
        refused("elsewhere/doc.acl", ""),
        "invalid argument `template`: the template's path \"elsewhere/doc.acl\" is the access \
         list of nothing the template holds; nothing was written"
    );
    assert_eq!(
        refused("a/../b", ""),
        "invalid argument `template`: the template's path \"a/../b\" names nothing this pod can \
         hold; nothing was written"
    );
    assert!(refused("broken", "<#a> <#b> .").starts_with(
        "invalid argument `template`: the template's path \"broken\" does not hold Turtle this \
         server reads: "
    ));
    assert_eq!(
        documents
            .start_pod("nobody", ALICE_ID, &Template::standard())
            .unwrap_err()
            .to_string(),
        "not found: urn:solid:storage:pod:nobody names no pod this server serves"
    );
    let read = |json: &str| {
        Template::from_json(json.as_bytes())
            .unwrap_err()
            .to_string()
    };
    assert_eq!(
        read(&" ".repeat(MAX_TEMPLATE_BYTES + 1)),
        format!(
            "invalid argument `template`: too long: a template may take at most \
             {MAX_TEMPLATE_BYTES} bytes, and this one takes {}",
            MAX_TEMPLATE_BYTES + 1
        )
    );
    assert!(read("{").starts_with("invalid argument `template`: the template is not JSON: "));
    assert_eq!(
        read(r#"{"format": 2}"#),
        "invalid argument `template`: the template is in format 2, and this server reads format 1"
    );
    assert_eq!(
        read("{}"),
        "invalid argument `template`: the template has no `format`"
    );
    assert_eq!(
        read(r#"{"format": 1}"#),
        "invalid argument `template`: the template has no `documents` list"
    );
    assert_eq!(
        read(r#"{"format": 1, "documents": [{"path": "a"}]}"#),
        "invalid argument `template`: document 1 of the template is not a `path` and a `turtle` \
         string"
    );
    assert_eq!(
        read(
            r#"{"format": 1, "documents": [{"path": "a", "turtle": ""}, {"path": "a", "turtle": ""}]}"#
        ),
        "invalid argument `template`: the template holds the path \"a\" more than once"
    );
    let many = format!(
        r#"{{"format": 1, "documents": [{}]}}"#,
        (0..65)
            .map(|i| format!(r#"{{"path": "d{i}", "turtle": ""}}"#))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert_eq!(
        read(&many),
        "invalid argument `template`: the template holds 65 documents, and at most 64 are read"
    );
}

// ---- Second round (ledger #5443, 2027-01-01) ----

fn entry(path: &str, turtle: &str) -> ikigai_solid::template::Entry {
    ikigai_solid::template::Entry {
        path: path.to_string(),
        turtle: turtle.to_string(),
    }
}

/// The standard template with the document at `path` replaced (or added) by `turtle`.
fn with(path: &str, turtle: Option<&str>) -> Template {
    let mut template = Template::standard();
    template.documents.retain(|d| d.path != path);
    if let Some(turtle) = turtle {
        template.documents.push(entry(path, turtle));
    }
    template
}

/// Every IRI in a stored document stays in its pod: the links the template writes are checked
/// on a map that gives each pod a host and on one where pods share a host
/// (`https://home.example/alice/`), where a link to `/settings/...` would leave the pod.
async fn links_stay_in_the_pod(map: NameMap, root: &str, host: &str) {
    let dir = tempfile::tempdir().unwrap();
    let documents =
        Documents::on_machine(map, dir.path(), Limits::default(), "pods-1.example").unwrap();
    let kernel = Arc::new(Kernel::new(Arc::new(documents.space())));
    documents
        .start_pod("alice", ALICE_ID, &Template::standard())
        .unwrap();
    let alice = capability(&documents, "alice", Agent::WebId(ALICE_ID));
    let card = get(&kernel, &alice, &doc("alice", "profile/card"))
        .await
        .unwrap();
    let pim = "http://www.w3.org/ns/pim/space#";
    assert!(
        has(&card, ALICE_ID, &format!("{pim}storage"), root),
        "{root}"
    );
    assert!(has(
        &card,
        ALICE_ID,
        &format!("{pim}preferencesFile"),
        &format!("{root}settings/prefs.ttl")
    ));
    assert!(has(
        &card,
        ALICE_ID,
        &format!("{SOLID}publicTypeIndex"),
        &format!("{root}settings/publicTypeIndex.ttl")
    ));
    let prefs = get(&kernel, &alice, &doc("alice", "settings/prefs.ttl"))
        .await
        .unwrap();
    assert!(has(
        &prefs,
        ALICE_ID,
        &format!("{SOLID}privateTypeIndex"),
        &format!("{root}settings/privateTypeIndex.ttl")
    ));
    // The documents as they are stored; the access lists, which the kernel does not serve yet,
    // read as `start_pod` reads them, against their own address.
    for entry in &Template::standard().documents {
        let found = if entry.path.ends_with(".acl") {
            RdfParser::from_format(RdfFormat::Turtle)
                .with_base_iri(format!("{root}{}", entry.path))
                .unwrap()
                .for_slice(entry.turtle.as_bytes())
                .map(|quad| {
                    let quad = quad.unwrap();
                    (
                        quad.subject.to_string(),
                        String::new(),
                        quad.object.to_string(),
                    )
                })
                .collect()
        } else {
            triples(
                &get(&kernel, &alice, &doc("alice", &entry.path))
                    .await
                    .unwrap(),
            )
        };
        for (s, _, o) in found {
            for term in [s, o] {
                if term.starts_with(&format!("<https://{host}/")) {
                    assert!(
                        term.starts_with(&format!("<{root}")),
                        "{} links {term}, outside {root}",
                        entry.path
                    );
                }
            }
        }
    }
}

/// Point 1: the template's links are relative to each document, never to the host's root.
#[tokio::test]
async fn the_shipped_links_stay_in_the_pod_on_either_map() {
    links_stay_in_the_pod(map(), "https://alice.pods.example/", "alice.pods.example").await;
    links_stay_in_the_pod(
        NameMap::single_owner("home.example", &["alice", "bob"]).unwrap(),
        "https://home.example/alice/",
        "home.example",
    )
    .await;
}

/// Point 2: a template's access lists are run through the composition a pod's grant is made
/// by, for the owner without the Control the record gives, before the store is opened. Web
/// Access Control 1.0.0, section 3.2: "The ACL resource of the root container MUST include an
/// Authorization allowing the `acl:Control` access privilege (`acl:Control` access mode)."
/// A list the server refuses gives nobody anything, so a pod started with one would be its
/// owner's to fix, with nothing to read or write.
#[tokio::test]
async fn a_template_whose_access_lists_are_refused_is_not_started() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, _kernel) = wired(dir.path());
    let acl = "@prefix acl: <http://www.w3.org/ns/auth/acl#>.\n";
    let owner_all =
        "acl:agent <urn:solid:template:owner>; acl:mode acl:Read, acl:Write, acl:Control";
    let cases: Vec<(Template, String)> = vec![
        (
            with(".acl", None),
            "invalid argument `template`: the template holds no access list for the pod's \
             root, \".acl\"; nothing was written"
                .to_string(),
        ),
        (
            with(".acl", Some("")),
            "invalid argument `template`: the template's path \".acl\" does not give the owner \
             Control of the pod's root; nothing was written"
                .to_string(),
        ),
        (
            with(
                ".acl",
                Some(&format!(
                    "{acl}<#o> a acl:Authorization; {owner_all}; acl:accessTo <./>; \
                     acl:origin <https://app.example>."
                )),
            ),
            "invalid argument `template`: the template's path \".acl\" is an access list this \
             server refuses: the access list urn:solid:acl:pod:alice:path: uses acl:origin in \
             <https://alice.pods.example/.acl#o>, which this server refuses; nothing was written"
                .to_string(),
        ),
        (
            with(
                ".acl",
                Some(&format!(
                    "{acl}<#o> a acl:Authorization; {owner_all}; acl:accessTo <profile/>."
                )),
            ),
            "invalid argument `template`: the template's path \".acl\" is an access list this \
             server refuses: the access list urn:solid:acl:pod:alice:path: uses acl:accessTo \
             naming another resource in <https://alice.pods.example/.acl#o>, which this server \
             refuses; nothing was written"
                .to_string(),
        ),
        (
            with(
                ".acl",
                Some(&format!("{acl}<#o> {owner_all}; acl:accessTo <./>.")),
            ),
            "invalid argument `template`: the template's path \".acl\" is an access list this \
             server refuses: the access list urn:solid:acl:pod:alice:path: uses an acl: \
             property outside an acl:Authorization in <https://alice.pods.example/.acl#o>, \
             which this server refuses; nothing was written"
                .to_string(),
        ),
        (
            with(
                "profile/card.acl",
                Some(&format!(
                    "{acl}<#o> a acl:Authorization; {owner_all}; acl:accessTo <card>; \
                     acl:origin <https://app.example>."
                )),
            ),
            "invalid argument `template`: the template's path \"profile/card.acl\" is an \
             access list this server refuses: the access list \
             urn:solid:acl:pod:alice:path:profile/card uses acl:origin in \
             <https://alice.pods.example/profile/card.acl#o>, which this server refuses; \
             nothing was written"
                .to_string(),
        ),
        (
            with(
                ".acl",
                Some(&format!(
                    "{acl}<#o> a acl:Authorization; acl:agent <urn:solid:template:owner>; \
                     acl:accessTo <./>; acl:default <./>; acl:mode acl:Read, acl:Write."
                )),
            ),
            "invalid argument `template`: the template's path \".acl\" does not give the owner \
             Control of the pod's root; nothing was written"
                .to_string(),
        ),
    ];
    for (template, sentence) in cases {
        let refused = documents
            .start_pod("alice", ALICE_ID, &template)
            .unwrap_err()
            .to_string();
        assert_eq!(refused, sentence);
        assert!(!dir.path().join("alice").exists(), "{sentence}");
    }
}

/// A root list may name a group in its own pod whose document the template does not hold: the
/// group has no members yet, as in a running pod. A group on another origin is refused.
#[tokio::test]
async fn a_list_may_name_a_group_of_its_own_pod_that_is_not_there_yet() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, _kernel) = wired(dir.path());
    let list = |group: &str| {
        with(
            ".acl",
            Some(&format!(
                "@prefix acl: <http://www.w3.org/ns/auth/acl#>.\n\
                 <#o> a acl:Authorization; acl:agent <urn:solid:template:owner>; \
                 acl:accessTo <./>; acl:default <./>; \
                 acl:mode acl:Read, acl:Write, acl:Control.\n\
                 <#g> a acl:Authorization; acl:agentGroup <{group}>; acl:accessTo <./>; \
                 acl:mode acl:Read."
            )),
        )
    };
    let refused = documents
        .start_pod(
            "alice",
            ALICE_ID,
            &list("https://elsewhere.example/friends#f"),
        )
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("uses acl:agentGroup in another pod"),
        "{refused}"
    );
    assert!(!dir.path().join("alice").exists());
    documents
        .start_pod("alice", ALICE_ID, &list("groups/friends#f"))
        .unwrap();
}

/// Point 4: a start makes the two checks the door makes on a body. Solid Protocol 0.11.0,
/// section 5.3: "Servers MUST NOT allow HTTP PUT or PATCH on a container to update its
/// containment triples"; and a stored document is served as JSON-LD too.
#[tokio::test]
async fn a_start_checks_a_body_as_the_door_does() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, _kernel) = wired(dir.path());
    let ghost = with(
        "settings/",
        Some("<> <http://www.w3.org/ns/ldp#contains> <ghost>."),
    );
    assert_eq!(
        documents
            .start_pod("alice", ALICE_ID, &ghost)
            .unwrap_err()
            .to_string(),
        "invalid argument `template`: the template's path \"settings/\" says ldp:contains \
         about a folder, whose members the server lists; nothing was written"
    );
    let json = with(
        "settings/data",
        Some(
            "<> <http://example.org/v> \"{not json\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON>.",
        ),
    );
    let refused = documents
        .start_pod("alice", ALICE_ID, &json)
        .unwrap_err()
        .to_string();
    assert!(
        refused.starts_with(
            "invalid argument `template`: the template's path \"settings/data\" cannot be \
             served as application/ld+json: "
        ),
        "{refused}"
    );
    assert!(!dir.path().join("alice").exists());
}

/// Point 6: after the owner is put in, a body that still holds the placeholder, anywhere and in
/// any spelling, is refused.
#[tokio::test]
async fn a_placeholder_left_in_a_body_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, _kernel) = wired(dir.path());
    for turtle in [
        "<> <urn:solid:template:owner> <#a>.",
        "<> <#p> \"x\"^^<urn:solid:template:owner>.",
        "<> <#p> <<( <urn:solid:template:owner> <#q> <#r> )>>.",
        "<> <#p> <<( <#s> <#q> <urn:solid:template:owner> )>>.",
        "<> <#p> <URN:solid:template:owner>.",
        "<URN:SOLID:template:owner> <#p> <#o>.",
        "<> <#p> <urn:solid:template:owner#x>.",
    ] {
        let refused = documents
            .start_pod("alice", ALICE_ID, &with("settings/left", Some(turtle)))
            .unwrap_err()
            .to_string();
        assert_eq!(
            refused,
            "invalid argument `template`: the template's path \"settings/left\" still holds \
             the owner's placeholder <urn:solid:template:owner> where it is not replaced; \
             nothing was written",
            "{turtle}"
        );
    }
    assert!(!dir.path().join("alice").exists());
    // A longer word that begins the same way is another name, not the placeholder.
    documents
        .start_pod(
            "alice",
            ALICE_ID,
            &with(
                "settings/left",
                Some("<> <#p> <urn:solid:template:ownership>."),
            ),
        )
        .unwrap();
}

/// Point 7: the bounds `from_json` keeps hold for a template built in Rust too.
#[tokio::test]
async fn a_template_built_in_rust_is_bounded_too() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, _kernel) = wired(dir.path());
    let twice = with("settings/prefs.ttl", Some("<> <#a> <#b>."));
    let mut twice = twice;
    twice.documents.push(entry("settings/prefs.ttl", ""));
    assert_eq!(
        documents
            .start_pod("alice", ALICE_ID, &twice)
            .unwrap_err()
            .to_string(),
        "invalid argument `template`: the template holds the path \"settings/prefs.ttl\" more \
         than once"
    );
    let mut many = Template::standard();
    for i in 0..64 {
        many.documents.push(entry(&format!("many/d{i}"), ""));
    }
    assert_eq!(
        documents
            .start_pod("alice", ALICE_ID, &many)
            .unwrap_err()
            .to_string(),
        format!(
            "invalid argument `template`: the template holds {} documents, and at most 64 are \
             read",
            many.documents.len()
        )
    );
    assert!(!dir.path().join("alice").exists());
}

// Point 3: four faults, each caught by its own test.

const A: &str = "https://alice.example/#me";

fn open(path: &Path) -> Documents {
    Documents::on_machine(
        NameMap::by_host(&[("alice", "a.example", &[][..])]).unwrap(),
        path,
        Limits::default(),
        "m.example",
    )
    .unwrap()
}

/// A refused start puts the old record back on disk, not only in memory.
#[test]
fn a_refused_start_puts_the_record_back_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let documents = open(dir.path());
    documents
        .set_limit("alice", documents.used("alice").unwrap() + 64)
        .unwrap();
    documents
        .start_pod("alice", A, &Template::standard())
        .unwrap_err();
    drop(documents);
    assert_eq!(open(dir.path()).record("alice").unwrap().owner, None);
}

/// A grant composition kept before the start is forgotten by it.
#[test]
fn a_start_forgets_the_grants_asked_before() {
    let dir = tempfile::tempdir().unwrap();
    let documents = open(dir.path());
    documents.record("alice").unwrap();
    assert!(documents
        .grant("alice", Agent::Public)
        .unwrap()
        .scopes
        .is_empty());
    documents
        .start_pod("alice", A, &Template::standard())
        .unwrap();
    assert!(!documents
        .grant("alice", Agent::Public)
        .unwrap()
        .scopes
        .is_empty());
}

/// A start moves the pod's byte count by what it wrote: the count kept equals one made again
/// from the store.
#[test]
fn a_start_moves_the_byte_count() {
    let dir = tempfile::tempdir().unwrap();
    let documents = open(dir.path());
    documents.used("alice").unwrap();
    documents
        .start_pod("alice", A, &Template::standard())
        .unwrap();
    let used = documents.used("alice").unwrap();
    drop(documents);
    assert_eq!(open(dir.path()).used("alice").unwrap(), used);
}

/// A start cuts what a kernel kept of the pod: the root's listing and a document read before.
#[tokio::test]
async fn a_start_cuts_what_was_read_before() {
    let dir = tempfile::tempdir().unwrap();
    let documents = open(dir.path());
    let kernel = Arc::new(Kernel::new(Arc::new(documents.space())));
    let weak = Arc::downgrade(&kernel);
    documents.on_cut(move |thread| {
        if let Some(kernel) = weak.upgrade() {
            kernel.cut(thread);
        }
    });
    documents.record("alice").unwrap();
    let card = doc("alice", "profile/card");
    let read = Capability::scoped(vec![
        Region::Own(doc("alice", "")).scope(Mode::Read),
        Region::Own(card.clone()).scope(Mode::Read),
        Region::Inherited(doc("alice", "")).scope(Mode::Read),
    ]);
    let list = "urn:solid:containment:pod:alice:path:";
    assert!(get(&kernel, &read, &card).await.is_err());
    let _ = get(&kernel, &read, list).await.unwrap();
    documents
        .start_pod("alice", A, &Template::standard())
        .unwrap();
    assert!(
        !get(&kernel, &read, list).await.unwrap().bytes.is_empty(),
        "list"
    );
    assert!(get(&kernel, &read, &card).await.is_ok(), "card");
}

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

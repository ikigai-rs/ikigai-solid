//! The document mount (build item B2, part 1): RDF documents in one store per pod. Stored
//! files (part 2) are in tests/file.rs.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ikigai_core::{ArgRef, Capability, Error, Iri, Kernel, Representation, Request, Verb};
use ikigai_solid::document::{
    etag, Documents, Limits, Mode, Region, JSON_LD, MAX_CONTEXT_TERMS, MAX_DECLARED_BYTES,
    MAX_DOCUMENT_BYTES, TURTLE,
};
use ikigai_solid::NameMap;

const ALICE_ROOT: &str = "urn:solid:document:pod:alice:path:";
const BOB_ROOT: &str = "urn:solid:document:pod:bob:path:";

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

/// Every scope there is on pod `alice`'s root.
fn alice_all() -> Capability {
    Capability::scoped(scopes(
        &[Mode::Read, Mode::Append, Mode::Write, Mode::Control],
        ALICE_ROOT,
    ))
}

fn alice(modes: &[Mode]) -> Capability {
    Capability::scoped(scopes(modes, ALICE_ROOT))
}

fn doc(pod: &str, path: &str) -> String {
    format!("urn:solid:document:pod:{pod}:path:{path}")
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
    extra: &[(&str, &str)],
) -> Result<Representation, Error> {
    let mut req = arg(request(Verb::Sink, name), "content", body);
    req = arg(req, "content-type", content_type);
    for (k, v) in extra {
        req = arg(req, k, v);
    }
    kernel.issue(req, cap).await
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

async fn delete(
    kernel: &Kernel,
    cap: &Capability,
    name: &str,
    extra: &[(&str, &str)],
) -> Result<Representation, Error> {
    let mut req = request(Verb::Delete, name);
    for (k, v) in extra {
        req = arg(req, k, v);
    }
    kernel.issue(req, cap).await
}

fn text(repr: &Representation) -> String {
    String::from_utf8(repr.bytes.to_vec()).unwrap()
}

const CARD: &str = "@prefix foaf: <http://xmlns.com/foaf/0.1/> .\n<#me> foaf:name \"Alice\" .\n";

#[tokio::test]
async fn turtle_round_trips_and_is_served_in_both_faces() {
    // Solid Protocol 0.11.0, section 5.5: "When a server creates an RDF source [RDF11-CONCEPTS]
    // on HTTP PUT, POST, or PATCH requests, the server MUST satisfy GET requests on this
    // resource when the field value of the Accept header field requests a representation in
    // text/turtle or application/ld+json".
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "profile/card");
    let answer = put(&kernel, &owner, &name, "text/turtle", CARD, &[])
        .await
        .unwrap();
    assert_eq!(text(&answer), format!("created {name}"));

    // Turtle is the default face, and the relative `<#me>` is read against the address.
    let turtle = get(&kernel, &owner, &name, None).await.unwrap();
    assert_eq!(turtle.repr_type.to_string(), TURTLE);
    let body = text(&turtle);
    assert!(
        body.contains("<https://alice.pods.example/profile/card#me>"),
        "{body}"
    );
    assert!(body.contains("\"Alice\""), "{body}");

    let jsonld = get(&kernel, &owner, &name, Some(JSON_LD)).await.unwrap();
    assert_eq!(jsonld.repr_type.to_string(), JSON_LD);
    let body = text(&jsonld);
    assert!(
        body.contains("\"@id\":\"https://alice.pods.example/profile/card#me\""),
        "{body}"
    );
    assert!(body.contains("\"@value\":\"Alice\""), "{body}");

    // What was served, written back, serves the same bytes.
    put(&kernel, &owner, &name, TURTLE, &text(&turtle), &[])
        .await
        .unwrap();
    assert_eq!(
        get(&kernel, &owner, &name, None).await.unwrap().bytes,
        turtle.bytes
    );
}

#[tokio::test]
async fn json_ld_round_trips_and_is_served_in_both_faces() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "notes/one");
    let body =
        r##"{"@context":{"name":"http://xmlns.com/foaf/0.1/name"},"@id":"#it","name":"Note"}"##;
    put(&kernel, &owner, &name, "application/ld+json", body, &[])
        .await
        .unwrap();

    let jsonld = get(&kernel, &owner, &name, Some(JSON_LD)).await.unwrap();
    let served = text(&jsonld);
    assert!(
        served.contains("https://alice.pods.example/notes/one#it"),
        "{served}"
    );
    assert!(served.contains("\"@value\":\"Note\""), "{served}");
    let turtle = text(&get(&kernel, &owner, &name, Some(TURTLE)).await.unwrap());
    assert!(
        turtle.contains("<http://xmlns.com/foaf/0.1/name> \"Note\""),
        "{turtle}"
    );

    // The served JSON-LD, written back, serves the same bytes.
    put(&kernel, &owner, &name, JSON_LD, &served, &[])
        .await
        .unwrap();
    assert_eq!(
        text(&get(&kernel, &owner, &name, Some(JSON_LD)).await.unwrap()),
        served
    );
}

#[tokio::test]
async fn delete_removes_the_document() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "gone");
    put(&kernel, &owner, &name, TURTLE, CARD, &[])
        .await
        .unwrap();
    assert_eq!(
        text(&delete(&kernel, &owner, &name, &[]).await.unwrap()),
        format!("deleted {name}")
    );
    assert!(matches!(
        get(&kernel, &owner, &name, None).await,
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        delete(&kernel, &owner, &name, &[]).await,
        Err(Error::NotFound(_))
    ));
}

#[tokio::test]
async fn an_empty_document_exists() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "empty");
    put(&kernel, &owner, &name, TURTLE, "", &[]).await.unwrap();
    get(&kernel, &owner, &name, None).await.unwrap();
}

#[tokio::test]
async fn other_faces_and_body_types_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "card");
    put(&kernel, &owner, &name, TURTLE, CARD, &[])
        .await
        .unwrap();

    // A body of any other type is a stored file (tests/file.rs); one with no real type is
    // refused, and the document stays as it was.
    let refused = put(&kernel, &owner, &name, "text/*", "<p>hi</p>", &[])
        .await
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("malformed: text/* is not a media type a file can be stored as"),
        "{refused}"
    );

    // Solid Protocol 0.11.0, section 2.1: "Server MUST reject PUT, POST, and PATCH requests
    // that contain content but lack the Content-Type header field, with a status code of 400."
    let req = arg(request(Verb::Sink, &name), "content", CARD);
    let refused = kernel.issue(req, &owner).await.unwrap_err();
    // With no content, there is nothing to refuse: the document is written empty.
    let empty = doc("alice", "no-type");
    let req = arg(request(Verb::Sink, &empty), "content", "");
    kernel.issue(req, &owner).await.unwrap();
    assert_eq!(text(&get(&kernel, &owner, &empty, None).await.unwrap()), "");
    assert!(
        matches!(refused, Error::InvalidArgument { ref name, .. } if name == "content-type"),
        "{refused}"
    );

    let refused = put(&kernel, &owner, &name, TURTLE, "this is not turtle", &[])
        .await
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("unreadable: the body is not valid RDF"),
        "{refused}"
    );

    let refused = get(&kernel, &owner, &name, Some("text/html"))
        .await
        .unwrap_err();
    assert!(
        matches!(refused, Error::InvalidArgument { .. }),
        "{refused}"
    );

    // Nothing above changed the document.
    assert!(text(&get(&kernel, &owner, &name, None).await.unwrap()).contains("Alice"));
}

#[tokio::test]
async fn a_pod_the_operator_did_not_configure_is_refused_and_gets_no_directory() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = mount(dir.path());
    let owner = Capability::root();
    for pod in ["carol", "..", "a%2Fb"] {
        let name = doc(pod, "card");
        let refused = put(&kernel, &owner, &name, TURTLE, CARD, &[])
            .await
            .unwrap_err();
        assert!(matches!(refused, Error::NotFound(_)), "{pod}: {refused}");
        assert!(
            refused
                .to_string()
                .contains("names no document this server serves"),
            "{refused}"
        );
    }
    // A path the name map would never give out is refused the same way.
    let refused = get(&kernel, &owner, &doc("alice", "a/../b"), None)
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::NotFound(_)), "{refused}");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    assert_eq!(documents.open_count(), 0);
}

#[tokio::test]
async fn who_may_read_replace_create_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let name = doc("alice", "shared");
    let fresh = doc("alice", "fresh");
    let denied = |r: Result<Representation, Error>| matches!(r, Err(Error::Denied(_)));

    // Creating needs Append on the container and Write on the document: Web Access Control
    // 1.0.0, section 5.3.1, a note: "Creating a new resource requires acl:Append and/or
    // acl:Write access to the container as well as acl:Write access to the (new) resource."
    // And "Replacing an existing resource requires only acl:Write access to the resource
    // itself." Both are governed by the root for now, so Append alone creates nothing.
    assert!(denied(
        put(&kernel, &alice(&[Mode::Append]), &name, TURTLE, CARD, &[]).await
    ));
    put(&kernel, &alice(&[Mode::Write]), &name, TURTLE, CARD, &[])
        .await
        .unwrap();

    // Reading needs Read; Write and Append do not include it.
    assert!(denied(
        get(
            &kernel,
            &alice(&[Mode::Write, Mode::Append, Mode::Control]),
            &name,
            None
        )
        .await
    ));
    get(&kernel, &alice(&[Mode::Read]), &name, None)
        .await
        .unwrap();

    // Replacing needs Write; Read, Append and Control do not.
    let others = alice(&[Mode::Read, Mode::Append, Mode::Control]);
    assert!(denied(
        put(&kernel, &others, &name, TURTLE, CARD, &[]).await
    ));
    put(&kernel, &alice(&[Mode::Write]), &name, TURTLE, "", &[])
        .await
        .unwrap();

    // Deleting needs Write.
    assert!(denied(delete(&kernel, &others, &name, &[]).await));
    delete(&kernel, &alice(&[Mode::Write]), &name, &[])
        .await
        .unwrap();

    // Write includes Append: Web Access Control 1.0.0, section 5.3, "For example, when a
    // request requires acl:Append, then access will be granted to agents having acl:Write."
    // (The Write-only caller above created a document.) Only the inherited
    // region of the root is consulted, so an `own` grant on the root does nothing here.
    let own_only = Capability::scoped([Region::Own(ALICE_ROOT.into()).scope(Mode::Write)]);
    assert!(denied(
        put(&kernel, &own_only, &fresh, TURTLE, CARD, &[]).await
    ));
}

#[tokio::test]
async fn read_is_checked_before_existence_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    put(
        &kernel,
        &Capability::root(),
        &doc("alice", "here"),
        TURTLE,
        CARD,
        &[],
    )
    .await
    .unwrap();
    // A caller holding a grant of the family, on another region, is refused by the mount's
    // own rule; the words are the same for a document that exists and one that does not.
    let stranger =
        Capability::scoped([
            Region::Inherited("urn:solid:document:pod:alice:path:x/".into()).scope(Mode::Read),
        ]);
    let here = get(&kernel, &stranger, &doc("alice", "here"), None)
        .await
        .unwrap_err();
    let absent = get(&kernel, &stranger, &doc("alice", "absent"), None)
        .await
        .unwrap_err();
    assert!(matches!(here, Error::Denied(_)) && matches!(absent, Error::Denied(_)));
    assert_eq!(
        here.to_string().replace("here", "X"),
        absent.to_string().replace("absent", "X")
    );
}

async fn refusals_on_bob(kernel: &Kernel, name: &str) -> Vec<String> {
    let all = alice_all();
    let mut words = Vec::new();
    for result in [
        get(kernel, &all, name, None).await,
        get(kernel, &all, name, Some(JSON_LD)).await,
        put(kernel, &all, name, TURTLE, CARD, &[]).await,
        put(kernel, &all, name, TURTLE, CARD, &[("if-none-match", "*")]).await,
        delete(kernel, &all, name, &[]).await,
    ] {
        let error = result.unwrap_err();
        assert!(matches!(error, Error::Denied(_)), "{error}");
        words.push(error.to_string());
    }
    words
}

/// AGENTS.md, "One pod never reaches another": a caller holding every scope of pod `alice` is
/// refused on pod `bob`, with the same words whether the document exists or not.
#[tokio::test]
async fn every_scope_of_alice_reaches_nothing_of_bob() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let name = doc("bob", "diary");
    let before = refusals_on_bob(&kernel, &name).await;
    put(&kernel, &Capability::root(), &name, TURTLE, CARD, &[])
        .await
        .unwrap();
    let after = refusals_on_bob(&kernel, &name).await;
    assert_eq!(before, after);
    // And the refused writes changed nothing.
    let served = text(
        &get(&kernel, &Capability::root(), &name, None)
            .await
            .unwrap(),
    );
    assert!(served.contains("Alice"));
    // Bob's root is a different region from Alice's.
    assert_ne!(BOB_ROOT, ALICE_ROOT);
}

#[tokio::test]
async fn a_body_over_16_mib_is_refused_before_it_is_parsed() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "big");
    // Not RDF at all: a parse would refuse it as unreadable, so "too large" shows the size
    // was checked first.
    let body = "x".repeat(MAX_DOCUMENT_BYTES + 1);
    for content_type in [TURTLE, JSON_LD] {
        let refused = put(&kernel, &owner, &name, content_type, &body, &[])
            .await
            .unwrap_err();
        assert!(matches!(refused, Error::OverBudget { .. }), "{refused}");
        assert!(
            refused
                .to_string()
                .contains("over budget: a document may hold at most 16777216 bytes"),
            "{refused}"
        );
    }
    assert!(matches!(
        get(&kernel, &owner, &name, None).await,
        Err(Error::NotFound(_))
    ));
}

#[tokio::test]
async fn json_ld_nesting_is_bounded_before_the_parse() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "deep");
    let nested = |n: usize| {
        format!(
            "{{\"@id\":\"#a\",{}\"@id\":\"#b\"{}}}",
            "\"http://example.org/p\":{".repeat(n - 1),
            "}".repeat(n - 1)
        )
    };
    put(
        &kernel,
        &owner,
        &name,
        JSON_LD,
        &nested(ikigai_jsonld::MAX_JSON_NESTING),
        &[],
    )
    .await
    .unwrap();
    let refused = put(
        &kernel,
        &owner,
        &name,
        JSON_LD,
        &nested(ikigai_jsonld::MAX_JSON_NESTING + 1),
        &[],
    )
    .await
    .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("deeper than 64 (MAX_JSON_NESTING)"),
        "{refused}"
    );
}

/// `{"@context":{"t0":"t1:x","t1":"t2:x",…}}`: two levels deep, and a chain `terms` long.
fn context_chain(terms: usize) -> String {
    let mut body = String::from("{\"@context\":{");
    for i in 0..terms {
        if i > 0 {
            body.push(',');
        }
        body.push_str(&format!("\"t{i}\":\"t{}:x\"", i + 1));
    }
    body.push_str("},\"@id\":\"#it\",\"t0\":\"v\"}");
    body
}

/// Runs in a child process (see the test below): an overflow would abort it.
#[tokio::test]
#[ignore = "run by a_chain_of_context_terms_cannot_overflow_the_stack in a child process"]
async fn context_chain_child() {
    if std::env::var("IKIGAI_SOLID_CONTEXT_CHILD").is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "chain");
    // The longest chain ikigai-rdf's check lets through is kept, and one term more is refused.
    let depth = ikigai_rdf::MAX_JSON_LD_CONTEXT_DEPTH;
    put(&kernel, &owner, &name, JSON_LD, &context_chain(depth), &[])
        .await
        .unwrap();
    let refused = put(
        &kernel,
        &owner,
        &name,
        JSON_LD,
        &context_chain(depth + 1),
        &[],
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&refused, Error::InvalidArgument { name, detail }
            if name == "content"
                && detail.starts_with("this JSON-LD has a context whose terms lead to one \
                                       another more than 64 deep")),
        "{refused}"
    );
    // As many terms as our own bound allows, none leading to another, are read.
    let independent = (0..MAX_CONTEXT_TERMS)
        .map(|i| format!("\"t{i}\":\"urn:x:{i}\""))
        .collect::<Vec<_>>()
        .join(",");
    put(
        &kernel,
        &owner,
        &name,
        JSON_LD,
        &format!("{{\"@context\":{{{independent}}},\"@id\":\"#it\",\"t0\":\"v\"}}"),
        &[],
    )
    .await
    .unwrap();
    // One more term, and a chain longer than the 3,243 the measured stack survives, are
    // refused before the parse.
    for terms in [MAX_CONTEXT_TERMS + 1, 5_000] {
        let refused = put(&kernel, &owner, &name, JSON_LD, &context_chain(terms), &[])
            .await
            .unwrap_err();
        assert!(matches!(refused, Error::OverBudget { .. }), "{refused}");
        assert!(
            refused.to_string().contains(&format!(
                "contexts may define at most {MAX_CONTEXT_TERMS} terms, and this body defines \
                 {terms}"
            )),
            "{refused}"
        );
    }
    // Scoped contexts count toward the same total.
    let half = MAX_CONTEXT_TERMS / 2 + 1;
    let scoped = |n: usize, prefix: &str| {
        (0..n)
            .map(|i| format!("\"{prefix}{i}\":\"urn:x:{i}\""))
            .collect::<Vec<_>>()
            .join(",")
    };
    let body = format!(
        "{{\"@context\":{{{},\"s\":{{\"@id\":\"urn:s\",\"@context\":{{{}}}}}}},\"@id\":\"#it\"}}",
        scoped(half, "a"),
        scoped(half, "b")
    );
    let refused = put(&kernel, &owner, &name, JSON_LD, &body, &[])
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::OverBudget { .. }), "{refused}");
    // The parser reads as it goes, so it expands a context before it reaches a later error.
    // A body serde_json cannot read is refused as unreadable and never reaches the parser,
    // and the terms are counted as they are read, so a repeated key counts each time.
    let chain = context_chain(20_000);
    let inner = chain
        .strip_prefix("{\"@context\":")
        .and_then(|rest| rest.split_once(",\"@id\"").map(|(context, _)| context))
        .unwrap()
        .to_string();
    let unreadable = [
        // Text after the body.
        format!("{chain} x"),
        // A number serde_json refuses.
        format!("{{\"@context\":{inner},\"t0\":1e999}}"),
    ];
    for body in &unreadable {
        let refused = put(&kernel, &owner, &name, JSON_LD, body, &[])
            .await
            .unwrap_err();
        assert!(
            matches!(&refused, Error::InvalidArgument { name, detail }
                if name == "content" && detail.starts_with("unreadable: the body is not valid JSON")),
            "{refused}"
        );
    }
    let over = [
        // Two contexts in one object: the parser uses the first, a map keeps the last.
        (20_000, format!("{{\"@context\":{inner},\"@context\":{{}},\"t0\":\"v\"}}")),
        // The key written with an escape is the same key.
        (20_000, format!("{{\"\\u0040context\":{inner},\"t0\":\"v\"}}")),
        // A repeated member that holds a context: a map keeps only the last.
        (
            20_001,
            format!(
                "{{\"@context\":{{\"a\":\"urn:a\"}},\"a\":{{\"@context\":{inner},\"t0\":\"v\"}},\"a\":{{}}}}"
            ),
        ),
    ];
    for (terms, body) in &over {
        let refused = put(&kernel, &owner, &name, JSON_LD, body, &[])
            .await
            .unwrap_err();
        assert!(matches!(refused, Error::OverBudget { .. }), "{refused}");
        assert!(
            refused
                .to_string()
                .contains(&format!("and this body defines {terms};")),
            "{refused}"
        );
    }
    // A repeated term counts each time it is written.
    let repeated = vec!["\"t\":\"urn:x\""; MAX_CONTEXT_TERMS + 1].join(",");
    let refused = put(
        &kernel,
        &owner,
        &name,
        JSON_LD,
        &format!("{{\"@context\":{{{repeated}}},\"@id\":\"#it\"}}"),
        &[],
    )
    .await
    .unwrap_err();
    assert!(matches!(refused, Error::OverBudget { .. }), "{refused}");
    // Nothing was written by any of them.
    let kept = get(&kernel, &owner, &name, Some(TURTLE)).await.unwrap();
    assert!(!text(&kept).contains("1e999"));
}

#[test]
fn a_chain_of_context_terms_cannot_overflow_the_stack() {
    // A stack overflow aborts the process, so the requests run in a child process and this
    // test checks that it finished and passed.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "context_chain_child",
            "--test-threads=1",
        ])
        .env("IKIGAI_SOLID_CONTEXT_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "the child failed: {:?}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[tokio::test]
async fn a_remote_json_ld_context_is_never_fetched() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let body = format!(
        r##"{{"@context":"http://127.0.0.1:{port}/context.jsonld","@id":"#it","name":"x"}}"##
    );
    let refused = put(
        &kernel,
        &Capability::root(),
        &doc("alice", "remote"),
        JSON_LD,
        &body,
        &[],
    )
    .await
    .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("unreadable: the body is not valid RDF"),
        "{refused}"
    );
    assert!(listener.accept().is_err(), "the context was fetched");
}

#[tokio::test]
async fn etag_is_per_face_and_conditions_are_checked_in_the_write() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "cond");

    // If-None-Match: * creates only.
    put(
        &kernel,
        &owner,
        &name,
        TURTLE,
        CARD,
        &[("if-none-match", "*")],
    )
    .await
    .unwrap();
    let again = put(
        &kernel,
        &owner,
        &name,
        TURTLE,
        "",
        &[("if-none-match", "*")],
    )
    .await
    .unwrap_err();
    assert!(matches!(again, Error::Conflict(_)), "{again}");
    assert!(again.to_string().contains("nothing was written"), "{again}");

    let turtle = get(&kernel, &owner, &name, None).await.unwrap();
    let jsonld = get(&kernel, &owner, &name, Some(JSON_LD)).await.unwrap();
    let (t, j) = (etag(TURTLE, &turtle.bytes), etag(JSON_LD, &jsonld.bytes));
    assert_ne!(t, j);
    assert!(t.starts_with('"') && t.ends_with('"'));

    // A stale or weak tag fails and changes nothing; either face's current tag matches.
    for stale in ["\"0000\"", &format!("W/{t}")] {
        let refused = put(&kernel, &owner, &name, TURTLE, "", &[("if-match", stale)])
            .await
            .unwrap_err();
        assert!(matches!(refused, Error::Conflict(_)), "{refused}");
    }
    assert_eq!(
        get(&kernel, &owner, &name, None).await.unwrap().bytes,
        turtle.bytes
    );
    put(&kernel, &owner, &name, TURTLE, CARD, &[("if-match", &j)])
        .await
        .unwrap();
    put(
        &kernel,
        &owner,
        &name,
        TURTLE,
        "",
        &[("if-match", &format!("\"x\", {t}"))],
    )
    .await
    .unwrap();

    // If-Match: * needs the document; a failed condition on Delete deletes nothing.
    let refused = put(
        &kernel,
        &owner,
        &doc("alice", "none"),
        TURTLE,
        CARD,
        &[("if-match", "*")],
    )
    .await
    .unwrap_err();
    assert!(matches!(refused, Error::Conflict(_)), "{refused}");
    let refused = delete(&kernel, &owner, &name, &[("if-match", &t)])
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::Conflict(_)), "{refused}");
    let current = etag(
        TURTLE,
        &get(&kernel, &owner, &name, None).await.unwrap().bytes,
    );
    delete(&kernel, &owner, &name, &[("if-match", &current)])
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_writers_with_the_same_condition_cannot_both_win() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let kernel = Arc::new(kernel);
    let owner = Capability::root();
    let name = doc("alice", "race");
    put(&kernel, &owner, &name, TURTLE, CARD, &[])
        .await
        .unwrap();
    let tag = etag(
        TURTLE,
        &get(&kernel, &owner, &name, None).await.unwrap().bytes,
    );

    for round in 0..8 {
        // The same If-Match, then the same If-None-Match: * on a fresh name.
        let fresh = doc("alice", &format!("race-{round}"));
        for (target, condition) in [
            (name.clone(), ("if-match", tag.clone())),
            (fresh, ("if-none-match", "*".to_string())),
        ] {
            let writers: Vec<_> = (0..2)
                .map(|i| {
                    let (kernel, owner, target, condition) = (
                        Arc::clone(&kernel),
                        owner.clone(),
                        target.clone(),
                        condition.clone(),
                    );
                    tokio::spawn(async move {
                        let body = format!("<#w> <http://example.org/by> \"{round}-{i}\" .");
                        put(
                            &kernel,
                            &owner,
                            &target,
                            TURTLE,
                            &body,
                            &[(condition.0, &condition.1)],
                        )
                        .await
                    })
                })
                .collect();
            let mut won = 0;
            for writer in writers {
                match writer.await.unwrap() {
                    Ok(_) => won += 1,
                    Err(Error::Conflict(_)) => {}
                    Err(other) => panic!("{other}"),
                }
            }
            // On the first round the If-Match one wins once; after that the tag is stale.
            let expected = if condition.0 == "if-match" && round > 0 {
                0
            } else {
                1
            };
            assert_eq!(won, expected, "round {round}, {}", condition.0);
        }
    }
}

#[tokio::test]
async fn last_modified_follows_writes_and_not_reads() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "dated");
    assert_eq!(documents.last_modified(&owner, &name).unwrap(), None);
    put(&kernel, &owner, &name, TURTLE, CARD, &[])
        .await
        .unwrap();
    let first = documents.last_modified(&owner, &name).unwrap().unwrap();
    get(&kernel, &owner, &name, None).await.unwrap();
    get(&kernel, &owner, &name, Some(JSON_LD)).await.unwrap();
    assert_eq!(documents.last_modified(&owner, &name).unwrap(), Some(first));
    tokio::time::sleep(Duration::from_millis(5)).await;
    put(&kernel, &owner, &name, TURTLE, "", &[]).await.unwrap();
    let second = documents.last_modified(&owner, &name).unwrap().unwrap();
    assert!(second > first);
    // It is a read: refused without Read, with the same words as a refused Source.
    let refused = documents
        .last_modified(&alice(&[Mode::Write]), &name)
        .unwrap_err();
    assert!(matches!(refused, Error::Denied(_)), "{refused}");
    delete(&kernel, &owner, &name, &[]).await.unwrap();
    assert_eq!(documents.last_modified(&owner, &name).unwrap(), None);
}

#[tokio::test]
async fn a_store_closed_when_idle_opens_again_with_the_document() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        max_open: 4,
        idle: Duration::ZERO,
        ..Limits::default()
    };
    let (documents, kernel) = mount_with(dir.path(), limits);
    let owner = Capability::root();
    let name = doc("alice", "kept");
    put(&kernel, &owner, &name, TURTLE, CARD, &[])
        .await
        .unwrap();
    assert_eq!(documents.open_count(), 1);
    assert_eq!(documents.close_idle(), 1);
    assert_eq!(documents.open_count(), 0);
    let served = text(&get(&kernel, &owner, &name, None).await.unwrap());
    assert!(served.contains("Alice"), "{served}");
    assert!(dir.path().join("alice").is_dir());
}

#[tokio::test]
async fn a_store_stays_open_while_it_is_used() {
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = mount(dir.path());
    let owner = Capability::root();
    for i in 0..5 {
        put(
            &kernel,
            &owner,
            &doc("alice", &format!("n{i}")),
            TURTLE,
            CARD,
            &[],
        )
        .await
        .unwrap();
    }
    assert_eq!(documents.close_idle(), 0);
    assert_eq!(documents.open_count(), 1);
}

#[tokio::test]
async fn at_most_max_open_pod_stores_are_open() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        max_open: 1,
        idle: Duration::from_secs(3600),
        ..Limits::default()
    };
    let (documents, kernel) = mount_with(dir.path(), limits);
    let owner = Capability::root();
    for round in 0..3 {
        for pod in ["alice", "bob"] {
            let name = doc(pod, "card");
            if round == 0 {
                put(&kernel, &owner, &name, TURTLE, CARD, &[])
                    .await
                    .unwrap();
            }
            assert!(text(&get(&kernel, &owner, &name, None).await.unwrap()).contains("Alice"));
            assert_eq!(documents.open_count(), 1);
        }
    }
}

#[test]
fn the_space_passes_ikigai_conformance() {
    use ikigai_conformance::{Check, Fixture, Suite};
    let dir = tempfile::tempdir().unwrap();
    let (documents, kernel) = mount(dir.path());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime
        .block_on(put(
            &kernel,
            &Capability::root(),
            &doc("alice", "card"),
            TURTLE,
            CARD,
            &[],
        ))
        .unwrap();
    runtime
        .block_on(put(
            &kernel,
            &Capability::root(),
            &doc("alice", "photo"),
            "image/png",
            "not really a png",
            &[],
        ))
        .unwrap();
    let at = |verb: Verb, path: &str| {
        Fixture::new("solid-document", verb)
            .binding("pod", "alice")
            .binding("path", path)
    };
    let report = Suite::new()
        .fixture(at(Verb::Source, "card"))
        .fixture(
            at(Verb::Sink, "written")
                .arg("content", CARD)
                .arg("content-type", TURTLE),
        )
        .fixture(at(Verb::Delete, "card"))
        // A stored file (build item B2, part 2): written, then read as its own type.
        .fixture(
            at(Verb::Sink, "photo")
                .arg("content", "not really a png")
                .arg("content-type", "image/png"),
        )
        .fixture(at(Verb::Source, "photo"))
        // A folder (build item B3, part 1): the pod's root always exists. Read as a folder,
        // and as its list.
        .fixture(at(Verb::Source, ""))
        .fixture(
            Fixture::new("solid-containment", Verb::Source)
                .binding("pod", "alice")
                .binding("path", ""),
        )
        // An addition (build item B3, part 2): a document added to the pod's root.
        .fixture(
            Fixture::new("solid-addition", Verb::Sink)
                .binding("pod", "alice")
                .binding("path", "")
                .arg("content", CARD)
                .arg("content-type", TURTLE),
        )
        // The pod's storage description (build item B8, ledger #5436).
        .fixture(Fixture::new("solid-storage-description", Verb::Source).binding("pod", "alice"))
        // Each addition is a new document under a new name, and its answer names it, so two
        // calls never answer alike: the comparison of a body sent inline and by reference
        // cannot be made on the answers. The document sink above pins the body's transports.
        .opt_out_check(
            "solid-addition",
            Check::BodyInputs,
            "each addition mints a new name and its answer names it, so no two answers agree",
        )
        .body_space(documents.space())
        // The terms of the W3C Linked Data Platform vocabulary a folder uses, as
        // http://www.w3.org/ns/ldp defines them; the namespace belongs to the W3C.
        .vocabulary(LDP_TERMS)
        .vocabulary(STORAGE_TERMS)
        .vocabulary(ikigai_solid::storage::TERMS)
        .live("solid-document")
        .run_blocking(&kernel);
    println!("{report}");
    report.assert_clean();
}

/// The excerpt of the W3C Linked Data Platform vocabulary (<http://www.w3.org/ns/ldp>) whose
/// terms a folder is served with.
const LDP_TERMS: &str = "@prefix ldp: <http://www.w3.org/ns/ldp#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
ldp:Resource a rdfs:Class .
ldp:Container a rdfs:Class ; rdfs:subClassOf ldp:RDFSource .
ldp:BasicContainer a rdfs:Class ; rdfs:subClassOf ldp:Container .
ldp:RDFSource a rdfs:Class ; rdfs:subClassOf ldp:Resource .
ldp:contains a rdf:Property ; rdfs:domain ldp:Container ; rdfs:range ldp:Resource .
";

/// The excerpts of the vocabularies a pod's storage description uses: the Workspace ontology
/// (<http://www.w3.org/ns/pim/space>) for `pim:Storage`, and the Solid terms
/// (<http://www.w3.org/ns/solid/terms>) for `solid:owner`.
const STORAGE_TERMS: &str = "@prefix pim: <http://www.w3.org/ns/pim/space#> .
@prefix solid: <http://www.w3.org/ns/solid/terms#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
pim:Storage a rdfs:Class .
solid:owner a rdf:Property ; rdfs:range <http://xmlns.com/foaf/0.1/Agent> .
";

/// Every sentence the mount answers with, exactly, as `ACCESSIBILITY.md` lists them.
#[tokio::test]
async fn document_sentences_are_plain_words() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "words");
    let said = |r: Result<Representation, Error>| match r {
        Ok(repr) => text(&repr),
        Err(e) => e.to_string(),
    };
    let pairs = [
        (
            said(put(&kernel, &owner, &name, TURTLE, CARD, &[]).await),
            format!("created {name}"),
        ),
        (
            said(put(&kernel, &owner, &name, TURTLE, CARD, &[]).await),
            format!("replaced {name}"),
        ),
        (
            // Every scope of alice, on bob: the mount's own rule refuses it.
            said(
                put(
                    &kernel,
                    &alice_all(),
                    &doc("bob", "words"),
                    TURTLE,
                    CARD,
                    &[],
                )
                .await,
            ),
            "denied: urn:solid:document:pod:bob:path:words needs write access, which this \
             request does not have"
                .to_string(),
        ),
        (
            said(get(&kernel, &owner, &doc("carol", "x"), None).await),
            "not found: urn:solid:document:pod:carol:path:x names no document this server serves"
                .to_string(),
        ),
        (
            said(get(&kernel, &owner, &doc("alice", "absent"), None).await),
            "not found: urn:solid:document:pod:alice:path:absent does not exist".to_string(),
        ),
        (
            said(get(&kernel, &owner, &name, Some("text/html")).await),
            "invalid argument `as`: not acceptable: text/html is not served; a document is \
             served as text/turtle or application/ld+json"
                .to_string(),
        ),
        (
            said(put(&kernel, &owner, &name, "image/*", "x", &[]).await),
            "invalid argument `content-type`: malformed: image/* is not a media type a file can \
             be stored as; say the body's type, for example image/png"
                .to_string(),
        ),
        (
            said(
                kernel
                    .issue(arg(request(Verb::Sink, &name), "content", CARD), &owner)
                    .await,
            ),
            "invalid argument `content-type`: missing: say the body's type: text/turtle or \
             application/ld+json for RDF, or the file's own type"
                .to_string(),
        ),
        (
            said(
                put(
                    &kernel,
                    &owner,
                    &name,
                    JSON_LD,
                    r#"{"@id":"urn:x:g","@graph":[{"@id":"urn:x:s","urn:x:p":"o"}]}"#,
                    &[],
                )
                .await,
            ),
            "invalid argument `content`: unsupported: a document holds one graph, and this body \
             names another"
                .to_string(),
        ),
        (
            said(
                put(
                    &kernel,
                    &owner,
                    &name,
                    TURTLE,
                    CARD,
                    &[("if-match", "\"x\"")],
                )
                .await,
            ),
            format!(
                "conflict: {name} has changed or does not exist, so the If-Match condition \
                 failed; nothing was written"
            ),
        ),
        (
            said(
                put(
                    &kernel,
                    &owner,
                    &name,
                    TURTLE,
                    CARD,
                    &[("if-none-match", "*")],
                )
                .await,
            ),
            format!("conflict: {name} matches the If-None-Match condition; nothing was written"),
        ),
        (
            // A read scope, on another pod: the kernel passes the family, the mount refuses.
            said(
                get(
                    &kernel,
                    &Capability::scoped(scopes(&[Mode::Read], BOB_ROOT)),
                    &name,
                    None,
                )
                .await,
            ),
            format!("denied: {name} needs read access, which this request does not have"),
        ),
        (
            said(delete(&kernel, &owner, &doc("alice", "absent"), &[]).await),
            "not found: urn:solid:document:pod:alice:path:absent does not exist".to_string(),
        ),
        (
            said(kernel.issue(request(Verb::Exists, &name), &owner).await),
            "unsupported: a document answers Source, Sink and Delete, not Exists".to_string(),
        ),
        (
            said(
                put(
                    &kernel,
                    &owner,
                    &name,
                    JSON_LD,
                    &context_chain(MAX_CONTEXT_TERMS + 1),
                    &[],
                )
                .await,
            ),
            format!(
                "over budget: a JSON-LD document's contexts may define at most \
                 {MAX_CONTEXT_TERMS} terms, and this body defines {}; nothing was written",
                MAX_CONTEXT_TERMS + 1
            ),
        ),
        (
            said(
                put(
                    &kernel,
                    &owner,
                    &name,
                    TURTLE,
                    &format!("<#s> <urn:p> {} .", vec!["0"; 400_000].join(",")),
                    &[],
                )
                .await,
            ),
            "over budget: a document may take at most 67108864 bytes once read, and this body \
             takes more; nothing was written"
                .to_string(),
        ),
    ];
    for (said, expected) in pairs {
        assert_eq!(said, expected);
    }
    let unreadable = said(put(&kernel, &owner, &name, TURTLE, "not turtle", &[]).await);
    assert!(
        unreadable
            .starts_with("invalid argument `content`: unreadable: the body is not valid RDF: "),
        "{unreadable}"
    );
    let unreadable = said(put(&kernel, &owner, &name, JSON_LD, "{} x", &[]).await);
    assert!(
        unreadable
            .starts_with("invalid argument `content`: unreadable: the body is not valid JSON: "),
        "{unreadable}"
    );
    let declared = said(
        put(
            &kernel,
            &owner,
            &name,
            TURTLE,
            &format!(
                "@base <http://example.org/{}/> .\n{}",
                "a".repeat(8_000),
                (0..9_000)
                    .map(|i| format!("@prefix p{i}: <> .\n"))
                    .collect::<String>()
            ),
            &[],
        )
        .await,
    );
    assert!(
        declared.starts_with(
            "over budget: a document's declarations may hold at most 67108864 bytes once \
             resolved, and this body's 9001 declarations of "
        ) && declared.ends_with(" address bytes could hold more; nothing was written"),
        "{declared}"
    );
    for (value, why) in [
        ("*, \"a\"", "* stands alone, never in a list"),
        ("abc", "an entity tag is quoted"),
        ("\"a b\"", "an entity tag holds a character it may not"),
        ("\"open", "an entity tag is not closed"),
        ("\"a\" \"b\"", "entity tags are separated by commas"),
        ("", "the list holds no entity tag"),
    ] {
        assert_eq!(
            said(put(&kernel, &owner, &name, TURTLE, CARD, &[("if-match", value)]).await),
            format!(
                "invalid argument `if-match`: malformed: {why}; send * or a list of quoted \
                 entity tags"
            )
        );
    }
    let no_face = said(
        put(
            &kernel,
            &owner,
            &name,
            TURTLE,
            "<#s> <urn:p> \"{\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON> .",
            &[],
        )
        .await,
    );
    assert!(
        no_face.starts_with(
            "invalid argument `content`: unsupported: this body cannot be served as \
             application/ld+json: "
        ),
        "{no_face}"
    );
    let large = "x".repeat(MAX_DOCUMENT_BYTES + 1);
    assert_eq!(
        said(put(&kernel, &owner, &name, TURTLE, &large, &[]).await),
        "over budget: a document may hold at most 16777216 bytes, and this body has at least \
         16777217; nothing was written"
    );
}

#[tokio::test]
async fn many_blank_nodes_are_read_and_replaced_in_linear_time() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "blanks");
    let mut body = String::from("<#s> <urn:p> ");
    body.push_str(&vec!["[]"; 20_000].join(", "));
    body.push_str(" .\n");
    let started = std::time::Instant::now();
    put(&kernel, &owner, &name, TURTLE, &body, &[])
        .await
        .unwrap();
    let turtle = get(&kernel, &owner, &name, None).await.unwrap();
    let again = get(&kernel, &owner, &name, None).await.unwrap();
    // Stored labels do not change, so two reads give the same bytes and the same ETag.
    assert_eq!(etag(TURTLE, &turtle.bytes), etag(TURTLE, &again.bytes));
    let json = get(&kernel, &owner, &name, Some(JSON_LD)).await.unwrap();
    let json_again = get(&kernel, &owner, &name, Some(JSON_LD)).await.unwrap();
    assert_eq!(etag(JSON_LD, &json.bytes), etag(JSON_LD, &json_again.bytes));
    let tag = etag(TURTLE, &turtle.bytes);
    put(&kernel, &owner, &name, TURTLE, &body, &[("if-match", &tag)])
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(20), "took {elapsed:?}");
}

#[test]
fn a_triple_costs_at_least_its_stated_size() {
    // The figure beside TRIPLE_COST: the triple itself, before its terms' allocations.
    let size = std::mem::size_of::<oxrdf::Triple>();
    println!("size_of::<oxrdf::Triple>() = {size}");
    assert!(ikigai_solid::document::TRIPLE_COST >= size, "{size}");
}

#[tokio::test]
async fn a_small_body_that_expands_past_the_budget_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "expands");
    let over = |refused: Error| {
        assert!(matches!(refused, Error::OverBudget { .. }), "{refused}");
        assert!(
            refused.to_string().contains(&format!(
                "a document may take at most {} bytes once read",
                ikigai_solid::document::MAX_PARSED_BYTES
            )),
            "{refused}"
        );
    };
    // One long prefix used many times: about 200 KB of body, a copy of the 100 KB prefix in
    // each of 1,000 terms.
    let long = "a".repeat(100_000);
    let mut body = format!("@prefix p: <http://example.org/{long}/> .\n<#s> <urn:p> ");
    body.push_str(
        &(0..1_000)
            .map(|i| format!("p:o{i}"))
            .collect::<Vec<_>>()
            .join(", "),
    );
    body.push_str(" .\n");
    assert!(body.len() < 200_000);
    over(
        put(&kernel, &owner, &name, TURTLE, &body, &[])
            .await
            .unwrap_err(),
    );
    // Many tiny repeated triples: two bytes of body each.
    let mut body = String::from("<#s> <urn:p> ");
    body.push_str(&vec!["0"; 400_000].join(","));
    body.push_str(" .\n");
    assert!(body.len() < 1 << 20);
    over(
        put(&kernel, &owner, &name, TURTLE, &body, &[])
            .await
            .unwrap_err(),
    );
    // Nothing was written.
    assert!(get(&kernel, &owner, &name, None).await.is_err());
}

#[tokio::test]
async fn if_none_match_compares_weakly_and_malformed_conditions_are_refused() {
    // RFC 9110, section 13.1.2: "A recipient MUST use the weak comparison function when
    // comparing entity tags for If-None-Match".
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "weak");
    put(&kernel, &owner, &name, TURTLE, CARD, &[])
        .await
        .unwrap();
    let t = etag(
        TURTLE,
        &get(&kernel, &owner, &name, None).await.unwrap().bytes,
    );
    for value in [format!("W/{t}"), t.clone(), format!("\"a,b\", W/{t}")] {
        let refused = put(
            &kernel,
            &owner,
            &name,
            TURTLE,
            "",
            &[("if-none-match", &value)],
        )
        .await
        .unwrap_err();
        assert!(matches!(refused, Error::Conflict(_)), "{value}: {refused}");
    }
    // A comma inside a quoted tag is part of the tag: `"x, <current>"` is one tag, not two.
    let inner = format!("\"x, {}", &t[1..]);
    put(
        &kernel,
        &owner,
        &name,
        TURTLE,
        CARD,
        &[("if-match", &inner)],
    )
    .await
    .unwrap_err();
    // If-Match stays strong.
    let refused = put(
        &kernel,
        &owner,
        &name,
        TURTLE,
        "",
        &[("if-match", &format!("W/{t}"))],
    )
    .await
    .unwrap_err();
    assert!(matches!(refused, Error::Conflict(_)), "{refused}");
    // Malformed values are refused, under either name, and nothing is written.
    for arg in ["if-match", "if-none-match"] {
        for value in [
            format!("*, {t}"),
            format!("{t}, *"),
            "abc".to_string(),
            "".to_string(),
            " , ".to_string(),
            "\"open".to_string(),
            format!("{t} {t}"),
        ] {
            let refused = put(&kernel, &owner, &name, TURTLE, "", &[(arg, &value)])
                .await
                .unwrap_err();
            assert!(
                matches!(&refused, Error::InvalidArgument { name, detail }
                    if name == arg && detail.starts_with("malformed: ")),
                "{arg}: {value}: {refused}"
            );
        }
    }
    assert_eq!(
        etag(
            TURTLE,
            &get(&kernel, &owner, &name, None).await.unwrap().bytes
        ),
        t
    );
}

#[tokio::test]
async fn a_body_with_no_json_ld_face_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "nojson");
    let body = "<#s> <urn:p> \"{\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON> .\n";
    let refused = put(&kernel, &owner, &name, TURTLE, body, &[])
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, Error::InvalidArgument { name, detail }
            if name == "content"
                && detail.starts_with("unsupported: this body cannot be served as application/ld+json")),
        "{refused}"
    );
    assert!(get(&kernel, &owner, &name, None).await.is_err());
}

#[tokio::test]
async fn a_condition_listing_tags_needs_read() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let name = doc("alice", "guess");
    put(&kernel, &Capability::root(), &name, TURTLE, CARD, &[])
        .await
        .unwrap();
    let writer = alice(&[Mode::Write]);
    let missing = doc("alice", "missing");
    // With Write alone, a listed tag is refused before the store opens, with the same words
    // whether the document exists or the guess is right.
    for (target, arg) in [
        (&name, "if-match"),
        (&missing, "if-match"),
        (&name, "if-none-match"),
    ] {
        let refused = put(&kernel, &writer, target, TURTLE, "", &[(arg, "\"guess\"")])
            .await
            .unwrap_err();
        assert!(matches!(refused, Error::Denied(_)), "{refused}");
        assert_eq!(
            refused.to_string(),
            format!("denied: {target} needs read access, which this request does not have")
        );
        let refused = delete(&kernel, &writer, target, &[(arg, "\"guess\"")])
            .await
            .unwrap_err();
        assert!(matches!(refused, Error::Denied(_)), "{refused}");
    }
    // `*` does not need Read: it tells only whether the document exists.
    put(&kernel, &writer, &name, TURTLE, CARD, &[("if-match", "*")])
        .await
        .unwrap();
    // With Read as well, the tag is compared.
    let t = etag(
        TURTLE,
        &get(&kernel, &Capability::root(), &name, None)
            .await
            .unwrap()
            .bytes,
    );
    put(
        &kernel,
        &alice(&[Mode::Read, Mode::Write]),
        &name,
        TURTLE,
        CARD,
        &[("if-match", &t)],
    )
    .await
    .unwrap();
}

#[test]
fn every_pod_has_a_directory_of_its_own_on_every_file_system() {
    use ikigai_solid::document::pod_directory;
    let name = |pod: &str| pod_directory(pod).unwrap();
    // An ordinary key stays readable.
    assert_eq!(name("alice"), "alice");
    assert_eq!(name("team-1.notes_x"), "team-1.notes_x");
    assert_eq!(name("Alice"), "%41lice");
    // Pairs a case-insensitive or normalizing file system would join get names that differ
    // even after folding letter case: compared here as names, so the test holds on Linux too.
    let nfc = "caf\u{e9}";
    let nfd = "cafe\u{301}";
    for (a, b) in [
        ("alice", "Alice"),
        ("ALICE", "Alice"),
        (nfc, nfd),
        ("%41lice", "Alice"),
    ] {
        assert_ne!(
            name(a).to_ascii_lowercase(),
            name(b).to_ascii_lowercase(),
            "{a} and {b}"
        );
        assert!(name(a).is_ascii() && name(b).is_ascii());
    }
    // Over 255 bytes is refused, in words.
    assert_eq!(name(&"a".repeat(255)).len(), 255);
    let refused = pod_directory(&"\u{e9}".repeat(43)).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("needs a directory name of 258 bytes, and a file system allows at most 255"),
        "{refused}"
    );
}

#[test]
fn a_root_that_is_not_an_existing_directory_is_refused_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    for root in [missing, file] {
        let refused = Documents::new(map(), &root).err().expect("refused");
        assert!(
            refused.to_string().contains("is not an existing directory"),
            "{refused}"
        );
    }
}

#[tokio::test]
async fn a_store_that_does_not_open_gives_a_fixed_sentence_without_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    // A file where alice's directory belongs: her store cannot open.
    std::fs::write(dir.path().join("alice"), b"not a store").unwrap();
    let refused = get(&kernel, &Capability::root(), &doc("alice", "card"), None)
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::Unavailable(_)), "{refused}");
    assert_eq!(
        refused.to_string(),
        format!(
            "unavailable: {}",
            ikigai_solid::document::STORE_DID_NOT_OPEN
        )
    );
    let path = dir.path().to_string_lossy().to_string();
    assert!(!refused.to_string().contains(&path), "{refused}");
}

#[tokio::test]
async fn media_types_are_compared_without_regard_to_case() {
    // RFC 9110, section 8.3.1: "The type and subtype tokens are case-insensitive."
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "case");
    put(
        &kernel,
        &owner,
        &name,
        "Text/Turtle; charset=UTF-8",
        CARD,
        &[],
    )
    .await
    .unwrap();
    let served = get(&kernel, &owner, &name, Some("APPLICATION/LD+JSON"))
        .await
        .unwrap();
    assert_eq!(served.repr_type.to_string(), JSON_LD);
    put(&kernel, &owner, &name, "Application/LD+JSON", "{}", &[])
        .await
        .unwrap();
}

fn over_declared(refused: Error) {
    assert!(matches!(refused, Error::OverBudget { .. }), "{refused}");
    assert!(
        refused.to_string().contains(&format!(
            "a document's declarations may hold at most {MAX_DECLARED_BYTES} bytes once resolved"
        )),
        "{refused}"
    );
}

#[tokio::test]
async fn turtle_declarations_cannot_hold_more_than_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "declared");
    // One long base and many prefixes that resolve against it: each holds a copy of the base.
    // 9,000 copies of 8 KB is about 72 MB, safe to parse if the check were missing, and past
    // the bound of 64 MiB.
    let long = format!("http://example.org/{}/", "a".repeat(8_000));
    let lines =
        |line: &dyn Fn(usize) -> String| (0..9_000).map(line).collect::<Vec<_>>().join("\n");
    let shapes = [
        format!(
            "@base <{long}> .\n{}\n",
            lines(&|i| format!("@prefix p{i}: <> ."))
        ),
        format!(
            "BASE <{long}>\n{}\n",
            lines(&|i| format!("PREFIX p{i}: <>"))
        ),
        // Any letter case, and no space before `<`.
        format!("bAsE<{long}>\n{}\n", lines(&|i| format!("PrEfIx p{i}:<>"))),
        // A declaration straight after a statement's `.`.
        format!(
            "@base<{long}>.{}\n",
            lines(&|i| format!("<#s> <urn:p> <#o>.PREFIX p{i}:<>"))
        ),
        // An escaped quote or `#` in a local name opens no string and no comment.
        format!(
            "@prefix e: <urn:e:> .\n@base <{long}> .\n<#s> <urn:p> e:it\\'s .\n{}\n",
            lines(&|i| format!("@prefix p{i}: <> ."))
        ),
        format!(
            "@prefix e: <urn:e:> .\n@base <{long}> .\n<#s> <urn:p> e:x\\#y . {}\n",
            lines(&|i| format!("@prefix p{i}: <> .")).replace('\n', " ")
        ),
        // No space after `@prefix`, and a name that starts past ASCII.
        format!(
            "@base <{long}> .\n{}\n",
            lines(&|i| format!("@prefixé{i}: <> ."))
        ),
    ];
    for body in &shapes {
        assert!(body.len() < 400_000);
        over_declared(
            put(&kernel, &owner, &name, TURTLE, body, &[])
                .await
                .unwrap_err(),
        );
    }
    assert!(get(&kernel, &owner, &name, None).await.is_err());
    // The words in a comment, a string or an address are not declarations.
    let quoted = vec!["@prefix p: <> ."; 9_000].join(" ");
    let body = format!(
        "@base <{long}> .\n# {quoted}\n<#s> <urn:p> \"{quoted}\", \"\"\"{quoted}\"\"\", '{quoted}' .\n"
    );
    put(&kernel, &owner, &name, TURTLE, &body, &[])
        .await
        .unwrap();
    // 200 ordinary prefixes pass.
    let mut body = (0..200)
        .map(|i| format!("@prefix v{i}: <http://example.org/vocabularies/{i}#> ."))
        .collect::<Vec<_>>()
        .join("\n");
    body.push_str("\n<#me> v0:name \"Alice\" .\n");
    put(&kernel, &owner, &name, TURTLE, &body, &[])
        .await
        .unwrap();
}

#[tokio::test]
async fn json_ld_declarations_cannot_hold_more_than_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "declared");
    // 768 terms that share one 100 KB prefix: about 77 MB if each held a copy, safe to parse
    // if the check were missing, and past the bound of 64 MiB.
    let long = format!("http://example.org/{}/", "a".repeat(100_000));
    let terms = (0..MAX_CONTEXT_TERMS - 1)
        .map(|i| format!("\"t{i}\":\"P:x{i}\""))
        .collect::<Vec<_>>()
        .join(",");
    let body =
        format!("{{\"@context\":{{\"P\":\"{long}\",{terms}}},\"@id\":\"#it\",\"t0\":\"v\"}}");
    over_declared(
        put(&kernel, &owner, &name, JSON_LD, &body, &[])
            .await
            .unwrap_err(),
    );
    assert!(get(&kernel, &owner, &name, None).await.is_err());
    // 700 ordinary terms pass.
    let terms = (0..700)
        .map(|i| format!("\"t{i}\":\"http://example.org/vocabulary#t{i}\""))
        .collect::<Vec<_>>()
        .join(",");
    let body = format!("{{\"@context\":{{{terms}}},\"@id\":\"#it\",\"t0\":\"v\"}}");
    put(&kernel, &owner, &name, JSON_LD, &body, &[])
        .await
        .unwrap();
}

#[tokio::test]
async fn a_read_does_not_parse_write_conditions() {
    let dir = tempfile::tempdir().unwrap();
    let (_, kernel) = mount(dir.path());
    let owner = Capability::root();
    let name = doc("alice", "card");
    put(&kernel, &owner, &name, TURTLE, CARD, &[])
        .await
        .unwrap();
    for (header, value) in [("if-match", "not a tag"), ("if-none-match", "*, \"a\"")] {
        // A read ignores them.
        let read = kernel
            .issue(arg(request(Verb::Source, &name), header, value), &owner)
            .await
            .unwrap();
        assert!(text(&read).contains("Alice"));
        // A write and a delete refuse them.
        let refused = put(&kernel, &owner, &name, TURTLE, CARD, &[(header, value)])
            .await
            .unwrap_err();
        assert!(
            matches!(refused, Error::InvalidArgument { .. }),
            "{refused}"
        );
        let refused = delete(&kernel, &owner, &name, &[(header, value)])
            .await
            .unwrap_err();
        assert!(
            matches!(refused, Error::InvalidArgument { .. }),
            "{refused}"
        );
    }
    assert!(get(&kernel, &owner, &name, None).await.is_ok());
}

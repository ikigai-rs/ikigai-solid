//! How long reading a folder takes, as the member list is worked out from every name in the
//! pod's store. Run by hand in a release build:
//! `cargo test --release --test measure_folder -- --ignored --nocapture`. The figures in the
//! pull request that added folders come from it.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ikigai_core::{Capability, Iri, Kernel, Request, Verb};
use ikigai_solid::document::Documents;
use ikigai_solid::NameMap;
use oxrdf::{GraphName, Literal, NamedNode, Quad};

const MODIFIED: &str = "urn:solid:term:modified-millis";

/// Write `paths` into `pod`'s store directly, as documents of one triple each, in one update.
/// The folders above them are added when the mount opens the store.
fn fill(root: &Path, pod: &str, paths: Vec<String>) {
    let (store, _handle) =
        ikigai_store::DurableStore::open_shared(root.join(pod).join("store")).unwrap();
    std::fs::create_dir_all(root.join(pod).join("content")).unwrap();
    let writer = store.shared_writer().unwrap();
    let pod = pod.to_string();
    writer
        .write(move |txn| -> Result<(), ikigai_store::StorageError> {
            for path in &paths {
                let name =
                    NamedNode::new(format!("urn:solid:document:pod:{pod}:path:{path}")).unwrap();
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
                    NamedNode::new_unchecked(format!("https://{pod}.pods.example/{path}#it")),
                    NamedNode::new_unchecked("urn:x:p"),
                    Literal::new_simple_literal("v"),
                    GraphName::NamedNode(name),
                ));
            }
            Ok(())
        })
        .unwrap();
}

async fn median_read(kernel: &Kernel, name: &str, members: usize) -> Duration {
    let mut times = Vec::new();
    for _ in 0..21 {
        let read = Request::new(Verb::Source, Iri::parse(name).unwrap());
        let start = Instant::now();
        let answer = kernel.issue(read, &Capability::root()).await.unwrap();
        times.push(start.elapsed());
        let text = String::from_utf8(answer.bytes.to_vec()).unwrap();
        assert!(text.matches("pods.example/").count() >= members);
    }
    times.sort();
    times[times.len() / 2]
}

#[tokio::test]
#[ignore = "a measurement, run by hand in a release build"]
async fn reading_a_folder() {
    let dir = tempfile::tempdir().unwrap();
    // `small`: 10 documents in `few/` and 9,990 in `rest/`, 10,000 in all.
    let mut small: Vec<String> = (0..10).map(|i| format!("few/{i}")).collect();
    small.extend((0..9_990).map(|i| format!("rest/{i}")));
    fill(dir.path(), "small", small);
    // `large`: 10,000 documents in `many/`.
    fill(
        dir.path(),
        "large",
        (0..10_000).map(|i| format!("many/{i}")).collect(),
    );
    let map = NameMap::by_host(&[
        ("small", "small.pods.example", &[][..]),
        ("large", "large.pods.example", &[]),
    ])
    .unwrap();
    let documents = Documents::new(map, dir.path()).unwrap();
    let kernel = Kernel::new(Arc::new(documents.space()));
    // The first read opens the store and adds the folders; it is not counted.
    for name in [
        "urn:solid:document:pod:small:path:",
        "urn:solid:document:pod:large:path:",
    ] {
        kernel
            .issue(
                Request::new(Verb::Source, Iri::parse(name).unwrap()),
                &Capability::root(),
            )
            .await
            .unwrap();
    }
    let few = median_read(&kernel, "urn:solid:document:pod:small:path:few/", 10).await;
    let many = median_read(&kernel, "urn:solid:document:pod:large:path:many/", 10_000).await;
    println!("a folder of 10 members in a pod of 10,000 documents: median {few:?} of 21 reads");
    println!("a folder of 10,000 members: median {many:?} of 21 reads");
}

#[tokio::test]
#[ignore = "a measurement, run by hand in a release build"]
async fn adding_to_a_folder() {
    let dir = tempfile::tempdir().unwrap();
    fill(
        dir.path(),
        "large",
        (0..10_000).map(|i| format!("many/{i}")).collect(),
    );
    let map = NameMap::by_host(&[("large", "large.pods.example", &[][..])]).unwrap();
    let documents = Documents::new(map, dir.path()).unwrap();
    let kernel = Kernel::new(Arc::new(documents.space()));
    // The first read opens the store and adds the folders; it is not counted.
    kernel
        .issue(
            Request::new(
                Verb::Source,
                Iri::parse("urn:solid:document:pod:large:path:").unwrap(),
            ),
            &Capability::root(),
        )
        .await
        .unwrap();
    let mut times = Vec::new();
    for _ in 0..21 {
        let add = Request::new(
            Verb::Sink,
            Iri::parse("urn:solid:addition:pod:large:path:many/").unwrap(),
        )
        .with_arg(
            "content",
            ikigai_core::ArgRef::Inline(b"<#it> <urn:x:p> \"v\" .".to_vec()),
        )
        .with_arg(
            "content-type",
            ikigai_core::ArgRef::Inline(b"text/turtle".to_vec()),
        );
        let start = Instant::now();
        kernel.issue(add, &Capability::root()).await.unwrap();
        times.push(start.elapsed());
    }
    times.sort();
    println!(
        "one addition to a folder of 10,000 members: median {:?} of 21",
        times[times.len() / 2]
    );
}

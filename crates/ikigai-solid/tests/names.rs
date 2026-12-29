use ikigai_solid::{webid_key, NameMap};

fn hosts() -> NameMap {
    NameMap::by_host(&[
        ("alice", "alice.pods.example", &["alice.example"][..]),
        ("bob", "bob.example", &[]),
    ])
    .unwrap()
}

fn paths() -> NameMap {
    NameMap::single_owner("home.example", &["alice", "bob"]).unwrap()
}

#[test]
fn roots_containers_and_verbatim_paths() {
    // Solid Protocol 0.11.0 §3.1: "Paths ending with a slash denote a container resource."
    // The names and literal .acl suffix are local policy (solid-host §1).
    for (path, kind, subject) in [
        ("", "document", ""),
        ("notes/", "document", "notes/"),
        ("a%20b/%2F%3a%25", "document", "a%20b/%2F%3a%25"),
        ("x.acl/child", "document", "x.acl/child"),
        (".acl", "acl", ""),
        ("notes/.acl", "acl", "notes/"),
        ("notes/file.acl", "acl", "notes/file"),
        ("file.acl.acl", "acl", "file.acl"),
    ] {
        let name = format!("urn:solid:{kind}:pod:alice:path:{subject}");
        for (map, root) in [
            (hosts(), "alice.pods.example/"),
            (paths(), "home.example/alice/"),
        ] {
            let address = format!("https://{root}{path}");
            assert_eq!(map.name(&address), Some(name.clone()));
            assert_eq!(map.url(&name), Some(address));
        }
    }
}

#[test]
fn aliases_case_and_ports_return_the_canonical_host() {
    for (host, pod, canonical) in [
        ("ALICE.pods.example:8443", "alice", "alice.pods.example"),
        ("Alice.example:443", "alice", "alice.pods.example"),
        ("BOB.EXAMPLE", "bob", "bob.example"),
    ] {
        let name = format!("urn:solid:document:pod:{pod}:path:card");
        assert_eq!(
            hosts().name(&format!("https://{host}/card")),
            Some(name.clone())
        );
        assert_eq!(
            hosts().url(&name),
            Some(format!("https://{canonical}/card"))
        );
    }
    assert_eq!(
        paths().name("https://HOME.example:8000/bob/card"),
        hosts().name("https://bob.example/card")
    );
}

#[test]
fn pod_partitions_are_disjoint() {
    // Solid Protocol 0.11.0 §4.1: "When a server supports multiple storages, the URIs MUST be allocated to non-overlapping space."
    for (map, alice, bob) in [
        (hosts(), "alice.pods.example", "bob.example"),
        (paths(), "home.example/alice", "home.example/bob"),
    ] {
        for path in ["", ".acl", "x", "x.acl", "x/.acl"] {
            let a = format!("https://{alice}/{path}");
            let b = format!("https://{bob}/{path}");
            let first = map.name(&a).unwrap();
            let second = map.name(&b).unwrap();
            assert_ne!(first, second);
            assert_eq!(map.url(&first), Some(a));
            assert_eq!(map.url(&second), Some(b));
        }
    }
}

#[test]
fn paths_cannot_select_another_host() {
    let map = hosts();
    for (host, pod, canonical) in [
        ("alice.pods.example", "alice", "alice.pods.example"),
        ("alice.example", "alice", "alice.pods.example"),
        ("bob.example", "bob", "bob.example"),
    ] {
        for path in [
            "../bob",
            "%2e%2e/bob",
            "x/.%2E/bob",
            "x//bob",
            "/bob.example",
            r"x\bob",
            "https://bob.example/x",
        ] {
            assert_eq!(map.name(&format!("https://{host}/{path}")), None, "{path}");
        }
        for path in [
            "%2Fbob",
            "pod%3Abob",
            "bob.example/x",
            "urn:solid:document:pod:bob:path:x",
            "urn:solid:acl:pod:alice:path:x.acl",
        ] {
            let name = map.name(&format!("https://{host}/{path}")).unwrap();
            assert!(
                name.starts_with(&format!("urn:solid:document:pod:{pod}:path:"))
                    || name.starts_with(&format!("urn:solid:acl:pod:{pod}:path:"))
            );
            assert_eq!(map.url(&name), Some(format!("https://{canonical}/{path}")));
        }
    }
}

#[test]
fn unknown_hosts_and_pods_have_one_refusal() {
    assert_eq!(hosts().name("https://unknown.example/alice/"), None);
    for address in [
        "https://unknown.example/alice/",
        "https://home.example/",
        "https://home.example/unknown/",
        "https://home.example/alice/../bob/",
        "https://home.example/%2e%2e/bob/",
        "https://home.example//bob/",
    ] {
        assert_eq!(paths().name(address), None);
    }
}

#[test]
fn webid_is_one_key() {
    assert_eq!(
        webid_key("https://alice.example/profile/card#me").as_deref(),
        Some("https%3A%2F%2Falice.example%2Fprofile%2Fcard%23me")
    );
    assert_eq!(
        webid_key("https://a/~A-._1/é%20?#").as_deref(),
        Some("https%3A%2F%2Fa%2F~A-._1%2F%C3%A9%2520%3F%23")
    );
    assert_eq!(webid_key("public"), None);
    assert_eq!(
        webid_key(&format!("https://a/{}", "x".repeat(502)))
            .unwrap()
            .len(),
        520
    );
    assert_eq!(webid_key(&format!("https://a/{}", "x".repeat(503))), None);
}

#[test]
fn ambiguous_tables_are_refused() {
    assert!(NameMap::by_host(&[
        ("a", "a.example", &["other.example"]),
        ("b", "OTHER.example", &[]),
    ])
    .is_err());
    assert!(NameMap::by_host(&[("a", "a.example", &[]), ("a", "b.example", &[])]).is_err());
    for pod in ["", ".", "%2E.", "a/b", "a:path:b", "a?x", "a#b", "a%"] {
        assert!(NameMap::by_host(&[(pod, "a.example", &[])]).is_err());
        assert!(NameMap::single_owner("a.example", &[pod]).is_err());
    }
    for host in ["", "a.example/b", "a@b", "a.example:443", "a..example"] {
        assert!(NameMap::single_owner(host, &["a"]).is_err());
    }
}

#[test]
fn malformed_addresses_and_forged_names_are_refused() {
    let map = hosts();
    assert_eq!(
        map.name("https://alice.example").as_deref(),
        Some("urn:solid:document:pod:alice:path:")
    );
    for address in [
        "http://alice.example/",
        "https://bob.example@alice.example/",
        "https://alice.example:65536/",
        "https://alice.example/x?y",
        "https://alice.example/x#y",
        "https://alice.example/x%2",
        "https://alice.example/x//",
        "https://alice.example/./",
    ] {
        assert_eq!(map.name(address), None, "{address}");
    }
    for name in [
        "urn:solid:document:pod:missing:path:x",
        "urn:solid:document:pod:alice:path:x.acl",
        "urn:solid:acl:pod:alice:path:/bob",
        "urn:solid:document:pod:alice:path:../bob",
        "urn:solid:document:pod:alice:path:x#y",
        "urn:solid:storage:pod:alice:path:x",
    ] {
        assert_eq!(map.url(name), None, "{name}");
    }
}

#[test]
fn size_and_depth_are_bounded_in_both_directions() {
    let map = hosts();
    let root = "https://alice.pods.example/";
    let prefix = "urn:solid:document:pod:alice:path:";
    for path in ["x".repeat(8192 - prefix.len()), "x/".repeat(128)] {
        let address = format!("{root}{path}");
        let name = format!("{prefix}{path}");
        assert_eq!(map.name(&address), Some(name.clone()));
        assert_eq!(map.url(&name), Some(address.clone()));
        assert_eq!(map.name(&format!("{address}x/")), None);
        assert_eq!(map.url(&format!("{name}x/")), None);
    }
    assert_eq!(map.name(&format!("{root}{}", "a".repeat(8192))), None);
}

#[test]
fn acl_subjects_and_disguised_suffixes_are_refused() {
    let mut failures = Vec::new();
    for (map, root) in [
        (hosts(), "alice.pods.example/"),
        (paths(), "home.example/alice/"),
    ] {
        for (path, kind, subject) in [
            ("..acl", "acl", "."),
            ("...acl", "acl", ".."),
            ("notes/...acl", "acl", "notes/.."),
            ("%2e%2e.acl", "acl", "%2e%2e"),
            ("x%2Eacl", "document", "x%2Eacl"),
            ("x%2eacl", "document", "x%2eacl"),
            ("x.%61cl", "document", "x.%61cl"),
            ("x.ac%6C", "document", "x.ac%6C"),
        ] {
            let address = format!("https://{root}{path}");
            let name = format!("urn:solid:{kind}:pod:alice:path:{subject}");
            if map.name(&address).is_some() {
                failures.push(address);
            }
            if map.url(&name).is_some() {
                failures.push(name);
            }
        }
        for path in ["x%2Eacl/", "x.acl%20"] {
            let address = format!("https://{root}{path}");
            let name = format!("urn:solid:document:pod:alice:path:{path}");
            assert_eq!(map.name(&address), Some(name.clone()));
            assert_eq!(map.url(&name), Some(address));
        }
    }
    assert!(failures.is_empty(), "unexpected mappings: {failures:?}");
}

#[test]
fn host_table_errors_explain_the_problem() {
    use ikigai_solid::MapError;
    let cases = [
        (
            NameMap::by_host(&[("bad/key", "a.example", &[])])
                .err()
                .unwrap(),
            MapError::InvalidPod("bad/key".into()),
            "Pod \"bad/key\" is not a valid pod key.",
        ),
        (
            NameMap::by_host(&[("a", "a.example", &[]), ("a", "b.example", &[])])
                .err()
                .unwrap(),
            MapError::DuplicatePod("a".into()),
            "Pod \"a\" is listed more than once.",
        ),
        (
            NameMap::by_host(&[("a", "bad host", &[])]).err().unwrap(),
            MapError::InvalidHost("bad host".into()),
            "Host \"bad host\" is not a valid DNS name.",
        ),
        (
            NameMap::by_host(&[("a", "a.example", &[]), ("b", "A.example", &[])])
                .err()
                .unwrap(),
            MapError::DuplicateHost("a.example".into()),
            "Host \"a.example\" is listed more than once.",
        ),
        (
            NameMap::single_owner(
                &"a".repeat(63),
                &[&"a".repeat(8192 - "urn:solid:document:pod::path:".len())],
            )
            .err()
            .unwrap(),
            MapError::RootTooLong("a".repeat(8192 - "urn:solid:document:pod::path:".len())),
            "",
        ),
    ];
    for (actual, expected, sentence) in cases {
        assert_eq!(actual, expected);
        if !sentence.is_empty() {
            assert_eq!(actual.to_string(), sentence);
        }
    }
    let long = "a".repeat(8192 - "urn:solid:document:pod::path:".len());
    assert_eq!(
        MapError::RootTooLong(long.clone()).to_string(),
        format!("The address for pod {long:?} is too long.")
    );
    assert_eq!(
        NameMap::single_owner("bad\n", &[])
            .err()
            .unwrap()
            .to_string(),
        "Host \"bad\\n\" is not a valid DNS name."
    );
    assert!(matches!(
        NameMap::single_owner("a.example", &["a", "a"]),
        Err(MapError::DuplicatePod(_))
    ));
}

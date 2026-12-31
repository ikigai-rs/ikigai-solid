//! Access lists read and translated (ledger #5432, part 1 of 3). Quotes are from Web Access
//! Control, version 1.0.0, 2024-05-12 (https://solidproject.org/TR/2024/wac-20240512).
//!
//! Nothing writes a list through the server yet (part 2), so these tests hand each list's
//! Turtle to the translation directly, as the pod store's named graph would hold it.

use std::collections::HashSet;

use ikigai_solid::acl::{
    compose, governing_region, grant_name, owner_control, translate, Agent, Body, Group, List,
    Refusal, MAX_AUTHORIZATIONS_PER_LIST, MAX_GROUP_MEMBERS, MAX_LISTS_PER_POD, MAX_LIST_BYTES,
};
use ikigai_solid::document::{acl_name, Mode, Region};

const BASE: &str = "https://alice.example/";
const ALICE: &str = "https://alice.example/profile/card#me";
const BOB: &str = "https://bob.example/profile/card#me";
const CAROL: &str = "https://carol.example/profile/card#me";

fn doc(path: &str) -> String {
    format!("urn:solid:document:pod:alice:path:{path}")
}

fn no_groups(_: &str) -> Group {
    Group::Elsewhere
}

fn list<'a>(subject: &'a str, iri: &'a str, turtle: &'a str) -> List<'a> {
    List {
        subject,
        subject_iri: iri,
        body: Body::Turtle(turtle.as_bytes()),
    }
}

fn authorization(id: &str, who: &str, target: &str, modes: &str) -> String {
    format!("<#{id}> a acl:Authorization; {who}; acl:accessTo <{target}>; acl:mode {modes}.\n")
}

const PREFIXES: &str = "@prefix acl: <http://www.w3.org/ns/auth/acl#>.\n\
                        @prefix foaf: <http://xmlns.com/foaf/0.1/>.\n";

// ---- Deliverable 1: the governing region ----

/// WAC 1.0.0, "Access Objects": "The acl:default predicate denotes the container resource whose
/// Authorization can be applied to a resource lower in the collection hierarchy."
/// The nearest list governs; a parent's list stops at a child that has its own.
#[test]
fn the_nearest_list_governs_never_a_union() {
    let with: HashSet<String> = ["", "notes/", "notes/private/a"]
        .iter()
        .map(|p| acl_name(&doc(p)).unwrap())
        .collect();
    let has = |name: &str| with.contains(name);
    assert_eq!(
        governing_region("alice", &doc("notes/private/a"), has),
        Region::Own(doc("notes/private/a"))
    );
    assert_eq!(
        governing_region("alice", &doc("notes/private/b"), has),
        Region::Inherited(doc("notes/"))
    );
    assert_eq!(
        governing_region("alice", &doc("notes/"), has),
        Region::Own(doc("notes/"))
    );
    assert_eq!(
        governing_region("alice", &doc("pics/x/y"), has),
        Region::Inherited(doc(""))
    );
    assert_eq!(
        governing_region("alice", &doc(""), has),
        Region::Own(doc(""))
    );
}

/// A pod with no list at all answers as before: everything, the root included, is
/// `inherited:` the root.
#[test]
fn a_pod_with_no_list_is_governed_by_its_root_as_before() {
    for path in ["", "a", "a/", "a/b/c"] {
        assert_eq!(
            governing_region("alice", &doc(path), |_| false),
            Region::Inherited(doc(""))
        );
    }
}

/// One lookup asks at most depth + 1 names, whatever the pod holds.
#[test]
fn one_lookup_asks_at_most_depth_plus_one_names() {
    let asked = std::cell::Cell::new(0);
    let path = "a/b/c/d/e/f/g/h/i/doc"; // depth 10
    governing_region("alice", &doc(path), |_| {
        asked.set(asked.get() + 1);
        false
    });
    assert!(asked.get() <= 11, "asked {}", asked.get());
}

// ---- Deliverable 2: translation ----

/// WAC 1.0.0, "Access Subjects": "The acl:agent predicate denotes an agent being given the
/// access permission." Matched string for string.
#[test]
fn acl_agent_matches_the_webid_exactly() {
    let root = doc("");
    let ttl = format!(
        "{PREFIXES}{}",
        authorization("a", &format!("acl:agent <{BOB}>"), BASE, "acl:Read")
    );
    let l = list(&root, BASE, &ttl);
    let bob = translate(&l, Agent::WebId(BOB), &no_groups).unwrap();
    assert!(bob
        .scopes
        .contains(&Region::Own(root.clone()).scope(Mode::Read)));
    assert!(translate(&l, Agent::WebId(CAROL), &no_groups)
        .unwrap()
        .scopes
        .is_empty());
    assert!(translate(
        &l,
        Agent::WebId("https://bob.example/profile/card#me/"),
        &no_groups
    )
    .unwrap()
    .scopes
    .is_empty());
    assert!(translate(&l, Agent::Public, &no_groups)
        .unwrap()
        .scopes
        .is_empty());
}

/// WAC 1.0.0, "Access Subjects": "foaf:Agent Allows access to any agent, i.e., the public.
/// acl:AuthenticatedAgent Allows access to any authenticated agent."
#[test]
fn both_agent_classes() {
    let root = doc("");
    let public = format!(
        "{PREFIXES}{}",
        authorization("p", "acl:agentClass foaf:Agent", BASE, "acl:Read")
    );
    let signed = format!(
        "{PREFIXES}{}",
        authorization(
            "s",
            "acl:agentClass acl:AuthenticatedAgent",
            BASE,
            "acl:Read"
        )
    );
    let read = Region::Own(root.clone()).scope(Mode::Read);
    let p = list(&root, BASE, &public);
    let s = list(&root, BASE, &signed);
    assert!(translate(&p, Agent::Public, &no_groups)
        .unwrap()
        .scopes
        .contains(&read));
    assert!(translate(&p, Agent::WebId(BOB), &no_groups)
        .unwrap()
        .scopes
        .contains(&read));
    assert!(translate(&s, Agent::Public, &no_groups)
        .unwrap()
        .scopes
        .is_empty());
    assert!(translate(&s, Agent::WebId(BOB), &no_groups)
        .unwrap()
        .scopes
        .contains(&read));
}

/// WAC 1.0.0, "Access Subjects": "The object of an acl:agentGroup statement is an instance of
/// vcard:Group, where the members of the group are specified with the vcard:hasMember
/// predicate." A group in the same pod is read; its name joins the dependencies.
#[test]
fn acl_agent_group_in_the_same_pod() {
    let root = doc("");
    let group_iri = "https://alice.example/groups/friends#it";
    let ttl = format!(
        "{PREFIXES}{}",
        authorization(
            "g",
            &format!("acl:agentGroup <{group_iri}>"),
            BASE,
            "acl:Read"
        )
    );
    let group_doc = doc("groups/friends");
    let members = format!(
        "@prefix vcard: <http://www.w3.org/2006/vcard/ns#>.\n<#it> a vcard:Group; vcard:hasMember <{BOB}>.\n"
    );
    let lookup = |at: &str| {
        if at == group_iri {
            Group::SamePod {
                name: group_doc.clone(),
                turtle: members.clone().into_bytes(),
            }
        } else {
            Group::Elsewhere
        }
    };
    let l = list(&root, BASE, &ttl);
    let bob = translate(&l, Agent::WebId(BOB), &lookup).unwrap();
    assert!(bob
        .scopes
        .contains(&Region::Own(root.clone()).scope(Mode::Read)));
    assert!(bob.groups.contains(&group_doc));
    assert!(translate(&l, Agent::WebId(CAROL), &lookup)
        .unwrap()
        .scopes
        .is_empty());
}

/// The four modes; WAC 1.0.0, "Authorization Evaluation": "When a request requires an access
/// mode (acl:mode) which is a limitation of another access mode, then access is granted if
/// either mode is allowed by an Authorization. For example, when a request requires acl:Append,
/// then access will be granted to agents having acl:Write."
#[test]
fn the_four_modes_and_write_includes_append() {
    let folder = doc("notes/");
    let iri = "https://alice.example/notes/";
    let ttl = format!(
        "{PREFIXES}<#a> a acl:Authorization; acl:agent <{BOB}>; acl:accessTo <{iri}>; acl:default <{iri}>; \
         acl:mode acl:Read, acl:Write, acl:Control.\n"
    );
    let got = translate(&list(&folder, iri, &ttl), Agent::WebId(BOB), &no_groups).unwrap();
    for region in [
        Region::Own(folder.clone()),
        Region::Inherited(folder.clone()),
    ] {
        for mode in [Mode::Read, Mode::Append, Mode::Write, Mode::Control] {
            assert!(
                got.scopes.contains(&region.scope(mode)),
                "{region:?} {mode:?}"
            );
        }
    }
    let append = format!(
        "{PREFIXES}{}",
        authorization("a", &format!("acl:agent <{BOB}>"), iri, "acl:Append")
    );
    let got = translate(&list(&folder, iri, &append), Agent::WebId(BOB), &no_groups).unwrap();
    assert_eq!(got.scopes.len(), 1);
    assert!(got
        .scopes
        .contains(&Region::Own(folder).scope(Mode::Append)));
}

/// WAC 1.0.0, "Access Mode Extensions": "Consumers of Authorizations that encounter
/// unrecognised access modes MUST NOT stop processing or signal an error and MUST continue
/// processing the access modes as if those properties were not present."
#[test]
fn an_unknown_mode_grants_nothing_and_fails_nothing() {
    let root = doc("");
    let ttl = format!(
        "{PREFIXES}{}",
        authorization(
            "a",
            &format!("acl:agent <{BOB}>"),
            BASE,
            "<https://example.org/ns#Fly>, acl:Read"
        )
    );
    let got = translate(&list(&root, BASE, &ttl), Agent::WebId(BOB), &no_groups).unwrap();
    assert_eq!(got.scopes.len(), 1);
    assert!(got.scopes.contains(&Region::Own(root).scope(Mode::Read)));
}

/// What the note's table refuses is refused by name.
#[test]
fn what_cannot_be_honored_is_refused_by_name() {
    let root = doc("");
    let cases = [
        (
            format!("acl:agent <{BOB}>; acl:origin <https://app.example>"),
            BASE,
            "acl:origin",
        ),
        (
            format!("acl:agent <{BOB}>; acl:condition [ a acl:ClientCondition ]"),
            BASE,
            "acl:condition",
        ),
        (
            "acl:agentGroup <https://other.example/g#it>".to_string(),
            BASE,
            "acl:agentGroup in another pod",
        ),
        (
            format!("acl:agent <{BOB}>"),
            "https://alice.example/elsewhere",
            "acl:accessTo naming another resource",
        ),
        (
            "acl:agentClass <https://example.org/ns#Robots>".to_string(),
            BASE,
            "acl:agentClass this server does not know",
        ),
        (
            format!("acl:agent <{BOB}>; acl:accessToClass <https://example.org/C>"),
            BASE,
            "acl:accessToClass",
        ),
    ];
    for (who, target, feature) in cases {
        let ttl = format!("{PREFIXES}{}", authorization("a", &who, target, "acl:Read"));
        let refusal =
            translate(&list(&root, BASE, &ttl), Agent::WebId(BOB), &no_groups).unwrap_err();
        let words = refusal.to_string();
        assert!(words.contains(feature), "{words}");
        assert!(words.contains(&acl_name(&root).unwrap()), "{words}");
        assert!(
            !words.contains(BOB),
            "the refusal names the list, not who asked: {words}"
        );
    }
}

// ---- Deliverable 4: fail closed; 5: the owner's Control; 3: the composition ----

fn friend_read(subject: &str, iri: &str) -> String {
    format!(
        "{PREFIXES}{}",
        authorization(
            &format!("r{}", subject.len()),
            &format!("acl:agent <{BOB}>"),
            iri,
            "acl:Read"
        )
    )
}

#[test]
fn one_bad_list_gives_nobody_anything_in_the_pod() {
    let root = doc("");
    let deep = doc("notes/a/b");
    let good = friend_read(&root, BASE);
    for bad in [
        "this is not turtle <".to_string(),
        format!(
            "{PREFIXES}{}",
            authorization(
                "c",
                &format!("acl:agent <{BOB}>; acl:condition [ a acl:IssuerCondition ]"),
                "https://alice.example/notes/a/b",
                "acl:Read"
            )
        ),
    ] {
        let lists = [
            list(&root, BASE, &good),
            list(&deep, "https://alice.example/notes/a/b", &bad),
        ];
        let bob = compose("alice", &lists, Agent::WebId(BOB), false, &no_groups);
        assert!(bob.scopes.is_empty(), "{:?}", bob.scopes);
        assert!(bob.refused.is_some());
        let owner = compose("alice", &lists, Agent::WebId(ALICE), true, &no_groups);
        assert_eq!(owner.scopes, owner_control("alice", &lists));
    }
    let lists = [list(&root, BASE, &good)];
    let bob = compose("alice", &lists, Agent::WebId(BOB), false, &no_groups);
    assert!(bob.scopes.contains(&Region::Own(root).scope(Mode::Read)));
    assert!(bob.depends_on.contains("urn:solid:acl:pod:alice"));
}

/// WAC 1.0.0, "ACL Resource Discovery" note: "Having acl:Control does not imply that the agent
/// has acl:Read or acl:Write access to the resource itself, just to its corresponding ACL
/// resource."
#[test]
fn the_owner_holds_control_on_every_region_and_nothing_more() {
    let root = doc("");
    let notes = doc("notes/");
    let empty = PREFIXES.to_string();
    let lists = [
        list(&root, BASE, &empty),
        list(&notes, "https://alice.example/notes/", &empty),
    ];
    let owner = compose("alice", &lists, Agent::WebId(ALICE), true, &no_groups);
    for subject in [&root, &notes] {
        for region in [
            Region::Own(subject.clone()),
            Region::Inherited(subject.clone()),
        ] {
            assert!(owner.scopes.contains(&region.scope(Mode::Control)));
            assert!(!owner.scopes.contains(&region.scope(Mode::Read)));
            assert!(!owner.scopes.contains(&region.scope(Mode::Write)));
        }
    }
}

/// Another pod's owner gets nothing in this pod from its own ownership, and the grant's name
/// is partitioned by pod and agent.
#[test]
fn another_pods_owner_gets_nothing_here() {
    let root = doc("");
    let good = friend_read(&root, BASE);
    let lists = [list(&root, BASE, &good)];
    let mallory = compose(
        "alice",
        &lists,
        Agent::WebId("https://mallory.example/#me"),
        false,
        &no_groups,
    );
    assert!(mallory.scopes.is_empty());
    assert_eq!(
        grant_name("alice", &Agent::Public).as_deref(),
        Some("urn:solid:grant:pod:alice:agent:public")
    );
    let key = grant_name("alice", &Agent::WebId(BOB)).unwrap();
    assert!(key.starts_with("urn:solid:grant:pod:alice:agent:"));
    assert_eq!(key.matches(':').count(), 6, "{key}");
    assert_ne!(Some(key), grant_name("bob", &Agent::WebId(BOB)));
    // A WebID with no key has no grant name, and so no grant.
    assert_eq!(grant_name("alice", &Agent::WebId("not an iri")), None);
}

// ---- Deliverable 7: bounds ----

#[test]
fn authorizations_in_a_list_at_the_limit_and_past_it() {
    let root = doc("");
    let at = |n: usize| {
        let mut ttl = PREFIXES.to_string();
        for i in 0..n {
            ttl.push_str(&authorization(
                &format!("a{i}"),
                &format!("acl:agent <{BOB}>"),
                BASE,
                "acl:Read",
            ));
        }
        ttl
    };
    let ok = at(MAX_AUTHORIZATIONS_PER_LIST);
    assert!(translate(&list(&root, BASE, &ok), Agent::WebId(BOB), &no_groups).is_ok());
    let past = at(MAX_AUTHORIZATIONS_PER_LIST + 1);
    assert!(matches!(
        translate(&list(&root, BASE, &past), Agent::WebId(BOB), &no_groups),
        Err(Refusal::TooManyAuthorizations { .. })
    ));
}

#[test]
fn members_in_a_group_at_the_limit_and_past_it() {
    let root = doc("");
    let group_iri = "https://alice.example/g#it";
    let ttl = format!(
        "{PREFIXES}{}",
        authorization(
            "g",
            &format!("acl:agentGroup <{group_iri}>"),
            BASE,
            "acl:Read"
        )
    );
    for (n, ok) in [(MAX_GROUP_MEMBERS, true), (MAX_GROUP_MEMBERS + 1, false)] {
        let mut members = "@prefix vcard: <http://www.w3.org/2006/vcard/ns#>.\n".to_string();
        for i in 0..n {
            members.push_str(&format!(
                "<#it> vcard:hasMember <https://m.example/{i}#me>.\n"
            ));
        }
        let lookup = |_: &str| Group::SamePod {
            name: doc("g"),
            turtle: members.clone().into_bytes(),
        };
        let got = translate(&list(&root, BASE, &ttl), Agent::WebId(BOB), &lookup);
        assert_eq!(got.is_ok(), ok, "{n}");
        if !ok {
            assert!(matches!(got, Err(Refusal::TooManyMembers { .. })));
        }
    }
}

#[test]
fn lists_in_a_pod_at_the_limit_and_past_it() {
    let subjects: Vec<(String, String)> = (0..=MAX_LISTS_PER_POD)
        .map(|i| (doc(&format!("d{i}")), format!("https://alice.example/d{i}")))
        .collect();
    let ttl: Vec<String> = subjects
        .iter()
        .map(|(_, iri)| friend_read("x", iri))
        .collect();
    let lists: Vec<List<'_>> = subjects
        .iter()
        .zip(&ttl)
        .map(|((s, iri), t)| list(s, iri, t))
        .collect();
    let at = compose(
        "alice",
        &lists[..MAX_LISTS_PER_POD],
        Agent::WebId(BOB),
        false,
        &no_groups,
    );
    assert!(at.refused.is_none());
    assert_eq!(at.scopes.len(), MAX_LISTS_PER_POD);
    let past = compose("alice", &lists, Agent::WebId(BOB), false, &no_groups);
    assert!(matches!(past.refused, Some(Refusal::TooManyLists { .. })));
    assert!(past.scopes.is_empty());
}

#[test]
fn a_list_past_its_size_is_refused_before_it_is_parsed() {
    let root = doc("");
    let mut ttl = PREFIXES.to_string();
    ttl.push_str(&"#".repeat(MAX_LIST_BYTES - ttl.len()));
    assert!(translate(&list(&root, BASE, &ttl), Agent::Public, &no_groups).is_ok());
    ttl.push('#');
    assert!(matches!(
        translate(&list(&root, BASE, &ttl), Agent::Public, &no_groups),
        Err(Refusal::TooLarge { .. })
    ));
}

// ---- Deliverable 6: the prototype's pod (ikigai-core `tests/solid_host.rs`), in Turtle ----

const FRIENDS: &str = "https://alice.example/groups/friends#it";

/// The prototype's `pod()`: the root (alice everything, the public Read), `private/` (alice
/// Read only), `inbox/` (alice everything, any signed-in agent Append), `notes/` (alice
/// everything, the friends group Read), `shared/` (alice everything, carol Write).
fn prototype() -> Vec<(String, String, String)> {
    let all = "acl:Read, acl:Write, acl:Append, acl:Control";
    let both = |id: &str, who: &str, path: &str, modes: &str| {
        let iri = format!("{BASE}{path}");
        format!(
            "<#{id}> a acl:Authorization; {who}; acl:accessTo <{iri}>; acl:default <{iri}>; acl:mode {modes}.\n"
        )
    };
    let owner = |path: &str| both("owner", &format!("acl:agent <{ALICE}>"), path, all);
    [
        (
            "",
            format!(
                "{}{}",
                owner(""),
                both("public", "acl:agentClass foaf:Agent", "", "acl:Read")
            ),
        ),
        (
            "private/",
            both(
                "alice",
                &format!("acl:agent <{ALICE}>"),
                "private/",
                "acl:Read",
            ),
        ),
        (
            "inbox/",
            format!(
                "{}{}",
                owner("inbox/"),
                both(
                    "in",
                    "acl:agentClass acl:AuthenticatedAgent",
                    "inbox/",
                    "acl:Append"
                )
            ),
        ),
        (
            "notes/",
            format!(
                "{}{}",
                owner("notes/"),
                both(
                    "friends",
                    &format!("acl:agentGroup <{FRIENDS}>"),
                    "notes/",
                    "acl:Read"
                )
            ),
        ),
        (
            "shared/",
            format!(
                "{}{}",
                owner("shared/"),
                both(
                    "carol",
                    &format!("acl:agent <{CAROL}>"),
                    "shared/",
                    "acl:Write"
                )
            ),
        ),
    ]
    .into_iter()
    .map(|(path, ttl)| {
        (
            doc(path),
            format!("{BASE}{path}"),
            format!("{PREFIXES}{ttl}"),
        )
    })
    .collect()
}

fn friends(at: &str) -> Group {
    if at == FRIENDS {
        Group::SamePod {
            name: doc("groups/friends"),
            turtle: format!(
                "@prefix vcard: <http://www.w3.org/2006/vcard/ns#>.\n<#it> a vcard:Group; vcard:hasMember <{BOB}>.\n"
            )
            .into_bytes(),
        }
    } else {
        Group::Elsewhere
    }
}

/// The modes `agent` may use on `path` of the prototype's pod, as the mount checks them: the
/// composition's scopes, on the path's governing region.
fn allowed(
    owned: &[(String, String, String)],
    agent: Agent<'_>,
    owner: bool,
    path: &str,
) -> Vec<Mode> {
    let lists: Vec<List<'_>> = owned.iter().map(|(s, i, t)| list(s, i, t)).collect();
    let grant = compose("alice", &lists, agent, owner, &friends);
    let held = ikigai_core::Capability::scoped(grant.scopes.iter().cloned());
    let has: HashSet<String> = owned.iter().map(|(s, _, _)| acl_name(s).unwrap()).collect();
    let region = governing_region("alice", &doc(path), |l| has.contains(l));
    [Mode::Read, Mode::Append, Mode::Write, Mode::Control]
        .into_iter()
        .filter(|mode| ikigai_solid::document::permits(&held, *mode, &region))
        .collect()
}

/// The prototype's `the_nearest_acl_governs_never_a_union`, against Turtle.
#[test]
fn prototype_the_nearest_acl_governs_never_a_union() {
    let pod = prototype();
    let has: HashSet<String> = pod.iter().map(|(s, _, _)| acl_name(s).unwrap()).collect();
    let region = |p: &str| governing_region("alice", &doc(p), |l| has.contains(l));
    assert_eq!(region("notes/today.ttl"), Region::Inherited(doc("notes/")));
    assert_eq!(
        region("private/diary.ttl"),
        Region::Inherited(doc("private/"))
    );
    assert_eq!(region("private/"), Region::Own(doc("private/")));
    // The root's public read reaches what the root's list governs, and stops at `private/`
    // and `notes/`.
    assert!(allowed(&pod, Agent::Public, false, "").contains(&Mode::Read));
    assert!(allowed(&pod, Agent::Public, false, "private/diary.ttl").is_empty());
    assert!(allowed(&pod, Agent::Public, false, "notes/today.ttl").is_empty());
    // Alice holds everything at the root, but `private/`'s own list gives her Read only; her
    // Control there is the owner's.
    assert!(allowed(&pod, Agent::WebId(ALICE), true, "a.ttl").contains(&Mode::Write));
    assert_eq!(
        allowed(&pod, Agent::WebId(ALICE), true, "private/diary.ttl"),
        vec![Mode::Read, Mode::Control]
    );
}

/// The prototype's `write_includes_append_and_a_local_group_is_read`, against Turtle.
#[test]
fn prototype_write_includes_append_and_a_local_group_is_read() {
    let pod = prototype();
    assert_eq!(
        allowed(&pod, Agent::WebId(CAROL), false, "inbox/"),
        vec![Mode::Append]
    );
    assert_eq!(allowed(&pod, Agent::Public, false, "inbox/"), vec![]);
    assert_eq!(
        allowed(&pod, Agent::WebId(CAROL), false, "shared/doc.ttl"),
        vec![Mode::Append, Mode::Write]
    );
    assert_eq!(
        allowed(&pod, Agent::WebId(BOB), false, "notes/today.ttl"),
        vec![Mode::Read]
    );
    assert_eq!(
        allowed(&pod, Agent::WebId(CAROL), false, "notes/today.ttl"),
        vec![]
    );
}

/// The prototype's `the_owner_can_repair_any_acl_that_fails_translation`, the part that needs
/// no list written through the server: one list deep in `notes/` that does not parse stops
/// the friend's read and the owner's own, and leaves the owner Control on every region.
#[test]
fn prototype_a_bad_list_stops_everyone_but_the_owners_control() {
    let mut pod = prototype();
    pod.push((
        doc("notes/deep/x"),
        format!("{BASE}notes/deep/x"),
        "not turtle <".to_string(),
    ));
    assert_eq!(
        allowed(&pod, Agent::WebId(BOB), false, "notes/today.ttl"),
        vec![]
    );
    assert_eq!(
        allowed(&pod, Agent::WebId(ALICE), true, "notes/today.ttl"),
        vec![Mode::Control]
    );
    assert_eq!(
        allowed(&pod, Agent::WebId(ALICE), true, "notes/deep/x"),
        vec![Mode::Control]
    );
    pod.pop();
    assert_eq!(
        allowed(&pod, Agent::WebId(BOB), false, "notes/today.ttl"),
        vec![Mode::Read]
    );
}

/// Every sentence a refusal says, exactly (listed in ACCESSIBILITY.md).
#[test]
fn the_refusal_sentences() {
    let list = "urn:solid:acl:pod:alice:path:notes/".to_string();
    let cases = [
        (Refusal::TooLarge { list: list.clone() }, "the access list urn:solid:acl:pod:alice:path:notes/ is too large".to_string()),
        (
            Refusal::DoesNotParse { list: list.clone(), error: "line 1".into() },
            "the access list urn:solid:acl:pod:alice:path:notes/ does not parse: line 1".to_string(),
        ),
        (
            Refusal::TooManyAuthorizations { list: list.clone() },
            format!("the access list urn:solid:acl:pod:alice:path:notes/ holds more than {MAX_AUTHORIZATIONS_PER_LIST} authorizations"),
        ),
        (
            Refusal::TooManyLists { pod: "alice".into() },
            format!("the pod alice holds more than {MAX_LISTS_PER_POD} access lists"),
        ),
        (
            Refusal::TooManyMembers { list: list.clone(), group: FRIENDS.into() },
            format!("the group {FRIENDS} in the access list urn:solid:acl:pod:alice:path:notes/ has more than {MAX_GROUP_MEMBERS} members"),
        ),
        (
            Refusal::Feature { list, authorization: "<#a>".into(), feature: "acl:origin".into() },
            "the access list urn:solid:acl:pod:alice:path:notes/ uses acl:origin in <#a>, which this server refuses".to_string(),
        ),
    ];
    for (refusal, words) in cases {
        assert_eq!(refusal.to_string(), words);
    }
}

/// What a list or a group takes once read is bounded, as well as its size and its triples.
#[test]
fn a_short_list_that_expands_past_its_bound_is_refused() {
    let root = doc("");
    let long = "x".repeat(200_000);
    let mut used = format!("@prefix p: <urn:{long}>.\n");
    for i in 0..1000 {
        used.push_str(&format!("p:{i} p:a p:b.\n"));
    }
    let mut declared = format!("@base <https://h.example/{}/>.\n", "x".repeat(120_000));
    for i in 0..1000 {
        declared.push_str(&format!("@prefix a{i}: <b>.\n"));
    }
    let group = format!(
        "{PREFIXES}{}",
        authorization(
            "g",
            "acl:agentGroup <https://alice.example/g#it>",
            BASE,
            "acl:Read"
        )
    );
    for body in [&used, &declared] {
        assert!(body.len() <= MAX_LIST_BYTES);
        assert!(matches!(
            translate(&list(&root, BASE, body), Agent::WebId(BOB), &no_groups),
            Err(Refusal::TooLarge { .. })
        ));
        let lookup = |_: &str| Group::SamePod {
            name: doc("g"),
            turtle: body.clone().into_bytes(),
        };
        assert!(matches!(
            translate(&list(&root, BASE, &group), Agent::WebId(BOB), &lookup),
            Err(Refusal::TooLarge { .. })
        ));
    }
}

/// A group document is read once for a composition, however many lists, authorizations and
/// fragments name it.
#[test]
fn a_group_document_is_read_once() {
    let read = std::cell::Cell::new(0);
    let lookup = |_: &str| {
        read.set(read.get() + 1);
        Group::SamePod {
            name: doc("g"),
            turtle: format!("<#g7> <http://www.w3.org/2006/vcard/ns#hasMember> <{BOB}>.")
                .into_bytes(),
        }
    };
    let subjects = [
        (doc("a"), "https://alice.example/a"),
        (doc("b"), "https://alice.example/b"),
    ];
    let bodies = subjects.each_ref().map(|(_, iri)| {
        let mut body = PREFIXES.to_string();
        for i in 0..20 {
            let who = format!("acl:agentGroup <https://alice.example/g#g{i}>");
            body.push_str(&authorization(&format!("a{i}"), &who, iri, "acl:Read"));
        }
        body
    });
    let lists: Vec<List<'_>> = subjects
        .iter()
        .zip(&bodies)
        .map(|((subject, iri), body)| list(subject, iri, body))
        .collect();
    let bob = compose("alice", &lists, Agent::WebId(BOB), false, &lookup);
    assert_eq!(bob.scopes.len(), 2, "{:?}", bob.refused);
    assert_eq!(read.get(), 1);
}

/// Nobody signed in is never the owner, whatever the caller of the composition says.
#[test]
fn the_public_is_never_the_owner() {
    let grant = compose("alice", &[], Agent::Public, true, &no_groups);
    assert!(grant.scopes.is_empty(), "{:?}", grant.scopes);
}

/// What one list grants bob, or the words it is refused with, for lists written to be misread.
#[test]
fn a_list_written_to_be_misread_grants_nothing_more() {
    let notes = doc("notes/");
    let iri = "https://alice.example/notes/";
    let own = |mode| Region::Own(notes.clone()).scope(mode);
    let inherited = |mode| Region::Inherited(notes.clone()).scope(mode);
    let grants = |body: &str| {
        let body = format!("{PREFIXES}{body}");
        translate(&list(&notes, iri, &body), Agent::WebId(BOB), &no_groups)
            .map(|t| t.scopes.into_iter().collect::<Vec<_>>())
            .map_err(|e| e.to_string())
    };
    let bob = format!("acl:agent <{BOB}>");
    // A relative address, a list's own base, and a blank node are what they resolve to.
    for body in [
        format!("<#a> a acl:Authorization; {bob}; acl:accessTo <./>; acl:mode acl:Read."),
        format!("@base <https://alice.example/>. <#a> a acl:Authorization; {bob}; acl:accessTo <notes/>; acl:mode acl:Read."),
        format!("[] a acl:Authorization; {bob}; acl:accessTo <./>; acl:mode acl:Read."),
        format!("<#a> a acl:Authorization; {bob}, <{CAROL}>; acl:accessTo <./>; acl:mode acl:Read, acl:Read."),
    ] {
        assert_eq!(grants(&body), Ok(vec![own(Mode::Read)]), "{body}");
    }
    // `acl:default` is not the folder itself, and `acl:accessTo` is not what is in it.
    assert_eq!(
        grants(&format!(
            "<#a> a acl:Authorization; {bob}; acl:default <./>; acl:mode acl:Read."
        )),
        Ok(vec![inherited(Mode::Read)])
    );
    // Control is Control alone.
    assert_eq!(
        grants(&format!(
            "<#a> a acl:Authorization; {bob}; acl:accessTo <./>; acl:mode acl:Control."
        )),
        Ok(vec![own(Mode::Control)])
    );
    // Two authorizations are never joined into one.
    assert_eq!(
        grants(&format!(
            "<#a> a acl:Authorization; {bob}; acl:mode acl:Write. \
             <#b> a acl:Authorization; acl:agent <{CAROL}>; acl:accessTo <./>; acl:mode acl:Write."
        )),
        Ok(vec![])
    );
    // Someone else's WebID, however like bob's.
    for other in [
        "https://bob.example/profile/card",
        "https://bob.example/profile/card#ME",
        "https://bob.example/profile/card#me2",
        "https://BOB.example/profile/card#me",
        "https://bob.example:443/profile/card#me",
        "https://bob.example/profile/c%61rd#me",
        "http://bob.example/profile/card#me",
    ] {
        let body = format!(
            "<#a> a acl:Authorization; acl:agent <{other}>; acl:accessTo <./>; acl:mode acl:Read."
        );
        assert_eq!(grants(&body), Ok(vec![]), "{other}");
    }
    // Refused, never read as something near it.
    for (body, feature) in [
        (format!("<#a> {bob}; acl:accessTo <./>; acl:mode acl:Read."), "outside an acl:Authorization"),
        (format!("<#a> a foaf:Authorization; {bob}; acl:accessTo <./>; acl:mode acl:Read."), "outside an acl:Authorization"),
        (format!("<#a> a acl:Authorization; acl:agent \"{BOB}\"; acl:accessTo <./>; acl:mode acl:Read."), "acl:agent"),
        (format!("<#a> a acl:Authorization; acl:agent []; {bob}; acl:accessTo <./>; acl:mode acl:Read."), "acl:agent"),
        (format!("<#a> a acl:Authorization; {bob}; acl:accessTo <../>; acl:mode acl:Read."), "acl:accessTo naming another resource"),
        (format!("<#a> a acl:Authorization; {bob}; acl:accessTo <./>, <https://bob.example/>; acl:mode acl:Read."), "acl:accessTo naming another resource"),
        (format!("<#a> a acl:Authorization; {bob}; acl:default <../>; acl:mode acl:Read."), "acl:default naming another resource"),
        (format!("<#a> a acl:Authorization; {bob}; acl:accessTo <https://alice.example/notes>; acl:mode acl:Read."), "acl:accessTo naming another resource"),
        (format!("@base <https://bob.example/>. <#a> a acl:Authorization; {bob}; acl:accessTo <notes/>; acl:mode acl:Read."), "acl:accessTo naming another resource"),
        (format!("<#a> a acl:Authorization; {bob}; acl:accessTo <./>; acl:mode acl:Read. <#b> a acl:Authorization; acl:origin <https://app.example>."), "acl:origin"),
    ] {
        let refused = grants(&body).unwrap_err();
        assert!(refused.contains(feature), "{body}: {refused}");
    }
}

/// Only the group a list names counts: another group in the same document, a member that is
/// itself a group, and a literal are nobody.
#[test]
fn only_the_members_of_the_group_named_are_members() {
    let root = doc("");
    let body = format!(
        "{PREFIXES}{}",
        authorization(
            "g",
            "acl:agentGroup <https://alice.example/g#it>",
            BASE,
            "acl:Read"
        )
    );
    for (members, member) in [
        (format!("<#it> v:hasMember <{BOB}>."), true),
        (
            format!("@base <https://other.example/>. <#it> v:hasMember <{BOB}>."),
            false,
        ),
        (format!("<#other> v:hasMember <{BOB}>."), false),
        (format!("<> v:hasMember <{BOB}>."), false),
        (
            format!("<#it> v:hasMember <#it>, <#other>. <#other> v:hasMember <{BOB}>."),
            false,
        ),
        (format!("<#it> v:hasMember \"{BOB}\"."), false),
        (format!("<#it> v:member <{BOB}>."), false),
    ] {
        let lookup = |_: &str| Group::SamePod {
            name: doc("g"),
            turtle: format!("@prefix v: <http://www.w3.org/2006/vcard/ns#>. {members}")
                .into_bytes(),
        };
        let got = translate(&list(&root, BASE, &body), Agent::WebId(BOB), &lookup).unwrap();
        assert_eq!(!got.scopes.is_empty(), member, "{members}");
        let public = translate(&list(&root, BASE, &body), Agent::Public, &lookup).unwrap();
        assert!(public.scopes.is_empty());
    }
}

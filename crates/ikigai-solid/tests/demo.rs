//! A demonstration, on the kernel alone, of a pod in a person's own space (ledger #5448).
//!
//! One test host, two people (alice and bob), and two local folders standing in for their pods.
//! Each person who signs in has a personal space, a corridor injected in front of the shared
//! names (spaces-as-named-graphs.md, section 1), that resolves `urn:solid:mine:path:{path}` to
//! their own pod. A visitor has no such corridor, so the name resolves nowhere.
//!
//! | Name | Kind | Bound in |
//! |---|---|---|
//! | `urn:solid:mine:path:{path}` | alias of `urn:solid:document:pod:{pod}:path:{path}` | the person's corridor, `urn:solid:space:pod:{pod}`, only |
//! | `urn:solid:document:pod:{pod}:path:{path}` | atom: a file in the pod's local folder | the shared root |
//! | `urn:solid:demo:shared` | atom: the shared course text, the same for everyone | the shared root |
//! | `urn:solid:demo:panel` | composition of the person's own pod files | the shared root (its content comes from the corridor) |
//! | `urn:solid:demo:page` | composition of the shared text and the panel | the shared root |
//!
//! Threads cut by the host: a file's own name when it changes, and
//! `urn:solid:availability:pod:{pod}` when the pod goes away or comes back.
//!
//! Nothing here is a Solid server: there are no access lists, no sign-in and no HTTP. The
//! capability a test holds stands for what the door would mint after sign-in.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use ikigai_core::{
    ActionSpec, AsyncFnEndpoint, Bindings, Capability, Description, EndpointSpace, Error, Exact,
    FnEndpoint, Grammar, Invocation, Iri, Kernel, ListenSpec, ReprType, Representation, Request,
    Result, Scope, Verb, CAP_LISTEN,
};
use ikigai_solid::document::{Mode, Region};

const DOCUMENT_PREFIX: &str = "urn:solid:document:pod:";
const MINE_PREFIX: &str = "urn:solid:mine:path:";
const PAGE: &str = "urn:solid:demo:page";
const PANEL: &str = "urn:solid:demo:panel";
const SHARED: &str = "urn:solid:demo:shared";
/// The largest file the demonstration reads, checked before it is read.
const MAX_FILE_BYTES: u64 = 64 * 1024;
/// The longest path the demonstration accepts, checked before it is split.
const MAX_PATH_BYTES: usize = 1024;

/// The panel's sentences: what a person reads beside the shared text.
const PANEL_SIGN_IN: &str = "Sign in to see your own pod beside the course.";
const PANEL_NO_ANSWER: &str =
    "Your pod did not answer, so nothing from it is shown. Try again later.";
const SHARED_TEXT: &str = "Introduction to linked data. Week 1: names and documents.";

fn document(pod: &str, path: &str) -> String {
    format!("{DOCUMENT_PREFIX}{pod}:path:{path}")
}

fn availability(pod: &str) -> String {
    format!("urn:solid:availability:pod:{pod}")
}

fn corridor_name(pod: &str) -> Iri {
    Iri::parse(format!("urn:solid:space:pod:{pod}")).unwrap()
}

/// The scope that grants Read on everything under `container` (a container's `acl:default`).
fn read_under(pod: &str, container: &str) -> String {
    Region::Inherited(document(pod, container)).scope(Mode::Read)
}

/// `pod:{pod}:path:{path}` after `urn:solid:document:`.
struct DocumentGrammar;

impl Grammar for DocumentGrammar {
    fn match_iri(&self, iri: &Iri) -> Option<Bindings> {
        let (pod, path) = iri
            .as_str()
            .strip_prefix(DOCUMENT_PREFIX)?
            .split_once(":path:")?;
        let mut bindings = Bindings::new();
        bindings.insert("pod", pod);
        bindings.insert("path", path);
        Some(bindings)
    }

    fn pattern(&self) -> String {
        format!("{DOCUMENT_PREFIX}{{pod}}:path:{{path}}")
    }
}

/// `urn:solid:mine:path:{path}`, which a person's corridor binds.
struct MineGrammar;

impl Grammar for MineGrammar {
    fn match_iri(&self, iri: &Iri) -> Option<Bindings> {
        let path = iri.as_str().strip_prefix(MINE_PREFIX)?;
        let mut bindings = Bindings::new();
        bindings.insert("path", path);
        Some(bindings)
    }

    fn pattern(&self) -> String {
        format!("{MINE_PREFIX}{{path}}")
    }
}

/// A path's segments, or `None` when it could leave its folder or is too long. A container path
/// (ending in `/`) names no file here.
fn segments(path: &str) -> Option<Vec<&str>> {
    if path.is_empty() || path.len() > MAX_PATH_BYTES || path.ends_with('/') {
        return None;
    }
    let parts: Vec<&str> = path.split('/').collect();
    parts
        .iter()
        .all(|part| {
            !part.is_empty()
                && *part != "."
                && *part != ".."
                && !part.contains(['\\', '\0', '%', ':'])
        })
        .then_some(parts)
}

/// Whether `capability` grants Read on `path` of `pod`: a scope on the pod's root or on any
/// container above the path.
fn may_read(capability: &Capability, pod: &str, path: &str) -> bool {
    let mut container = String::new();
    if capability.allows(&read_under(pod, &container)) {
        return true;
    }
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        container.push_str(part);
        container.push('/');
        if capability.allows(&read_under(pod, &container)) {
            return true;
        }
    }
    false
}

/// Plain text with every control character but the line break replaced, so nothing from a pod
/// reaches a terminal as a control sequence.
fn plain(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| {
            if c.is_control() && c != '\n' {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

/// The pods' folders: the atom `urn:solid:document:pod:{pod}:path:{path}` is a file here.
fn folder_endpoint(folders: Arc<BTreeMap<String, PathBuf>>) -> FnEndpoint {
    FnEndpoint::new("solid-demo-folder", move |inv: &Invocation<'_>| {
        let name = inv.request.target.as_str().to_string();
        let pod = inv.bindings.get("pod").unwrap_or_default();
        let path = inv.bindings.get("path").unwrap_or_default();
        // Read is checked before anything about the file is looked at, so a refusal says the
        // same for a file that exists and one that does not.
        if !may_read(inv.capability, pod, path) {
            return Err(Error::Denied(
                format!("{name} needs read access, which this request does not have").into(),
            ));
        }
        let folder = folders
            .get(pod)
            .ok_or_else(|| Error::NotFound(format!("{name} does not exist")))?;
        inv.depends_on(availability(pod));
        if !folder.is_dir() {
            return Err(Error::Unavailable(format!("the pod {pod} did not answer")));
        }
        let parts = segments(path).ok_or_else(|| Error::NotFound(format!("{name} does not exist")))?;
        let file = parts.iter().fold(folder.clone(), |file, part| file.join(part));
        // A link could lead out of the folder, so only a plain file is read.
        let meta = std::fs::symlink_metadata(&file)
            .ok()
            .filter(|meta| meta.file_type().is_file())
            .ok_or_else(|| Error::NotFound(format!("{name} does not exist")))?;
        if meta.len() > MAX_FILE_BYTES {
            return Err(Error::Refused(format!(
                "{name} holds more than {MAX_FILE_BYTES} bytes, which this demonstration does not read"
            )));
        }
        let bytes = std::fs::read(&file)
            .map_err(|_| Error::NotFound(format!("{name} does not exist")))?;
        Ok(
            Representation::new(ReprType::new("text/plain"), plain(&bytes).into_bytes())
                .cacheable()
                .depends_on(name.as_str())
                .depends_on(availability(pod)),
        )
    })
    .with_description(
        Description::new("solid-demo-folder")
            .summary("A file in a pod's local folder, read as plain text.")
            .verb(Verb::Source)
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("read a file")
                    .requires("urn:cap:solid:read:*"),
            ),
    )
}

/// A person's corridor: `urn:solid:mine:path:{path}` is their own pod's file, read under the
/// asker's own capability. Its name carries the pod, so two people never share a cache entry.
fn corridor(pod: &str) -> Arc<EndpointSpace> {
    let owner = pod.to_string();
    let alias = AsyncFnEndpoint::new("solid-demo-mine", move |inv| {
        let target = document(&owner, inv.bindings.get("path").unwrap_or_default());
        Box::pin(async move {
            let iri = Iri::parse(&target)
                .map_err(|_| Error::NotFound(format!("{target} does not exist")))?;
            inv.source(&iri).await
        })
    })
    .with_description(
        Description::new("solid-demo-mine")
            .summary("A person's own pod, as they see it.")
            .verb(Verb::Source)
            .action(ActionSpec::new(Verb::Source).summary("read your own file")),
    );
    Arc::new(
        EndpointSpace::new()
            .bind(MineGrammar, alias)
            .named(corridor_name(pod)),
    )
}

/// The panel: the person's own profile and course notes, or a sentence saying why not.
fn panel() -> AsyncFnEndpoint {
    AsyncFnEndpoint::new("solid-demo-panel", |inv| {
        Box::pin(async move {
            let profile = inv
                .source(&Iri::parse(format!("{MINE_PREFIX}profile")).unwrap())
                .await;
            let notes = inv
                .source(&Iri::parse(format!("{MINE_PREFIX}course/notes")).unwrap())
                .await;
            let text = |text: &str| {
                Representation::new(ReprType::new("text/plain"), text.as_bytes().to_vec())
            };
            match (profile, notes) {
                (Ok(profile), Ok(notes)) => Ok(text(&format!(
                    "Your pod\nProfile: {}\nCourse notes: {}",
                    plain(&profile.bytes).trim_end(),
                    plain(&notes.bytes).trim_end()
                ))
                .cacheable()),
                // Not cached: when the pod answers again, the next read shows it.
                (Err(Error::Unavailable(_)), _) | (_, Err(Error::Unavailable(_))) => {
                    Ok(text(PANEL_NO_ANSWER))
                }
                (Err(Error::Unresolved(_)), _) => Ok(text(PANEL_SIGN_IN).cacheable()),
                (Err(error), _) | (_, Err(error)) => Err(error),
            }
        })
    })
    .with_description(
        Description::new("solid-demo-panel")
            .summary("The signed-in person's own pod, in a panel of its own.")
            .verb(Verb::Source)
            .action(ActionSpec::new(Verb::Source).summary("read your panel")),
    )
}

/// The page: the shared text, read with no authority at all so that everyone's page rests on
/// one entry for it, and the asker's panel.
fn page() -> AsyncFnEndpoint {
    AsyncFnEndpoint::new("solid-demo-page", |inv| {
        Box::pin(async move {
            let shared = inv
                .issue_attenuated(
                    Request::new(Verb::Source, Iri::parse(SHARED).unwrap()),
                    Vec::<String>::new(),
                )
                .await?;
            let panel = inv.source(&Iri::parse(PANEL).unwrap()).await?;
            Ok(Representation::new(
                ReprType::new("text/plain"),
                format!("{}\n\n{}", plain(&shared.bytes), plain(&panel.bytes)).into_bytes(),
            )
            .cacheable())
        })
    })
    .with_description(
        Description::new("solid-demo-page")
            .summary("The course page: the shared text and your own panel.")
            .verb(Verb::Source)
            .action(ActionSpec::new(Verb::Source).summary("read the page")),
    )
}

/// One test host: the kernel, the pods' folders, and how often the shared text was made.
struct Host {
    kernel: Kernel,
    folders: Arc<BTreeMap<String, PathBuf>>,
    shared_runs: Arc<AtomicUsize>,
    _dir: tempfile::TempDir,
}

impl Host {
    fn new() -> Host {
        let dir = tempfile::tempdir().unwrap();
        let mut folders = BTreeMap::new();
        for (pod, name, diary) in [
            ("alice", "Alice", "Alice's diary"),
            ("bob", "Bob", "Bob's diary"),
        ] {
            let folder = dir.path().join(pod);
            std::fs::create_dir_all(folder.join("course")).unwrap();
            std::fs::create_dir_all(folder.join("diary")).unwrap();
            std::fs::write(folder.join("profile"), format!("{name}, a student")).unwrap();
            std::fs::write(
                folder.join("course/notes"),
                format!("{name}'s notes, version 1"),
            )
            .unwrap();
            std::fs::write(folder.join("diary/today"), diary).unwrap();
            folders.insert(pod.to_string(), folder);
        }
        let folders = Arc::new(folders);
        let shared_runs = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&shared_runs);
        let shared = FnEndpoint::new("solid-demo-shared", move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            Ok(
                Representation::new(ReprType::new("text/plain"), SHARED_TEXT.as_bytes().to_vec())
                    .cacheable(),
            )
        })
        .with_description(
            Description::new("solid-demo-shared")
                .summary("The course text everyone sees.")
                .verb(Verb::Source)
                .action(ActionSpec::new(Verb::Source).summary("read the course text")),
        );
        let root = EndpointSpace::new()
            .bind(DocumentGrammar, folder_endpoint(Arc::clone(&folders)))
            .bind(Exact::new(SHARED), shared)
            .bind(Exact::new(PANEL), panel())
            .bind(Exact::new(PAGE), page());
        let kernel = Kernel::new(Arc::new(root)).with_leaf_key(true);
        Host {
            kernel,
            folders,
            shared_runs,
            _dir: dir,
        }
    }

    fn folder(&self, pod: &str) -> &Path {
        &self.folders[pod]
    }

    /// What the door mints for `pod`'s owner after sign-in: Read on their whole pod, and the
    /// right to hear changes to what they read.
    fn owner(pod: &str) -> Capability {
        Capability::scoped([read_under(pod, ""), CAP_LISTEN.to_string()])
    }

    /// What the door mints for an agent acting for `pod`'s owner, limited to Read under
    /// `container`: only when the owner's own grant covers it, and never the right to listen.
    /// `Capability::attenuate` cannot make it, since it keeps only scopes the owner holds
    /// literally, and the owner holds the pod's root, not `container`.
    fn agent(owner: &Capability, pod: &str, container: &str) -> Option<Capability> {
        may_read(owner, pod, &format!("{container}x"))
            .then(|| Capability::scoped([read_under(pod, container)]))
    }

    fn visitor() -> Capability {
        Capability::scoped(Vec::<String>::new())
    }

    /// The scope a request is resolved in: the person's corridor in front of the shared
    /// names, or nothing for a visitor.
    fn space(pod: Option<&str>) -> Scope {
        match pod {
            Some(pod) => Scope::empty().with(corridor(pod)),
            None => Scope::empty(),
        }
    }

    async fn read(&self, name: &str, capability: &Capability, pod: Option<&str>) -> Result<String> {
        let request = Request::new(Verb::Source, Iri::parse(name).unwrap());
        let answer = self
            .kernel
            .issue_in(request, capability, Self::space(pod))
            .await?;
        Ok(String::from_utf8(answer.bytes).unwrap())
    }

    fn cached(&self, name: &str, capability: &Capability, pod: Option<&str>) -> bool {
        let request = Request::new(Verb::Source, Iri::parse(name).unwrap());
        self.kernel
            .is_cached_in(&request, capability, &Self::space(pod))
    }

    /// A file changes: the host writes it and cuts its name, as a folder watcher would.
    fn write(&self, pod: &str, path: &str, text: &str) {
        std::fs::write(self.folder(pod).join(path), text).unwrap();
        self.kernel.cut(document(pod, path));
    }

    /// The pod is taken away: its folder goes, and the host cuts the pod's availability.
    fn take_away(&self, pod: &str) {
        std::fs::rename(self.folder(pod), self.folder(pod).with_extension("away")).unwrap();
        self.kernel.cut(availability(pod));
    }

    fn bring_back(&self, pod: &str) {
        std::fs::rename(self.folder(pod).with_extension("away"), self.folder(pod)).unwrap();
        self.kernel.cut(availability(pod));
    }
}

/// The answer as a person or a log would see it.
fn said(answer: Result<String>) -> String {
    match answer {
        Ok(text) => format!("ok: {text}"),
        Err(error) => error.to_string(),
    }
}

// 1. Both people ask for their profile by the same name, and each gets their own. A visitor
// gets "not found", the same answer as for a name that never existed.
//
// Solid Protocol 0.11.0 (2024-05-12): "When a client does not
// provide valid credentials when requesting a resource that requires it (see WebID), servers
// MUST send a response with a 401 status code (unless 404 is preferred for security reasons)."
// Here 404 is preferred: the name is personal, and a visitor learns nothing from it.
#[tokio::test]
async fn each_person_reads_their_own_profile_by_one_name_and_a_visitor_finds_nothing() {
    let host = Host::new();
    let mine = format!("{MINE_PREFIX}profile");
    assert_eq!(
        said(host.read(&mine, &Host::owner("alice"), Some("alice")).await),
        "ok: Alice, a student"
    );
    assert_eq!(
        said(host.read(&mine, &Host::owner("bob"), Some("bob")).await),
        "ok: Bob, a student"
    );

    // A visitor: the personal name resolves nowhere, exactly as a name that never existed.
    let visitor = said(host.read(&mine, &Host::visitor(), None).await);
    let never = said(
        host.read("urn:solid:mine:path:never-existed", &Host::visitor(), None)
            .await,
    );
    let nothing = said(
        host.read("urn:solid:nothing:here", &Host::visitor(), None)
            .await,
    );
    assert_eq!(visitor, format!("no endpoint resolved for {mine}"));
    assert_eq!(
        visitor.replace(&mine, "N"),
        never.replace("urn:solid:mine:path:never-existed", "N")
    );
    assert_eq!(
        visitor.replace(&mine, "N"),
        nothing.replace("urn:solid:nothing:here", "N")
    );
    assert!(!host.cached(&mine, &Host::visitor(), None));
}

// One pod never reaches another, and the refusal does not say whether the thing exists.
//
// Solid Protocol 0.11.0 (2024-05-12), Security Considerations: "Servers are
// encouraged to take measures to mitigate potential timing attacks attempting to discover
// resource existence even if requesting agent has no access to the resource(s)."
#[tokio::test]
async fn another_pods_owner_is_refused_without_learning_what_exists() {
    let host = Host::new();
    let bob = Host::owner("bob");
    for pod in [Some("bob"), Some("alice"), None] {
        let there = said(host.read(&document("alice", "profile"), &bob, pod).await);
        let absent = said(
            host.read(&document("alice", "no-such-file"), &bob, pod)
                .await,
        );
        assert_eq!(
            there,
            "denied: urn:solid:document:pod:alice:path:profile needs read access, which this \
             request does not have"
        );
        assert_eq!(
            there.replace("profile", "X"),
            absent.replace("no-such-file", "X")
        );
    }
    // Bob's authority in alice's corridor (a door that put the wrong corridor in front) still
    // reads nothing of alice's: the corridor names the pod, the capability decides.
    let crossed = said(
        host.read(&format!("{MINE_PREFIX}profile"), &bob, Some("alice"))
            .await,
    );
    assert!(crossed.starts_with("denied: "), "{crossed}");
    let crossed_page = said(host.read(PAGE, &bob, Some("alice")).await);
    assert!(crossed_page.starts_with("denied: "), "{crossed_page}");
}

// 2. An agent acting for one person holds a narrowed capability: it reads `course/` and is
// refused `diary/`. It cannot widen it.
//
// Web Access Control 1.0.0 (2024-05-12): "The
// acl:default predicate denotes the container resource whose Authorization can be applied to a
// resource lower in the collection hierarchy." The agent's scope is Read inherited from
// `course/`, so it reaches what is under `course/` and nothing beside it.
#[tokio::test]
async fn an_agent_reads_course_and_is_refused_the_diary_and_cannot_widen() {
    let host = Host::new();
    let alice = Host::owner("alice");
    // Attenuation alone gives the agent nothing: the owner holds the pod's root, not `course/`.
    assert!(!alice
        .attenuate([read_under("alice", "course/")])
        .allows(&read_under("alice", "course/")));
    let agent = Host::agent(&alice, "alice", "course/").unwrap();
    // The door mints nothing the owner was not granted.
    assert!(Host::agent(&Host::owner("bob"), "alice", "course/").is_none());
    assert_eq!(
        said(
            host.read(&format!("{MINE_PREFIX}course/notes"), &agent, Some("alice"))
                .await
        ),
        "ok: Alice's notes, version 1"
    );
    let diary = said(
        host.read(&format!("{MINE_PREFIX}diary/today"), &agent, Some("alice"))
            .await,
    );
    let absent = said(
        host.read(&format!("{MINE_PREFIX}diary/never"), &agent, Some("alice"))
            .await,
    );
    assert_eq!(
        diary,
        "denied: urn:solid:document:pod:alice:path:diary/today needs read access, which this \
         request does not have"
    );
    assert_eq!(diary.replace("today", "X"), absent.replace("never", "X"));
    // Its own profile is outside `course/` too.
    assert!(said(
        host.read(&format!("{MINE_PREFIX}profile"), &agent, Some("alice"))
            .await
    )
    .starts_with("denied: "));

    // Asking for more does not give more: attenuation only narrows.
    let wider = agent.attenuate([read_under("alice", ""), read_under("alice", "diary/")]);
    assert!(!wider.allows(&read_under("alice", "diary/")));
    assert!(said(
        host.read(&format!("{MINE_PREFIX}diary/today"), &wider, Some("alice"))
            .await
    )
    .starts_with("denied: "));
    // Nor does it hear changes: the right to listen was not passed on.
    assert!(host
        .kernel
        .listen(ListenSpec::new().prefix("urn:solid:"), &agent)
        .is_err());
}

// 3. A change to a course file appears on the page without a reload.
#[tokio::test]
async fn a_change_to_a_course_file_reaches_the_page_without_a_reload() {
    let host = Host::new();
    let alice = Host::owner("alice");
    let listener = host
        .kernel
        .listen(
            ListenSpec::new().prefix("urn:solid:document:pod:alice:"),
            &alice,
        )
        .unwrap();
    let before = host.read(PAGE, &alice, Some("alice")).await.unwrap();
    assert_eq!(
        before,
        format!(
            "{SHARED_TEXT}\n\nYour pod\nProfile: Alice, a student\nCourse notes: Alice's notes, \
             version 1"
        )
    );
    assert!(host.cached(PAGE, &alice, Some("alice")));
    let shared_runs = host.shared_runs.load(Ordering::SeqCst);

    host.write("alice", "course/notes", "Alice's notes, version 2");

    // The host hears the cut of the file the page was built from, and the page's entry is
    // among those it invalidated: this is what it pushes to the open page.
    let batch = listener.drain();
    assert_eq!(batch.dropped, 0);
    let event = batch
        .events
        .iter()
        .find(|event| event.thread.as_str() == document("alice", "course/notes"))
        .expect("the change is heard");
    assert!(!event.invalidated.is_empty());
    assert!(!host.cached(PAGE, &alice, Some("alice")));
    let after = host.read(PAGE, &alice, Some("alice")).await.unwrap();
    assert!(
        after.ends_with("Course notes: Alice's notes, version 2"),
        "{after}"
    );
    // The shared text stayed cached: the pod's change did not touch it.
    assert_eq!(host.shared_runs.load(Ordering::SeqCst), shared_runs);
}

// 4. The pod is taken away. The page says that the pod did not answer and that nothing from it
// is shown. No old content appears, and the cache holds none.
#[tokio::test]
async fn a_pod_taken_away_shows_no_old_content_and_leaves_none_cached() {
    let host = Host::new();
    let alice = Host::owner("alice");
    let mine = |path: &str| format!("{MINE_PREFIX}{path}");
    host.read(PAGE, &alice, Some("alice")).await.unwrap();
    host.read(&mine("profile"), &alice, Some("alice"))
        .await
        .unwrap();
    assert!(host.cached(PAGE, &alice, Some("alice")));

    host.take_away("alice");

    let page = host.read(PAGE, &alice, Some("alice")).await.unwrap();
    assert_eq!(page, format!("{SHARED_TEXT}\n\n{PANEL_NO_ANSWER}"));
    assert!(!page.contains("Alice"), "{page}");
    assert_eq!(
        said(host.read(&mine("profile"), &alice, Some("alice")).await),
        "unavailable: the pod alice did not answer"
    );
    for name in [
        PAGE.to_string(),
        PANEL.to_string(),
        mine("profile"),
        mine("course/notes"),
        document("alice", "profile"),
        document("alice", "course/notes"),
    ] {
        assert!(
            !host.cached(&name, &alice, Some("alice")),
            "{name} is still cached"
        );
    }

    // When it answers again, its content is read afresh.
    host.bring_back("alice");
    let back = host.read(PAGE, &alice, Some("alice")).await.unwrap();
    assert!(
        back.ends_with("Course notes: Alice's notes, version 1"),
        "{back}"
    );
}

// 5. No answer built from one person's pod is ever served to the other, cached or not.
#[tokio::test]
async fn no_answer_from_one_pod_is_served_to_the_other_cached_or_not() {
    let host = Host::new();
    let (alice, bob, visitor) = (Host::owner("alice"), Host::owner("bob"), Host::visitor());
    // Twice each, so the second read of every name comes from the cache.
    for _ in 0..2 {
        let a = host.read(PAGE, &alice, Some("alice")).await.unwrap();
        let b = host.read(PAGE, &bob, Some("bob")).await.unwrap();
        let v = host.read(PAGE, &visitor, None).await.unwrap();
        assert!(a.contains("Alice") && !a.contains("Bob"), "{a}");
        assert!(b.contains("Bob") && !b.contains("Alice"), "{b}");
        assert_eq!(v, format!("{SHARED_TEXT}\n\n{PANEL_SIGN_IN}"));
        for name in ["profile", "course/notes"] {
            let name = format!("{MINE_PREFIX}{name}");
            let a = host.read(&name, &alice, Some("alice")).await.unwrap();
            let b = host.read(&name, &bob, Some("bob")).await.unwrap();
            assert!(a.contains("Alice") && !a.contains("Bob"), "{a}");
            assert!(b.contains("Bob") && !b.contains("Alice"), "{b}");
        }
    }
    assert!(host.cached(PAGE, &alice, Some("alice")));
    assert!(host.cached(PAGE, &bob, Some("bob")));
    // The shared text is one entry between everyone: made at most twice for three people (the
    // first sighting takes its own chain's key; leaf keying shares it from then on).
    assert!(host.shared_runs.load(Ordering::SeqCst) <= 2);
    // A change in alice's pod leaves bob's page cached, and bob's page never shows it.
    host.write("alice", "course/notes", "Alice's notes, version 2");
    assert!(host.cached(PAGE, &bob, Some("bob")));
    assert!(!host
        .read(PAGE, &bob, Some("bob"))
        .await
        .unwrap()
        .contains("Alice"));
}

// The demonstration's other sentences, as a person or a log reads them.
#[tokio::test]
async fn the_demonstrations_sentences_are_plain_words() {
    let host = Host::new();
    let alice = Host::owner("alice");
    assert_eq!(
        said(
            host.read(&format!("{MINE_PREFIX}never"), &alice, Some("alice"))
                .await
        ),
        "not found: urn:solid:document:pod:alice:path:never does not exist"
    );
    // A path that would leave the folder is a name that does not exist.
    assert_eq!(
        said(
            host.read(
                &format!("{MINE_PREFIX}course/../diary/today"),
                &alice,
                Some("alice")
            )
            .await
        ),
        "not found: urn:solid:document:pod:alice:path:course/../diary/today does not exist"
    );
    std::fs::write(
        host.folder("alice").join("course/big"),
        vec![b'a'; MAX_FILE_BYTES as usize + 1],
    )
    .unwrap();
    let big = said(
        host.read(&format!("{MINE_PREFIX}course/big"), &alice, Some("alice"))
            .await,
    );
    assert!(
        big.ends_with(
            "urn:solid:document:pod:alice:path:course/big holds more than 65536 bytes, which \
             this demonstration does not read"
        ),
        "{big}"
    );
    // A control character in a pod's file never reaches the page as one.
    host.write("alice", "profile", "Alice\u{1b}[31m, a student");
    let page = host.read(PAGE, &alice, Some("alice")).await.unwrap();
    assert!(
        page.contains("Profile: Alice\u{FFFD}[31m, a student"),
        "{page}"
    );
}

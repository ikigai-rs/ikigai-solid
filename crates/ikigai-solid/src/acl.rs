//! A pod's access lists, read and translated (ledger #5432, part 1 of 3): the governing region
//! of a resource, one list's Turtle translated to scopes for one agent, every list of a pod
//! composed into one grant, failing closed, and the owner's Control.
//!
//! This module is the pure part: it reads what it is handed (which names have a list, each
//! list's Turtle, each group's members) and touches no store. The note's section 2 is the
//! design; its table "Which WAC features translate, and what the host refuses" is followed row
//! by row in [`translate`].
//!
//! Nothing can write a list through the server yet (part 2), and conditions are refused until
//! part 3 honors two kinds of them.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};

use oxrdf::{NamedOrBlankNode, Term, Triple};
use oxrdfio::{RdfFormat, RdfParser};

use crate::document::{
    acl_name, declares_at_most, triple_cost, Mode, Region, ACL_PREFIX, DOCUMENT_PREFIX,
};

/// The most access lists one pod may hold for its grant to be composed. Past it the pod fails
/// closed: nobody but the owner gets anything there.
pub const MAX_LISTS_PER_POD: usize = 1024;
/// The most authorizations one list may hold.
pub const MAX_AUTHORIZATIONS_PER_LIST: usize = 256;
/// The most members one group document may list.
pub const MAX_GROUP_MEMBERS: usize = 4096;
/// The most bytes one list's Turtle may have, checked before it is parsed.
pub const MAX_LIST_BYTES: usize = 256 << 10;
/// The most triples one list may hold, counted while it is parsed.
pub const MAX_LIST_TRIPLES: usize = 16 * MAX_AUTHORIZATIONS_PER_LIST;
/// The most triples one group document may hold, counted while it is parsed; past it the
/// group is refused as too large, whatever its members.
pub const MAX_GROUP_TRIPLES: usize = 4 * MAX_GROUP_MEMBERS;
/// The most memory one list may take once read, counted as a document's body is
/// ([`crate::document::MAX_PARSED_BYTES`]), since neither its size nor its triples bound that.
pub const MAX_LIST_PARSED_BYTES: usize = 4 << 20;
/// The most memory one group document may take once read.
pub const MAX_GROUP_PARSED_BYTES: usize = 16 << 20;

const ACL: &str = "http://www.w3.org/ns/auth/acl#";
const AUTHORIZATION: &str = "http://www.w3.org/ns/auth/acl#Authorization";
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const FOAF_AGENT: &str = "http://xmlns.com/foaf/0.1/Agent";
const VCARD_HAS_MEMBER: &str = "http://www.w3.org/2006/vcard/ns#hasMember";

/// The grant composition's name for an agent of `pod`:
/// `urn:solid:grant:pod:{pod}:agent:{webid key}` ([`crate::webid_key`], which holds no `:` and
/// so is never `public`), or `…:agent:public` for nobody signed in. `None` for a WebID that has
/// no key (not an absolute IRI, or longer than 512 bytes).
///
/// It states what a person may reach, so only that person and the pod's owner may read it.
pub fn grant_name(pod: &str, agent: &Agent<'_>) -> Option<String> {
    match agent {
        Agent::Public => Some(format!("urn:solid:grant:pod:{pod}:agent:public")),
        Agent::WebId(webid) => Some(format!(
            "urn:solid:grant:pod:{pod}:agent:{}",
            crate::webid_key(webid)?
        )),
    }
}

/// Who is asking: nobody signed in, or a verified WebID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Agent<'a> {
    Public,
    WebId(&'a str),
}

/// The region that governs `name`, a document or folder of `pod`: its own list's if it has
/// one, else the nearest ancestor folder's that has one; the pod's root always answers.
///
/// `has_list` is asked about list names ([`acl_name`]) only, at most once for the resource and
/// once per ancestor folder, nearest first: depth + 1 lookups, whatever the pod's size.
pub fn governing_region(pod: &str, name: &str, mut has_list: impl FnMut(&str) -> bool) -> Region {
    let root = format!("{DOCUMENT_PREFIX}{pod}:path:");
    let Some(path) = name.strip_prefix(&root) else {
        return Region::Inherited(root);
    };
    // The root with a list is governed by its own; without one (a pod with no list at all) it
    // answers `inherited:` as it did before lists were read.
    if acl_name(name).is_some_and(|list| has_list(&list)) {
        return Region::Own(name.to_string());
    }
    let mut folder = parent(path);
    loop {
        let folder_name = format!("{root}{folder}");
        if folder.is_empty() || acl_name(&folder_name).is_some_and(|list| has_list(&list)) {
            return Region::Inherited(folder_name);
        }
        folder = parent(folder);
    }
}

/// The region that governs each of `folders`, the paths of the folders above one document from
/// the root down: [`governing_region`] of each, asking once per folder rather than once per
/// folder above each.
pub(crate) fn governing_regions(
    pod: &str,
    folders: &[&str],
    mut has_list: impl FnMut(&str) -> bool,
) -> Vec<Region> {
    let root = format!("{DOCUMENT_PREFIX}{pod}:path:");
    let mut nearest = root.clone();
    folders
        .iter()
        .map(|path| {
            let folder = format!("{root}{path}");
            if acl_name(&folder).is_some_and(|list| has_list(&list)) {
                nearest.clone_from(&folder);
                Region::Own(folder)
            } else {
                Region::Inherited(nearest.clone())
            }
        })
        .collect()
}

/// The path of the folder `path` is a member of: `a/b/` for `a/b/c` and for `a/b/c/`.
fn parent(path: &str) -> &str {
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    match trimmed.rfind('/') {
        Some(at) => &trimmed[..=at],
        None => "",
    }
}

/// Why a pod's lists give nobody anything until they are fixed. Each names the list and the
/// feature, never the agent asking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The list, or a group document it names, is larger than [`MAX_LIST_BYTES`], holds more
    /// than [`MAX_LIST_TRIPLES`] ([`MAX_GROUP_TRIPLES`]), or takes more than
    /// [`MAX_LIST_PARSED_BYTES`] ([`MAX_GROUP_PARSED_BYTES`]) once read.
    TooLarge { list: String },
    /// The list's Turtle does not parse.
    DoesNotParse { list: String, error: String },
    /// More than [`MAX_AUTHORIZATIONS_PER_LIST`] authorizations.
    TooManyAuthorizations { list: String },
    /// More than [`MAX_LISTS_PER_POD`] lists in the pod.
    TooManyLists { pod: String },
    /// A group with more than [`MAX_GROUP_MEMBERS`] members.
    TooManyMembers { list: String, group: String },
    /// A feature the note's table refuses, or one this host does not understand.
    Feature {
        list: String,
        authorization: String,
        feature: String,
    },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { list } => write!(f, "the access list {list} is too large"),
            Self::DoesNotParse { list, error } => {
                write!(f, "the access list {list} does not parse: {error}")
            }
            Self::TooManyAuthorizations { list } => write!(
                f,
                "the access list {list} holds more than {MAX_AUTHORIZATIONS_PER_LIST} authorizations"
            ),
            Self::TooManyLists { pod } => write!(
                f,
                "the pod {pod} holds more than {MAX_LISTS_PER_POD} access lists"
            ),
            Self::TooManyMembers { list, group } => write!(
                f,
                "the group {group} in the access list {list} has more than {MAX_GROUP_MEMBERS} members"
            ),
            Self::Feature {
                list,
                authorization,
                feature,
            } => write!(
                f,
                "the access list {list} uses {feature} in {authorization}, which this server refuses"
            ),
        }
    }
}

/// A list's or a group's content: Turtle to parse, or the triples a pod's store holds.
#[derive(Clone, Copy, Debug)]
pub enum Body<'a> {
    Turtle(&'a [u8]),
    Stored(&'a [Triple]),
}

/// What a group IRI in a list resolves to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Group {
    /// A group document in the same pod, by its document name, with its Turtle.
    SamePod { name: String, turtle: Vec<u8> },
    /// A group document in the same pod, by its document name, with its stored triples.
    Stored { name: String, triples: Vec<Triple> },
    /// Anything else: another origin, or a name that is not one of this pod's documents.
    Elsewhere,
}

/// One access list as it is handed to [`translate`].
#[derive(Clone, Debug)]
pub struct List<'a> {
    /// The document or folder the list governs, by its document name.
    pub subject: &'a str,
    /// The subject's address as the list spells it, the base its Turtle is read against
    /// (for example `https://pod.example/notes/`).
    pub subject_iri: &'a str,
    /// The list's content.
    pub body: Body<'a>,
}

/// What one list grants one agent, and the group documents it read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Translated {
    pub scopes: BTreeSet<String>,
    pub groups: BTreeSet<String>,
}

/// How much one list or group document may hold.
#[derive(Clone, Copy)]
pub(crate) struct Bound {
    pub(crate) triples: usize,
    pub(crate) bytes: usize,
}

pub(crate) const LIST_BOUND: Bound = Bound {
    triples: MAX_LIST_TRIPLES,
    bytes: MAX_LIST_PARSED_BYTES,
};
pub(crate) const GROUP_BOUND: Bound = Bound {
    triples: MAX_GROUP_TRIPLES,
    bytes: MAX_GROUP_PARSED_BYTES,
};

/// The triples read so far, kept within a [`Bound`].
pub(crate) struct Bounded {
    bound: Bound,
    bytes: usize,
    pub(crate) triples: Vec<Triple>,
}

impl Bounded {
    pub(crate) fn new(bound: Bound) -> Self {
        Self {
            bound,
            bytes: 0,
            triples: Vec::new(),
        }
    }

    /// Keep `triple`; `false` once the bound is passed, and nothing more should be read.
    pub(crate) fn push(&mut self, triple: Triple) -> bool {
        self.bytes = self.bytes.saturating_add(triple_cost(&triple));
        self.triples.push(triple);
        self.triples.len() <= self.bound.triples && self.bytes <= self.bound.bytes
    }
}

fn read<'a>(
    list: &str,
    base: &str,
    body: Body<'a>,
    bound: Bound,
) -> Result<Cow<'a, [Triple]>, Refusal> {
    match body {
        Body::Turtle(turtle) => parse(list, base, turtle, bound).map(Cow::Owned),
        Body::Stored(triples)
            if triples.len() > bound.triples
                || triples
                    .iter()
                    .map(triple_cost)
                    .fold(0, usize::saturating_add)
                    > bound.bytes =>
        {
            Err(Refusal::TooLarge {
                list: list.to_string(),
            })
        }
        Body::Stored(triples) => Ok(Cow::Borrowed(triples)),
    }
}

fn parse(list: &str, base: &str, turtle: &[u8], bound: Bound) -> Result<Vec<Triple>, Refusal> {
    let too_large = || Refusal::TooLarge {
        list: list.to_string(),
    };
    let does_not_parse = |error: String| Refusal::DoesNotParse {
        list: list.to_string(),
        error,
    };
    if turtle.len() > MAX_LIST_BYTES {
        return Err(too_large());
    }
    ikigai_rdf::check_turtle_nesting(&String::from_utf8_lossy(turtle), "acl")
        .map_err(|e| does_not_parse(e.to_string()))?;
    // The parser resolves and keeps every declaration before it gives a triple.
    if !declares_at_most(turtle, base, bound.bytes) {
        return Err(too_large());
    }
    let parser = RdfParser::from_format(RdfFormat::Turtle)
        .with_base_iri(base)
        .map_err(|e| does_not_parse(e.to_string()))?;
    let mut read = Bounded::new(bound);
    for quad in parser.for_slice(turtle) {
        let quad = quad.map_err(|e| does_not_parse(e.to_string()))?;
        if !read.push(Triple::from(quad)) {
            return Err(too_large());
        }
    }
    Ok(read.triples)
}

fn subject_text(subject: &NamedOrBlankNode) -> String {
    subject.to_string()
}

fn iri(term: &Term) -> Option<&str> {
    match term {
        Term::NamedNode(node) => Some(node.as_str()),
        _ => None,
    }
}

/// Translate one list for `agent`, exactly as the note's table says. Any refused or not
/// understood feature refuses the whole list by name; an `acl:mode` outside the four is
/// ignored (WAC 1.0, section 7.2).
pub fn translate(
    list: &List<'_>,
    agent: Agent<'_>,
    group: &dyn Fn(&str) -> Group,
) -> Result<Translated, Refusal> {
    translate_with(list, agent, &mut Groups::new(agent, group))
}

fn translate_with(
    list: &List<'_>,
    agent: Agent<'_>,
    groups: &mut Groups<'_>,
) -> Result<Translated, Refusal> {
    let list_name = acl_name(list.subject).unwrap_or_else(|| format!("{ACL_PREFIX}?"));
    let triples = read(&list_name, list.subject_iri, list.body, LIST_BOUND)?;
    let refuse = |authorization: &str, feature: &str| Refusal::Feature {
        list: list_name.clone(),
        authorization: authorization.to_string(),
        feature: feature.to_string(),
    };

    // An authorization is a subject typed acl:Authorization. A subject that uses an acl:
    // predicate without that type is not understood, and refused.
    let mut authorizations: Vec<&NamedOrBlankNode> = Vec::new();
    let mut about: HashMap<&NamedOrBlankNode, Vec<&Triple>> = HashMap::new();
    for triple in triples.iter() {
        if triple.predicate.as_str() == RDF_TYPE
            && iri(&triple.object) == Some(AUTHORIZATION)
            && !about.contains_key(&triple.subject)
        {
            if authorizations.len() == MAX_AUTHORIZATIONS_PER_LIST {
                return Err(Refusal::TooManyAuthorizations { list: list_name });
            }
            about.insert(&triple.subject, Vec::new());
            authorizations.push(&triple.subject);
        }
    }
    for triple in triples.iter() {
        if !triple.predicate.as_str().starts_with(ACL) {
            continue;
        }
        match about.get_mut(&triple.subject) {
            Some(properties) => properties.push(triple),
            None => {
                return Err(refuse(
                    &subject_text(&triple.subject),
                    "an acl: property outside an acl:Authorization",
                ))
            }
        }
    }

    let mut out = Translated::default();
    for auth in authorizations {
        let name = subject_text(auth);
        let mut matches = false;
        let mut modes = Vec::new();
        let mut regions = Vec::new();
        for quad in &about[auth] {
            let predicate = quad.predicate.as_str();
            let Some(local) = predicate.strip_prefix(ACL) else {
                continue;
            };
            match local {
                "agent" => {
                    let webid = iri(&quad.object).ok_or_else(|| refuse(&name, "acl:agent"))?;
                    matches |= agent == Agent::WebId(webid);
                }
                "agentClass" => match iri(&quad.object) {
                    Some(FOAF_AGENT) => matches = true,
                    Some(class) if class == format!("{ACL}AuthenticatedAgent") => {
                        matches |= matches!(agent, Agent::WebId(_));
                    }
                    _ => return Err(refuse(&name, "an acl:agentClass this server does not know")),
                },
                "agentGroup" => {
                    let at = iri(&quad.object).ok_or_else(|| refuse(&name, "acl:agentGroup"))?;
                    match groups.has(&list_name, at)? {
                        Some((doc, member)) => {
                            out.groups.insert(doc);
                            matches |= member;
                        }
                        None => return Err(refuse(&name, "acl:agentGroup in another pod")),
                    }
                }
                "accessTo" | "default" => {
                    let target = iri(&quad.object);
                    if target != Some(list.subject_iri) {
                        return Err(refuse(
                            &name,
                            &format!("acl:{local} naming another resource"),
                        ));
                    }
                    let folder = crate::document::containment_name(list.subject).is_some();
                    if local == "default" && !folder {
                        return Err(refuse(
                            &name,
                            "acl:default on a resource that is not a folder",
                        ));
                    }
                    regions.push(if local == "accessTo" {
                        Region::Own(list.subject.to_string())
                    } else {
                        Region::Inherited(list.subject.to_string())
                    });
                }
                "mode" => match iri(&quad.object).and_then(|m| m.strip_prefix(ACL)) {
                    Some("Read") => modes.push(Mode::Read),
                    Some("Append") => modes.push(Mode::Append),
                    Some("Write") => modes.push(Mode::Write),
                    Some("Control") => modes.push(Mode::Control),
                    // WAC 1.0, section 7.2: an unknown mode is processed as if not present.
                    _ => {}
                },
                "origin" => return Err(refuse(&name, "acl:origin")),
                "condition" => return Err(refuse(&name, "acl:condition")),
                _ => return Err(refuse(&name, &format!("acl:{local}"))),
            }
        }
        if matches {
            for region in &regions {
                for mode in &modes {
                    out.scopes.insert(region.scope(*mode));
                    // Write includes Append (WAC 1.0, section 5.3); `permits` also says so.
                    if *mode == Mode::Write {
                        out.scopes.insert(region.scope(Mode::Append));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// The groups one composition has read, each document once however many lists, authorizations
/// and fragments name it: a list may name 4096 groups, a group may hold 16384 triples, and a
/// pod may hold 1024 lists.
struct Groups<'a> {
    agent: Agent<'a>,
    group: &'a dyn Fn(&str) -> Group,
    /// By the document's address; `None` for one that is not in this pod.
    read: HashMap<String, Option<GroupDocument>>,
}

struct GroupDocument {
    name: String,
    /// How many members each group in the document has, and whether the agent is one.
    groups: HashMap<String, (usize, bool)>,
}

impl<'a> Groups<'a> {
    fn new(agent: Agent<'a>, group: &'a dyn Fn(&str) -> Group) -> Self {
        Self {
            agent,
            group,
            read: HashMap::new(),
        }
    }

    /// The document the group `at` is in and whether the agent is a member (`vcard:hasMember`
    /// of the group's own IRI); `None` for a group that is not in this pod.
    fn has(&mut self, list: &str, at: &str) -> Result<Option<(String, bool)>, Refusal> {
        let address = at.split('#').next().unwrap_or(at);
        if !self.read.contains_key(address) {
            let read = self.load(at, address)?;
            self.read.insert(address.to_string(), read);
        }
        let Some(document) = &self.read[address] else {
            return Ok(None);
        };
        let (members, member) = document.groups.get(at).copied().unwrap_or_default();
        if members > MAX_GROUP_MEMBERS {
            return Err(Refusal::TooManyMembers {
                list: list.to_string(),
                group: at.to_string(),
            });
        }
        Ok(Some((document.name.clone(), member)))
    }

    fn load(&self, at: &str, address: &str) -> Result<Option<GroupDocument>, Refusal> {
        let found = (self.group)(at);
        let (name, body) = match &found {
            Group::SamePod { name, turtle } => (name, Body::Turtle(turtle)),
            Group::Stored { name, triples } => (name, Body::Stored(triples)),
            Group::Elsewhere => return Ok(None),
        };
        let triples = read(name, address, body, GROUP_BOUND)?;
        let mut members: HashMap<&str, HashSet<&str>> = HashMap::new();
        for triple in triples.iter() {
            if triple.predicate.as_str() != VCARD_HAS_MEMBER {
                continue;
            }
            if let (NamedOrBlankNode::NamedNode(group), Some(member)) =
                (&triple.subject, iri(&triple.object))
            {
                members.entry(group.as_str()).or_default().insert(member);
            }
        }
        let groups = members
            .into_iter()
            .map(|(group, members)| {
                let member = matches!(self.agent, Agent::WebId(webid) if members.contains(webid));
                (group.to_string(), (members.len(), member))
            })
            .collect();
        Ok(Some(GroupDocument {
            name: name.clone(),
            groups,
        }))
    }
}

/// The grant composition for one agent of one pod: the scopes every list grants, the names it
/// depends on, and why it failed closed, if it did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grant {
    pub scopes: BTreeSet<String>,
    /// `urn:solid:acl:pod:{pod}` and each group document read.
    pub depends_on: BTreeSet<String>,
    /// The first refusal met: while it stands, `scopes` is empty but for the owner's Control.
    pub refused: Option<Refusal>,
}

/// Translate every list of `pod` for `agent`. One list that is refused gives nobody anything
/// in the pod; then, if `owner`, Control on every region of the pod is added after the
/// narrowing, whatever the lists say. It gives neither Read nor Write.
///
/// `owner` is for a verified WebID that the storage record names; it is ignored for
/// [`Agent::Public`].
pub fn compose(
    pod: &str,
    lists: &[List<'_>],
    agent: Agent<'_>,
    owner: bool,
    group: &dyn Fn(&str) -> Group,
) -> Grant {
    let mut composition = Composition::new(pod, agent, group);
    if lists.len() > MAX_LISTS_PER_POD {
        composition.too_many_lists();
    }
    for list in lists {
        if !composition.add(list) {
            break;
        }
    }
    composition.finish(owner, lists.iter().map(|list| list.subject))
}

/// [`compose`], one list at a time, so that a pod's lists are never all in memory at once.
pub(crate) struct Composition<'a> {
    pod: &'a str,
    agent: Agent<'a>,
    groups: Groups<'a>,
    grant: Grant,
}

impl<'a> Composition<'a> {
    pub(crate) fn new(pod: &'a str, agent: Agent<'a>, group: &'a dyn Fn(&str) -> Group) -> Self {
        let mut grant = Grant::default();
        grant.depends_on.insert(crate::document::acl_thread(pod));
        Self {
            pod,
            agent,
            groups: Groups::new(agent, group),
            grant,
        }
    }

    pub(crate) fn too_many_lists(&mut self) {
        self.grant.refused = Some(Refusal::TooManyLists {
            pod: self.pod.to_string(),
        });
    }

    /// Add what `list` grants; `false` once the composition is refused, and no other list
    /// can change it.
    pub(crate) fn add(&mut self, list: &List<'_>) -> bool {
        if self.grant.refused.is_some() {
            return false;
        }
        match translate_with(list, self.agent, &mut self.groups) {
            Ok(translated) => {
                self.grant.scopes.extend(translated.scopes);
                self.grant.depends_on.extend(translated.groups);
            }
            Err(refusal) => self.grant.refused = Some(refusal),
        }
        self.grant.refused.is_none()
    }

    /// The grant; `subjects` names what every list of the pod governs, each of them, also
    /// past [`MAX_LISTS_PER_POD`].
    pub(crate) fn finish<'s>(
        mut self,
        owner: bool,
        subjects: impl Iterator<Item = &'s str>,
    ) -> Grant {
        if self.grant.refused.is_some() {
            self.grant.scopes.clear();
        }
        if owner && self.agent != Agent::Public {
            self.grant.scopes.extend(control_on(self.pod, subjects));
        }
        self.grant
    }
}

/// Control on every region of `pod`: `own:` and `inherited:` for the root and for each
/// subject that has a list. Every resource's governing region is one of these.
pub fn owner_control(pod: &str, lists: &[List<'_>]) -> BTreeSet<String> {
    control_on(pod, lists.iter().map(|list| list.subject))
}

fn control_on<'s>(pod: &str, subjects: impl Iterator<Item = &'s str>) -> BTreeSet<String> {
    std::iter::once(format!("{DOCUMENT_PREFIX}{pod}:path:"))
        .chain(subjects.map(str::to_string))
        .flat_map(|subject| {
            [
                Region::Own(subject.clone()).scope(Mode::Control),
                Region::Inherited(subject).scope(Mode::Control),
            ]
        })
        .collect()
}

/// Every region that could govern `name`, whatever lists the pod holds: its own, and
/// `inherited:` each folder above it up to the root (and the root's own, for the root).
/// A capability that permits a mode on none of these is refused before any store is opened,
/// so the refusal cannot depend on what the pod holds.
pub fn candidate_regions(pod: &str, name: &str) -> Vec<Region> {
    let root = format!("{DOCUMENT_PREFIX}{pod}:path:");
    let mut out = vec![Region::Own(name.to_string())];
    let Some(path) = name.strip_prefix(&root) else {
        out.push(Region::Inherited(root));
        return out;
    };
    let mut folder = parent(path);
    if path.is_empty() {
        out.push(Region::Inherited(root));
        return out;
    }
    loop {
        out.push(Region::Inherited(format!("{root}{folder}")));
        if folder.is_empty() {
            return out;
        }
        folder = parent(folder);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folders_above_a_document_have_the_regions_each_has_alone() {
        let folders = ["", "a/", "a/b/", "a/b/c/", "a/b/c/d/"];
        let name = |path: &str| format!("{DOCUMENT_PREFIX}alice:path:{path}");
        for lists in 0..1u32 << folders.len() {
            let has = |list: &str| {
                folders.iter().enumerate().any(|(i, path)| {
                    lists & (1 << i) != 0 && acl_name(&name(path)).as_deref() == Some(list)
                })
            };
            let each: Vec<Region> = folders
                .iter()
                .map(|path| governing_region("alice", &name(path), has))
                .collect();
            assert_eq!(governing_regions("alice", &folders, has), each, "{lists:b}");
        }
    }
}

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

use std::collections::{BTreeSet, HashSet};

use oxrdf::{NamedOrBlankNode, Quad, Term, Triple};
use oxrdfio::{RdfFormat, RdfParser};

use crate::document::{acl_name, Mode, Region, ACL_PREFIX, DOCUMENT_PREFIX};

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

const ACL: &str = "http://www.w3.org/ns/auth/acl#";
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
    /// The list is larger than [`MAX_LIST_BYTES`] or holds more than [`MAX_LIST_TRIPLES`].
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

fn read(
    list: &str,
    base: &str,
    body: Body<'_>,
    max_triples: usize,
) -> Result<Vec<Triple>, Refusal> {
    match body {
        Body::Turtle(turtle) => Ok(parse(list, base, turtle, max_triples)?
            .into_iter()
            .map(Triple::from)
            .collect()),
        Body::Stored(triples) if triples.len() > max_triples => Err(Refusal::TooLarge {
            list: list.to_string(),
        }),
        Body::Stored(triples) => Ok(triples.to_vec()),
    }
}

fn parse(list: &str, base: &str, turtle: &[u8], max_triples: usize) -> Result<Vec<Quad>, Refusal> {
    if turtle.len() > MAX_LIST_BYTES {
        return Err(Refusal::TooLarge {
            list: list.to_string(),
        });
    }
    ikigai_rdf::check_turtle_nesting(&String::from_utf8_lossy(turtle), "acl").map_err(|e| {
        Refusal::DoesNotParse {
            list: list.to_string(),
            error: e.to_string(),
        }
    })?;
    let parser = RdfParser::from_format(RdfFormat::Turtle)
        .with_base_iri(base)
        .map_err(|e| Refusal::DoesNotParse {
            list: list.to_string(),
            error: e.to_string(),
        })?;
    let mut quads = Vec::new();
    for quad in parser.for_slice(turtle) {
        let quad = quad.map_err(|e| Refusal::DoesNotParse {
            list: list.to_string(),
            error: e.to_string(),
        })?;
        quads.push(quad);
        if quads.len() > max_triples {
            return Err(Refusal::TooLarge {
                list: list.to_string(),
            });
        }
    }
    Ok(quads)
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
    let list_name = acl_name(list.subject).unwrap_or_else(|| format!("{ACL_PREFIX}?"));
    let quads = read(&list_name, list.subject_iri, list.body, MAX_LIST_TRIPLES)?;
    let refuse = |authorization: &str, feature: &str| Refusal::Feature {
        list: list_name.clone(),
        authorization: authorization.to_string(),
        feature: feature.to_string(),
    };

    // An authorization is a subject typed acl:Authorization. A subject that uses an acl:
    // predicate without that type is not understood, and refused.
    let authorizations: Vec<NamedOrBlankNode> = {
        let mut typed: Vec<NamedOrBlankNode> = Vec::new();
        for quad in &quads {
            if quad.predicate.as_str() == RDF_TYPE
                && iri(&quad.object) == Some(&format!("{ACL}Authorization"))
                && !typed.contains(&quad.subject)
            {
                typed.push(quad.subject.clone());
            }
        }
        for quad in &quads {
            if quad.predicate.as_str().starts_with(ACL) && !typed.contains(&quad.subject) {
                return Err(refuse(
                    &subject_text(&quad.subject),
                    "an acl: property outside an acl:Authorization",
                ));
            }
        }
        typed
    };
    if authorizations.len() > MAX_AUTHORIZATIONS_PER_LIST {
        return Err(Refusal::TooManyAuthorizations { list: list_name });
    }

    let mut out = Translated::default();
    for auth in &authorizations {
        let name = subject_text(auth);
        let mut matches = false;
        let mut modes = Vec::new();
        let mut regions = Vec::new();
        for quad in quads.iter().filter(|q| &q.subject == auth) {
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
                    match group(at) {
                        found @ (Group::SamePod { .. } | Group::Stored { .. }) => {
                            let (doc, members) = match &found {
                                Group::SamePod { name, turtle } => (
                                    name.clone(),
                                    members(&list_name, at, name, Body::Turtle(turtle))?,
                                ),
                                Group::Stored { name, triples } => (
                                    name.clone(),
                                    members(&list_name, at, name, Body::Stored(triples))?,
                                ),
                                Group::Elsewhere => unreachable!(),
                            };
                            out.groups.insert(doc);
                            if let Agent::WebId(webid) = agent {
                                matches |= members.contains(webid);
                            }
                        }
                        Group::Elsewhere => {
                            return Err(refuse(&name, "acl:agentGroup in another pod"))
                        }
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
                    let folder = list.subject.ends_with(":path:") || list.subject.ends_with('/');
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

/// A group document's members (`vcard:hasMember` of the group's own IRI), bounded.
fn members(
    list: &str,
    group_iri: &str,
    doc: &str,
    body: Body<'_>,
) -> Result<HashSet<String>, Refusal> {
    let base = group_iri.split('#').next().unwrap_or(group_iri);
    let quads = read(doc, base, body, MAX_GROUP_TRIPLES)?;
    let mut out = HashSet::new();
    for quad in quads {
        if quad.predicate.as_str() == VCARD_HAS_MEMBER
            && matches!(&quad.subject, NamedOrBlankNode::NamedNode(n) if n.as_str() == group_iri)
        {
            if let Some(member) = iri(&quad.object) {
                out.insert(member.to_string());
                if out.len() > MAX_GROUP_MEMBERS {
                    return Err(Refusal::TooManyMembers {
                        list: list.to_string(),
                        group: group_iri.to_string(),
                    });
                }
            }
        }
    }
    Ok(out)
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
pub fn compose(
    pod: &str,
    lists: &[List<'_>],
    agent: Agent<'_>,
    owner: bool,
    group: &dyn Fn(&str) -> Group,
) -> Grant {
    let mut grant = Grant::default();
    grant.depends_on.insert(crate::document::acl_thread(pod));
    let result = if lists.len() > MAX_LISTS_PER_POD {
        Err(Refusal::TooManyLists {
            pod: pod.to_string(),
        })
    } else {
        lists.iter().try_for_each(|list| {
            let translated = translate(list, agent, group)?;
            grant.scopes.extend(translated.scopes);
            grant.depends_on.extend(translated.groups);
            Ok(())
        })
    };
    if let Err(refusal) = result {
        grant.scopes.clear();
        grant.refused = Some(refusal);
    }
    if owner {
        grant.scopes.extend(owner_control(pod, lists));
    }
    grant
}

/// Control on every region of `pod`: `own:` and `inherited:` for the root and for each
/// subject that has a list. Every resource's governing region is one of these.
pub fn owner_control(pod: &str, lists: &[List<'_>]) -> BTreeSet<String> {
    let root = format!("{DOCUMENT_PREFIX}{pod}:path:");
    std::iter::once(root.as_str())
        .chain(lists.iter().map(|list| list.subject))
        .flat_map(|subject| {
            [
                Region::Own(subject.to_string()).scope(Mode::Control),
                Region::Inherited(subject.to_string()).scope(Mode::Control),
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

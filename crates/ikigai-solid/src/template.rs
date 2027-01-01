//! A new pod's first files (build item B13, the note's decision 20): a profile, a private
//! preferences file, a public and a private type index
//! ([Type Indexes](https://solid.github.io/type-indexes/)), and the access lists that make the
//! profile and the public index readable by anyone and everything else the owner's alone.
//! [`crate::document::Documents::start_pod`] writes them in one store update.
//!
//! **The template is data.** [`Template::from_json`] reads an operator's own, at most
//! [`MAX_TEMPLATE_BYTES`] (checked before it is parsed) and [`MAX_TEMPLATE_DOCUMENTS`]
//! documents; [`Template::standard`] is the one this crate ships, [`STANDARD`]. Its JSON:
//!
//! ```json
//! { "format": 1,
//!   "documents": [ { "path": "profile/card", "turtle": "…" },
//!                  { "path": "profile/card.acl", "turtle": "…" } ] }
//! ```
//!
//! Each `path` is relative to the pod's root; one ending in `.acl` is the access list of the
//! document without it, `.acl` alone the root's. Each body is Turtle, parsed with the
//! document's own address as its base, so `<card>` and, from `profile/card`,
//! `<../settings/prefs.ttl>` name the pod's own documents. A link is always relative to the
//! document that holds it, never to the host's root: where pods share a host, a pod's root is
//! `https://home.example/alice/`, and `</settings/prefs.ttl>` would leave the pod. The owner's
//! WebID is written [`OWNER`] (`<urn:solid:template:owner>`): it is replaced, term by term after
//! the parse and never in the text, by the owner's WebID, where it is a subject or an object.
//! A body that still holds it after that, in any position or spelling, is refused.
//!
//! Before the pod's store is opened, a start also runs every access list of the template
//! through the composition a pod's grant is made by, for the owner and without the Control the
//! storage record gives: a template whose lists the server refuses, that has no list for the
//! root, or whose root list does not give the owner Control, is refused.

use ikigai_core::{Error, Result};
use oxrdf::{NamedNode, NamedOrBlankNode, Term, Triple};
use serde_json::Value;

/// The IRI a template writes where the owner's WebID goes.
pub const OWNER: &str = "urn:solid:template:owner";

/// The template formats this build reads.
pub const FORMAT: u64 = 1;

/// The most bytes a template's JSON may take; a longer one is not read.
pub const MAX_TEMPLATE_BYTES: usize = 256 << 10;

/// The most documents, access lists included, a template may hold.
pub const MAX_TEMPLATE_DOCUMENTS: usize = 64;

/// One document of a template: its path under the pod's root and its Turtle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub turtle: String,
}

/// A new pod's first files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pub documents: Vec<Entry>,
}

fn invalid(detail: String) -> Error {
    Error::InvalidArgument {
        name: "template".to_string(),
        detail,
    }
}

impl Template {
    /// The template this crate ships, [`STANDARD`].
    pub fn standard() -> Self {
        Self::from_json(STANDARD.as_bytes()).expect("the shipped template reads")
    }

    /// Read an operator's template. Refused, in a sentence, when it is longer than
    /// [`MAX_TEMPLATE_BYTES`], is not JSON, is in a newer format than [`FORMAT`], holds more
    /// than [`MAX_TEMPLATE_DOCUMENTS`] documents, a path twice, or an entry that is not a
    /// `path` and a `turtle` string.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_TEMPLATE_BYTES {
            return Err(invalid(format!(
                "too long: a template may take at most {MAX_TEMPLATE_BYTES} bytes, and this one \
                 takes {}",
                bytes.len()
            )));
        }
        // serde_json refuses nesting deeper than 128 by itself.
        let value: Value = serde_json::from_slice(bytes)
            .map_err(|e| invalid(format!("the template is not JSON: {e}")))?;
        match value.get("format").and_then(Value::as_u64) {
            Some(FORMAT) => {}
            Some(format) => {
                return Err(invalid(format!(
                    "the template is in format {format}, and this server reads format {FORMAT}"
                )))
            }
            None => return Err(invalid("the template has no `format`".to_string())),
        }
        let entries = value
            .get("documents")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("the template has no `documents` list".to_string()))?;
        too_many(entries.len())?;
        let mut documents: Vec<Entry> = Vec::with_capacity(entries.len());
        for (i, entry) in entries.iter().enumerate() {
            let text = |key: &str| entry.get(key).and_then(Value::as_str).map(str::to_string);
            let (Some(path), Some(turtle)) = (text("path"), text("turtle")) else {
                return Err(invalid(format!(
                    "document {} of the template is not a `path` and a `turtle` string",
                    i + 1
                )));
            };
            documents.push(Entry { path, turtle });
        }
        let template = Self { documents };
        template.check()?;
        Ok(template)
    }

    /// The bounds [`from_json`](Self::from_json) keeps, for a template built in Rust too: at
    /// most [`MAX_TEMPLATE_DOCUMENTS`] documents, and no path twice.
    pub(crate) fn check(&self) -> Result<()> {
        too_many(self.documents.len())?;
        let mut seen = std::collections::HashSet::new();
        for entry in &self.documents {
            if !seen.insert(entry.path.as_str()) {
                return Err(invalid(format!(
                    "the template holds the path {:?} more than once",
                    entry.path
                )));
            }
        }
        Ok(())
    }
}

fn too_many(documents: usize) -> Result<()> {
    if documents > MAX_TEMPLATE_DOCUMENTS {
        return Err(invalid(format!(
            "the template holds {documents} documents, and at most {MAX_TEMPLATE_DOCUMENTS} are \
             read"
        )));
    }
    Ok(())
}

/// Whether `iri` is the owner's placeholder, or another IRI of it: the `urn:` scheme and the
/// `solid` namespace are any case (RFC 8141, section 3.1), and a fragment, a query or a name
/// below it is still the placeholder, left where it was not replaced. A longer word is not.
fn is_placeholder(iri: &str) -> bool {
    iri.get(..OWNER.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(OWNER))
        && matches!(
            iri.as_bytes().get(OWNER.len()),
            None | Some(b'#' | b'?' | b'/' | b':')
        )
}

fn term_holds_placeholder(term: &Term) -> bool {
    match term {
        Term::NamedNode(node) => is_placeholder(node.as_str()),
        Term::Literal(literal) => is_placeholder(literal.datatype().as_str()),
        Term::Triple(triple) => holds_placeholder(triple),
        Term::BlankNode(_) => false,
    }
}

/// Whether `triple` still holds the owner's placeholder anywhere: as its subject, its
/// predicate, its object, a literal's datatype, or inside a triple term.
pub(crate) fn holds_placeholder(triple: &Triple) -> bool {
    matches!(&triple.subject, NamedOrBlankNode::NamedNode(node) if is_placeholder(node.as_str()))
        || is_placeholder(triple.predicate.as_str())
        || term_holds_placeholder(&triple.object)
}

/// Replace [`OWNER`] by `owner` wherever it is a subject or an object.
pub(crate) fn with_owner(triples: Vec<Triple>, owner: &NamedNode) -> Vec<Triple> {
    let swap = |node: NamedNode| {
        if node.as_str() == OWNER {
            owner.clone()
        } else {
            node
        }
    };
    triples
        .into_iter()
        .map(|triple| {
            let subject = match triple.subject {
                NamedOrBlankNode::NamedNode(node) => NamedOrBlankNode::NamedNode(swap(node)),
                other => other,
            };
            let object = match triple.object {
                Term::NamedNode(node) => Term::NamedNode(swap(node)),
                other => other,
            };
            Triple::new(subject, triple.predicate, object)
        })
        .collect()
}

/// The template this crate ships: the profile and the public type index are readable by
/// anyone, everything else by the owner alone (the root's list, which every document without
/// one of its own inherits). The profile links the preferences file and the public index; the
/// preferences file links the private index.
pub const STANDARD: &str = r##"{
  "format": 1,
  "documents": [
    { "path": ".acl",
      "turtle": "@prefix acl: <http://www.w3.org/ns/auth/acl#>.\n<#owner> a acl:Authorization;\n  acl:agent <urn:solid:template:owner>;\n  acl:accessTo <./>;\n  acl:default <./>;\n  acl:mode acl:Read, acl:Write, acl:Control.\n" },
    { "path": "profile/card",
      "turtle": "@prefix foaf: <http://xmlns.com/foaf/0.1/>.\n@prefix pim: <http://www.w3.org/ns/pim/space#>.\n@prefix solid: <http://www.w3.org/ns/solid/terms#>.\n<> a foaf:PersonalProfileDocument;\n  foaf:maker <urn:solid:template:owner>;\n  foaf:primaryTopic <urn:solid:template:owner>.\n<urn:solid:template:owner> a foaf:Person;\n  pim:storage <../>;\n  pim:preferencesFile <../settings/prefs.ttl>;\n  solid:publicTypeIndex <../settings/publicTypeIndex.ttl>.\n" },
    { "path": "profile/card.acl",
      "turtle": "@prefix acl: <http://www.w3.org/ns/auth/acl#>.\n@prefix foaf: <http://xmlns.com/foaf/0.1/>.\n<#owner> a acl:Authorization;\n  acl:agent <urn:solid:template:owner>;\n  acl:accessTo <card>;\n  acl:mode acl:Read, acl:Write, acl:Control.\n<#public> a acl:Authorization;\n  acl:agentClass foaf:Agent;\n  acl:accessTo <card>;\n  acl:mode acl:Read.\n" },
    { "path": "settings/prefs.ttl",
      "turtle": "@prefix pim: <http://www.w3.org/ns/pim/space#>.\n@prefix solid: <http://www.w3.org/ns/solid/terms#>.\n<> a pim:ConfigurationFile.\n<urn:solid:template:owner> solid:privateTypeIndex <privateTypeIndex.ttl>.\n" },
    { "path": "settings/publicTypeIndex.ttl",
      "turtle": "@prefix solid: <http://www.w3.org/ns/solid/terms#>.\n<> a solid:TypeIndex, solid:ListedDocument.\n" },
    { "path": "settings/publicTypeIndex.ttl.acl",
      "turtle": "@prefix acl: <http://www.w3.org/ns/auth/acl#>.\n@prefix foaf: <http://xmlns.com/foaf/0.1/>.\n<#owner> a acl:Authorization;\n  acl:agent <urn:solid:template:owner>;\n  acl:accessTo <publicTypeIndex.ttl>;\n  acl:mode acl:Read, acl:Write, acl:Control.\n<#public> a acl:Authorization;\n  acl:agentClass foaf:Agent;\n  acl:accessTo <publicTypeIndex.ttl>;\n  acl:mode acl:Read.\n" },
    { "path": "settings/privateTypeIndex.ttl",
      "turtle": "@prefix solid: <http://www.w3.org/ns/solid/terms#>.\n<> a solid:TypeIndex, solid:UnlistedDocument.\n" }
  ]
}"##;

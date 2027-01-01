# Changelog

Every change someone running or mounting this server would notice goes here, newest first, under
the release that carries it.

## Unreleased

- **A new pod starts with a profile, preferences and type indexes** (build item B13, ledger
  #5443; new module `ikigai_solid::template`). `Documents::start_pod(pod, owner, &template)`
  names the owner in the pod's storage record and writes the template's documents, their access
  lists and the folders above them in one store update. `Template::standard()` holds a profile
  (`/profile/card`, linking `pim:preferencesFile` and `solid:publicTypeIndex`), a preferences
  file (`/settings/prefs.ttl`, linking `solid:privateTypeIndex`), a public and a private
  [type index](https://solid.github.io/type-indexes/), and the root's access list. The profile
  and the public index are readable by anyone; everything else is the owner's alone. The
  template is data: `Template::from_json` reads an operator's own (at most 256 KiB and 64
  documents; the owner's WebID written `<urn:solid:template:owner>`). A pod that holds anything
  but its empty root is refused, `conflict:`, with nothing changed; a template that does not
  parse, or an update that fails part way (the size limit included), leaves no documents and the
  record's owner as it was. Every link in the shipped template is relative to its own document
  (`<../settings/prefs.ttl>`, `pim:storage <../>`), so it stays in the pod where pods share a
  host. Before the store is opened, a start refuses a template whose access lists the server
  would refuse, that has no root list or whose root list does not give the owner Control; a
  body the door would refuse (`ldp:contains` about a folder, one that cannot be served as
  JSON-LD); a body that still holds the owner's placeholder; and, for a template built in Rust
  too, more than 64 documents or a path twice. New sentences are in `ACCESSIBILITY.md`.
- **Each pod has a storage record, a size limit and a storage description** (build item B8,
  ledger #5436; new module `ikigai_solid::storage`). The record, `urn:solid:storage:pod:{pod}`,
  is a file beside the pod's store, `storage.json`: format `1`, the owner's WebID, the size
  limit, the root address and host names (one canonical), the machine and the store. It is read
  before the store opens; a newer `format` is refused in a sentence naming both, with nothing of
  the pod opened or made, and a record that does not read is refused too. A pod stored before
  the record gets one once, in one step, with no owner and the default limit
  (`Limits::pod_bytes`, 1 GiB). The operator writes it with `Documents::set_owner` (a WebID over
  512 bytes, or not an absolute IRI, is refused) and `Documents::set_limit`, and names the
  machine with `Documents::on_machine`. **`Documents::grant` no longer takes `owner`**: the
  owner is the record's. Every write is counted against the limit in its own store update,
  before it is committed: the document, a stored file's bytes, access lists and every folder the
  write makes, so a deep, long name is counted for each folder name it stores. A write past the
  limit is refused, `over budget:`, and writes nothing; a delete gives its room back. The count
  (`Documents::used`) is worked out from the store by the first write after it opens, never
  written down. A pod that already holds more than the default limit keeps it, and refuses to
  grow until `Documents::set_limit`. The storage description,
  `urn:solid:storage-description:pod:{pod}`, serves the root as a `pim:Storage`, its owner and
  its limit, and, to a caller with Control on the root, what the pod holds and why its access
  lists give nobody anything. `Documents::links` gives the door each answer's `Link` relations.
  `Limits` has a new field, `pod_bytes`. New sentences are in `ACCESSIBILITY.md`.
- **A refused write or delete keeps what the kernel cached** (ledger #5436). Every refusal of a
  `Sink` or a `Delete`, by the document, folder-list, addition or description endpoint, now calls
  `Invocation::nothing_written`.
- A write through one kernel now ends what every other kernel mounting the same pods cached on
  the document's name (ledger #5544). Every `Sink` that writes and every `Delete` that deletes
  now gives `Documents::on_cut` the document's own name as well, a replace included; before,
  only an addition did, and the kernel that took the write cut the name only in itself. A
  cached absence of a document, and a cached folder whose own triples were replaced, no longer
  outlive the write in another kernel. The kernel that took the write cuts the name twice: one
  more cut of a thread per write. The documentation of `on_cut` lists every name it is given.
- **Access lists are read and enforced** (ledger #5432, part 1 of 3; new module
  `ikigai_solid::acl`). A document or folder with its own access list,
  `urn:solid:acl:pod:{pod}:path:{path}`, is governed by it (`own:`); any other by the nearest
  folder above it that has one (`inherited:`); the root otherwise. Every read, write, delete,
  addition and folder list now checks that region, after a check before any store is opened that
  the caller holds the mode on some region that could govern the name. **A pod with no list
  behaves as before**; in a pod with lists, a scope on the root's `inherited:` region no longer
  reaches below a folder with a list of its own. `acl::translate` reads one list's Turtle
  (at most 256 KiB, 4096 triples and 256 authorizations) for one agent; `acl::compose` reads
  every list of a pod (at most 1024), fails the whole pod closed on any list that does not parse
  or uses a refused feature, any `acl:condition` included, and adds the owner's Control on every
  region. `acl::grant_name` names the composition, and `Documents::grant` works it out from the pod's
  store (its lists, one at a time, and each group document of the same pod they name, once),
  kept until any write or delete in the pod and no longer than its store is open, at most
  65,536 scopes for each pod; what a list or a group takes once read is bounded too
  (4 MiB and 16 MiB). A write or a delete is checked again when its body has arrived, and a
  folder's cached answers depend on the pod's access lists. It is not served as a resource yet, and the door must pass `owner` only
  from the storage record. Nothing can write a list through the server
  yet (part 2). New sentences are in `ACCESSIBILITY.md`.
- Adding to a folder under a name the server chooses (`ikigai_solid::document`, build item B3,
  part 2, ledger #5520). A new name, `urn:solid:addition:pod:{pod}:path:{folder}`
  (`document::addition_name`): `Sink` on it writes a new document in the existing folder and
  answers `created {name}` (`document::created_name`). The name is the folder's and 128 random
  bits in lower-case base32, or the `slug` argument when it is one safe segment, free with and
  without a final slash, and not ending in `.acl`. A `slug` taken while the body
  arrives gives the server's own name. A `type` of `ldp:Container` or `ldp:BasicContainer` makes a
  folder. The new document's own name is cut besides its folder's list. Needs Append (or Write) on the folder and on the new name;
  the action declares the family `urn:cap:solid:*`. **Deleting a document or folder now deletes
  its access list**, `urn:solid:acl:pod:{pod}:path:{path}` (`document::acl_name`), in the same
  store update, and cuts `urn:solid:acl:pod:{pod}` (`document::acl_thread`) besides the folder's
  list. New dependencies: `getrandom` 0.4 (already in the graph through ikigai-store) and
  `data-encoding` 2.12 (new; no dependencies of its own) for base32. Comments and
  documents that named ledger #5430 for access lists now name #5432. New sentences are in `ACCESSIBILITY.md`.
- Folders (`ikigai_solid::document`, build item B3, part 1). A name whose path is empty or
  ends in `/` is a folder. `Source` serves its own triples, `ldp:Container`,
  `ldp:BasicContainer`, `ldp:Resource` and one `ldp:contains` per direct member, in Turtle or
  JSON-LD. Every pod's root exists. The list alone is a new name,
  `urn:solid:containment:pod:{pod}:path:{path}` (`document::containment_name`): worked out from
  the names in the store, never stored, never written, read with Read on the folder. `Sink` on a
  folder replaces its own triples; `ldp:contains` about the folder in the body, and a body that
  is not RDF, are refused. Writing a document makes the missing folders above it in the same
  store update, and needs Append on the nearest folder that exists and on each missing one.
  Deleting a folder with members, and deleting the root, are refused. A name with and without
  its final slash is one name, and nothing is created under a document. A folder's last write
  changes with its own triples and its list. New: `Documents::on_cut`, which a host gives a
  function that cuts a golden thread, once for every kernel that mounts the space. Creating or
  deleting a member cuts its folder's list, and making a folder on the way to a document cuts
  that folder's own name too, after the pod's lock is released. With it set, folders and lists
  are answered cacheable. Opening a pod now reads every name in it. **A pod written before this change**
  gets its folders, and its root, in one store update when it is first opened. The sentence
  "is a container, and containers are not served yet" is gone; new sentences are in
  `ACCESSIBILITY.md`.
- JSON-LD bodies are also checked by ikigai-rdf 0.7.2's `check_json_nesting`, which limits a
  chain of context terms to 64 (now required: ikigai-rdf 0.7.2). The 768-term count stays.
- A demonstration of a pod in a person's own space, on the kernel alone (ledger #5448), in
  `crates/ikigai-solid/tests/demo.rs` only: no library code, no new dependency, nothing a host
  mounts. Two people and two local folders standing in for pods; a corridor per person
  (`urn:solid:space:pod:{pod}`) resolves `urn:solid:mine:path:{path}` to their own
  `urn:solid:document:pod:{pod}:path:{path}`, and a visitor's request for it resolves nowhere;
  `urn:solid:demo:page` composes the shared text (one cache entry for everyone) and the person's
  own panel (`urn:solid:demo:panel`). Its tests show an agent narrowed to `course/`, a change
  reaching the page through a cut listener, a pod taken away leaving nothing cached, and no answer
  from one pod served to the other. Its sentences are in `ACCESSIBILITY.md`.
- Stored files (`ikigai_solid::document` and the new `ikigai_solid::file`, build item B2, part
  2): a `Sink` whose `content-type` is not `text/turtle` or `application/ld+json` keeps the body
  as a file (RDF in a type this server does not read is refused), at most 256 MiB (`file::MAX_FILE_BYTES`), counted as it is read, with nothing kept
  past it. The bytes are in the pod's own `content/` directory, named by their BLAKE3 digest; a
  record in the pod's store, written in the same update as the rest of the document, says which
  bytes, their type and their length. A file is served only as its own type (`as` may also be
  `{type}/*` or `*/*`); through `Kernel::issue_body` it is read from disk 64 KiB at a time, with
  its length and digest, so a door can stream it and answer ranges. Replacing RDF with a file
  or back, and deleting, leave nothing of the old document; bytes a crash left behind are
  removed when the pod's store next opens. `ETag`, `if-match`, `if-none-match` and
  `Documents::last_modified` work as for RDF documents. `document::answer_headers` gives the
  door `Content-Security-Policy: sandbox` and `X-Content-Type-Options: nosniff` for every stored
  file (decision 23). **The pod's store moved** from `{root}/{pod}` to `{root}/{pod}/store`
  (see the pull request's upgrade notes). The `content` input is declared `reads_body`. New
  sentences are in `ACCESSIBILITY.md`. New dependencies: futures-util, mime, tempfile (already
  a test dependency).
- A pod's RDF documents (`ikigai_solid::document`, build item B2, part 1): `Source`, `Sink` and
  `Delete` on `urn:solid:document:pod:{pod}:path:{path}`, one named graph per document and one
  ikigai-store store per pod in `{root}/{pod}`, opened on demand and closed when idle, at most 64
  open by default (`Limits`). Turtle (the default) and JSON-LD faces and bodies; a body over 16
  MiB or JSON-LD nested past 64 is refused before parsing, and a remote JSON-LD context is never
  fetched. The scopes are `urn:cap:solid:{mode}:inherited:{container}`, governed by the pod's
  root container until access lists arrive. `if-match` and `if-none-match` are checked in the
  same store update as the write. The last write time is kept for `Last-Modified`
  (`Documents::last_modified`). A container is refused for now. Its sentences are listed in
  `ACCESSIBILITY.md`. New dependencies: ikigai-core, ikigai-store (RocksDB), ikigai-rdf,
  ikigai-jsonld, oxrdf, oxrdfio.
- The document mount's third round (bounds): a JSON-LD body that serde_json cannot read (text
  after it, a number out of range) is refused as unreadable before the parser sees it; context
  terms are counted as the body is read, so a repeated `@context`, a repeated term, a repeated
  member and a key written with escapes all count; a body whose declarations (Turtle prefixes
  and bases, JSON-LD context terms) times the bytes of their addresses pass 64 MiB is refused
  before the parse (`document::MAX_DECLARED_BYTES`); a read no longer parses `if-match` and
  `if-none-match`, so a malformed one does not refuse it. New dependency: serde.
- The document mount's second round (bounds): a JSON-LD body whose contexts define more than 768
  terms in total is refused before the parse; a
  body that takes more than 64 MiB once read (term bytes plus 192 per triple) is refused while it
  is read; blank nodes keep their stored labels when served, so reads stay fast and two reads give
  one `ETag`; `if-none-match` compares weakly and a malformed condition is refused; a condition
  that lists tags also needs `read`; a body with no JSON-LD face is refused; each pod's directory
  is `document::pod_directory(pod)`, which percent-encodes every byte outside `a-z0-9-_.`
  (`Alice` is `%41lice`), and a name over 255 bytes is refused; `Documents::new` and
  `with_limits` return a `Result` and refuse a root that is not an existing directory; a store
  that does not open gives the caller a fixed sentence and logs the detail through `tracing`;
  media types are compared without regard to case. New dependencies: serde_json, tracing.
- The outbound fetcher's fourth round: a verified fetch that ran out of time waiting for a place
  fails with the new `FetchError::NoPlace`, which is not kept, so the next request for that
  address is fetched instead of refused for 60 seconds, and the operator's sentence no longer
  blames the remote host; a hop takes its places before its name is looked up, so callers who
  leave start at most 32 lookups at once; IPv6 and IPv4 addresses take turns before the 4 to try
  are taken, so four silent IPv6 addresses no longer hide a working IPv4 one. `FetchError` has a
  new variant.
- Map HTTPS addresses to document and ACL names and back. Each pod can have a canonical
  host and aliases. A single owner can also use pod paths on one host. The library now
  encodes WebIDs for use in resource names. Invalid host tables return descriptive errors.
  ACL subjects reject dot segments, and disguised ACL suffixes are refused.
- The outbound fetcher (`ikigai_solid::fetch`, build item B6a): WebID profiles, issuer discovery
  and key sets fetched from public addresses only, checked on the resolved address and connected
  to at that address; redirects followed by the fetcher, at most 3, each rechecked; `https` on
  port 443 only, 256 KiB and 5 seconds per fetch; before a token verifies, only an admitted
  issuer's discovery and keys, at most 4 such fetches at once and 1 per issuer, a failed issuer
  refused for 60 seconds; cache lifetimes capped at 10 minutes for profiles, 1 hour for discovery
  and keys, 60 seconds for failures. Its refusals are sentences, listed in `ACCESSIBILITY.md`.
- The outbound fetcher's second round: one fetch's result goes to everyone waiting for it, in a
  task of its own; discovery and key sets are kept at least 60 seconds; the key-set refresh
  interval runs on its own clock; a waiting request gives up after 10 seconds; an address with a
  user name or password is refused; a failure never replaces good keys; every failed fetch shows
  a stranger one sentence, the detail going to the operator's log (`FetchError::detail`); the
  fragment is dropped; each checked address is tried in order. `Fetcher` is now `Clone`, and
  `ReqwestTransport` is no longer `Copy`.
- The outbound fetcher's third round: a key-set refresh joins a fetch of that key set already
  running, so every sign-in during a key rotation gets the new keys; a fetch task that panics or
  whose runtime ends no longer fails its address until restart; after a token verifies, at most
  32 fetches run at once host-wide and 4 to one remote host (`Limits::verified_at_once`,
  `Limits::per_host_at_once`), a host's place given back before a redirect; at most 4 of a
  name's addresses are tried (`Limits::max_addresses`), each with a share of the time left to
  connect; the cache is bounded by 64 MiB as well as 4,096 entries and drops profiles and
  failures before discovery documents and key sets (`Limits::max_cache_bytes`); a redirect's
  `Location` is at most 2,048 bytes (`Limits::max_location`); an issuer with a user name or
  password is refused before the issuer policy is asked. `Transport::get` takes a
  `connect_within` share of the time.
- The repository: a workspace with one empty crate, CI, the agent rules and the accessibility
  statement. Nothing is served yet.

# ikigai-solid

A [Solid](https://solidproject.org/) server on [ikigai](https://github.com/ikigai-rs): pods whose
documents, access rules and changes are resources.

A pod is a place on the web where a person keeps their own data and decides which people and
which apps may read or change it. Solid is the set of open specifications that lets any app work
with any pod.

What it is to serve:

- **documents and folders**, as RDF or as plain files, over the Solid Protocol;
- **access rules** the owner writes (Web Access Control), enforced as ikigai capabilities, so a
  request can never do more than the rules allow;
- **sign-in** with an existing Solid identity, where a stolen token is no use without its key;
- **changes**, so an app hears when something it shows has moved on;
- **many pods on one server**, each with its own limits, none able to reach another.

It is to come in two parts: a library any ikigai host can mount, and a small server that mounts it
and little else.

The library maps HTTPS addresses to document and access control list (ACL) names and back,
and serves a pod's documents, RDF and stored files, as an ikigai space. It has no HTTP door yet. See the
[accepted design](https://github.com/ikigai-rs/ikigai-core/blob/main/docs/design/solid-host.md).

## Pod addresses

Give each pod its own host name. Choose one canonical name for links and list any aliases
with the same pod in `NameMap::by_host`. For example, if `alice.example` is an alias for
`alice.pods.example`, both addresses name the same pod. The map returns links under
`https://alice.pods.example/`. An unlisted host always fails, even if its DNS record works.

- For subdomains, reserve a domain for pods. Point a wildcard DNS record such as
  `*.pods.example` at the server using A for IPv4 or AAAA for IPv6. Use a TLS certificate
  covering `*.pods.example` for hosts one level below that domain.
- For a personal domain or alias, point its A or AAAA record at the server, or use a CNAME
  where allowed. Include that host name on a TLS certificate. The pod wildcard covers
  neither `alice.example` nor `pods.example`.
- If one person owns every pod, `NameMap::single_owner` can share one host. Point its A or
  AAAA record at the server and get a certificate for that host. List each pod key explicitly.
  For example, `https://home.example/alice/` selects the pod with the key `alice`.

Keep sign-in on a separate domain from the pods and their parent domain.

## Documents

`ikigai_solid::document::Documents` serves `urn:solid:document:pod:{pod}:path:{path}` for the
pods a `NameMap` holds. Mount `Documents::space()` in a kernel. `Documents::new` refuses a root
that is not an existing directory, so a missing disk does not look like empty pods. When a pod's
store does not open, the caller is told a fixed sentence and the detail, with the path, goes to
the host's log (`tracing`, at error level). Media types are compared without regard to letter
case.

- **One store per pod.** Each pod has its own directory, `{root}/{pod_directory(pod)}`, under
  the root you name. It holds the pod's ikigai-store store in `store/` and its stored files'
  bytes in `content/`, so copying or deleting one person's data is a file operation on one
  directory. `document::pod_directory`
  keeps `a-z`, `0-9`, `-`, `_` and `.` and percent-encodes every other byte in upper-case hex,
  so `alice` stays `alice` and `Alice` becomes `%41lice`: two keys are never one directory,
  even on a file system that ignores letter case or normalizes Unicode. A key whose directory
  name would be over 255 bytes is refused. A store opens when its pod is first asked
  for and closes after it has been idle for `Limits::idle` (10 minutes by default). At most
  `Limits::max_open` stores are open at once (64 by default). Call `Documents::close_idle` on a
  timer if you want idle stores closed between requests. A pod the map does not hold is refused,
  and no directory is made for it.
- **Faces.** An RDF document's `Source` serves Turtle by default, or JSON-LD with `as=application/ld+json`. `Sink`
  takes a body in either type, named by `content-type`. A body of any other type is a stored
  file (below), except the five RDF types this server does not read, which are refused:
  N-Triples, N-Quads, RDF/XML, TriG and N3. A body with no type is refused, unless it is empty. An RDF body is at
  most 16 MiB, checked before it is parsed, and JSON-LD may nest at most 64 levels. A JSON-LD
  document's remote context is never fetched: the body is refused instead. A JSON-LD body that
  is not valid JSON (text after it, a number out of range) is refused before it is parsed, and
  its contexts may define at most 768 terms in total, each term counted every time it is
  written. In both types, the number of declarations (prefixes and bases in Turtle; terms,
  `@vocab` and `@base` in JSON-LD contexts) times the bytes of their addresses, the document's
  own address included, may be at most 64 MiB, checked before the parse. 200 ordinary
  prefixes or 700 ordinary terms are far below it. A read ignores `if-match` and
  `if-none-match`.
- **Who may.** A request needs the scopes of the region that governs the document, for example
  `urn:cap:solid:read:inherited:urn:solid:document:pod:alice:path:`. Until access lists are
  read, a pod's root container governs every document in it. Reading needs `read`. Replacing
  needs `write`. Creating needs `append` (or `write`) on the container and `write` on the
  document. Deleting needs `write`. A write or delete whose `if-match` or `if-none-match` lists
  tags also needs `read`, since a tag is a hash of the content. `*` does not, so Write alone
  still tells whether the document exists.
- **Conditions.** `if-match` and `if-none-match` are checked inside the one store update that
  writes, so two writers with the same condition cannot both win. `if-match` compares strongly
  and `if-none-match` weakly (RFC 9110, sections 13.1.1 and 13.1.2). A malformed value (`*` in
  a list, an unquoted tag, a list with no tag) is refused. The tags are the ones ikigai-web
  0.8.2 sends as `ETag`, one per face (`document::etag`). A document's blank nodes keep the
  labels they were stored with, so reading it twice gives the same `ETag`. Sending a body with
  `[]` again stores new labels, and so gives a new `ETag`, even when nothing else changed.
- **Last write.** `Documents::last_modified` gives the time of a document's last write, for a
  door's `Last-Modified`. Reading a document does not change it. It is the same for RDF
  documents and stored files.

### Stored files

A `Sink` whose `content-type` is neither `text/turtle` nor `application/ld+json` stores the body
as a file: images, PDFs and anything else. RDF in another type (`application/n-triples`,
`application/n-quads`, `application/rdf+xml`, `application/trig`, `text/n3`) is refused, because a
file is served only as its own type and Solid asks for Turtle and JSON-LD of every RDF document.

- **Where.** The bytes go to `{root}/{pod_directory(pod)}/content/{hex}`, where `{hex}` is the
  64 lower-case hex digits of their BLAKE3 digest. The name never comes from the document's
  path, so no path can make two files collide, leave the directory, or fold together on a file
  system that ignores letter case. Two documents with the same bytes share one file, which is
  removed when neither needs it. Which bytes a document holds, their type and their length are
  recorded in the pod's store.
- **One write.** A body is written to `content/incoming/` as it arrives, put on disk, and moved
  into place whole. The document changes in one store update, which is the commit: a crash or a
  power cut leaves the old document or the new one. A power cut may undo the last writes, since
  the store does not wait for the disk; the store is put on disk before any old bytes are
  removed, so what it undoes to is whole. Replacing RDF with a file, or a file with RDF, leaves
  nothing of the old one, and a delete removes the bytes. Bytes no record names, which a crash
  can leave, and half-received bodies are removed when the pod's store next opens. Other names in
  `content/` are left alone and logged.
- **Size.** At most 256 MiB (`file::MAX_FILE_BYTES`), counted while the body is read. A longer
  body is refused at the first chunk past the bound, and nothing of it is kept. A body whose
  length is known first is refused before the pod's store is opened. The `content` input is
  declared `reads_body`, so the kernel hands the body over as it is, never collected.
- **Reading.** A stored file is served only as the type it was stored with. `as` may be that
  type, `{its type}/*` or `*/*`; any other is refused, naming the type served. Through
  `Kernel::issue_body` the answer is a body read from disk 64 KiB at a time
  (`file::CHUNK_BYTES`), with its length, its digest as validator and reads from an offset, so
  ikigai-web 0.8.2 streams it, with an `ETag` and ranges. `Kernel::issue` reads it whole.
- **The type.** `content-type` is checked by the `mime` crate. A wildcard (`image/*`) or
  anything that is not a media type is refused, and so is one over 255 bytes. A body with content and no type is refused,
  as before.
- **Uploaded files cannot act as their reader** (the note's decision 23). The door must serve
  every stored file with `Content-Security-Policy: sandbox` and
  `X-Content-Type-Options: nosniff` (`file::STORED_FILE_HEADERS`). It takes them from
  `document::answer_headers(media_type)`, which gives them for every type but the two RDF faces.
  The type is only the writer's word, so HTML, SVG and XML sent as `text/plain` or `image/png`
  are covered too.
- **Tags and conditions.** A stored file's `ETag` is `document::etag(type, bytes)`, the tag
  ikigai-web 0.8.2 computes from the body's validator. `if-match` and `if-none-match` work as for
  RDF documents, inside the same store update. A tag-listing condition also needs `read`.
- **What the caller is told** when the bytes cannot be read or written is a fixed sentence
  (`file::CONTENT_FAILED`). The detail, with the path, goes to the host's log through `tracing`.

### Folders

A name whose path is empty (the pod's root) or ends in `/` is a folder, a "container" in the
Solid documents.

- **Reading.** `Source` on a folder serves its own triples, the types `ldp:Container`,
  `ldp:BasicContainer` and `ldp:Resource`, and one `ldp:contains` triple for each direct member,
  in Turtle or JSON-LD. Every pod's root exists. The list may name members the reader cannot
  open, as the Solid documents describe.
- **The list alone** is `urn:solid:containment:pod:{pod}:path:{path}`, a name of its own. It is
  worked out from the names in the pod's store each time it is read, and never stored or
  written. Reading it needs `read` on the folder. `document::containment_name` gives it.
- **Writing.** `Sink` on a folder replaces its own triples. A body that says `ldp:contains`
  about the folder is refused as a conflict, so the body a folder is served as cannot be written back as it is.
  A body that is not RDF is refused as an invalid argument. Writing
  `a/b/c.ttl` makes `a/` and `a/b/` when they are missing, in the same store update. Creating
  needs `append` on the nearest folder that exists and on each missing one, and `write` on the
  document.
- **Adding under a name the server chooses** (an HTTP `POST`). `Sink` on
  `urn:solid:addition:pod:{pod}:path:{folder}` (`document::addition_name`) writes a new
  document in an existing folder and answers `created {name}` (`document::created_name` gives
  the name, for `Location`). The name is the folder's and 128 random bits in lower-case base32,
  or the `slug` argument when it is one segment of letters, digits, `-`, `.`, `_` and `~`, is
  free with and without a final slash, and does not end in `.acl`. A `type` argument of
  `ldp:Container` or `ldp:BasicContainer` makes a folder. It needs `append` (or `write`) on the
  folder and on the new name, never replaces a document, and takes the same `content` and
  `content-type` as a `Sink` on a document. The door must send a `POST` to a folder this way,
  with the `Slug` header as `slug` and a `Link` header's `rel="type"` target as `type`.
- **Deleting** needs `write` on the target and on its folder. A folder with members is refused
  as a conflict, and the pod's root is never deleted. The deleted document's access list,
  `urn:solid:acl:pod:{pod}:path:{path}`, goes in the same store update, and
  `urn:solid:acl:pod:{pod}` is cut, so a document created again at that name is not governed by
  the old list.
- **One name with and without the slash.** While `a/` exists, `a` cannot be created, and the
  other way round. Nothing can be created under a document. All three are conflicts.
- **Last write.** `Documents::last_modified` on a folder changes when its own triples or its
  list of members change, and not when a member's content changes (Protocol 0.12 draft).
- **Caching.** For every kernel that mounts the space, a rebuilt one included, call
  `Documents::on_cut` with a function that cuts a golden thread in it (hold the kernel weakly).
  Creating or deleting a member then cuts its folder's list (the thread is the list's name),
  and a folder and its list are answered cacheable.
  Replacing a member does not cut it. Without `on_cut`, they are answered uncached.
- **Older pods.** When a pod written before folders is opened, the folders its documents are
  in, and its root, are added in one store update. Opening it again changes nothing.

Access lists come in a later change.

### The storage record, the size limit and the storage description

Build item B8 (ledger #5436).

- **The storage record.** Each pod has one, `urn:solid:storage:pod:{pod}`, in
  `{root}/{pod_directory(pod)}/storage.json`: its format (`1`), its owner's WebID, its size
  limit in bytes, its root address and host names (one canonical, from the `NameMap`), the
  machine that holds it and its store's directory (`store`). It is yours, never the Solid door's:
  read it with `Documents::record`, name the owner with `Documents::set_owner` and change the
  limit with `Documents::set_limit`. Each writes the whole file to a new file in the pod's
  directory and moves it into place, so a crash leaves the old record or the new one. Name the
  machine with `Documents::on_machine` (default `localhost`), and the limit a new pod gets with
  `Limits::pod_bytes` (1 GiB by default).
- **Read first.** The record is read before a pod's store is opened. A record whose `format` is
  newer than this build reads is refused, with a sentence naming both formats, and nothing of the
  pod is opened or made. A record that does not read (not JSON, over 64 KiB, a field missing, or
  another pod's) is refused too: the pod is not served until you fix it, and your log says why.
  A pod stored before the record existed gets one, once, with what is known: no owner, the
  default limit.
- **The owner.** `Documents::grant` gives Control on every region of a pod to the WebID its record
  names, and to nobody else from the record. A WebID over 512 bytes, or not an absolute IRI, is
  refused when it is recorded: it could never be granted Control.
- **The size limit.** Every write is counted in its own store update, before it is committed,
  with the pod's lock held: its document (triples, or a stored file's record and bytes) and the
  folders above it it makes or touches, so a write with a very long, deep name is counted for
  every folder name it stores. Access lists count as well. A write that would pass the limit is
  refused (`over budget:`, for the door's `507 Insufficient Storage`) and writes nothing. A stored
  file is refused before its bytes are read when its length is known, and otherwise as soon as
  it has more than the pod has room for. A delete, a smaller replace
  and anything that does not grow the pod always go, also past a limit you lowered. The count is
  never written down: it is worked out from the whole store by the first write after the store
  opens, so a crash cannot leave it wrong. `Documents::used` gives it.
- **The storage description**, `urn:solid:storage-description:pod:{pod}`: a view, Turtle or
  JSON-LD, of the pod's root as a `pim:Storage`, its owner (`solid:owner`) and its limit
  (`urn:solid:term:size-limit-bytes`). Reading it needs Read on the region that governs the root,
  or Control on both of the root's regions, which is all the owner holds while the pod's access
  lists give nobody anything. A caller with that Control also gets what the pod holds
  (`urn:solid:term:size-used-bytes`), which moves with every write, private ones included, and why
  the lists give nobody anything, when they do not (`urn:solid:term:access-lists-refused`). The
  terms are defined in `storage::TERMS`.
  `Documents::links` gives the door each answer's `Link` relations: the description for every
  name in the pod, and for the root also `type` `pim:Storage` and `solid:owner`.

## Solid Protocol 0.12

This server follows [Solid Protocol 0.11.0](https://solidproject.org/TR/2024/protocol-20240512)
and, on the points the design's decision 22 names, the
[editor's draft](https://solidproject.org/ED/protocol): "Solid Protocol, Editor's Draft,
2026-09-09", version 0.12.0, page last modified 2026-10-21, read 2026-12-30. The draft's own
change log (its appendix A) lists these differences from 0.11.0:

| Change in 0.12.0 | Section | Here |
|---|---|---|
| A server MUST send `Last-Modified` on `GET` and `HEAD` | 2.1 | **Follow.** `Documents::last_modified` gives it for RDF documents, stored files and folders (a folder's changes with its own triples and its list). The door (B7) writes the header. |
| A creator is defined; a server that states one records it with `dcterms:creator` in the description resource | 1.1, 4.3.2 | **Follow.** This server states no creator: the rule applies only to a server that states one. |
| A server MUST NOT let `PUT` or `PATCH` change creator statements (`409`) | 5.3 | **Follow** when a creator is stated. None is yet. |
| N3 Patch: blank nodes allowed in insertions, refused in deletions; one blank node not in both insertions and conditions | 5.3.1 | **Follow**, in N3 Patch (B4). |
| WAC required, ACP optional (was: either or both) | 11, 11.1, 11.2 | **Follow.** WAC only (decision 2). |
| Clients no longer required to conform to ACP | 11.2 | **Follow.** Nothing to do for a server. |
| Advice on sensitive information, legal obstacles and creator privacy | 13.1, 13.2 | **Follow.** Advice only. No creator is stated, so none is disclosed. |
| Broken links, markup and wording | the document | Nothing to do. |

**Who created a file.** This server does not say who created a file or any other document. It
keeps no creator, and nothing records who wrote or read what.

**Linked Data Notifications.** Both versions, section 6: "A Solid server MUST conform to the
LDN specification by implementing the Receiver parts to receive notifications and make Inbox
contents available [LDN]." What already meets it: a JSON-LD body is stored and served as
`application/ld+json`, so a notification written to a known name is kept and read back. A `POST` to an
inbox with a name the server chooses has its endpoint (build item B3, part 2). What is
missing: the `ldp:inbox` link a sender finds the inbox by, and the answers'
status and `Location` (the door, B7); and rules that let a sender append to an inbox it cannot
read (access lists, ledger #5432). So this server is not yet an LDN receiver.

## Known limits

- The outbound fetcher (B6a): under the open issuer policy, four slow issuers can hold all four
  places for unauthenticated fetches, for up to the fetch time limit each. A place kept for the
  issuers the operator lists is left for later.
- The outbound fetcher, after a token verifies: at most 32 fetches at once host-wide and 4 to
  one remote host, each taking its place before the name is looked up. A fetch that waited its
  whole 5 seconds for a place fails, but is not kept: the operator's log says the fetcher was
  busy (`FetchError::NoPlace`), and the next request for that address is fetched. The wait is
  not shortened, since a shorter one made a steady overload worse. Of a name's checked
  addresses, at most 4 are tried, IPv6 and IPv4 taking turns.
- Documents: ikigai-store 0.7.3 leaves an old log file in a pod's directory each time its store
  opens (ledger #5439). Stores are kept open between requests for that reason. A pod that is
  opened and closed many times still collects logs until ikigai-store is fixed.
- Documents: ikigai-web 0.8.2 checks `If-Match` and `If-None-Match` itself, with a read before
  the write, and does not pass them on. The Solid door (B7) must pass them as `if-match` and
  `if-none-match` for the check to be part of the write.
- Documents: one lock is held for all pods while a pod's store opens, so a slow opening delays
  requests for other pods. Left for a later item.
- Documents: no document's face is cached yet, though the design note says each is; every read
  serializes the document again. Folders and their lists are cached when the host gives
  `Documents::on_cut`. The rest is left for a later item.
- Documents: a failed `if-match` or `if-none-match` and a conflict are both `Error::Conflict`, so
  the door cannot tell `412` from `409` yet. Left for a later item.
- Documents: a served document can be larger than the 16 MiB body limit once prefixes are written
  out in full. Left for a later item.
- Documents: a JSON-LD body's contexts may define at most 768 terms, counted here, and ikigai-rdf
  0.7.2's `check_json_nesting` also limits how long a chain of context terms may be (64).
- Folders: a folder's list is worked out by reading every name in the pod's store. Measured in a
  release build: about 17 ms for a folder of 10 in a pod of 10,000 documents, and 23 ms for a
  folder of 10,000 (`tests/measure_folder.rs`).
- Folders: a pod written before folders that holds both a document `a` and a document under
  `a/` gets the folder `a/` beside `a` when it is opened. The rule that one name cannot be both is
  checked when a name is created, so the two stay until one is deleted.
- Documents: a pod key with a byte outside `a-z0-9-_.` now names a percent-encoded directory, so
  an existing directory for such a key must be renamed (see the pull request's upgrade notes).
- Stored files: a stored file is read with ordinary blocking file reads of 64 KiB on the task
  that reads the answer, not on a blocking thread. Moving them to one is left for later.
- Stored files: a sweep of a pod's content store runs when its store opens, under the lock that
  covers every pod's opening, so a pod with very many files opens more slowly and delays other
  pods' first requests meanwhile.
- The size limit: the first write after a pod's store opens reads the whole store, to count
  what it holds, and the pod's other writes wait for it. Uploads still arriving are not counted
  until they are written. Two documents with the same bytes share them on disk, and each is counted for them.
- The storage description lists no notification services yet (build item B9).
- Stored files: on a system other than Unix, a reader that opened a file before it was deleted
  is not promised the whole of it.
- Documents: a write's time is kept to the millisecond. Two writes in the same millisecond have
  the same last-write time.
- The real transport states no expiry: a `Cache-Control` reader belongs in ikigai-http, which has
  a private one, and none is written here. Until it is shared, discovery and key sets are kept 60
  seconds and profiles not at all.

## License

MIT OR Apache-2.0.

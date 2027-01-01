# Accessibility

How this repository approaches accessibility: what it emits that people read, the standard we
aim at, the evidence that exists today and what it does not cover, the barriers we know about,
and how to report one. It is a working agreement for contributors, maintainers and coding agents.
It is not a conformance claim, an Accessibility Conformance Report or a VPAT, and it is not legal
advice.

Adapted from the [ACCESSIBILITY.md template](https://github.com/mgifford/ACCESSIBILITY.md)
(MIT).

## Project information

| Field | Value |
|---|---|
| Project | ikigai-solid: a Solid server's documents, access rules and changes as ikigai resources, under urn:solid: |
| Published at | Unpublished library |
| Owner | the maintainers of this repository |
| Report a barrier | [a GitHub issue](https://github.com/ikigai-rs/ikigai-solid/issues/new) |
| Private channel | [private vulnerability reporting](https://github.com/ikigai-rs/ikigai-solid/security/advisories/new), for anything security-sensitive |
| Target | WCAG 2.2 Level AA, for any page or terminal that presents this output |
| Status | Evaluation in progress. No conformance claim. |
| Last reviewed | 2026-12-30 |
| Next review | when the host first serves the fetcher's public sentence (build item B6), or when a face, a description or another configuration error arrives |

## Commitment

People will read what this crate emits in a terminal, on a host's page, or read aloud by a
screen reader, and an agent will read it as data. An answer that carries its meaning only in
layout, color or a symbol keeps a listener out of what it says. So every sentence this crate
emits will be plain words, the tests will pin those sentences exactly, and this file will say
what has not been tested.

## Scope

### In scope

What the crate emits today that people read:

**The name map** returns identifiers or `None` for addresses and names. Invalid configuration
returns an operator-facing error. The sentences below are pinned by
`host_table_errors_explain_the_problem`; quoted values escape control characters:

- `Pod "bad/key" is not a valid pod key.`
- `Pod "a" is listed more than once.`
- `Host "bad host" is not a valid DNS name.`
- `Host "a.example" is listed more than once.`
- `The address for pod "…" is too long.` (the quoted value is the pod key)

The
[operator instructions](README.md#pod-addresses) describe pod addresses, DNS records and
certificates. The tests `aliases_case_and_ports_return_the_canonical_host` and
`unknown_hosts_and_pods_have_one_refusal` check the address examples and refusal behavior.
DNS and certificate setup are outside the library.

- **The outbound fetcher's public sentence** (`ikigai_solid::fetch::PUBLIC_SENTENCE`, which
  every `FetchError` displays as): "A profile or key this request needs could not be fetched;
  try again later." It is the same for every failed fetch, so it tells a stranger nothing about
  an address. Pinned by `refusal_sentences_are_plain_words` in
  `crates/ikigai-solid/tests/fetch.rs`. The host will carry it in sign-in error bodies when B6
  lands.
- **The operator's sentences** (`FetchError::detail`), for the host's log only, never sent to
  whoever made the request: one sentence each, starting with "Fetch refused:" or "Fetch
  failed:", then naming the address and what was wrong: not `https`; a port the issuer policy
  does not allow; a name that did not resolve; a name that resolves to an address that is not
  public, with the kind of address in words (`ikigai_solid::address::NotPublic`, displayed: "a
  loopback address", "a private address", "a link-local address", "an unspecified address", "a
  multicast address", "the broadcast address", "a shared address space address", "a
  documentation address", "a benchmarking address", "a reserved address", "this host's own
  address"); more redirects than the limit (in words: "more than once", "more than twice", "more
  than 3 times"); a redirect without a usable Location (none, or one over the length limit); a profile
  before the token verified; an issuer this host does not trust; an issuer that failed recently;
  too many sign-ins being checked at once; too many fetches already running to start this one
  in time, which says the address was not asked and will be tried again; a status that is not a success; more than the size
  limit; longer than the time limit; a failed connection; an address or an issuer given with a
  user name or password (which the sentence does not repeat); a key set fetched again too soon.
  The numbers are read from the fetcher's `Limits`. Every sentence is pinned exactly by the same
  test. `FetchError`'s `Debug` form carries the same detail, so it is for the log too.

- **The document mount's answers** (`ikigai_solid::document`). The kernel puts the kind of
  answer first ("denied:", "not found:", "conflict:", "unsupported:", "over budget:",
  "unavailable:", "invalid argument `name`:"), and the mount's sentence names what it is about.
  Each is pinned exactly by `document_sentences_are_plain_words` in
  `crates/ikigai-solid/tests/document.rs` unless another test is named beside it. The parser's
  own detail after "the body is not valid RDF:" and after "cannot be served as
  application/ld+json:", and the store's detail after "the pod's store failed:", are not pinned:
  - `created {name}`, `replaced {name}`, `deleted {name}`
  - `{name} needs read access, which this request does not have` and the same with `write` (the
    same words whether the document exists or not). The same sentence with `append` is reached
    by an addition to a folder (below); a `Sink` cannot reach it yet, since until access lists
    are read (ledger #5432) a document and its container have one governing region, and Write
    there includes Append.
  - `{name} names no document this server serves`
  - `{name} does not exist` (a read and a delete)
  - Additions to a folder under a name the server chooses (build item B3, part 2), pinned by
    `addition_sentences_are_plain_words` in `crates/ikigai-solid/tests/addition.rs`:
    - `created {name}`, where `{name}` is the new document's (the door's `Location`)
    - `{folder} does not exist; nothing was added`, after "not found:"
    - `{name} needs append access, which this request does not have`, after "denied:"
    - `{name} adds a document to a folder with Sink; it cannot be read or deleted`, after
      "unsupported:"
    - `{name} names no folder this server serves`, after "not found:", for an addition name whose
      path is not a folder's (`an_addition_needs_its_folder_to_exist`)
    - `{name} was taken while this was being added; nothing was written; send it again`, after
      "conflict:": reached only when a name of 128 random bits exists already; not pinned. A
      `Slug` taken while the body arrives gives the server's own name instead
      (`a_slug_taken_while_the_body_arrives_gives_the_servers_name`)
  - Folders (build item B3, part 1), each pinned by the test named beside it in
    `crates/ikigai-solid/tests/folder.rs`:
    - `{name} is a folder, and the server lists its members: a body may not say ldp:contains
      about it; nothing was written` (`a_folder_write_replaces_its_own_triples_and_never_its_list`)
    - `unsupported: {name} is a folder, and a folder holds RDF only: send text/turtle or
      application/ld+json, not {type}`, after "invalid argument `content-type`:" (same test)
    - `{name} cannot be created, because {other name} exists, and a name with and without a
      final slash is one name; nothing was written`
      (`a_name_with_and_without_the_slash_is_one_name`)
    - `{name} cannot be created, because {other name} is a document, and a document cannot have
      members; nothing was written` (same test)
    - `{name} is a folder that still has members; delete them first; nothing was deleted`
      (`deleting_needs_write_and_an_empty_folder_and_never_takes_the_root`)
    - `{name} is the pod's root folder, which cannot be deleted` (same test)
    - `{name} names no folder this server serves`, `{name} does not exist`, `{name} needs read
      access, which this request does not have` and `{name} is the list of a folder's members,
      which the server works out from the names in the pod; it cannot be written`, said of a
      folder's list (`folder_sentences_are_plain_words`)
  - `not acceptable: {type} is not served; a document is served as text/turtle or
    application/ld+json`
  - `unsupported: a document is written as text/turtle or application/ld+json, not {type}`:
    said of N-Triples, N-Quads, RDF/XML, TriG and N3, pinned by
    `rdf_in_a_type_this_server_does_not_read_is_refused_not_kept` in
    `crates/ikigai-solid/tests/file.rs`; a body of any other type is a stored file
  - `too long: a file's media type may take at most 255 bytes, and this one takes {size}`, pinned
    by the same test
  - `missing: say the body's type: text/turtle or application/ld+json for RDF, or the file's
    own type` (changed with stored files, build item B2 part 2)
  - `malformed: {type} is not a media type a file can be stored as; say the body's type, for
    example image/png`
  - for a stored file, `not acceptable: {type} is not served; {name} is served as {its type}`,
    pinned by `a_file_is_served_only_as_the_type_it_was_stored_with` in
    `crates/ikigai-solid/tests/file.rs`
  - `a file may hold at most 268435456 bytes, and this body has at least {size}; nothing was
    written`, pinned by `a_body_over_256_mib_is_refused_while_it_is_read_and_nothing_is_kept`
    and `a_body_known_to_be_too_long_is_refused_before_it_is_read` in
    `crates/ikigai-solid/tests/file.rs`
  - `the pod's files could not be read or written; try again later, and tell the operator if it
    lasts` (`file::CONTENT_FAILED`), pinned by
    `the_bytes_cannot_be_staged_gives_a_fixed_sentence_without_the_path` in
    `crates/ikigai-solid/tests/file.rs`; the detail, with the path, goes to the host's log
  - `a stored file's record in the pod's store is not whole` and `a stored file's digest:
    {detail}` (not pinned): said only when something other than this mount changed a pod's
    store
  - `unreadable: the body is not valid RDF: {the parser's detail}` (the start is pinned)
  - `unreadable: the body is not valid JSON: {serde_json's detail}` (the start is pinned), for a
    JSON-LD body that is refused before the parser sees it
  - `unsupported: a document holds one graph, and this body names another`
  - `unsupported: this body cannot be served as application/ld+json: {the writer's detail}` (the
    start is pinned)
  - `a document may hold at most 16777216 bytes, and this body has at least {size}; nothing was
    written`
  - `a JSON-LD document's contexts may define at most 768 terms, and this body defines {count};
    nothing was written`
  - ikigai-rdf 0.7.2's own sentence, `this JSON-LD has a context whose terms lead to one another
    more than 64 deep (MAX_JSON_LD_CONTEXT_DEPTH), …`, for a chain of context terms longer than
    64; its start is pinned by `context_chain_child` in `crates/ikigai-solid/tests/document.rs`.
    The words belong to ikigai-rdf.
  - `a document may take at most 67108864 bytes once read, and this body takes more; nothing was
    written`
  - `a document's declarations may hold at most 67108864 bytes once resolved, and this body's
    {count} declarations of {bytes} address bytes could hold more; nothing was written` (the
    start and the end are pinned)
  - `malformed: {why}; send * or a list of quoted entity tags`, where `{why}` is one of "* stands
    alone, never in a list", "an entity tag is quoted", "an entity tag holds a character it may
    not", "an entity tag is not closed", "entity tags are separated by commas", "the list holds
    no entity tag"
  - `{name} has changed or does not exist, so the If-Match condition failed; nothing was
    written`
  - `{name} matches the If-None-Match condition; nothing was written`
  - `a document answers Source, Sink and Delete, not {verb}` (the verb as the kernel names it,
    such as `Exists`)
  - `all {count} open pod stores are in use; try again shortly`, pinned by
    `a_full_set_of_stores_in_use_is_refused_in_plain_words` in `src/document.rs`
  - `the pod's store could not be opened; try again later, and tell the operator if it lasts`
    (`document::STORE_DID_NOT_OPEN`), pinned by
    `a_store_that_does_not_open_gives_a_fixed_sentence_without_the_path`; the detail goes to the
    host's log
  - `too long: the pod {pod} needs a directory name of {size} bytes, and a file system allows at
    most 255; the operator must give it a shorter key`, pinned by
    `every_pod_has_a_directory_of_its_own_on_every_file_system`
  - `the pod's store failed: {the store's detail}` (not pinned)
  - for the operator, at start: `the document root {path} is not an existing directory`, pinned
    by `a_root_that_is_not_an_existing_directory_is_refused_at_start`

  A read without any read scope is refused by the kernel before the mount sees it, in the
  kernel's own words ("capability does not grant `urn:cap:solid:read:*` …"); those belong to
  ikigai-core.
  The endpoint's description (its title and summaries) is help a client may show. The
  sentences name a document by its `urn:solid:` name. The door will put the address in its place.

- **The pod-in-your-own-space demonstration** (`crates/ikigai-solid/tests/demo.rs`, ledger
  #5448). Test code only, served by no host; listed because it is the first text meant for a
  person's page. Every sentence is pinned in that file, by
  `the_demonstrations_sentences_are_plain_words` unless another test is named:
  - the page: the shared course text, a blank line, then the panel;
  - the panel, one item per line: `Your pod`, `Profile: {the profile}`, `Course notes: {the
    notes}` (pinned by `a_change_to_a_course_file_reaches_the_page_without_a_reload`);
  - for a visitor: `Sign in to see your own pod beside the course.` (pinned by
    `no_answer_from_one_pod_is_served_to_the_other_cached_or_not`);
  - for a pod that is gone: `Your pod did not answer, so nothing from it is shown. Try again
    later.` and, for a direct read, `unavailable: the pod {pod} did not answer` (pinned by
    `a_pod_taken_away_shows_no_old_content_and_leaves_none_cached`);
  - `{name} needs read access, which this request does not have`, the same words whether the
    file exists or not (pinned by `another_pods_owner_is_refused_without_learning_what_exists`
    and `an_agent_reads_course_and_is_refused_the_diary_and_cannot_widen`);
  - `not found: {name} does not exist`, also for a path that would leave the pod's folder;
  - `{name} holds more than 65536 bytes, which this demonstration does not read`;
  - for a write to any of these names: `unsupported: {name} is read only in this demonstration`
    (pinned by `a_write_is_refused_and_changes_nothing`);
  - a visitor's request for a personal name gets the kernel's own `no endpoint resolved for
    {name}`, the same as for a name that never existed (pinned by
    `each_person_reads_their_own_profile_by_one_name_and_a_visitor_finds_nothing`).
  A pod's file reaches the page as plain text with every control character except the line break
  replaced by U+FFFD, so it cannot carry a terminal control sequence.

**Why a pod's access lists give nobody anything** (`ikigai_solid::acl::Refusal`, ledger #5432).
Not yet served by any host: part 1 keeps them for the storage description the owner will read.
Each names the list and the feature, never the agent who asked. Pinned by
`the_refusal_sentences`, `crates/ikigai-solid/tests/acl.rs`:

- `the access list {list} is too large`;
- `the access list {list} does not parse: {the parser's words}`;
- `the access list {list} holds more than 256 authorizations`;
- `the pod {pod} holds more than 1024 access lists`;
- `the group {group} in the access list {list} has more than 4096 members`;
- `the access list {list} uses {feature} in {authorization}, which this server refuses`, where
  `{feature}` is one of `acl:origin`, `acl:condition`, `acl:agentGroup in another pod`,
  `acl:accessTo naming another resource`, `acl:default naming another resource`,
  `acl:default on a resource that is not a folder`, `an acl:agentClass this server does not
  know`, `an acl: property outside an acl:Authorization`, or `acl:{name}` for any other
  property of the `acl:` vocabulary (pinned by `what_cannot_be_honored_is_refused_by_name`).

The grant composition (`Documents::grant`, not served yet) refuses a pod the map does not hold
with `not found: urn:solid:document:pod:{pod}:path: names no pod this server serves` (pinned by
`the_grant_composition_is_read_from_the_store_and_forgotten_on_a_write`,
`crates/ikigai-solid/tests/addition.rs`).

A refusal by a document's governing region uses the existing sentence, `{name} needs {mode}
access, which this request does not have`, the same words whether the document exists or not
(pinned by `a_list_in_the_store_decides_the_governing_region`, `crates/ikigai-solid/tests/addition.rs`).

**The storage record, the size limit and the storage description** (build item B8, ledger
#5436). Each pinned exactly by the test named beside it in `crates/ikigai-solid/tests/storage.rs`:

- `unavailable: the pod {pod} is stored in format {format}, and this server reads format 1 at
  most; it is not served until the server is upgraded`
  (`a_newer_format_is_refused_before_the_store_is_opened`);
- `unavailable: the pod's storage record could not be read or written; tell the operator`
  (`storage::RECORD_FAILED`, `a_record_that_does_not_read_is_not_served`); the detail goes to
  the host's log;
- for the operator: `invalid argument `owner`: too long: an owner's WebID may take at most 512
  bytes, and this one takes {size}, so it could never be granted Control; nothing was
  recorded` and `invalid argument `owner`: malformed: an owner's WebID is an absolute IRI, and
  this one is not; nothing was recorded` (`an_owner_over_512_bytes_is_refused_when_it_is_recorded`);
  neither repeats the WebID;
- for the operator: `not found: urn:solid:storage:pod:{pod} names no pod this server serves`
  (`the_owner_comes_from_the_record`);
- for the operator, at start: `invalid argument `machine`: the machine name "{name}" is not a
  valid DNS name` (`a_machine_name_must_be_a_dns_name`);
- `over budget: the write is too large for the pod {pod}, which may hold {limit} bytes and holds
  {used}; this write needs at least {size} more; nothing was written`
  (`the_size_limit_is_counted_before_the_write_and_a_delete_gives_it_back`,
  `the_folders_a_write_makes_count_against_the_limit`);
- `unsupported: {name} is a pod's storage description, which the server works out from the
  pod's record; it cannot be written` (`the_description_and_its_links`);
- a description refused uses the existing `{name} needs read access, which this request does not
  have`, the same words for a pod that is not served
  (`another_pods_owner_is_refused_the_description_without_learning_what_exists`);
- the description is a Turtle or JSON-LD face, data for apps; for a caller with Control on the root, it carries why
  the pod's access lists give nobody anything as a literal, in the access lists' own sentences
  above (`a_refused_access_list_is_described_to_the_owner_only`);
- for the operator, not pinned: `too long: a pod's storage record may take at most 65536 bytes,
  and this one takes {size}; nothing was recorded`, reached only by a map that gives one pod
  host names of more than 64 KiB.

**A new pod's first files, from a template** (build item B13, ledger #5443). For the operator,
each pinned exactly by `the_template_sentences` in `crates/ikigai-solid/tests/template.rs`
unless another test is named; none repeats a body, and each names the template's own path:

- `conflict: the pod {pod} has been started already: it holds more than its empty root; nothing
  was written` (`starting_a_pod_twice_is_refused_and_changes_nothing`);
- `invalid argument `template`: the template's path "{path}" is also written with or without a
  final slash; nothing was written`;
- `invalid argument `template`: the template's path "{path}" is the access list of nothing the
  template holds; nothing was written`;
- `invalid argument `template`: the template's path "{path}" names nothing this pod can hold;
  nothing was written`;
- `invalid argument `template`: the template's path "{path}" does not hold Turtle this server
  reads: {the parser's words}` (the prefix is pinned; the parser's words are the existing
  document refusals);
- `invalid argument `template`: the template's path "{path}" holds a body over the size of a
  document` (not pinned: it needs a 16 MiB body);
- `invalid argument `template`: the template's path "{path}" is an access list this server
  refuses: {the access list's refusal sentence, above}; nothing was written`,
  `invalid argument `template`: the template holds no access list for the pod's root, ".acl";
  nothing was written` and `invalid argument `template`: the template's path "{path}" does not
  give the owner Control of the pod's root; nothing was written`
  (`a_template_whose_access_lists_are_refused_is_not_started`);
- `invalid argument `template`: the template's path "{path}" says ldp:contains about a folder,
  whose members the server lists; nothing was written` and `invalid argument `template`: the
  template's path "{path}" cannot be served as application/ld+json: {the serializer's words}`
  (`a_start_checks_a_body_as_the_door_does`; the second's prefix is pinned);
- `invalid argument `template`: the template's path "{path}" still holds the owner's placeholder
  <urn:solid:template:owner> where it is not replaced; nothing was written`
  (`a_placeholder_left_in_a_body_is_refused`);
- when a template is read: `too long: a template may take at most 262144 bytes, and this one
  takes {size}`, `the template is not JSON: {serde_json's words}`, `the template is in format
  {format}, and this server reads format 1`, `the template has no `format``, `the template has
  no `documents` list`, `document {n} of the template is not a `path` and a `turtle` string`,
  `the template holds the path "{path}" more than once` and `the template holds {n} documents,
  and at most 64 are read`, each after `invalid argument `template`: `; the last two also when a
  template built in Rust is started (`a_template_built_in_rust_is_bounded_too`);
- a template that does not fit the pod's size limit is refused with the existing `over budget:`
  sentence above (`a_failure_part_way_leaves_no_pod`).

The profile, preferences file and type indexes it writes are Turtle, data for apps.

Still to come, each listed here with its form and its test when it arrives:

- the sentences that refuse (an access rule it will not store, a sign-in it does not accept),
  which arrive as HTTP error bodies;
- the text faces of its names (a pod's record, a folder's contents, what an agent may do);
- the operator's status page, when the server has one;
- each endpoint's own description, which a client shows as help.

### Not currently in scope

The apps people use with a pod, and the documents they store in it. Those belong to the apps and
to the people who wrote them.

## The rules that output follows

When output arrives, it follows the rules ikigai's other libraries follow: one sentence per
refusal that names what was wrong and what to do; no meaning carried by color, symbols or
alignment alone; a list is one name per line, so it reads the same aloud as on a screen; no
terminal control characters from untrusted input; American English.

## Conformance status

No conformance claim. The output is the operator's configuration errors and the fetcher's sentences, each pinned by a test
and not yet served. None has been reviewed with a screen reader.

## Evidence

| Check | Result | Evidence |
|---|---|---|
| Operator instructions use words for each hosting option | Pass | Manual review of the README section “Pod addresses” and the address tests listed above |
| Configuration error sentences pinned by tests | Pass | `host_table_errors_explain_the_problem` |
| Refusal sentences pinned by tests | Pass | the fetcher's sentences: `refusal_sentences_are_plain_words`, `crates/ikigai-solid/tests/fetch.rs`; the document mount's: `document_sentences_are_plain_words`, `crates/ikigai-solid/tests/document.rs`; folders': `folder_sentences_are_plain_words` and the tests named beside each sentence, `crates/ikigai-solid/tests/folder.rs`; additions': `addition_sentences_are_plain_words`, `crates/ikigai-solid/tests/addition.rs`; access lists': `the_refusal_sentences`, `crates/ikigai-solid/tests/acl.rs`; a new pod's template's: `the_template_sentences` and the tests named beside each, `crates/ikigai-solid/tests/template.rs`; the storage record's, the size limit's and the description's: the tests named beside each, `crates/ikigai-solid/tests/storage.rs`; run by `cargo test` |
| Refusal sentences read by a screen reader | Blocked | no screen-reader session has been run; the sentences are not yet served by any host |
| Text faces read by a screen reader | Blocked | the document mount serves Turtle and JSON-LD faces, which are data for apps rather than text for people; no human-readable face exists yet, and no screen-reader session has been run |

## Known limitations

No screen reader review of the operator instructions or configuration errors has been run.

The fetcher's sentences quote the address that was refused as the `url` crate writes
it, which percent-encodes control characters, so no terminal control character from the address
reaches the sentence.

## Contributor requirements

A pull request that adds output people read lists it under "In scope" above, pins it in a test,
and fills the pull request's `## Accessibility` section with a result for every check: Pass, Fail
or Blocked, with its evidence.

## Reporting a barrier

[Open an issue](https://github.com/ikigai-rs/ikigai-solid/issues/new) and put "accessibility"
in its title. Useful details: what you were trying to do, what happened and what you expected,
whether you found a way around it, and your tools and any assistive technology, if you are
comfortable sharing them. You never need to disclose a disability.

Anything security-sensitive, or anything you would rather not post publicly, goes through
[private vulnerability reporting](https://github.com/ikigai-rs/ikigai-solid/security/advisories/new).
If neither route works for you, say so in whichever you can reach and we will find another.

## Ownership and review

The maintainers of this repository own this file and review it whenever the crate first emits
output people read.

### Change history

- 2026-12-29: recorded the name map and operator instructions.
- 2026-12-29: first version, for the scaffold.
- 2026-12-29: the outbound fetcher's refusal sentences (build item B6a).
- 2026-12-29: one public sentence for every failed fetch; the detail kept for the operator's log.
- 2026-12-29: the redirect sentence says "once" and "twice" in words; an issuer with a user name
  or password is refused with the existing sentence, without repeating them.
- 2026-12-30: the sentence for a fetch that found no place among those running, which does not
  blame the address it never asked.
- 2026-12-30: the document mount's answers and refusals (build item B2, part 1).
- 2026-12-30: two refusals of the document mount's third round: a JSON-LD body that is not valid
  JSON, and declarations that could hold more than 64 MiB.
- 2026-12-31: the pod-in-your-own-space demonstration's page, panel and refusals (ledger #5448).
- 2026-12-31: an addition to a folder's answer and refusals (build item B3, part 2, ledger #5520);
  the `append` refusal is now reached and pinned.
- 2026-12-31: why a pod's access lists give nobody anything (ledger #5432, part 1).
- 2026-12-31: the storage record's, the size limit's and the storage description's sentences
  (build item B8, ledger #5436).
- 2027-01-01: a new pod's template's sentences for the operator (build item B13, ledger #5443).

## References

- [WCAG 2.2](https://www.w3.org/TR/WCAG22/)
- [ikigai-cli's ACCESSIBILITY.md](https://github.com/ikigai-rs/ikigai-cli/blob/main/ACCESSIBILITY.md), the model this file follows

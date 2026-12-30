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
and serves a pod's RDF documents as an ikigai space. It has no HTTP door yet. See the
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

- **One store per pod.** Each pod's documents live in an ikigai-store store in its own
  directory, `{root}/{pod_directory(pod)}`, under the root you name. `document::pod_directory`
  keeps `a-z`, `0-9`, `-`, `_` and `.` and percent-encodes every other byte in upper-case hex,
  so `alice` stays `alice` and `Alice` becomes `%41lice`: two keys are never one directory,
  even on a file system that ignores letter case or normalizes Unicode. A key whose directory
  name would be over 255 bytes is refused. A store opens when its pod is first asked
  for and closes after it has been idle for `Limits::idle` (10 minutes by default). At most
  `Limits::max_open` stores are open at once (64 by default). Call `Documents::close_idle` on a
  timer if you want idle stores closed between requests. A pod the map does not hold is refused,
  and no directory is made for it.
- **Faces.** `Source` serves Turtle by default, or JSON-LD with `as=application/ld+json`. `Sink`
  takes a body in either type, named by `content-type`. Any other type is refused, and so is a
  body with no type, unless the body is empty. A body is at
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
  door's `Last-Modified`. Reading a document does not change it.

Containers (folders), stored files such as images, and access lists come in later changes.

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
- Documents: no face is cached yet, though the design note says each is; every read serializes
  the document again. Left for a later item.
- Documents: a failed `if-match` or `if-none-match` and a conflict are both `Error::Conflict`, so
  the door cannot tell `412` from `409` yet. Left for a later item.
- Documents: a served document can be larger than the 16 MiB body limit once prefixes are written
  out in full. Left for a later item.
- Documents: the count of JSON-LD context terms (768) is checked here. ikigai-jsonld has its own
  check, which is not public; this one is to be replaced by it once it is published.
- Documents: a pod key with a byte outside `a-z0-9-_.` now names a percent-encoded directory, so
  an existing directory for such a key must be renamed (see the pull request's upgrade notes).
- Documents: a write's time is kept to the millisecond. Two writes in the same millisecond have
  the same last-write time.
- The real transport states no expiry: a `Cache-Control` reader belongs in ikigai-http, which has
  a private one, and none is written here. Until it is shared, discovery and key sets are kept 60
  seconds and profiles not at all.

## License

MIT OR Apache-2.0.

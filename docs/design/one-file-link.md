# Show one private file to someone with no account

**Status:** design spike (ledger #5447), 2027-01-01. Nothing here is built, and no code changes
with this note. It depends on access lists (build item B5), whose first part is on `main`
(ledger #5432, part 1 of 3: lists read, translated and enforced; nothing writes them through the
server yet). It builds on the Solid host note,
[solid-host.md](https://github.com/ikigai-rs/ikigai-core/blob/main/docs/design/solid-host.md)
(ikigai-core pull request 458), which this note calls "the host note". The decisions are at the end.

**The question.** A person keeps a certificate in their pod. An employer wants to see it. Access
lists name people who can sign in (a WebID). An employer checking a certificate usually has none.
How does the person show that one file, and nothing else, to someone with no account?

**The answer.** A **link to one file**: a random secret in a URL, made by the pod's owner for one
stored file, read only, for a limited time, withdrawn by deleting it, stored only as a hash, and
served on a host name of its own that says nothing about the pod. It is a bearer credential,
which this project allows only with reasons; the reasons and the limits are in
[Tokens](#tokens). Making the file public is already possible and is worse on every point but
effort. OpenID for Verifiable Presentations answers a different question (is this certificate
genuine, from its issuer) and needs a wallet and a verifier the employer usually does not have; it
is deferred with a trigger.

---

## Sources

Read on 2027-01-01:

- The host note, sections 2 ("Authorization: ACLs as grants"), 3 ("Tokens"), 4 ("Revocation"),
  "The resource map", "Upgrade from older versions", and decisions 3, 9, 16, 18, 19 and 23.
- This repository at `140ebfd`: `crates/ikigai-solid/src/acl.rs` (the grant composition),
  `file.rs` (stored files by BLAKE3 digest, `STORED_FILE_HEADERS`), `document.rs`,
  `storage.rs` (the owner in the storage record).
- Web Access Control, version 1.0.0 (the note's target, decision 1).
- OpenID for Verifiable Presentations 1.0, approved as an OpenID Final Specification (announced
  2025-07-10): <https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html>.
  Only its status was checked for this note; its text was not re-read.

## Three ways compared

| | A. The person makes the file public | B. A link to one file (recommended) | C. OpenID for Verifiable Presentations |
|---|---|---|---|
| How | An access list on the file with `acl:agentClass foaf:Agent` and `acl:Read` | The owner makes a link; whoever holds it reads that file | The certificate is a verifiable credential in the person's wallet; the wallet presents it to the employer's verifier |
| What the reader needs | A browser | A browser | A verifier (an OpenID4VP relying party); usually none |
| Works today | Yes, once lists can be written (B5 part 2); it is a WAC feature already translated | No: build items below | No, and mostly outside the pod: the issuer must issue a credential, the person must hold a wallet |
| Credential | None | A bearer secret (see Tokens) | Holder-bound: the wallet proves possession of the credential's key |
| How long it lasts | Until the person remembers to remove it | A lifetime the owner chooses, at most 90 days | One presentation |
| Withdrawn by | Editing the access list | Deleting the link; also by deleting or changing the file, or the owner losing Read on it | Nothing to withdraw after the presentation |
| Reach | The file, to everyone who learns its address, forever; search engines included | That file, as it was when the link was made, to whoever holds the link | The claims the person chooses to disclose |
| What the reader learns of the pod | The pod's address, the file's path (its folders and name), the `WAC-Allow` and `Link` headers, and that they may try any other address there | Nothing (see below) | Nothing of the pod |
| Proves the file is genuine | No | No | Yes: the issuer's signature |
| What the owner sees | Nothing | A count of reads per link, never who | Nothing held by the pod |

**Why not A.** It is the fallback and stays possible, but it has no expiry, it shows the reader
where the file lives and who holds the pod, and an unguessable file name turns it into a bearer
link anyway, one with none of B's limits (logged in full, no hash at rest, no end).

**Why not C, now.** It is the right answer to "is this certificate real", and it is
holder-bound, which this project prefers. But it needs three parties that do not exist in the
case the item names: an issuer that issues the certificate as a credential, a wallet the person
uses, and a verifier the employer runs. A pod does not make any of them. What a pod could later
do is keep a credential as a file, which B can then show; that is not a presentation. Deferred,
with a trigger, below.

**So B**, with the rules that follow.

## The link

### What it names

One stored document of the pod, **as it was when the link was made**: the link records the
document's name and its content's BLAKE3 digest (the content id `file.rs` already keeps). A file
changed after the link was made is not served through it; the owner makes a new link. This keeps
an app with Write on the folder from swapping what the reader sees under a link the owner already
sent, and keeps what the owner looked at the thing the reader gets.

- **One file only.** Never a folder, never an access list, never the storage description. A
  link to a folder would be a second, path-shaped grant, which the host note's region-keyed
  scopes exist to avoid.
- **Read only.** `GET` and `HEAD`. Every other method on the link's address is `405`, with no
  lookup of the secret first.
- **RDF documents too?** A link serves the bytes of a stored file only. An RDF document is
  served as its Turtle at the moment of the read, so it has no fixed digest to pin; it is
  refused at making time (see decision L5).

### Who may make one

The **pod's owner**, as the storage record names them, and nobody else, in version one. A request
to make a link runs under the owner's own capability, and the link's authority is that capability
narrowed to `urn:cap:solid:read:` on the file's own governing region: it never widens what the
owner holds (the project's rule "A request's authority comes from who is asking, narrowed by the
pod's rules"). The owner's Control on every region (the host note's "The owner, and recovering
from an ACL that fails translation") does not count: **Control gives no Read**, so the owner must
hold Read on the file through the pod's access lists when the link is made and each time it is
used.

An agent with Control on a folder could already make a file public (A), so letting them make
links would not widen what they can do, but it would let someone other than the owner hand out
a secret the owner never sees. Decision L2.

### Each read

The link's address: `https://{share host}/{secret}`. The share host is one host name for the
whole server, configured by the operator, on neither the pods' domain nor the sign-in domain
(decision L1). The secret is 32 bytes from the system's generator (`getrandom`, already in use),
written in unpadded base32 (`data-encoding`, already in use): 52 characters.

On `GET` or `HEAD`, in this order, and **every failure gives the same answer** (below):

1. The path is exactly one segment of 52 base32 characters; anything else fails with no lookup.
2. The secret's BLAKE3 digest (ikigai-core's `ContentHasher`, the shared crate; nothing here
   writes a hash) is looked up in the share index, `urn:solid:share-index:id:{digest}`, which
   gives the pod's key and nothing else.
3. The link's record is read from **that pod's own store**, `urn:solid:share:pod:{pod}:id:{digest}`.
   A record that does not read, or has a `format` this version does not know, fails (fail
   closed).
4. It has not expired, by the host's clock.
5. The pod's operator has not turned links off for the pod (the storage record's ceiling,
   decision L4).
6. The document still exists and its content digest is still the recorded one.
7. The pod's **current** grant for the owner, translated again as the host note does before each
   notification delivery, still holds Read on the document's governing region. So an access list
   edit that takes the owner's Read away ends every link to that file at its next use, and a pod
   that fails closed serves no link.
8. The file's bytes are served, the read counted (below).

Everything after step 2 runs inside the one pod the index named: the share host never lists,
opens or searches another pod, and a record in pod `a` can never name a document in pod `b`,
because the record holds a path, not a full name, and the pod comes from the index.

### What the reader gets, and what they learn of the pod

**Nothing beyond the file's bytes and its media type.** The answer to a successful read is:

- `200`, the bytes, `Content-Type` as stored, `Content-Length`;
- `X-Content-Type-Options: nosniff` for every type, and `Content-Security-Policy: sandbox` for
  every type but `application/pdf` (`STORED_FILE_HEADERS` sets both for every type, the host note's
  decision 23: "Uploaded files cannot act as their reader"; why a PDF differs is below, decision L8);
- `Referrer-Policy: no-referrer`, `Cache-Control: no-store, private`, and `X-Robots-Tag: noindex`;
- `Content-Disposition: inline`, with the file name **only if the owner gave one when making the
  link** (decision L6); never the path's last segment.

And **not**: no `Link` of any kind (no `acl`, no `type`, no `describedby`, no storage
description), no `WAC-Allow`, no `ETag` and no `Last-Modified` (each is derived from pod state), no
`Location`, no redirect to the file's address, no owner WebID, no pod host name. The share host is
one for every pod, so the host name does not say which pod, and it carries no sign-in, so no Solid
session cookie or token is ever sent to it and nothing served there can use one.

**A PDF under `sandbox` does not open in Chrome.** Measured on 2027-01-01: one PDF served twice
from a local address, with the same headers but for the policy. Chrome's viewer started for the
plain answer, and the page stayed blank for the one with `Content-Security-Policy: sandbox`. The
certificate this note is about is usually a PDF, so the link would show the employer nothing. The
policy exists to stop a stored page from running script as the host. A PDF runs none there: the
browser's viewer is a program of the browser's own, with no access to the host's pages. So a PDF is
served without `sandbox` and keeps `nosniff`, but only when its bytes begin with `%PDF-`: anything
else named `application/pdf` keeps the policy. The same headers go on a pod's own files, so an owner
who opens their own PDF meets the same blank page (decision L8 covers both).

**One refusal for every failure.** An unknown, malformed, expired or withdrawn secret, a changed or
deleted file, an owner who lost Read, a pod that fails closed or has links off, a record that does
not read: all are `404` with the same fixed sentence, the same headers and no body detail, so the
answer never says whether a link, a file or a pod exists. The reason goes to the owner's view of
their links (below), never to the reader. Failed lookups are limited per client address in memory
(the address is never written down), so the secret cannot be guessed by volume; at 256 bits it
cannot be guessed anyway, and the limit protects the store.

### How long it lasts, and how it is withdrawn

- **Lifetime:** chosen by the owner when making the link; 14 days if not chosen, at most 90
  days (decision L3). There is no link without an end.
- **No use limit by default.** A chat app's link preview, a mail scanner, or the employer opening
  it twice would each spend a single-use link, and the real reader would be refused. An optional
  limit (at least 3) is allowed.
- **Withdrawn by the owner** deleting the record (`Delete` on
  `urn:solid:share:pod:{pod}:id:{digest}`), then its index entry, and cutting both names. The record
  and the index are in two stores, so this is two writes, the record first: from that moment every
  read fails at step 3, and an index entry left by a crash names a record that is not there. The
  sweep removes it. Making a link writes the record first too, so a crash leaves a link that
  nobody can reach. Nothing caches a positive answer past that cut, so the next read fails.
- **Also withdrawn, with no action from the owner:** the file is deleted (its links' records are
  deleted in the same write, as its access list is, host note section 2, and the index entries after), the file is changed (step 6), the
  owner loses Read (step 7), the pod is deleted (B15 removes the index entries), or the lifetime
  ends. An expired record is removed by the first read after its end and by a sweep when the pod's
  store opens, as `file.rs` sweeps bytes.
- **All links of a pod** end at once when the owner or operator turns links off (decision L4);
  the records stay, so turning them on again restores only those that have not expired.

### Keeping the secret out of logs and out of `Referer`

- **Logs.** The share route is logged as its route only, `share`, never its path or full URL: no
  `tracing` span or event on that route carries the URI, and no error sentence on it echoes the
  address. A test captures the host's log during a read and a refused read, and finds neither the
  secret nor its digest (build item S3).
- **A proxy in front of the server.** The host does not control its log, and a proxy usually writes
  each request's full path, so it would keep every secret in the clear. The server cannot check
  this. The operator's guide therefore says, for the share host's name, to turn off the access log
  or to leave the path out of it, and to do the same for the error log, which some proxies write
  separately. It gives the lines for the proxy this project deploys with, and a check the operator
  runs: read a link once, then search the logs for it (build item S5).
- **`Referer`.** A served file other than a PDF is sandboxed, so it runs no script and opens with no
  origin. Every answer carries `Referrer-Policy: no-referrer`, so a link followed from inside it
  sends no `Referer`. The host's own refusal page has no links to other sites at all.
- **At rest.** Only the digest of the secret is stored, in the record's name and the index. The
  secret itself is shown to the owner once, when the link is made, and never again: a lost link
  is deleted and made anew.
- **In transit.** The share host is served over TLS only, with `Strict-Transport-Security`; a plain
  `http` request is refused without a redirect that would carry the secret in the clear again.
- **What cannot be kept from it:** the reader's own browser history, and whatever the reader does
  with the link. That is what a bearer link is; the lifetime bounds it.

**Why a path, not the fragment.** A secret after `#` never reaches the server, a proxy or a
`Referer`, but then a script the host serves must read it and send it back, so the link would not
work without script, with `curl`, or in a PDF viewer's own fetch. The path, with the rules above,
reaches the same places the fragment keeps it from only through logs: the host's own, which it
controls, and a proxy's, which the operator controls. Decision L1 keeps this open.

### What the owner sees

For each of their links: the file's path, the name given to the reader if any, when it was made,
when it ends, whether it is still served and, if not, why (in words, from the refusal's reason),
and **one number: how many times it was read**. Never who, never from where, never when each read
happened, never with what browser. The count is one integer in the record, raised in a store
update of its own, which records nothing else. A `GET` that is answered with the file counts as one
read; a `HEAD` does not, and `Range` is not offered, so a viewer that reads in pieces is not counted
many times. A link preview counts as a read, and the owner's view says so.

The count tells the owner that the person they sent the link to opened it. That is the aggregate
the owner asked for by sending it to one person; the host adds nothing to it. The project's rule
"Nothing records who reads what: counts are aggregates only" holds: no read is recorded as an
event, only the total.

## Tokens

- **The link's secret, issued and accepted:** a bearer value in the path of an `https` URL. It
  authorizes `GET` and `HEAD` of one stored file's bytes, as they were when the link was made, and
  nothing else: no other document, no folder, no write, no access list, no description.
- **Why it cannot be bound to a key its presenter holds:** the reader has no account, no WebID and
  no key the pod knows, and a browser following a link cannot add a DPoP proof to a top-level
  navigation. Binding it to the first browser that opens it (trust on first use, a cookie or a key
  made then) would hand the file to whichever link preview or mail scanner fetched it first and
  refuse the person it was sent to, and would stop the employer passing it to a colleague, which is
  the case the item names.
- **What limits it:** one file, pinned to its content digest; read only; a lifetime of 14 days
  unless chosen, at most 90; withdrawn by deleting it, and ended by deleting or changing the file,
  by the owner losing Read, by the pod failing closed, or by links being turned off; optionally a
  number of reads; 256 bits from the system generator; **hashed at rest** (BLAKE3, the shared
  `ContentHasher`), the secret shown once; accepted **only on the share host, over TLS**, on `GET`
  and `HEAD`; never logged; sent with `Referrer-Policy: no-referrer`; every failure the same `404`.
- **Revocation reaches the next read**, because every read re-reads the record and re-translates
  the owner's grant; there is no long-lived session to outlive it.

## The resource map, added

Names singular, type first, every partition by a named key (the host note's decision 9).

| Resource | Name | Kind |
|---|---|---|
| One link | `urn:solid:share:pod:{pod}:id:{digest}` | atom, mutable, in the pod's own store: format, path, content digest, made, ends, reader's file name, read limit, read count. Read and deleted by the pod's owner only |
| A pod's links | `urn:solid:share:pod:{pod}` | set, the owner's only; its golden thread is cut when a link is made or deleted |
| Which pod a link's digest is in | `urn:solid:share-index:id:{digest}` | atom, server-wide, holds the pod key only; read by the share door alone, never served |

`{digest}` is the 64 lower-case hex digits of BLAKE3 of the secret's bytes. Another pod's owner
asking for `urn:solid:share:pod:{pod}:…` is refused with the same answer as for a name that does
not exist (the project's rule "One pod never reaches another").

## Upgrade from older versions

Nothing is persisted today, so there is nothing to upgrade from. What the first version persists:

| What | Where | Format |
|---|---|---|
| A link's record | the pod's own store, beside its documents, so export (B14) and pod deletion (B15) take it with the pod | a versioned record with `format: 1` |
| The share index | the server's own store, one entry per live link | a versioned record with `format: 1` |

A later version reads `format` first. A newer one is refused and the link is not served (the same
`404`); the owner's view names both formats. The index is recomputable from every pod's records,
so a lost or damaged index is rebuilt, never trusted in part. Export (B14) leaves the records out
by default: a moved pod's links would point at the old server's share host.

## Build items

Each is one pull request with its own tests, in order, after B5 part 2 (writing access lists) and
B8 (the storage record). Sizes are rough.

| # | Item | Bound and done-when |
|---|---|---|
| S1 | The link's record and index: `urn:solid:share:…`, made and deleted by the owner, removed with the file and with the pod | Tests: only the owner makes, lists and deletes; another pod's owner is refused with the answer for a name that does not exist; deleting the file deletes its links' records in the same write and their index entries after; a crash between the two, in each order, leaves no link that is served and is swept; an RDF document is refused; at most 256 live links per pod and 90 days. Small. |
| S2 | The read path, steps 1 to 8 | Tests, one per step, each failing with the identical `404`; the answer's headers exactly as listed, a PDF's included, a page of script named `application/pdf` keeps `sandbox`, a link followed from inside a PDF is checked in a browser to send no `Referer`, and no `Link`, `WAC-Allow`, `ETag` or `Last-Modified`; an access list edit removing the owner's Read ends a link at its next read; a changed file is not served; `405` for every other method with no lookup. Small to medium. |
| S3 | Secrets out of logs | A captured `tracing` log of a served read and a refused read holds neither the secret nor its digest; refusal sentences added to `ACCESSIBILITY.md`. Small. |
| S4 | The count and the owner's view | One integer per link, raised with no other record; the view lists each link, its state and why, in words. Small. |
| S5 | The share host in the door (B7) | Configured by the operator, refused if it equals or is under the pods' domain or the sign-in domain; TLS only, no `http` redirect; per-address limit of failed lookups kept in memory only; the operator's guide for a proxy's access and error logs, with the check, run once against the proxy this project deploys with. Small. |
| S6 | The operator's and owner's switch | Links off for a pod stops every link at once and keeps the records. Small. |

## Deferrals

| Deferred | Why | Trigger to revisit | Check by |
|---|---|---|---|
| OpenID for Verifiable Presentations | Needs an issuer of the credential, a wallet and a verifier; a pod provides none | An issuer a pod's owner uses offers credentials, and an employer-side verifier is common, or a person asks to present from their pod | 2027-07-01 |
| Links to folders or RDF documents | A folder link is a path-shaped grant; an RDF document has no fixed digest | A person needs to share more than one file with someone who has no account | 2027-06-30 |
| Links made by someone other than the owner | A secret the owner never sees | A pod shared by several people asks for it | 2027-06-30 |

## Accessibility

This note adds no output. When built, the link adds two things people read: the one refusal
sentence on the share host and the owner's view of their links, including each link's state in
words. Both follow [ACCESSIBILITY.md](../../ACCESSIBILITY.md) and are added to it by S3 and S4.
The file itself is the person's own; the host serves it unchanged.

## Differences from the host note

- The host note's resource map names the grant
  `urn:solid:grant:pod:{pod}:agent:{webid}:client:{client}:issuer:{issuer}`; the code on `main`
  (`acl.rs`, `grant_name`) has `urn:solid:grant:pod:{pod}:agent:{webid key}`, since the client and
  issuer conditions are part 3 of ledger #5432. This note relies only on the owner's grant, so it
  works with either; step 7 uses whichever is current.
- The host note has no share host and no bearer credential for reading documents; this note adds
  both, as proposals (decisions L1 and L2), and changes nothing the note decided.

## Decisions for Brian

None of these is decided. Each is a recommendation.

- **L1. A link to one file (B), on a share host of its own, secret in the path.** *Recommended.*
  The alternatives: the pod's own host name under a reserved path (shows the pod, reserves a path
  in every pod), or the secret in the fragment (no server, proxy or `Referer` ever sees it, but the
  link needs script).
- **L2. Only the pod's owner makes links in version one.** *Recommended.* The alternative, any
  holder of Control on the file's region, is no wider than making the file public, but hands out
  secrets the owner never sees.
- **L3. 14 days unless chosen, at most 90, no use limit unless chosen.** *Recommended.*
- **L4. The operator can turn links off per pod, in the storage record's ceiling, and the owner
  can turn off all their links at once.** *Recommended.*
- **L5. Stored files only, pinned to their content digest; a changed file ends its links.**
  *Recommended.* The alternative, following the name, lets the file change under a link already
  sent.
- **L6. The reader sees a file name only if the owner gives one.** *Recommended.*
- **L7. OpenID for Verifiable Presentations is deferred** with the trigger above. *Recommended.*
- **L8. A PDF is served without `sandbox`**, on the share host and for a pod's own files, when its
  bytes begin with `%PDF-`. *Recommended.* It narrows the host note's decision 23. The
  alternative is to offer a PDF as a download, which keeps the policy and costs the reader a step.

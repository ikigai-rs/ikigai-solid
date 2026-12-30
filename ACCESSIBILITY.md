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
| Last reviewed | 2026-12-29 |
| Next review | when the crate adds another error sentence, a face or a description |

## Commitment

People will read what this crate emits in a terminal, on a host's page, or read aloud by a
screen reader, and an agent will read it as data. An answer that carries its meaning only in
layout, color or a symbol keeps a listener out of what it says. So every sentence this crate
emits will be plain words, the tests will pin those sentences exactly, and this file will say
what has not been tested.

## Scope

### In scope

The name map returns identifiers or `None` for addresses and names. Invalid configuration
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

Future output to track includes

- the sentences that refuse (an access rule it will not store, a sign-in it does not accept, a
  pod that is full, a pod stored in a newer format), which arrive as HTTP error bodies;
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

No conformance claim. The operator errors have not been reviewed with a screen reader.

## Evidence

| Check | Result | Evidence |
|---|---|---|
| Operator instructions use words for each hosting option | Pass | Manual review of the README section “Pod addresses” and the address tests listed above |
| Configuration error sentences pinned by tests | Pass | `host_table_errors_explain_the_problem` |
| Text faces read by a screen reader | Blocked | no face exists yet; no screen-reader session has been run |

## Known limitations

No screen reader review of the operator instructions or configuration errors has been run.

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

## References

- [WCAG 2.2](https://www.w3.org/TR/WCAG22/)
- [ikigai-cli's ACCESSIBILITY.md](https://github.com/ikigai-rs/ikigai-cli/blob/main/ACCESSIBILITY.md), the model this file follows

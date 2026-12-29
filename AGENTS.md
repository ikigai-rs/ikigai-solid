# Working in this repository

`ikigai-solid` is a scaffold today: a Solid server's resources, under `urn:solid:`. These rules are
for every agent and every person working here. `CLAUDE.md` is a link to this file.

- **Read the design before any change**:
  [ikigai-core pull request 458](https://github.com/ikigai-rs/ikigai-core/pull/458), the Solid host
  note. Where the code and that note differ, say so in the pull request; never pick one silently.
- **The specification decides, then the note.** Quote the sentence of the Solid document a behavior
  comes from, with its version, in the test that pins it.
- **Fail closed.** An access rule that cannot be read or fully understood grants nobody but the
  owner anything. Never skip the part that was not understood.
- **One pod never reaches another.** Every new route or name comes with a test that another pod's
  owner is refused, and that the refusal does not say whether the thing exists.
- **A request's authority comes from who is asking**, narrowed by the pod's rules. Nothing widens it.
- **A credential is bound to its holder** unless the pull request says why not, in a `## Tokens`
  section.
- **Outbound requests go only to public addresses**, checked on the address connected to.
- **Files are strangers' files.** Nothing stored in a pod runs with the server's own authority, in
  the server or in a browser.
- **No cryptography, token, RDF or HTTP parser is written here.** It comes from a shared ikigai
  crate or a vetted one already in use.
- **Names are singular, the type first, every partition by a named key**:
  `urn:solid:document:pod:{pod}:path:{path}`.
- **Each action declares the capabilities it enforces**, no more and no fewer.
- **Bound the size, the depth and the time of what a caller sends**, before parsing it.
- **Nothing records who reads what**: counts are aggregates only.
- Never commit a private key, not even for a test: generate it in the test.
- **Read [ACCESSIBILITY.md](ACCESSIBILITY.md) before any change to output people read.** A change
  that adds such output adds it to that file.
- Security reports go through GitHub private vulnerability reporting, never a public issue.
- Every change lands through a pull request with green CI.
- Never invent testing, tool results or conformance evidence. Never claim Solid conformance beyond
  what the test suite's own report shows.
- Use American spelling in everything you write: code comments, docs, commit messages and pull
  requests.

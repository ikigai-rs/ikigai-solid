# Changelog

Every change someone running or mounting this server would notice goes here, newest first, under
the release that carries it.

## Unreleased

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
- The repository: a workspace with one empty crate, CI, the agent rules and the accessibility
  statement. Nothing is served yet.

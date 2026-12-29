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
- The repository: a workspace with one empty crate, CI, the agent rules and the accessibility
  statement. Nothing is served yet.

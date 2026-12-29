# Changelog

Every change someone running or mounting this server would notice goes here, newest first, under
the release that carries it.

## Unreleased

- Map HTTPS addresses to document and ACL names and back. Each pod can have a canonical
  host and aliases. A single owner can also use pod paths on one host. The library now
  encodes WebIDs for use in resource names. Invalid host tables return descriptive errors.
  ACL subjects reject dot segments, and disguised ACL suffixes are refused.

- The repository: a workspace with one empty crate, CI, the agent rules and the accessibility
  statement. Nothing is served yet.

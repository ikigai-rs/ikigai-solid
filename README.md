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

The proposed design is
[ikigai-core pull request 458](https://github.com/ikigai-rs/ikigai-core/pull/458).

Status: scaffold. Nothing is built and nothing is published.

## Known limits

- The outbound fetcher (B6a): under the open issuer policy, four slow issuers can hold all four
  places for unauthenticated fetches, for up to the fetch time limit each. A place kept for the
  issuers the operator lists is left for later.
- The real transport states no expiry: a `Cache-Control` reader belongs in ikigai-http, which has
  a private one, and none is written here. Until it is shared, discovery and key sets are kept 60
  seconds and profiles not at all.

## License

MIT OR Apache-2.0.

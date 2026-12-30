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

The library maps HTTPS addresses to document and access control list (ACL) names and back.
It does not serve requests yet. See the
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
- The real transport states no expiry: a `Cache-Control` reader belongs in ikigai-http, which has
  a private one, and none is written here. Until it is shared, discovery and key sets are kept 60
  seconds and profiles not at all.

## License

MIT OR Apache-2.0.

//! The outbound fetcher: WebID profiles, issuer discovery and key sets, from public addresses
//! only (build item B6a).
//!
//! Every rule here is the Solid host note's, section 3, "Outbound fetches: WebID profiles, issuer
//! discovery, `jwks_uri`" (ikigai-core `docs/design/solid-host.md`, accepted 2026-12-29). No Solid
//! document states these rules; they are the note's defense against a request that names a host
//! for the server to fetch from.
//!
//! - **Public addresses only, on the resolved address.** The fetcher resolves the name itself
//!   ([`Resolver`]) and checks every address it gets ([`crate::address::check`]). A name that
//!   resolves to any refused address is refused whole.
//! - **Connect to the address that was checked.** The [`Transport`] is handed that address and
//!   never resolves the name again.
//! - **Redirects** are followed here, at most 3, each `https`, each new name resolved and checked.
//! - **Only `https`**, port 443 unless the [`IssuerPolicy`] names another; 256 KiB and 5 seconds
//!   per fetch (the redirects included); no cookies, no credentials sent.
//! - **Unauthenticated starts are limited.** Before a token has verified ([`Start::Unauthenticated`])
//!   only an admitted issuer's discovery document and key set may be fetched; at most 4 such
//!   fetches at once host-wide, at most 1 per issuer (the others wait for its result), and a
//!   failed issuer is refused for 60 seconds.
//! - **Cache lifetime is capped**: profiles at the lesser of their expiry and 10 minutes,
//!   discovery and key sets at the lesser of their expiry and 1 hour, failures 60 seconds; a key
//!   set is refetched for an unknown `kid` at most once a minute ([`Fetcher::refresh`]).
//!
//! The fetcher holds no kernel capability: the operator's issuer policy is its whole authority.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::time::Instant;
use url::{Host, Url};

use crate::address::{self, NotPublic};

/// The bounds of the fetcher. [`Limits::default`] is the note's.
#[derive(Clone, Debug)]
pub struct Limits {
    /// The most bytes one answer may carry: 256 KiB.
    pub max_bytes: usize,
    /// The longest one fetch may take, its redirects included: 5 seconds.
    pub timeout: Duration,
    /// The most redirects one fetch follows: 3.
    pub max_redirects: usize,
    /// The most fetches started by unauthenticated requests at once, host-wide: 4.
    pub unauthenticated_at_once: usize,
    /// How long a failure is remembered, for its address and for its issuer: 60 seconds.
    pub failure_lifetime: Duration,
    /// The longest a profile is kept: 10 minutes.
    pub profile_lifetime: Duration,
    /// The longest a discovery document or key set is kept: 1 hour.
    pub issuer_lifetime: Duration,
    /// The shortest time between two fetches of a key set for an unknown `kid`: 1 minute.
    pub refresh_interval: Duration,
    /// The most answers and failures kept at once. A full cache keeps nothing new.
    pub max_entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 256 * 1024,
            timeout: Duration::from_secs(5),
            max_redirects: 3,
            unauthenticated_at_once: 4,
            failure_lifetime: Duration::from_secs(60),
            profile_lifetime: Duration::from_secs(10 * 60),
            issuer_lifetime: Duration::from_secs(60 * 60),
            refresh_interval: Duration::from_secs(60),
            max_entries: 4096,
        }
    }
}

/// What is fetched. It sets the cache lifetime and what an unauthenticated start may cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A WebID profile: only after the token's signature has verified.
    Profile,
    /// An issuer's discovery document.
    Discovery,
    /// An issuer's key set, its `jwks_uri`.
    KeySet,
}

/// Who caused the fetch.
#[derive(Clone, Copy, Debug)]
pub enum Start<'a> {
    /// A request whose token has not verified yet, naming this issuer.
    Unauthenticated {
        /// The token's `iss`.
        issuer: &'a Url,
    },
    /// A request whose token's signature has verified.
    Verified,
}

/// One answer from the [`Transport`].
#[derive(Clone, Debug)]
pub struct Answer {
    /// The HTTP status.
    pub status: u16,
    /// The `Location` header, for a redirect.
    pub location: Option<String>,
    /// How long the answer may be kept, if it said; `None` keeps it not at all.
    pub expires_in: Option<Duration>,
    /// The body, never more than [`Limits::max_bytes`].
    pub body: Vec<u8>,
}

/// Why the [`Transport`] could not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// The connection or the exchange failed.
    Connection,
    /// The answer was larger than [`Limits::max_bytes`].
    TooLarge,
    /// The exchange took longer than [`Limits::timeout`].
    TimedOut,
}

/// Resolves a name to addresses. A test hands in a stub; [`SystemResolver`] asks the system.
#[async_trait]
pub trait Resolver: Send + Sync {
    /// Every address `host` resolves to. An error or an empty list refuses the fetch.
    async fn lookup(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, ()>;
}

/// Sends one `GET` to an address that was already checked. It never resolves `url`'s name, never
/// follows a redirect, sends no cookie and no credential, and keeps to `limits`.
#[async_trait]
pub trait Transport: Send + Sync {
    /// `GET url`, connecting to `addr`.
    async fn get(
        &self,
        url: &Url,
        addr: SocketAddr,
        limits: &Limits,
    ) -> Result<Answer, TransportError>;
}

/// The operator's issuer policy, as far as the fetcher needs it.
pub trait IssuerPolicy: Send + Sync {
    /// Whether an unauthenticated request naming `issuer` may cause a fetch.
    fn admits(&self, issuer: &Url) -> bool;
    /// Whether `url` may be fetched on `port`. Only 443 unless the policy names another.
    fn allows_port(&self, url: &Url, port: u16) -> bool {
        let _ = url;
        port == 443
    }
}

/// What a fetch returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetched {
    /// The address the body came from, after redirects.
    pub url: Url,
    /// The body.
    pub body: Arc<[u8]>,
}

/// Why a fetch was refused or failed. Each displays as one sentence that names what went wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The address is not `https`.
    NotHttps(Url),
    /// The port is not 443 and the issuer policy does not name it.
    PortNotAllowed(Url),
    /// The name did not resolve, or resolved to no address.
    NotResolved(Url),
    /// The name resolved to an address that is not public.
    NotPublic(Url, NotPublic),
    /// More than [`Limits::max_redirects`] redirects.
    TooManyRedirects(Url),
    /// A redirect with no usable `Location`.
    BadRedirect(Url),
    /// A profile asked for before the token's signature verified.
    ProfileBeforeVerified(Url),
    /// An unauthenticated request named an issuer the policy does not admit.
    IssuerNotAdmitted(Url),
    /// An unauthenticated request named an issuer that failed in the last minute.
    IssuerFailedRecently(Url),
    /// Every slot for unauthenticated fetches is in use.
    Busy,
    /// The answer's status was not a success.
    Status(Url, u16),
    /// The answer was larger than [`Limits::max_bytes`].
    TooLarge(Url),
    /// The fetch took longer than [`Limits::timeout`].
    TimedOut(Url),
    /// The connection failed.
    Connection(Url),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotHttps(u) => write!(f, "Fetch refused: {u} is not an https address."),
            Self::PortNotAllowed(u) => {
                write!(f, "Fetch refused: {u} uses a port other than 443 that the issuer policy does not allow.")
            }
            Self::NotResolved(u) => write!(
                f,
                "Fetch failed: the host name of {u} did not resolve to any address."
            ),
            Self::NotPublic(u, why) => {
                write!(f, "Fetch refused: the host name of {u} resolves to {why}, and only public addresses are fetched.")
            }
            Self::TooManyRedirects(u) => {
                write!(f, "Fetch refused: {u} redirected more than 3 times.")
            }
            Self::BadRedirect(u) => {
                write!(f, "Fetch failed: {u} redirected without a usable Location.")
            }
            Self::ProfileBeforeVerified(u) => {
                write!(f, "Fetch refused: the profile {u} is read only after the token's signature has verified.")
            }
            Self::IssuerNotAdmitted(u) => write!(
                f,
                "Fetch refused: the issuer {u} is not one this host trusts."
            ),
            Self::IssuerFailedRecently(u) => {
                write!(
                    f,
                    "Fetch refused: the issuer {u} failed in the last minute; try again later."
                )
            }
            Self::Busy => f.write_str(
                "Fetch refused: too many sign-ins are being checked at once; try again shortly.",
            ),
            Self::Status(u, s) => write!(f, "Fetch failed: {u} answered with status {s}."),
            Self::TooLarge(u) => write!(f, "Fetch failed: {u} answered with more than 256 KiB."),
            Self::TimedOut(u) => write!(f, "Fetch failed: {u} took longer than 5 seconds."),
            Self::Connection(u) => write!(f, "Fetch failed: the connection to {u} failed."),
        }
    }
}

impl std::error::Error for FetchError {}

struct Entry {
    result: Result<Fetched, FetchError>,
    until: Instant,
    fetched_at: Instant,
}

#[derive(Default)]
struct State {
    cache: HashMap<(Kind, String), Entry>,
    failed_issuers: HashMap<String, Instant>,
    flights: HashMap<String, Arc<AsyncMutex<()>>>,
}

/// The outbound fetcher. One per host; share it by reference.
pub struct Fetcher {
    resolver: Arc<dyn Resolver>,
    transport: Arc<dyn Transport>,
    policy: Arc<dyn IssuerPolicy>,
    own: Vec<IpAddr>,
    limits: Limits,
    unauthenticated: Semaphore,
    state: Mutex<State>,
}

impl Fetcher {
    /// A fetcher over a resolver, a transport and the issuer policy. `own` lists this host's
    /// addresses, which are refused like private ones.
    pub fn new(
        resolver: Arc<dyn Resolver>,
        transport: Arc<dyn Transport>,
        policy: Arc<dyn IssuerPolicy>,
        own: Vec<IpAddr>,
        limits: Limits,
    ) -> Self {
        Self {
            resolver,
            transport,
            policy,
            own,
            unauthenticated: Semaphore::new(limits.unauthenticated_at_once),
            limits,
            state: Mutex::new(State::default()),
        }
    }

    /// Fetches `url`, or answers from the cache while the cached answer or failure lasts.
    pub async fn fetch(
        &self,
        url: &Url,
        kind: Kind,
        start: Start<'_>,
    ) -> Result<Fetched, FetchError> {
        self.get(url, kind, start, false).await
    }

    /// Fetches a key set again because a token names a `kid` it lacks: at most once per
    /// [`Limits::refresh_interval`]; sooner, the cached answer stands.
    pub async fn refresh(&self, url: &Url, start: Start<'_>) -> Result<Fetched, FetchError> {
        self.get(url, Kind::KeySet, start, true).await
    }

    async fn get(
        &self,
        url: &Url,
        kind: Kind,
        start: Start<'_>,
        refresh: bool,
    ) -> Result<Fetched, FetchError> {
        let flight_key = match start {
            Start::Unauthenticated { issuer } => {
                if kind == Kind::Profile {
                    return Err(FetchError::ProfileBeforeVerified(url.clone()));
                }
                if !self.policy.admits(issuer) {
                    return Err(FetchError::IssuerNotAdmitted(issuer.clone()));
                }
                format!("issuer {issuer}")
            }
            Start::Verified => format!("url {url}"),
        };
        if let Some(found) = self.cached(url, kind, start, refresh) {
            return found;
        }
        // One fetch per issuer (or per address, once verified) at a time; the others wait here
        // and then find its result in the cache.
        let flight = self.flight(&flight_key);
        let guard = flight.lock().await;
        let outcome = self.fetch_once(url, kind, start, refresh).await;
        drop(guard);
        drop(flight);
        let mut state = self.lock();
        state.flights.retain(|_, f| Arc::strong_count(f) > 1);
        outcome
    }

    async fn fetch_once(
        &self,
        url: &Url,
        kind: Kind,
        start: Start<'_>,
        refresh: bool,
    ) -> Result<Fetched, FetchError> {
        if let Some(found) = self.cached(url, kind, start, refresh) {
            return found;
        }
        let _permit = match start {
            Start::Unauthenticated { .. } => Some(
                self.unauthenticated
                    .try_acquire()
                    .map_err(|_| FetchError::Busy)?,
            ),
            Start::Verified => None,
        };
        let (result, expires_in) =
            match tokio::time::timeout(self.limits.timeout, self.follow(url)).await {
                Ok(Ok((fetched, expires_in))) => (Ok(fetched), expires_in),
                Ok(Err(e)) => (Err(e), None),
                Err(_) => (Err(FetchError::TimedOut(url.clone())), None),
            };
        self.remember(url, kind, start, &result, expires_in);
        result
    }

    fn cached(
        &self,
        url: &Url,
        kind: Kind,
        start: Start<'_>,
        refresh: bool,
    ) -> Option<Result<Fetched, FetchError>> {
        let now = Instant::now();
        let mut state = self.lock();
        if let Start::Unauthenticated { issuer } = start {
            match state.failed_issuers.get(issuer.as_str()) {
                Some(until) if *until > now => {
                    return Some(Err(FetchError::IssuerFailedRecently(issuer.clone())))
                }
                Some(_) => {
                    state.failed_issuers.remove(issuer.as_str());
                }
                None => {}
            }
        }
        let key = (kind, url.to_string());
        let entry = state.cache.get(&key)?;
        if entry.until <= now {
            state.cache.remove(&key);
            return None;
        }
        if refresh && entry.fetched_at + self.limits.refresh_interval <= now {
            return None;
        }
        Some(entry.result.clone())
    }

    fn remember(
        &self,
        url: &Url,
        kind: Kind,
        start: Start<'_>,
        result: &Result<Fetched, FetchError>,
        expires_in: Option<Duration>,
    ) {
        let now = Instant::now();
        let lifetime = match result {
            Ok(_) => {
                let cap = match kind {
                    Kind::Profile => self.limits.profile_lifetime,
                    Kind::Discovery | Kind::KeySet => self.limits.issuer_lifetime,
                };
                expires_in.unwrap_or(Duration::ZERO).min(cap)
            }
            Err(_) => self.limits.failure_lifetime,
        };
        let mut state = self.lock();
        if let (Err(_), Start::Unauthenticated { issuer }) = (result, start) {
            if state.failed_issuers.len() >= self.limits.max_entries {
                state.failed_issuers.retain(|_, until| *until > now);
            }
            if state.failed_issuers.len() < self.limits.max_entries {
                state
                    .failed_issuers
                    .insert(issuer.to_string(), now + self.limits.failure_lifetime);
            }
        }
        let key = (kind, url.to_string());
        if lifetime.is_zero() {
            state.cache.remove(&key);
            return;
        }
        if state.cache.len() >= self.limits.max_entries && !state.cache.contains_key(&key) {
            state.cache.retain(|_, e| e.until > now);
            if state.cache.len() >= self.limits.max_entries {
                return;
            }
        }
        state.cache.insert(
            key,
            Entry {
                result: result.clone(),
                until: now + lifetime,
                fetched_at: now,
            },
        );
    }

    /// Follows `url` and its redirects, checking each name's addresses before connecting.
    async fn follow(&self, url: &Url) -> Result<(Fetched, Option<Duration>), FetchError> {
        let mut current = url.clone();
        let mut redirects = 0;
        loop {
            let addr = self.checked_address(&current).await?;
            let answer = self
                .transport
                .get(&current, addr, &self.limits)
                .await
                .map_err(|e| match e {
                    TransportError::Connection => FetchError::Connection(current.clone()),
                    TransportError::TooLarge => FetchError::TooLarge(current.clone()),
                    TransportError::TimedOut => FetchError::TimedOut(current.clone()),
                })?;
            match answer.status {
                301 | 302 | 303 | 307 | 308 => {
                    if redirects >= self.limits.max_redirects {
                        return Err(FetchError::TooManyRedirects(url.clone()));
                    }
                    redirects += 1;
                    let location = answer
                        .location
                        .as_deref()
                        .ok_or_else(|| FetchError::BadRedirect(current.clone()))?;
                    current = current
                        .join(location)
                        .map_err(|_| FetchError::BadRedirect(current.clone()))?;
                }
                200..=299 => {
                    if answer.body.len() > self.limits.max_bytes {
                        return Err(FetchError::TooLarge(current));
                    }
                    let fetched = Fetched {
                        url: current,
                        body: answer.body.into(),
                    };
                    return Ok((fetched, answer.expires_in));
                }
                status => return Err(FetchError::Status(current, status)),
            }
        }
    }

    /// Checks the address's scheme and port, resolves its name once, refuses it whole if any
    /// address is not public, and returns the address to connect to.
    async fn checked_address(&self, url: &Url) -> Result<SocketAddr, FetchError> {
        if url.scheme() != "https" {
            return Err(FetchError::NotHttps(url.clone()));
        }
        let port = url.port_or_known_default().unwrap_or(443);
        if !self.policy.allows_port(url, port) {
            return Err(FetchError::PortNotAllowed(url.clone()));
        }
        let addresses = match url.host() {
            Some(Host::Domain(name)) => self
                .resolver
                .lookup(name, port)
                .await
                .map_err(|()| FetchError::NotResolved(url.clone()))?,
            Some(Host::Ipv4(ip)) => vec![IpAddr::V4(ip)],
            Some(Host::Ipv6(ip)) => vec![IpAddr::V6(ip)],
            // `url` gives every `https` address a host; refuse in case that ever changes.
            None => return Err(FetchError::NotResolved(url.clone())),
        };
        let first = *addresses
            .first()
            .ok_or_else(|| FetchError::NotResolved(url.clone()))?;
        for ip in &addresses {
            address::check(*ip, &self.own)
                .map_err(|why| FetchError::NotPublic(url.clone(), why))?;
        }
        Ok(SocketAddr::new(first, port))
    }

    fn flight(&self, key: &str) -> Arc<AsyncMutex<()>> {
        self.lock()
            .flights
            .entry(key.to_owned())
            .or_default()
            .clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// The system's resolver, through `tokio::net::lookup_host`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

#[async_trait]
impl Resolver for SystemResolver {
    async fn lookup(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, ()> {
        let found = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| ())?;
        Ok(found.map(|a| a.ip()).collect())
    }
}

/// The transport on `reqwest`: one client per fetch, its name pinned to the checked address, no
/// proxy, no redirects, no cookies, `https` only, the limits' time and size.
///
/// It reports no expiry: no vetted `Cache-Control` reader is in the dependency graph yet, so
/// an answer fetched through it is not cached (a failure still is, for 60 seconds).
#[derive(Clone, Copy, Debug, Default)]
pub struct ReqwestTransport;

#[async_trait]
impl Transport for ReqwestTransport {
    async fn get(
        &self,
        url: &Url,
        addr: SocketAddr,
        limits: &Limits,
    ) -> Result<Answer, TransportError> {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .timeout(limits.timeout)
            .user_agent("ikigai-solid");
        if let Some(Host::Domain(name)) = url.host() {
            builder = builder.resolve(name, addr);
        }
        let client = builder.build().map_err(|_| TransportError::Connection)?;
        let mut response = client.get(url.clone()).send().await.map_err(classify)?;
        if response
            .content_length()
            .is_some_and(|n| n > limits.max_bytes as u64)
        {
            return Err(TransportError::TooLarge);
        }
        let status = response.status().as_u16();
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(classify)? {
            if body.len() + chunk.len() > limits.max_bytes {
                return Err(TransportError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Answer {
            status,
            location,
            expires_in: None,
            body,
        })
    }
}

fn classify(e: reqwest::Error) -> TransportError {
    if e.is_timeout() {
        TransportError::TimedOut
    } else {
        TransportError::Connection
    }
}

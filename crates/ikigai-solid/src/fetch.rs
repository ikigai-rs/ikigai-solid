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
//! - **Redirects** are followed here, at most 3, each `https`, each new name resolved and checked,
//!   each `Location` at most 2,048 bytes.
//! - **Only `https`**, port 443 unless the [`IssuerPolicy`] names another; 256 KiB and 5 seconds
//!   per fetch (the redirects and every wait for a place included); no cookies, no credentials
//!   sent, and an address or issuer given with a user name or password is refused.
//! - **At most 4 addresses are tried.** Every address the name resolves to is checked; then IPv6
//!   and IPv4 addresses take turns, from the family of the first, in the resolver's order, and
//!   the first 4 of that order are tried, each with an equal share of the time left to connect.
//! - **Unauthenticated starts are limited.** Before a token has verified ([`Start::Unauthenticated`])
//!   only an admitted issuer's discovery document and key set may be fetched; at most 4 such
//!   fetches at once host-wide, at most 1 per issuer (the others wait for its result, at most 5
//!   seconds for its place), and a failed issuer is refused for 60 seconds.
//! - **Verified fetches are limited too**: at most 32 at once host-wide and 4 at once to one
//!   remote host, since a fetch goes on after its caller leaves. Each hop takes its places
//!   before its name is looked up, so at most 32 such lookups run at once. A fetch whose 5
//!   seconds run out while it waits for a place never asked its address: it fails with
//!   [`FetchError::NoPlace`], which is not kept (nor does it start a key set's refresh
//!   interval), and a remote host with no fetches is forgotten.
//! - **Cache lifetime is capped**: profiles at the lesser of their expiry and 10 minutes,
//!   discovery and key sets at the lesser of their expiry and 1 hour but at least 60 seconds
//!   (an answer with no stated expiry, `no-store` or less is kept 60 seconds), failures 60
//!   seconds. A key set is refetched for an unknown `kid` at most once a minute
//!   ([`Fetcher::refresh`]), and a refresh joins a fetch of that key set already running.
//! - **The cache is bounded** by 4,096 entries and 64 MiB; when full it drops profiles and
//!   failures before discovery documents and key sets.
//!
//! The numbers are [`Limits::default`]'s; a host may set others.
//!
//! The fetcher holds no kernel capability: the operator's issuer policy is its whole authority.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{watch, Mutex as AsyncMutex, Semaphore};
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
    /// The shortest a discovery document or key set is kept, whatever its answer said: 60
    /// seconds. An answer with no stated expiry, `no-store` or less is kept this long.
    pub issuer_floor: Duration,
    /// The longest a request waits for a fetch another request started: 10 seconds.
    pub max_wait: Duration,
    /// The most answers and failures kept at once, and the most key-set fetch times and failed
    /// issuers recorded: 4,096. A full cache drops profiles and failures before discovery
    /// documents and key sets; a full record drops its oldest entry.
    pub max_entries: usize,
    /// The most fetches at once, host-wide, after a token has verified: 32. A name is looked up
    /// only once a place is taken.
    pub verified_at_once: usize,
    /// The most fetches at once to one remote host, after a token has verified: 4.
    pub per_host_at_once: usize,
    /// The most of a name's checked addresses tried for one fetch, IPv6 and IPv4 taking turns: 4.
    pub max_addresses: usize,
    /// The most bytes of answers and failures kept at once: 64 MiB.
    pub max_cache_bytes: usize,
    /// The longest `Location` a redirect may give, in bytes: 2,048.
    pub max_location: usize,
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
            issuer_floor: Duration::from_secs(60),
            max_wait: Duration::from_secs(10),
            max_entries: 4096,
            verified_at_once: 32,
            per_host_at_once: 4,
            max_addresses: 4,
            max_cache_bytes: 64 * 1024 * 1024,
            max_location: 2048,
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
    /// How long the answer may be kept, if it said. With `None`, a profile is not kept, and a
    /// discovery document or key set is kept [`Limits::issuer_floor`] (60 seconds).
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
    /// `GET url`, connecting to `addr`. A connection not made within `connect_within` (the TLS
    /// handshake included) is [`TransportError::Connection`], so the fetcher tries the next
    /// address.
    async fn get(
        &self,
        url: &Url,
        addr: SocketAddr,
        connect_within: Duration,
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

/// Why a fetch was refused or failed.
///
/// It displays as [`PUBLIC_SENTENCE`], the same for every failed fetch, which is what a stranger
/// may be told. [`FetchError::detail`] is the operator's sentence for the log: it names the
/// address, whether its name resolved and to what kind of address, so it is never shown to
/// whoever sent the request.
///
/// Its `Debug` form (`{:?}`) holds the same detail as [`FetchError::detail`]: the address and
/// the kind of address. A host logs it at most, and must never send it to whoever made the
/// request.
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
    /// After a token verified, no place among the fetches already running came free within
    /// [`Limits::timeout`], so this address was never asked. It is not the address's failure
    /// and is not kept: the next request for it is fetched.
    NoPlace(Url),
    /// The answer's status was not a success.
    Status(Url, u16),
    /// The answer was larger than [`Limits::max_bytes`].
    TooLarge(Url),
    /// The fetch took longer than [`Limits::timeout`].
    TimedOut(Url),
    /// The connection failed.
    Connection(Url),
    /// The address carries a user name or password. The address kept here is without them.
    Credentials(Url),
    /// A key set was asked for again sooner than [`Limits::refresh_interval`] after its last
    /// fetch, and no answer is kept.
    RefreshedRecently(Url),
}

/// The one sentence every failed fetch shows a stranger. It says nothing of the address, its
/// kind or why.
pub const PUBLIC_SENTENCE: &str =
    "A profile or key this request needs could not be fetched; try again later.";

impl fmt::Display for FetchError {
    /// [`PUBLIC_SENTENCE`], the same for every failed fetch. The detail is [`FetchError::detail`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(PUBLIC_SENTENCE)
    }
}

/// [`FetchError::detail`]: the operator's sentence.
pub struct Detail<'a> {
    error: &'a FetchError,
    limits: &'a Limits,
}

impl FetchError {
    /// The operator's sentence, for the host's log only: it names the address and why, which a
    /// stranger must not learn. Its numbers are read from `limits`.
    pub fn detail<'a>(&'a self, limits: &'a Limits) -> Detail<'a> {
        Detail {
            error: self,
            limits,
        }
    }
}

impl fmt::Display for Detail<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let limits = self.limits;
        match self.error {
            FetchError::NotHttps(u) => write!(f, "Fetch refused: {u} is not an https address."),
            FetchError::PortNotAllowed(u) => {
                write!(f, "Fetch refused: {u} uses a port other than 443 that the issuer policy does not allow.")
            }
            FetchError::NotResolved(u) => write!(
                f,
                "Fetch failed: the host name of {u} did not resolve to any address."
            ),
            FetchError::NotPublic(u, why) => {
                write!(f, "Fetch refused: the host name of {u} resolves to {why}, and only public addresses are fetched.")
            }
            FetchError::TooManyRedirects(u) => {
                write!(
                    f,
                    "Fetch refused: {u} redirected more than {}.",
                    times(limits.max_redirects)
                )
            }
            FetchError::BadRedirect(u) => {
                write!(f, "Fetch failed: {u} redirected without a usable Location.")
            }
            FetchError::ProfileBeforeVerified(u) => {
                write!(f, "Fetch refused: the profile {u} is read only after the token's signature has verified.")
            }
            FetchError::IssuerNotAdmitted(u) => write!(
                f,
                "Fetch refused: the issuer {u} is not one this host trusts."
            ),
            FetchError::IssuerFailedRecently(u) => {
                write!(
                    f,
                    "Fetch refused: the issuer {u} failed in the last {} seconds; try again later.",
                    limits.failure_lifetime.as_secs()
                )
            }
            FetchError::Busy => f.write_str(
                "Fetch refused: too many sign-ins are being checked at once; try again shortly.",
            ),
            FetchError::NoPlace(u) => write!(
                f,
                "Fetch refused: too many fetches were already running to start {u} within {} seconds; it was not asked, and the next request for it is tried again.",
                limits.timeout.as_secs()
            ),
            FetchError::Status(u, s) => write!(f, "Fetch failed: {u} answered with status {s}."),
            FetchError::TooLarge(u) => write!(
                f,
                "Fetch failed: {u} answered with more than {} KiB.",
                limits.max_bytes / 1024
            ),
            FetchError::TimedOut(u) => write!(
                f,
                "Fetch failed: {u} took longer than {} seconds.",
                limits.timeout.as_secs()
            ),
            FetchError::Connection(u) => write!(f, "Fetch failed: the connection to {u} failed."),
            FetchError::Credentials(u) => write!(
                f,
                "Fetch refused: {u} was given with a user name or password, which is never sent."
            ),
            FetchError::RefreshedRecently(u) => {
                write!(
                    f,
                    "Fetch refused: the key set {u} was fetched less than {} seconds ago.",
                    limits.refresh_interval.as_secs()
                )
            }
        }
    }
}

impl std::error::Error for FetchError {}

/// "once", "twice", or "3 times".
fn times(n: usize) -> String {
    match n {
        1 => "once".to_owned(),
        2 => "twice".to_owned(),
        n => format!("{n} times"),
    }
}

struct Entry {
    result: Result<Fetched, FetchError>,
    until: Instant,
    /// What it counts against [`Limits::max_cache_bytes`].
    bytes: usize,
    /// When it was kept, in order: among entries that lapse together, the oldest goes first.
    kept: u64,
}

impl Entry {
    /// Profiles and failures go first when the cache is full, discovery and key sets last.
    fn keep_last(&self, kind: Kind) -> bool {
        self.result.is_ok() && kind != Kind::Profile
    }
}

/// What one kept answer or failure counts: its body, its addresses, and a fixed share for the
/// rest of the entry.
fn entry_bytes(key: &Key, result: &Outcome) -> usize {
    const OVERHEAD: usize = 128;
    let answer = match result {
        Ok(fetched) => fetched.body.len() + fetched.url.as_str().len(),
        Err(_) => key.1.len(),
    };
    OVERHEAD + key.1.len() + answer
}

type Key = (Kind, String);
type Outcome = Result<Fetched, FetchError>;

#[derive(Default)]
struct State {
    cache: HashMap<Key, Entry>,
    /// The bytes the cache counts, the sum of its entries'.
    cache_bytes: usize,
    /// The number of the last entry kept.
    kept: u64,
    failed_issuers: HashMap<String, Instant>,
    /// The fetch running for each address: everyone asking for it waits for its one result.
    flights: HashMap<Key, Flight>,
    /// The number of the last fetch started, so a guard removes only its own flight.
    next_flight: u64,
    /// One fetch at a time per issuer for unauthenticated starts.
    issuer_locks: HashMap<String, Arc<AsyncMutex<()>>>,
    /// The places for fetches after a token verified, one semaphore per remote host.
    host_places: HashMap<String, Arc<Semaphore>>,
    /// When each key set was last fetched, apart from the cache: the refresh interval runs on it.
    key_sets_fetched: HashMap<String, Instant>,
}

impl State {
    fn expire(&mut self, now: Instant) {
        let mut freed = 0;
        self.cache.retain(|_, e| {
            let keep = e.until > now;
            if !keep {
                freed += e.bytes;
            }
            keep
        });
        self.cache_bytes -= freed;
    }

    fn forget(&mut self, key: &Key) {
        if let Some(e) = self.cache.remove(key) {
            self.cache_bytes -= e.bytes;
        }
    }

    /// Makes room for one more entry of `bytes`, of the rank `keep_last`: expired entries go
    /// first, then profiles and failures, soonest to expire first, and discovery documents and
    /// key sets only to make room for one of their own. `false` when there is no room.
    fn make_room(&mut self, bytes: usize, keep_last: bool, limits: &Limits, now: Instant) -> bool {
        if bytes > limits.max_cache_bytes || limits.max_entries == 0 {
            return false;
        }
        let full = |s: &Self| {
            s.cache.len() >= limits.max_entries || s.cache_bytes + bytes > limits.max_cache_bytes
        };
        if full(self) {
            self.expire(now);
        }
        while full(self) {
            let victim = self
                .cache
                .iter()
                .filter(|(k, e)| keep_last || !e.keep_last(k.0))
                .min_by_key(|(k, e)| (e.keep_last(k.0), e.until, e.kept))
                .map(|(k, _)| k.clone());
            match victim {
                Some(key) => self.forget(&key),
                None => return false,
            }
        }
        true
    }

    /// Records `key` in `map` at `at`; when the map is full, its entry with the earliest time
    /// goes, after any that have passed `stale`.
    fn record(
        map: &mut HashMap<String, Instant>,
        key: &str,
        at: Instant,
        stale: Instant,
        max: usize,
    ) {
        if max == 0 {
            return;
        }
        if map.len() >= max && !map.contains_key(key) {
            map.retain(|_, t| *t > stale);
            if map.len() >= max {
                if let Some(oldest) = map.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone()) {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(key.to_owned(), at);
    }
}

struct Flight {
    rx: watch::Receiver<Option<Outcome>>,
    id: u64,
}

enum Look {
    Answer(Outcome),
    Join(watch::Receiver<Option<Outcome>>),
    Start,
}

/// A verified fetch's places. Dropping them gives them back and forgets a host nobody waits on.
struct Places<'a> {
    inner: &'a Inner,
    _all: tokio::sync::SemaphorePermit<'a>,
    host: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Drop for Places<'_> {
    fn drop(&mut self) {
        drop(self.host.take());
        self.inner.forget_idle_hosts();
    }
}

/// Removes its fetch's `flights` entry when dropped, however the fetch's task ends.
struct FlightGuard {
    inner: Arc<Inner>,
    key: Key,
    id: u64,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        let mut state = self.inner.lock();
        if state
            .flights
            .get(&self.key)
            .is_some_and(|f| f.id == self.id)
        {
            state.flights.remove(&self.key);
        }
    }
}

/// The outbound fetcher. One per host; cloning it shares it.
#[derive(Clone)]
pub struct Fetcher {
    inner: Arc<Inner>,
}

struct Inner {
    resolver: Arc<dyn Resolver>,
    transport: Arc<dyn Transport>,
    policy: Arc<dyn IssuerPolicy>,
    own: Vec<IpAddr>,
    limits: Limits,
    unauthenticated: Semaphore,
    verified: Semaphore,
    state: Mutex<State>,
}

impl Fetcher {
    /// A fetcher over a resolver, a transport and the issuer policy. `own` lists this host's
    /// addresses, which are refused like private ones: it must list the host's public
    /// addresses, those behind NAT included, since a private one is refused anyway.
    ///
    /// The fetcher does not check that a key set's address belongs to the issuer: the caller
    /// must take the `jwks_uri` from the issuer's own discovery document.
    ///
    /// [`SystemResolver`] asks the system on a blocking thread: slow DNS can hold that thread
    /// longer than [`Limits::timeout`], though the fetch itself gives up at the limit. A lookup
    /// starts only inside a place, so at most [`Limits::verified_at_once`] plus
    /// [`Limits::unauthenticated_at_once`] lookups are ever started at once by fetches.
    pub fn new(
        resolver: Arc<dyn Resolver>,
        transport: Arc<dyn Transport>,
        policy: Arc<dyn IssuerPolicy>,
        own: Vec<IpAddr>,
        limits: Limits,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                resolver,
                transport,
                policy,
                own,
                unauthenticated: Semaphore::new(limits.unauthenticated_at_once),
                verified: Semaphore::new(limits.verified_at_once),
                limits,
                state: Mutex::new(State::default()),
            }),
        }
    }

    /// Fetches `url`, or answers from the cache while the cached answer or failure lasts.
    ///
    /// The fetch runs in a task of its own, so a caller that goes away still leaves its result
    /// in the cache. It must be called inside a Tokio runtime.
    pub async fn fetch(&self, url: &Url, kind: Kind, start: Start<'_>) -> Outcome {
        self.get(url, kind, start, false).await
    }

    /// Fetches a key set again because a token names a `kid` it lacks. A fetch of that key set
    /// already running is joined, whenever it started; otherwise it is fetched at most once per
    /// [`Limits::refresh_interval`] since its last fetch began, and sooner the kept answer stands.
    pub async fn refresh(&self, url: &Url, start: Start<'_>) -> Outcome {
        self.get(url, Kind::KeySet, start, true).await
    }

    async fn get(&self, url: &Url, kind: Kind, start: Start<'_>, refresh: bool) -> Outcome {
        let inner = &self.inner;
        let url = &plain(url)?;
        let issuer = match start {
            Start::Unauthenticated { issuer } => {
                if kind == Kind::Profile {
                    return Err(FetchError::ProfileBeforeVerified(url.clone()));
                }
                // Refused before the policy sees it, and never repeated.
                no_credentials(issuer)?;
                if !inner.policy.admits(issuer) {
                    return Err(FetchError::IssuerNotAdmitted(issuer.clone()));
                }
                Some(issuer.clone())
            }
            Start::Verified => None,
        };
        let key: Key = (kind, url.to_string());
        let mut rx = {
            let now = Instant::now();
            let mut state = inner.lock();
            match inner.look(&mut state, &key, issuer.as_ref(), refresh, now) {
                Look::Answer(found) => return found,
                Look::Join(rx) => rx,
                Look::Start => {
                    let (tx, rx) = watch::channel(None);
                    state.next_flight += 1;
                    let id = state.next_flight;
                    state
                        .flights
                        .insert(key.clone(), Flight { rx: rx.clone(), id });
                    drop(state);
                    // Made before the task and moved into it: whether the task finishes, panics,
                    // or is dropped unpolled with its runtime, the entry goes with the guard.
                    let guard = FlightGuard {
                        inner: self.inner.clone(),
                        key,
                        id,
                    };
                    let inner = self.inner.clone();
                    let url = url.clone();
                    tokio::spawn(async move {
                        let guard = guard;
                        let result = inner.run(&url, kind, issuer.as_ref()).await;
                        drop(guard);
                        let _ = tx.send(Some(result));
                    });
                    rx
                }
            }
        };
        let wait = async {
            loop {
                if let Some(result) = rx.borrow_and_update().clone() {
                    return result;
                }
                if rx.changed().await.is_err() {
                    return Err(FetchError::Connection(url.clone()));
                }
            }
        };
        tokio::time::timeout(inner.limits.max_wait, wait)
            .await
            .unwrap_or_else(|_| Err(FetchError::TimedOut(url.clone())))
    }
}

impl Inner {
    /// What a request for `key` does: take a kept answer, join the running fetch, or start one.
    ///
    /// A plain fetch takes a kept answer first. A refresh joins a running fetch of the key set
    /// before the refresh interval is checked, so every sign-in during a key rotation gets the
    /// keys that fetch brings.
    fn look(
        &self,
        state: &mut State,
        key: &Key,
        issuer: Option<&Url>,
        refresh: bool,
        now: Instant,
    ) -> Look {
        state.expire(now);
        let entry = state.cache.get(key).map(|e| e.result.clone());
        if !refresh {
            if let Some(found) = entry {
                return Look::Answer(found);
            }
        }
        if let Some(flight) = state.flights.get(key) {
            return Look::Join(flight.rx.clone());
        }
        if refresh {
            let recent = state
                .key_sets_fetched
                .get(&key.1)
                .is_some_and(|at| *at + self.limits.refresh_interval > now);
            if recent {
                return Look::Answer(entry.unwrap_or_else(|| {
                    Err(FetchError::RefreshedRecently(
                        Url::parse(&key.1).expect("a key is a parsed address"),
                    ))
                }));
            }
        }
        if let Some(issuer) = issuer {
            match state.failed_issuers.get(issuer.as_str()) {
                Some(until) if *until > now => {
                    return Look::Answer(Err(FetchError::IssuerFailedRecently(issuer.clone())))
                }
                Some(_) => {
                    state.failed_issuers.remove(issuer.as_str());
                }
                None => {}
            }
        }
        Look::Start
    }

    /// The one fetch everyone asking for `url` waits on.
    async fn run(&self, url: &Url, kind: Kind, issuer: Option<&Url>) -> Outcome {
        let limits = &self.limits;
        let mut _issuer_guard = None;
        let mut _permit = None;
        if let Some(issuer) = issuer {
            let lock = self
                .lock()
                .issuer_locks
                .entry(issuer.to_string())
                .or_default()
                .clone();
            let guard = tokio::time::timeout(limits.timeout, lock.lock_owned()).await;
            let Ok(guard) = guard else {
                return Err(FetchError::TimedOut(url.clone()));
            };
            _issuer_guard = Some(guard);
            {
                let state = self.lock();
                if state
                    .failed_issuers
                    .get(issuer.as_str())
                    .is_some_and(|until| *until > Instant::now())
                {
                    return Err(FetchError::IssuerFailedRecently(issuer.clone()));
                }
            }
            _permit = Some(
                self.unauthenticated
                    .try_acquire()
                    .map_err(|_| FetchError::Busy)?,
            );
        }
        let mut last_fetched = None;
        if kind == Kind::KeySet {
            let mut state = self.lock();
            let now = Instant::now();
            last_fetched = state.key_sets_fetched.get(url.as_str()).copied();
            // A full record drops its oldest entry: it never stops recording.
            let stale = now.checked_sub(limits.refresh_interval).unwrap_or(now);
            State::record(
                &mut state.key_sets_fetched,
                url.as_str(),
                now,
                stale,
                limits.max_entries,
            );
        }
        let deadline = Instant::now() + limits.timeout;
        // The hop waiting for a place, while it waits: time running out then is not a timeout.
        let waiting = Mutex::new(None);
        let (result, expires_in) = match tokio::time::timeout_at(
            deadline,
            self.follow(url, issuer.is_none(), deadline, &waiting),
        )
        .await
        {
            Ok(Ok((fetched, expires_in))) => (Ok(fetched), expires_in),
            Ok(Err(e)) => (Err(e), None),
            Err(_) => match waiting.into_inner().unwrap_or_else(|p| p.into_inner()) {
                Some(hop) => {
                    // The places' future was dropped while it waited.
                    self.forget_idle_hosts();
                    (Err(FetchError::NoPlace(hop)), None)
                }
                None => (Err(FetchError::TimedOut(url.clone())), None),
            },
        };
        if let Err(FetchError::NoPlace(_)) = result {
            // The address was never asked: nothing is kept, and a key set's refresh interval
            // runs from its last real fetch.
            if kind == Kind::KeySet {
                let mut state = self.lock();
                match last_fetched {
                    Some(at) => state.key_sets_fetched.insert(url.to_string(), at),
                    None => state.key_sets_fetched.remove(url.as_str()),
                };
            }
        } else {
            self.remember(url, kind, issuer, &result, expires_in);
        }
        drop(_issuer_guard);
        self.lock()
            .issuer_locks
            .retain(|_, l| Arc::strong_count(l) > 1);
        result
    }

    fn remember(
        &self,
        url: &Url,
        kind: Kind,
        issuer: Option<&Url>,
        result: &Outcome,
        expires_in: Option<Duration>,
    ) {
        let now = Instant::now();
        let limits = &self.limits;
        let lifetime = match (result, kind) {
            (Ok(_), Kind::Profile) => expires_in
                .unwrap_or(Duration::ZERO)
                .min(limits.profile_lifetime),
            (Ok(_), Kind::Discovery | Kind::KeySet) => expires_in
                .unwrap_or(Duration::ZERO)
                .max(limits.issuer_floor)
                .min(limits.issuer_lifetime),
            (Err(_), _) => limits.failure_lifetime,
        };
        let mut state = self.lock();
        if let (Err(_), Some(issuer)) = (result, issuer) {
            // Kept until when it lapses; a full record drops the one that lapses first.
            State::record(
                &mut state.failed_issuers,
                issuer.as_str(),
                now + limits.failure_lifetime,
                now,
                limits.max_entries,
            );
        }
        let key = (kind, url.to_string());
        if result.is_err()
            && state
                .cache
                .get(&key)
                .is_some_and(|e| e.result.is_ok() && e.until > now)
        {
            return;
        }
        state.forget(&key);
        if lifetime.is_zero() {
            return;
        }
        state.kept += 1;
        let entry = Entry {
            kept: state.kept,
            bytes: entry_bytes(&key, result),
            result: result.clone(),
            until: now + lifetime,
        };
        if state.make_room(entry.bytes, entry.keep_last(kind), limits, now) {
            state.cache_bytes += entry.bytes;
            state.cache.insert(key, entry);
        }
    }

    /// Follows `url` and its redirects, checking each name's addresses before connecting.
    ///
    /// After a token verified, each hop first takes a place at its remote host and then one of
    /// the host-wide places, before its name is looked up, and gives both back before a redirect
    /// is followed. Every wait is inside the caller's [`Limits::timeout`]; running out of it while
    /// waiting for a place is [`FetchError::NoPlace`], recorded in `waiting`.
    async fn follow(
        &self,
        url: &Url,
        verified: bool,
        deadline: Instant,
        waiting: &Mutex<Option<Url>>,
    ) -> Result<(Fetched, Option<Duration>), FetchError> {
        let mut current = url.clone();
        let mut redirects = 0;
        loop {
            // The places come first, so callers who left cannot start lookups beyond them; the
            // name is then resolved and every address checked before any connection.
            let places = if verified {
                // Waiting for a place is not the remote host's fault: running out of time here
                // is its own result, which is not kept.
                *waiting.lock().unwrap_or_else(|p| p.into_inner()) = Some(current.clone());
                let places = self.places(&current).await;
                if Instant::now() >= deadline {
                    return Err(FetchError::NoPlace(current));
                }
                *waiting.lock().unwrap_or_else(|p| p.into_inner()) = None;
                Some(places)
            } else {
                None
            };
            let addresses = self.checked_addresses(&current).await?;
            if Instant::now() >= deadline {
                return Err(FetchError::TimedOut(url.clone()));
            }
            // The first checked addresses, IPv6 and IPv4 taking turns, the next only when one
            // cannot be reached. Each has an equal share of the time left to connect; running out
            // of it is a failed connection.
            let tries: Vec<SocketAddr> = alternate(addresses)
                .into_iter()
                .take(self.limits.max_addresses)
                .collect();
            let mut answer = Err(FetchError::Connection(current.clone()));
            for (tried, addr) in tries.iter().enumerate() {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    answer = Err(FetchError::TimedOut(current.clone()));
                    break;
                }
                let share = left / u32::try_from(tries.len() - tried).unwrap_or(u32::MAX);
                answer = self
                    .transport
                    .get(&current, *addr, share, &self.limits)
                    .await
                    .map_err(|e| match e {
                        TransportError::Connection => FetchError::Connection(current.clone()),
                        TransportError::TooLarge => FetchError::TooLarge(current.clone()),
                        TransportError::TimedOut => FetchError::TimedOut(current.clone()),
                    });
                if !matches!(answer, Err(FetchError::Connection(_))) {
                    break;
                }
            }
            // A host's place is given back before a redirect to another host is followed.
            drop(places);
            let answer = answer?;
            match answer.status {
                301 | 302 | 303 | 307 | 308 => {
                    if redirects >= self.limits.max_redirects {
                        return Err(FetchError::TooManyRedirects(url.clone()));
                    }
                    redirects += 1;
                    let location = answer
                        .location
                        .as_deref()
                        .filter(|l| l.len() <= self.limits.max_location)
                        .ok_or_else(|| FetchError::BadRedirect(current.clone()))?;
                    let next = current
                        .join(location)
                        .map_err(|_| FetchError::BadRedirect(current.clone()))?;
                    current = plain(&next)?;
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

    /// A place at `url`'s remote host, then one of the host-wide places for verified fetches.
    async fn places(&self, url: &Url) -> Places<'_> {
        let host = url.host_str().unwrap_or_default().to_owned();
        let at_host = self
            .lock()
            .host_places
            .entry(host)
            .or_insert_with(|| Arc::new(Semaphore::new(self.limits.per_host_at_once)))
            .clone();
        let host = at_host
            .acquire_owned()
            .await
            .expect("the fetcher never closes a semaphore");
        let all = self
            .verified
            .acquire()
            .await
            .expect("the fetcher never closes a semaphore");
        Places {
            inner: self,
            _all: all,
            host: Some(host),
        }
    }

    /// Checks the address's scheme and port, resolves its name once, refuses it whole if any
    /// address is not public, and returns the addresses to connect to, in the resolver's order.
    async fn checked_addresses(&self, url: &Url) -> Result<Vec<SocketAddr>, FetchError> {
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
        if addresses.is_empty() {
            return Err(FetchError::NotResolved(url.clone()));
        }
        for ip in &addresses {
            address::check(*ip, &self.own)
                .map_err(|why| FetchError::NotPublic(url.clone(), why))?;
        }
        Ok(addresses
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    /// Forgets every remote host no fetch holds or waits for a place at.
    fn forget_idle_hosts(&self) {
        self.lock()
            .host_places
            .retain(|_, s| Arc::strong_count(s) > 1);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// `addresses` with IPv6 and IPv4 taking turns, from the family of the first, each family in
/// the resolver's order; the rest of the longer family follows. So a name with many unreachable
/// addresses of one family still has one of the other tried.
fn alternate(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first_v6 = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let mut out = Vec::with_capacity(addresses.len());
    let (first, second): (Vec<_>, Vec<_>) =
        addresses.into_iter().partition(|a| a.is_ipv6() == first_v6);
    let (mut a, mut b) = (first.into_iter(), second.into_iter());
    loop {
        match (a.next(), b.next()) {
            (None, None) => break,
            (x, y) => out.extend(x.into_iter().chain(y)),
        }
    }
    out
}

/// `url` without its fragment (`card#me` and `card` are one document), refused when it carries
/// a user name or password. The refusal names the address without them.
fn plain(url: &Url) -> Result<Url, FetchError> {
    no_credentials(url)?;
    let mut url = url.clone();
    url.set_fragment(None);
    Ok(url)
}

/// Refuses `url` when it carries a user name or password; the refusal names it without them.
fn no_credentials(url: &Url) -> Result<(), FetchError> {
    if url.username().is_empty() && url.password().is_none() {
        return Ok(());
    }
    let mut bare = url.clone();
    bare.set_fragment(None);
    let _ = bare.set_username("");
    let _ = bare.set_password(None);
    Err(FetchError::Credentials(bare))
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
/// It reports no expiry: no vetted `Cache-Control` reader is in the dependency graph yet. So a
/// profile fetched through it is not kept, a discovery document or key set is kept
/// [`Limits::issuer_floor`] (60 seconds), and a failure [`Limits::failure_lifetime`] (60
/// seconds).
#[derive(Clone, Debug, Default)]
pub struct ReqwestTransport {
    /// A root the loopback tests trust, made in the test. Never set outside this crate's tests.
    #[cfg(test)]
    test_root: Option<Vec<u8>>,
}

#[async_trait]
impl Transport for ReqwestTransport {
    async fn get(
        &self,
        url: &Url,
        addr: SocketAddr,
        connect_within: Duration,
        limits: &Limits,
    ) -> Result<Answer, TransportError> {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .connect_timeout(connect_within)
            .timeout(limits.timeout)
            .user_agent("ikigai-solid");
        #[cfg(test)]
        if let Some(der) = &self.test_root {
            builder = builder.add_root_certificate(
                reqwest::Certificate::from_der(der).map_err(|_| TransportError::Connection)?,
            );
        }
        // A user name or password in the address is never sent.
        let mut url = url.clone();
        let _ = url.set_username("");
        let _ = url.set_password(None);
        if let Some(Host::Domain(name)) = url.host() {
            builder = builder.resolve(name, addr);
        }
        let client = builder.build().map_err(|_| TransportError::Connection)?;
        let mut response = client.get(url).send().await.map_err(classify)?;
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
    // A connection not made in its share of the time is a failed connection, not a timeout.
    if e.is_connect() {
        TransportError::Connection
    } else if e.is_timeout() {
        TransportError::TimedOut
    } else {
        TransportError::Connection
    }
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod transport_tests;

#[cfg(test)]
#[path = "places_tests.rs"]
mod places_tests;

//! The outbound fetcher (build item B6a) against a stub resolver and a stub transport.
//!
//! The rules pinned here are the Solid host note's, section 3, "Outbound fetches" (ikigai-core
//! `docs/design/solid-host.md`, accepted 2026-12-29). No Solid document states them: Solid-OIDC
//! 0.1.0 and Solid Security Considerations 0.1.0 (2024-06-22) were searched for outbound-fetch
//! and address rules and have none, so no test here quotes one.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ikigai_solid::address::{check, NotPublic};
use ikigai_solid::fetch::{
    Answer, FetchError, Fetcher, IssuerPolicy, Kind, Limits, Resolver, Start, Transport,
    TransportError, PUBLIC_SENTENCE,
};
use tokio::sync::Semaphore;
use url::Url;

const PUBLIC: &str = "93.184.215.14";
const PUBLIC_2: &str = "93.184.215.15";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

/// Answers each name with the next of its listed answers, repeating the last.
#[derive(Default)]
struct StubResolver {
    answers: Mutex<HashMap<String, Vec<Vec<IpAddr>>>>,
    lookups: Mutex<Vec<String>>,
    /// When set, every lookup takes this long.
    delay: Option<Duration>,
    /// Lookups running now, and the most that ran at once.
    running: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
}

impl StubResolver {
    fn with(self, host: &str, answers: &[&[&str]]) -> Self {
        let list = answers
            .iter()
            .map(|a| a.iter().map(|s| ip(s)).collect())
            .collect();
        self.answers.lock().unwrap().insert(host.to_owned(), list);
        self
    }
    fn lookups(&self) -> Vec<String> {
        self.lookups.lock().unwrap().clone()
    }
}

#[async_trait]
impl Resolver for StubResolver {
    async fn lookup(&self, host: &str, _port: u16) -> Result<Vec<IpAddr>, ()> {
        self.lookups.lock().unwrap().push(host.to_owned());
        let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        let _running = Running(self.running.clone());
        if let Some(delay) = self.delay {
            tokio::time::sleep(delay).await;
        }
        let mut answers = self.answers.lock().unwrap();
        let list = answers.get_mut(host).ok_or(())?;
        if list.len() > 1 {
            Ok(list.remove(0))
        } else {
            Ok(list[0].clone())
        }
    }
}

/// Answers each address with its listed answer and records every address it was told to use.
#[derive(Default)]
struct StubTransport {
    /// Addresses that cannot be reached.
    unreachable: Vec<SocketAddr>,
    answers: Mutex<HashMap<String, Answer>>,
    calls: Mutex<Vec<(String, SocketAddr)>>,
    /// When set, every request waits for a permit first.
    gate: Option<Arc<Semaphore>>,
    delay: Option<Duration>,
    /// Addresses that never answer: each waits out its share of the time to connect, then
    /// fails like a refused connection.
    silent: Vec<SocketAddr>,
    /// Every address refuses.
    refuse_all: bool,
    /// The share of the time to connect each call was given.
    shares: Mutex<Vec<Duration>>,
    /// Addresses that fail other than by a failed connection.
    fail_at: Vec<(SocketAddr, TransportError)>,
    /// Calls running now, and the most that ran at once.
    running: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
}

/// Counts a running call down however it ends.
struct Running(Arc<AtomicUsize>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl StubTransport {
    fn ok(self, u: &str, body: &str, expires_in: Option<Duration>) -> Self {
        let answer = Answer {
            status: 200,
            location: None,
            expires_in,
            body: body.as_bytes().to_vec(),
        };
        self.answers.lock().unwrap().insert(u.to_owned(), answer);
        self
    }
    fn status(self, u: &str, status: u16) -> Self {
        let answer = Answer {
            status,
            location: None,
            expires_in: None,
            body: Vec::new(),
        };
        self.answers.lock().unwrap().insert(u.to_owned(), answer);
        self
    }
    fn redirect(self, u: &str, to: &str) -> Self {
        let answer = Answer {
            status: 302,
            location: Some(to.to_owned()),
            expires_in: None,
            body: Vec::new(),
        };
        self.answers.lock().unwrap().insert(u.to_owned(), answer);
        self
    }
    fn calls(&self) -> Vec<(String, SocketAddr)> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl Transport for StubTransport {
    async fn get(
        &self,
        u: &Url,
        addr: SocketAddr,
        connect_within: Duration,
        _limits: &Limits,
    ) -> Result<Answer, TransportError> {
        self.calls.lock().unwrap().push((u.to_string(), addr));
        self.shares.lock().unwrap().push(connect_within);
        let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        let _running = Running(self.running.clone());
        if self.refuse_all || self.unreachable.contains(&addr) {
            return Err(TransportError::Connection);
        }
        if self.silent.contains(&addr) {
            tokio::time::sleep(connect_within).await;
            return Err(TransportError::Connection);
        }
        if let Some((_, e)) = self.fail_at.iter().find(|(a, _)| *a == addr) {
            return Err(*e);
        }
        if let Some(gate) = &self.gate {
            let _permit = gate.acquire().await.unwrap();
        }
        if let Some(delay) = self.delay {
            tokio::time::sleep(delay).await;
        }
        self.answers
            .lock()
            .unwrap()
            .get(u.as_str())
            .cloned()
            .ok_or(TransportError::Connection)
    }
}

/// Admits the issuers listed; allows port 8443 for `alt.example` only.
struct Policy(Vec<&'static str>);

impl IssuerPolicy for Policy {
    fn admits(&self, issuer: &Url) -> bool {
        self.0.contains(&issuer.as_str())
    }
    fn allows_port(&self, u: &Url, port: u16) -> bool {
        port == 443 || (u.host_str() == Some("alt.example") && port == 8443)
    }
}

struct Rig {
    resolver: Arc<StubResolver>,
    transport: Arc<StubTransport>,
    fetcher: Fetcher,
}

fn rig(resolver: StubResolver, transport: StubTransport) -> Rig {
    rig_with(resolver, transport, Vec::new())
}

fn rig_with(resolver: StubResolver, transport: StubTransport, own: Vec<IpAddr>) -> Rig {
    rig_full(resolver, transport, own, Limits::default())
}

fn rig_full(
    resolver: StubResolver,
    transport: StubTransport,
    own: Vec<IpAddr>,
    limits: Limits,
) -> Rig {
    let resolver = Arc::new(resolver);
    let transport = Arc::new(transport);
    let policy = Arc::new(Policy(vec![
        "https://idp.example/",
        "https://idp2.example/",
        "https://idp3.example/",
        "https://idp4.example/",
        "https://idp5.example/",
    ]));
    let fetcher = Fetcher::new(resolver.clone(), transport.clone(), policy, own, limits);
    Rig {
        resolver,
        transport,
        fetcher,
    }
}

const DAY: Option<Duration> = Some(Duration::from_secs(86_400));

// ---- Public addresses only, on the resolved address ----

#[test]
fn each_refused_range_is_refused() {
    use NotPublic::*;
    let cases: &[(&str, NotPublic)] = &[
        ("127.0.0.1", Loopback),
        ("127.255.255.254", Loopback),
        ("::1", Loopback),
        ("10.0.0.1", Private),
        ("172.16.0.1", Private),
        ("172.31.255.255", Private),
        ("192.168.1.1", Private),
        ("fc00::1", Private),
        ("fd12:3456::1", Private),
        ("169.254.169.254", LinkLocal),
        ("fe80::1", LinkLocal),
        ("0.0.0.0", Unspecified),
        ("0.1.2.3", Unspecified),
        ("::", Unspecified),
        ("224.0.0.1", Multicast),
        ("239.255.255.250", Multicast),
        ("ff02::1", Multicast),
        ("255.255.255.255", Broadcast),
        ("100.64.0.1", SharedAddressSpace),
        ("100.127.255.254", SharedAddressSpace),
        ("192.0.2.1", Documentation),
        ("198.51.100.1", Documentation),
        ("203.0.113.1", Documentation),
        ("2001:db8::1", Documentation),
        ("3fff::1", Documentation),
        ("198.18.0.1", Benchmarking),
        ("198.19.255.254", Benchmarking),
        ("2001:2::1", Benchmarking),
        ("192.0.0.1", Reserved),
        ("240.0.0.1", Reserved),
        ("2001::1", Reserved),
        ("2002:a00:1::1", Reserved),
        ("100::1", Reserved),
        ("4000::1", Reserved),
        // IPv4-mapped, IPv4-compatible and NAT64 forms are judged by the IPv4 address they carry.
        ("::ffff:127.0.0.1", Loopback),
        ("::ffff:10.0.0.1", Private),
        ("::ffff:169.254.169.254", LinkLocal),
        ("::ffff:100.64.0.1", SharedAddressSpace),
        ("::127.0.0.1", Loopback),
        ("::10.0.0.1", Private),
        ("::192.0.2.1", Documentation),
        ("64:ff9b::10.0.0.1", Private),
        ("64:ff9b::7f00:1", Loopback),
    ];
    for (address, why) in cases {
        assert_eq!(check(ip(address), &[]), Err(*why), "{address}");
    }
    for public in [
        PUBLIC,
        "1.1.1.1",
        "8.8.8.8",
        "2606:4700:4700::1111",
        "::ffff:93.184.215.14",
        "64:ff9b::808:808",
    ] {
        assert_eq!(check(ip(public), &[]), Ok(()), "{public}");
    }
}

#[test]
fn this_hosts_own_address_is_refused_in_any_form() {
    let own = [ip(PUBLIC), ip("2606:4700:4700::1111")];
    assert_eq!(check(ip(PUBLIC), &own), Err(NotPublic::OwnAddress));
    assert_eq!(
        check(ip("::ffff:93.184.215.14"), &own),
        Err(NotPublic::OwnAddress)
    );
    assert_eq!(
        check(ip("2606:4700:4700::1111"), &own),
        Err(NotPublic::OwnAddress)
    );
    assert_eq!(check(ip(PUBLIC_2), &own), Ok(()));
}

#[tokio::test]
async fn a_name_resolving_to_a_refused_address_is_never_connected_to() {
    let resolver = StubResolver::default()
        .with("loop.example", &[&["127.0.0.1"]])
        .with("meta.example", &[&["169.254.169.254"]])
        .with("own.example", &[&[PUBLIC_2]]);
    let r = rig_with(resolver, StubTransport::default(), vec![ip(PUBLIC_2)]);
    let loop_url = url("https://loop.example/profile");
    assert_eq!(
        r.fetcher
            .fetch(&loop_url, Kind::Profile, Start::Verified)
            .await,
        Err(FetchError::NotPublic(loop_url.clone(), NotPublic::Loopback))
    );
    let meta = url("https://meta.example/latest");
    assert_eq!(
        r.fetcher.fetch(&meta, Kind::Profile, Start::Verified).await,
        Err(FetchError::NotPublic(meta.clone(), NotPublic::LinkLocal))
    );
    let own = url("https://own.example/card");
    assert_eq!(
        r.fetcher.fetch(&own, Kind::Profile, Start::Verified).await,
        Err(FetchError::NotPublic(own.clone(), NotPublic::OwnAddress))
    );
    // An address literal is checked the same way, without a lookup.
    let literal = url("https://[::ffff:10.0.0.1]/card");
    assert_eq!(
        r.fetcher
            .fetch(&literal, Kind::Profile, Start::Verified)
            .await,
        Err(FetchError::NotPublic(literal.clone(), NotPublic::Private))
    );
    assert!(r.transport.calls().is_empty());
}

#[tokio::test]
async fn a_name_resolving_to_one_public_and_one_private_address_is_refused_whole() {
    for answer in [&[PUBLIC, "10.0.0.7"][..], &["10.0.0.7", PUBLIC][..]] {
        let resolver = StubResolver::default().with("mixed.example", &[answer]);
        let transport = StubTransport::default().ok("https://mixed.example/card", "profile", DAY);
        let r = rig(resolver, transport);
        let u = url("https://mixed.example/card");
        assert_eq!(
            r.fetcher.fetch(&u, Kind::Profile, Start::Verified).await,
            Err(FetchError::NotPublic(u.clone(), NotPublic::Private))
        );
        assert!(r.transport.calls().is_empty(), "connected for {answer:?}");
    }
}

// ---- Connect to the address that was checked ----

#[tokio::test(start_paused = true)]
async fn a_dns_answer_that_changes_between_two_lookups_cannot_move_the_request() {
    let resolver = StubResolver::default().with("flip.example", &[&[PUBLIC], &["127.0.0.1"]]);
    let transport = StubTransport::default().ok("https://flip.example/card", "profile", None);
    let r = rig(resolver, transport);
    let u = url("https://flip.example/card");
    // The first lookup answers a public address: the fetch connects to exactly that address, and
    // the name is looked up once, so no second answer can reach the connection.
    let fetched = r
        .fetcher
        .fetch(&u, Kind::Profile, Start::Verified)
        .await
        .unwrap();
    assert_eq!(&*fetched.body, b"profile");
    assert_eq!(
        r.transport.calls(),
        vec![(u.to_string(), SocketAddr::new(ip(PUBLIC), 443))]
    );
    assert_eq!(r.resolver.lookups(), vec!["flip.example"]);
    // The next fetch looks the name up again, gets loopback, and is refused before connecting.
    assert_eq!(
        r.fetcher.fetch(&u, Kind::Profile, Start::Verified).await,
        Err(FetchError::NotPublic(u.clone(), NotPublic::Loopback))
    );
    assert_eq!(r.transport.calls().len(), 1);
}

// ---- Redirects, rechecked ----

#[tokio::test]
async fn a_redirect_to_a_private_address_is_refused() {
    let resolver = StubResolver::default()
        .with("pub.example", &[&[PUBLIC]])
        .with("internal.example", &[&["192.168.0.10"]]);
    let transport = StubTransport::default()
        .redirect("https://pub.example/card", "https://internal.example/card")
        .redirect("https://pub.example/literal", "https://127.0.0.1/admin")
        .ok("https://internal.example/card", "secret", DAY);
    let r = rig(resolver, transport);
    let u = url("https://pub.example/card");
    assert_eq!(
        r.fetcher.fetch(&u, Kind::Profile, Start::Verified).await,
        Err(FetchError::NotPublic(
            url("https://internal.example/card"),
            NotPublic::Private
        ))
    );
    let u = url("https://pub.example/literal");
    assert_eq!(
        r.fetcher.fetch(&u, Kind::Profile, Start::Verified).await,
        Err(FetchError::NotPublic(
            url("https://127.0.0.1/admin"),
            NotPublic::Loopback
        ))
    );
    let connected: Vec<String> = r.transport.calls().into_iter().map(|(u, _)| u).collect();
    assert_eq!(
        connected,
        vec!["https://pub.example/card", "https://pub.example/literal"]
    );
}

#[tokio::test]
async fn a_redirect_is_rechecked_for_https_and_counted() {
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let transport = StubTransport::default()
        .redirect("https://pub.example/plain", "http://pub.example/card")
        .redirect("https://pub.example/1", "/2")
        .redirect("https://pub.example/2", "/3")
        .redirect("https://pub.example/3", "/4")
        .ok("https://pub.example/4", "three redirects", DAY)
        .redirect("https://pub.example/0", "/1");
    let r = rig(resolver, transport);
    let plain = url("https://pub.example/plain");
    assert_eq!(
        r.fetcher
            .fetch(&plain, Kind::Profile, Start::Verified)
            .await,
        Err(FetchError::NotHttps(url("http://pub.example/card")))
    );
    let three = r
        .fetcher
        .fetch(
            &url("https://pub.example/1"),
            Kind::Profile,
            Start::Verified,
        )
        .await
        .unwrap();
    assert_eq!(three.url, url("https://pub.example/4"));
    let four = url("https://pub.example/0");
    assert_eq!(
        r.fetcher.fetch(&four, Kind::Profile, Start::Verified).await,
        Err(FetchError::TooManyRedirects(four.clone()))
    );
}

// ---- Only https, port 443, size and time ----

#[tokio::test]
async fn only_https_on_443_unless_the_policy_names_the_port() {
    let resolver = StubResolver::default()
        .with("pub.example", &[&[PUBLIC]])
        .with("alt.example", &[&[PUBLIC]]);
    let transport = StubTransport::default().ok("https://alt.example:8443/card", "alt", DAY);
    let r = rig(resolver, transport);
    let http = url("http://pub.example/card");
    assert_eq!(
        r.fetcher.fetch(&http, Kind::Profile, Start::Verified).await,
        Err(FetchError::NotHttps(http.clone()))
    );
    let port = url("https://pub.example:8443/card");
    assert_eq!(
        r.fetcher.fetch(&port, Kind::Profile, Start::Verified).await,
        Err(FetchError::PortNotAllowed(port.clone()))
    );
    let alt = url("https://alt.example:8443/card");
    r.fetcher
        .fetch(&alt, Kind::Profile, Start::Verified)
        .await
        .unwrap();
    assert_eq!(
        r.transport.calls(),
        vec![(alt.to_string(), SocketAddr::new(ip(PUBLIC), 8443))]
    );
}

#[tokio::test]
async fn an_answer_over_256_kib_is_refused() {
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let big = "x".repeat(256 * 1024 + 1);
    let exact = "x".repeat(256 * 1024);
    let transport = StubTransport::default()
        .ok("https://pub.example/big", &big, DAY)
        .ok("https://pub.example/exact", &exact, DAY);
    let r = rig(resolver, transport);
    let u = url("https://pub.example/big");
    assert_eq!(
        r.fetcher.fetch(&u, Kind::Profile, Start::Verified).await,
        Err(FetchError::TooLarge(u.clone()))
    );
    let u = url("https://pub.example/exact");
    assert_eq!(
        r.fetcher
            .fetch(&u, Kind::Profile, Start::Verified)
            .await
            .unwrap()
            .body
            .len(),
        256 * 1024
    );
}

#[tokio::test(start_paused = true)]
async fn a_fetch_taking_over_5_seconds_is_refused() {
    let resolver = StubResolver::default().with("slow.example", &[&[PUBLIC]]);
    let transport = StubTransport {
        delay: Some(Duration::from_secs(6)),
        ..Default::default()
    }
    .ok("https://slow.example/card", "late", DAY);
    let r = rig(resolver, transport);
    let u = url("https://slow.example/card");
    assert_eq!(
        r.fetcher.fetch(&u, Kind::Profile, Start::Verified).await,
        Err(FetchError::TimedOut(u.clone()))
    );
}

// ---- Unauthenticated starts ----

#[tokio::test]
async fn before_a_token_verifies_only_an_admitted_issuers_discovery_and_keys_are_fetched() {
    let resolver = StubResolver::default()
        .with("idp.example", &[&[PUBLIC]])
        .with("evil.example", &[&[PUBLIC]]);
    let transport = StubTransport::default()
        .ok(
            "https://idp.example/.well-known/openid-configuration",
            "{}",
            DAY,
        )
        .ok("https://idp.example/card", "profile", DAY);
    let r = rig(resolver, transport);
    let idp = url("https://idp.example/");
    let start = Start::Unauthenticated { issuer: &idp };
    let profile = url("https://idp.example/card");
    assert_eq!(
        r.fetcher.fetch(&profile, Kind::Profile, start).await,
        Err(FetchError::ProfileBeforeVerified(profile.clone()))
    );
    let evil = url("https://evil.example/");
    let discovery = url("https://evil.example/.well-known/openid-configuration");
    assert_eq!(
        r.fetcher
            .fetch(
                &discovery,
                Kind::Discovery,
                Start::Unauthenticated { issuer: &evil }
            )
            .await,
        Err(FetchError::IssuerNotAdmitted(evil.clone()))
    );
    assert!(
        r.resolver.lookups().is_empty(),
        "a refused issuer caused a lookup"
    );
    let discovery = url("https://idp.example/.well-known/openid-configuration");
    r.fetcher
        .fetch(&discovery, Kind::Discovery, start)
        .await
        .unwrap();
    // Once the token has verified, the profile is fetched.
    r.fetcher
        .fetch(&profile, Kind::Profile, Start::Verified)
        .await
        .unwrap();
}

#[tokio::test]
async fn at_most_four_unauthenticated_fetches_at_once_and_one_per_issuer() {
    let issuers = [
        "idp.example",
        "idp2.example",
        "idp3.example",
        "idp4.example",
        "idp5.example",
    ];
    let mut resolver = StubResolver::default();
    let mut transport = StubTransport {
        gate: Some(Arc::new(Semaphore::new(0))),
        ..Default::default()
    };
    for host in issuers {
        resolver = resolver.with(host, &[&[PUBLIC]]);
        transport = transport.ok(&format!("https://{host}/jwks"), "{\"keys\":[]}", DAY);
    }
    let gate = transport.gate.clone().unwrap();
    let r = Arc::new(rig(resolver, transport));
    let mut running = Vec::new();
    // Four issuers, and a second request for the first issuer, which waits on the first.
    for host in issuers[..4].iter().chain(&issuers[..1]) {
        let r = r.clone();
        let host = host.to_string();
        running.push(tokio::spawn(async move {
            let issuer = url(&format!("https://{host}/"));
            let jwks = url(&format!("https://{host}/jwks"));
            r.fetcher
                .fetch(
                    &jwks,
                    Kind::KeySet,
                    Start::Unauthenticated { issuer: &issuer },
                )
                .await
        }));
    }
    while r.transport.calls().len() < 4 {
        tokio::task::yield_now().await;
    }
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let issuer = url("https://idp5.example/");
    let jwks = url("https://idp5.example/jwks");
    assert_eq!(
        r.fetcher
            .fetch(
                &jwks,
                Kind::KeySet,
                Start::Unauthenticated { issuer: &issuer }
            )
            .await,
        Err(FetchError::Busy)
    );
    gate.add_permits(100);
    for task in running {
        task.await.unwrap().unwrap();
    }
    // Five requests, four fetches: the first issuer was fetched once, its second request
    // answered from the first's result.
    assert_eq!(r.transport.calls().len(), 4);
    // With the slots free again, the fifth issuer is fetched.
    r.fetcher
        .fetch(
            &jwks,
            Kind::KeySet,
            Start::Unauthenticated { issuer: &issuer },
        )
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_failed_issuer_is_refused_for_60_seconds() {
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let transport = StubTransport::default()
        .status("https://idp.example/.well-known/openid-configuration", 500);
    let r = rig(resolver, transport);
    let idp = url("https://idp.example/");
    let start = Start::Unauthenticated { issuer: &idp };
    let discovery = url("https://idp.example/.well-known/openid-configuration");
    let jwks = url("https://idp.example/jwks");
    assert_eq!(
        r.fetcher.fetch(&discovery, Kind::Discovery, start).await,
        Err(FetchError::Status(discovery.clone(), 500))
    );
    tokio::time::advance(Duration::from_secs(59)).await;
    // Any fetch for that issuer, not only the address that failed.
    assert_eq!(
        r.fetcher.fetch(&jwks, Kind::KeySet, start).await,
        Err(FetchError::IssuerFailedRecently(idp.clone()))
    );
    assert_eq!(r.transport.calls().len(), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        r.fetcher.fetch(&discovery, Kind::Discovery, start).await,
        Err(FetchError::Status(discovery.clone(), 500))
    );
    assert_eq!(r.transport.calls().len(), 2);
}

// ---- Capped cache lifetimes ----

#[tokio::test(start_paused = true)]
async fn a_profile_is_kept_at_most_10_minutes_and_keys_at_most_an_hour() {
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let transport = StubTransport::default()
        .ok("https://pub.example/card", "profile", DAY)
        .ok("https://pub.example/jwks", "keys", DAY)
        .ok(
            "https://pub.example/short",
            "short",
            Some(Duration::from_secs(30)),
        )
        .ok("https://pub.example/none", "none", None);
    let r = rig(resolver, transport);
    let card = url("https://pub.example/card");
    let jwks = url("https://pub.example/jwks");
    let short = url("https://pub.example/short");
    let none = url("https://pub.example/none");
    for u in [&card, &jwks, &short, &none, &none] {
        let kind = if *u == jwks {
            Kind::KeySet
        } else {
            Kind::Profile
        };
        r.fetcher.fetch(u, kind, Start::Verified).await.unwrap();
    }
    // An answer that states no expiry is not kept.
    assert_eq!(r.transport.calls().len(), 5);
    let count = |u: &Url| {
        r.transport
            .calls()
            .iter()
            .filter(|(c, _)| c == u.as_str())
            .count()
    };
    tokio::time::advance(Duration::from_secs(30)).await;
    r.fetcher
        .fetch(&short, Kind::Profile, Start::Verified)
        .await
        .unwrap();
    assert_eq!(count(&short), 2, "kept past its own expiry");
    tokio::time::advance(Duration::from_secs(10 * 60 - 31)).await;
    r.fetcher
        .fetch(&card, Kind::Profile, Start::Verified)
        .await
        .unwrap();
    assert_eq!(count(&card), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    r.fetcher
        .fetch(&card, Kind::Profile, Start::Verified)
        .await
        .unwrap();
    assert_eq!(count(&card), 2, "profile kept past 10 minutes");
    tokio::time::advance(Duration::from_secs(50 * 60 - 1)).await;
    r.fetcher
        .fetch(&jwks, Kind::KeySet, Start::Verified)
        .await
        .unwrap();
    assert_eq!(count(&jwks), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    r.fetcher
        .fetch(&jwks, Kind::KeySet, Start::Verified)
        .await
        .unwrap();
    assert_eq!(count(&jwks), 2, "key set kept past an hour");
}

#[tokio::test(start_paused = true)]
async fn a_failure_is_kept_60_seconds() {
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let transport = StubTransport::default().status("https://pub.example/card", 404);
    let r = rig(resolver, transport);
    let u = url("https://pub.example/card");
    for _ in 0..2 {
        assert_eq!(
            r.fetcher.fetch(&u, Kind::Profile, Start::Verified).await,
            Err(FetchError::Status(u.clone(), 404))
        );
    }
    assert_eq!(r.transport.calls().len(), 1);
    tokio::time::advance(Duration::from_secs(60)).await;
    r.fetcher
        .fetch(&u, Kind::Profile, Start::Verified)
        .await
        .unwrap_err();
    assert_eq!(r.transport.calls().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn an_unknown_kid_refetches_the_key_set_at_most_once_a_minute() {
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let transport = StubTransport::default().ok("https://idp.example/jwks", "keys", DAY);
    let r = rig(resolver, transport);
    let jwks = url("https://idp.example/jwks");
    r.fetcher
        .fetch(&jwks, Kind::KeySet, Start::Verified)
        .await
        .unwrap();
    tokio::time::advance(Duration::from_secs(59)).await;
    r.fetcher.refresh(&jwks, Start::Verified).await.unwrap();
    assert_eq!(r.transport.calls().len(), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    r.fetcher.refresh(&jwks, Start::Verified).await.unwrap();
    assert_eq!(r.transport.calls().len(), 2);
    r.fetcher.refresh(&jwks, Start::Verified).await.unwrap();
    assert_eq!(r.transport.calls().len(), 2);
}

// ---- The limits with an answer that states no expiry (the real transport's case) ----

#[tokio::test]
async fn fifty_requests_for_one_issuer_share_one_fetch_with_no_stated_expiry() {
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let mut transport = StubTransport {
        gate: Some(Arc::new(Semaphore::new(0))),
        ..Default::default()
    };
    transport = transport.ok(
        "https://idp.example/.well-known/openid-configuration",
        "{}",
        None,
    );
    let gate = transport.gate.clone().unwrap();
    let r = Arc::new(rig(resolver, transport));
    let mut running = Vec::new();
    for _ in 0..50 {
        let r = r.clone();
        running.push(tokio::spawn(async move {
            let issuer = url("https://idp.example/");
            let discovery = url("https://idp.example/.well-known/openid-configuration");
            r.fetcher
                .fetch(
                    &discovery,
                    Kind::Discovery,
                    Start::Unauthenticated { issuer: &issuer },
                )
                .await
        }));
    }
    while r.transport.calls().is_empty() {
        tokio::task::yield_now().await;
    }
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    gate.add_permits(100);
    for task in running {
        assert_eq!(&*task.await.unwrap().unwrap().body, b"{}");
    }
    assert_eq!(r.transport.calls().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn discovery_and_keys_with_no_stated_expiry_are_kept_60_seconds() {
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let transport = StubTransport::default()
        .ok("https://idp.example/jwks", "keys", None)
        .ok(
            "https://idp.example/short",
            "keys",
            Some(Duration::from_secs(1)),
        );
    let r = rig(resolver, transport);
    for path in ["jwks", "short"] {
        let u = url(&format!("https://idp.example/{path}"));
        r.fetcher
            .fetch(&u, Kind::KeySet, Start::Verified)
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(59)).await;
        r.fetcher
            .fetch(&u, Kind::KeySet, Start::Verified)
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        r.fetcher
            .fetch(&u, Kind::KeySet, Start::Verified)
            .await
            .unwrap();
    }
    assert_eq!(r.transport.calls().len(), 4);
}

#[tokio::test(start_paused = true)]
async fn a_hundred_refreshes_in_50_seconds_with_no_stated_expiry_fetch_once() {
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let transport = StubTransport::default().ok("https://idp.example/jwks", "keys", None);
    // A cache that keeps nothing: the interval must hold on its own.
    let limits = Limits {
        issuer_floor: Duration::ZERO,
        ..Limits::default()
    };
    let r = rig_full(resolver, transport, Vec::new(), limits);
    let jwks = url("https://idp.example/jwks");
    let idp = url("https://idp.example/");
    let start = Start::Unauthenticated { issuer: &idp };
    r.fetcher.refresh(&jwks, start).await.unwrap();
    for _ in 0..100 {
        tokio::time::advance(Duration::from_millis(500)).await;
        let _ = r.fetcher.refresh(&jwks, start).await;
    }
    assert_eq!(r.transport.calls().len(), 1);
    tokio::time::advance(Duration::from_secs(10)).await;
    r.fetcher.refresh(&jwks, start).await.unwrap();
    assert_eq!(r.transport.calls().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_queued_request_waits_no_longer_than_max_wait() {
    let resolver = StubResolver::default().with("slow.example", &[&[PUBLIC]]);
    let transport = StubTransport {
        delay: Some(Duration::from_secs(60)),
        ..Default::default()
    }
    .ok("https://slow.example/card", "late", None);
    let limits = Limits {
        timeout: Duration::from_secs(30),
        max_wait: Duration::from_secs(10),
        ..Limits::default()
    };
    let r = rig_full(resolver, transport, Vec::new(), limits);
    let u = url("https://slow.example/card");
    let began = tokio::time::Instant::now();
    assert_eq!(
        r.fetcher.fetch(&u, Kind::Profile, Start::Verified).await,
        Err(FetchError::TimedOut(u.clone()))
    );
    assert_eq!(began.elapsed(), Duration::from_secs(10));
}

// ---- The sentences people read ----

#[test]
fn refusal_sentences_are_plain_words() {
    let u = url("https://idp.example/card");
    let cases = [
        (FetchError::NotHttps(url("http://idp.example/card")), "Fetch refused: http://idp.example/card is not an https address."),
        (FetchError::PortNotAllowed(url("https://idp.example:8443/")), "Fetch refused: https://idp.example:8443/ uses a port other than 443 that the issuer policy does not allow."),
        (FetchError::NotResolved(u.clone()), "Fetch failed: the host name of https://idp.example/card did not resolve to any address."),
        (FetchError::NotPublic(u.clone(), NotPublic::Private), "Fetch refused: the host name of https://idp.example/card resolves to a private address, and only public addresses are fetched."),
        (FetchError::NotPublic(u.clone(), NotPublic::OwnAddress), "Fetch refused: the host name of https://idp.example/card resolves to this host's own address, and only public addresses are fetched."),
        (FetchError::TooManyRedirects(u.clone()), "Fetch refused: https://idp.example/card redirected more than 3 times."),
        (FetchError::BadRedirect(u.clone()), "Fetch failed: https://idp.example/card redirected without a usable Location."),
        (FetchError::ProfileBeforeVerified(u.clone()), "Fetch refused: the profile https://idp.example/card is read only after the token's signature has verified."),
        (FetchError::IssuerNotAdmitted(url("https://idp.example/")), "Fetch refused: the issuer https://idp.example/ is not one this host trusts."),
        (FetchError::IssuerFailedRecently(url("https://idp.example/")), "Fetch refused: the issuer https://idp.example/ failed in the last 60 seconds; try again later."),
        (FetchError::Busy, "Fetch refused: too many sign-ins are being checked at once; try again shortly."),
        (FetchError::NoPlace(u.clone()), "Fetch refused: too many fetches were already running to start https://idp.example/card within 5 seconds; it was not asked, and the next request for it is tried again."),
        (FetchError::Status(u.clone(), 500), "Fetch failed: https://idp.example/card answered with status 500."),
        (FetchError::TooLarge(u.clone()), "Fetch failed: https://idp.example/card answered with more than 256 KiB."),
        (FetchError::TimedOut(u.clone()), "Fetch failed: https://idp.example/card took longer than 5 seconds."),
        (FetchError::Connection(u.clone()), "Fetch failed: the connection to https://idp.example/card failed."),
    ];
    let limits = Limits::default();
    for (error, sentence) in cases {
        // A stranger is told one sentence for every failed fetch; the operator's log the detail.
        assert_eq!(error.to_string(), PUBLIC_SENTENCE);
        assert_eq!(error.detail(&limits).to_string(), sentence);
    }
    assert_eq!(
        PUBLIC_SENTENCE,
        "A profile or key this request needs could not be fetched; try again later."
    );
    assert_eq!(
        FetchError::Credentials(url("https://idp.example/card")).detail(&limits).to_string(),
        "Fetch refused: https://idp.example/card was given with a user name or password, which is never sent."
    );
    assert_eq!(
        FetchError::RefreshedRecently(url("https://idp.example/jwks"))
            .detail(&limits)
            .to_string(),
        "Fetch refused: the key set https://idp.example/jwks was fetched less than 60 seconds ago."
    );
    // The numbers are read from the limits.
    let other = Limits {
        max_bytes: 64 * 1024,
        timeout: Duration::from_secs(2),
        max_redirects: 1,
        ..Limits::default()
    };
    assert_eq!(
        FetchError::TooLarge(u.clone()).detail(&other).to_string(),
        "Fetch failed: https://idp.example/card answered with more than 64 KiB."
    );
    assert_eq!(
        FetchError::TimedOut(u.clone()).detail(&other).to_string(),
        "Fetch failed: https://idp.example/card took longer than 2 seconds."
    );
    assert_eq!(
        FetchError::TooManyRedirects(u.clone())
            .detail(&other)
            .to_string(),
        "Fetch refused: https://idp.example/card redirected more than once."
    );
    let twice = Limits {
        max_redirects: 2,
        ..Limits::default()
    };
    assert_eq!(
        FetchError::TooManyRedirects(u.clone())
            .detail(&twice)
            .to_string(),
        "Fetch refused: https://idp.example/card redirected more than twice."
    );
    let reasons = [
        (NotPublic::Loopback, "a loopback address"),
        (NotPublic::Private, "a private address"),
        (NotPublic::LinkLocal, "a link-local address"),
        (NotPublic::Unspecified, "an unspecified address"),
        (NotPublic::Multicast, "a multicast address"),
        (NotPublic::Broadcast, "the broadcast address"),
        (
            NotPublic::SharedAddressSpace,
            "a shared address space address",
        ),
        (NotPublic::Documentation, "a documentation address"),
        (NotPublic::Benchmarking, "a benchmarking address"),
        (NotPublic::Reserved, "a reserved address"),
        (NotPublic::OwnAddress, "this host's own address"),
    ];
    for (why, words) in reasons {
        assert_eq!(why.to_string(), words);
    }
}

#[tokio::test]
async fn the_system_resolver_answers_localhost_with_loopback() {
    let found = ikigai_solid::fetch::SystemResolver
        .lookup("localhost", 443)
        .await
        .unwrap();
    assert!(!found.is_empty());
    assert!(found.iter().all(|a| a.is_loopback()), "{found:?}");
}

/// Both edges of every refused range, and the public address just outside each edge.
#[test]
fn both_edges_of_every_refused_range() {
    use NotPublic::*;
    let ranges: &[(&str, &str, NotPublic, &[&str])] = &[
        ("0.0.0.0", "0.255.255.255", Unspecified, &["1.0.0.0"]),
        (
            "10.0.0.0",
            "10.255.255.255",
            Private,
            &["9.255.255.255", "11.0.0.0"],
        ),
        (
            "100.64.0.0",
            "100.127.255.255",
            SharedAddressSpace,
            &["100.63.255.255", "100.128.0.0"],
        ),
        (
            "127.0.0.0",
            "127.255.255.255",
            Loopback,
            &["126.255.255.255", "128.0.0.0"],
        ),
        (
            "169.254.0.0",
            "169.254.255.255",
            LinkLocal,
            &["169.253.255.255", "169.255.0.0"],
        ),
        (
            "172.16.0.0",
            "172.31.255.255",
            Private,
            &["172.15.255.255", "172.32.0.0"],
        ),
        (
            "192.0.0.0",
            "192.0.0.255",
            Reserved,
            &["191.255.255.255", "192.0.1.0"],
        ),
        (
            "192.0.2.0",
            "192.0.2.255",
            Documentation,
            &["192.0.1.255", "192.0.3.0"],
        ),
        (
            "192.88.99.0",
            "192.88.99.255",
            Reserved,
            &["192.88.98.255", "192.88.100.0"],
        ),
        (
            "192.168.0.0",
            "192.168.255.255",
            Private,
            &["192.167.255.255", "192.169.0.0"],
        ),
        (
            "198.18.0.0",
            "198.19.255.255",
            Benchmarking,
            &["198.17.255.255", "198.20.0.0"],
        ),
        (
            "198.51.100.0",
            "198.51.100.255",
            Documentation,
            &["198.51.99.255", "198.51.101.0"],
        ),
        (
            "203.0.113.0",
            "203.0.113.255",
            Documentation,
            &["203.0.112.255", "203.0.114.0"],
        ),
        (
            "224.0.0.0",
            "239.255.255.255",
            Multicast,
            &["223.255.255.255"],
        ),
        ("240.0.0.0", "255.255.255.254", Reserved, &[]),
        ("255.255.255.255", "255.255.255.255", Broadcast, &[]),
        (
            "ff00::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            Multicast,
            &[],
        ),
        (
            "fc00::",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            Private,
            &[],
        ),
        (
            "fe80::",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            LinkLocal,
            &[],
        ),
        (
            "fec0::",
            "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            Reserved,
            &[],
        ),
        (
            "4000::",
            "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            Reserved,
            &[],
        ),
        (
            "::2",
            "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            Reserved,
            &["2000::"],
        ),
        (
            "2001::",
            "2001:1:ffff:ffff:ffff:ffff:ffff:ffff",
            Reserved,
            &[],
        ),
        (
            "2001:2::",
            "2001:2:0:ffff:ffff:ffff:ffff:ffff",
            Benchmarking,
            &[],
        ),
        (
            "2001:3::",
            "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
            Reserved,
            &["2001:200::"],
        ),
        (
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            Documentation,
            &["2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::"],
        ),
        (
            "2002::",
            "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            Reserved,
            &["2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2003::"],
        ),
        (
            "3fff::",
            "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
            Documentation,
            &["3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "3fff:1000::"],
        ),
    ];
    for (low, high, why, public) in ranges {
        assert_eq!(check(ip(low), &[]), Err(*why), "{low}");
        assert_eq!(check(ip(high), &[]), Err(*why), "{high}");
        for p in *public {
            assert_eq!(check(ip(p), &[]), Ok(()), "{p}");
        }
    }
}

// ---- Credentials, fragments, and failures that keep good keys ----

#[tokio::test]
async fn an_address_with_a_user_name_or_password_is_refused_without_repeating_them() {
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let transport = StubTransport::default()
        .ok("https://pub.example/card", "profile", DAY)
        .redirect("https://pub.example/moved", "https://u:p@pub.example/card");
    let r = rig(resolver, transport);
    for given in ["https://u:p@pub.example/card", "https://u@pub.example/card"] {
        let err = r
            .fetcher
            .fetch(&url(given), Kind::Profile, Start::Verified)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            FetchError::Credentials(url("https://pub.example/card"))
        );
        assert!(!err.detail(&Limits::default()).to_string().contains("u:p"));
    }
    assert!(r.transport.calls().is_empty());
    assert_eq!(
        r.fetcher
            .fetch(
                &url("https://pub.example/moved"),
                Kind::Profile,
                Start::Verified
            )
            .await,
        Err(FetchError::Credentials(url("https://pub.example/card")))
    );
    assert_eq!(r.transport.calls().len(), 1);
}

#[tokio::test]
async fn the_fragment_is_dropped_before_the_cache_and_the_fetch() {
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let transport = StubTransport::default().ok("https://pub.example/card", "profile", DAY);
    let r = rig(resolver, transport);
    for u in [
        "https://pub.example/card#me",
        "https://pub.example/card",
        "https://pub.example/card#it",
    ] {
        let got = r
            .fetcher
            .fetch(&url(u), Kind::Profile, Start::Verified)
            .await
            .unwrap();
        assert_eq!(got.url, url("https://pub.example/card"));
    }
    assert_eq!(
        r.transport.calls(),
        vec![(
            "https://pub.example/card".to_owned(),
            SocketAddr::new(ip(PUBLIC), 443)
        )]
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_refresh_keeps_the_good_keys() {
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let transport = StubTransport::default().ok("https://idp.example/jwks", "keys", DAY);
    let r = rig(resolver, transport);
    let jwks = url("https://idp.example/jwks");
    let idp = url("https://idp.example/");
    let start = Start::Unauthenticated { issuer: &idp };
    r.fetcher.fetch(&jwks, Kind::KeySet, start).await.unwrap();
    tokio::time::advance(Duration::from_secs(61)).await;
    r.transport.answers.lock().unwrap().insert(
        jwks.to_string(),
        Answer {
            status: 500,
            location: None,
            expires_in: None,
            body: Vec::new(),
        },
    );
    assert_eq!(
        r.fetcher.refresh(&jwks, start).await,
        Err(FetchError::Status(jwks.clone(), 500))
    );
    // The issuer failed a moment ago, and its good keys still answer.
    let kept = r.fetcher.fetch(&jwks, Kind::KeySet, start).await.unwrap();
    assert_eq!(&*kept.body, b"keys");
    assert_eq!(r.transport.calls().len(), 2);
}

#[tokio::test]
async fn the_checked_addresses_are_tried_in_order() {
    let v6 = "2606:4700:4700::1111";
    let resolver = StubResolver::default().with("dual.example", &[&[v6, PUBLIC]]);
    let transport = StubTransport {
        unreachable: vec![SocketAddr::new(ip(v6), 443)],
        ..Default::default()
    }
    .ok("https://dual.example/card", "profile", DAY);
    let r = rig(resolver, transport);
    let got = r
        .fetcher
        .fetch(
            &url("https://dual.example/card"),
            Kind::Profile,
            Start::Verified,
        )
        .await
        .unwrap();
    assert_eq!(&*got.body, b"profile");
    let tried: Vec<SocketAddr> = r.transport.calls().into_iter().map(|(_, a)| a).collect();
    assert_eq!(
        tried,
        vec![
            SocketAddr::new(ip(v6), 443),
            SocketAddr::new(ip(PUBLIC), 443)
        ]
    );
}

// ---- Third round: a refresh joins a running fetch; a dead fetch task cleans up ----

/// Sets what `u` answers from now on.
fn answer_now(r: &Rig, u: &str, body: &str, expires_in: Option<Duration>) {
    r.transport.answers.lock().unwrap().insert(
        u.to_owned(),
        Answer {
            status: 200,
            location: None,
            expires_in,
            body: body.as_bytes().to_vec(),
        },
    );
}

#[tokio::test(start_paused = true)]
async fn during_a_key_rotation_every_refresh_joins_the_running_fetch() {
    // Ten sign-ins with a new `kid`, 40 ms apart, during one 500 ms fetch. The old keys stated no
    // expiry, so they run out (60 s after they came) while the new ones are being fetched.
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let transport = StubTransport {
        delay: Some(Duration::from_millis(500)),
        ..Default::default()
    }
    .ok("https://idp.example/jwks", "old", None);
    let r = Arc::new(rig(resolver, transport));
    let jwks = url("https://idp.example/jwks");
    r.fetcher
        .fetch(&jwks, Kind::KeySet, Start::Verified)
        .await
        .unwrap();
    tokio::time::advance(Duration::from_millis(60_300)).await;
    answer_now(&r, "https://idp.example/jwks", "new", None);
    let mut running = Vec::new();
    for _ in 0..10 {
        let r = r.clone();
        let jwks = jwks.clone();
        running.push(tokio::spawn(async move {
            r.fetcher.refresh(&jwks, Start::Verified).await
        }));
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    for task in running {
        assert_eq!(&*task.await.unwrap().unwrap().body, b"new");
    }
    assert_eq!(r.transport.calls().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_plain_fetch_during_a_refresh_may_answer_from_the_cache() {
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let transport = StubTransport {
        delay: Some(Duration::from_millis(500)),
        ..Default::default()
    }
    .ok("https://idp.example/jwks", "old", DAY);
    let r = Arc::new(rig(resolver, transport));
    let jwks = url("https://idp.example/jwks");
    r.fetcher
        .fetch(&jwks, Kind::KeySet, Start::Verified)
        .await
        .unwrap();
    tokio::time::advance(Duration::from_secs(61)).await;
    answer_now(&r, "https://idp.example/jwks", "new", DAY);
    let refreshing = {
        let r = r.clone();
        let jwks = jwks.clone();
        tokio::spawn(async move { r.fetcher.refresh(&jwks, Start::Verified).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let plain = r
        .fetcher
        .fetch(&jwks, Kind::KeySet, Start::Verified)
        .await
        .unwrap();
    assert_eq!(&*plain.body, b"old");
    assert_eq!(&*refreshing.await.unwrap().unwrap().body, b"new");
    assert_eq!(r.transport.calls().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_refresh_while_the_very_first_fetch_runs_joins_it() {
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let transport = StubTransport {
        delay: Some(Duration::from_millis(500)),
        ..Default::default()
    }
    .ok("https://idp.example/jwks", "keys", None);
    let r = Arc::new(rig(resolver, transport));
    let jwks = url("https://idp.example/jwks");
    let first = {
        let r = r.clone();
        let jwks = jwks.clone();
        tokio::spawn(async move { r.fetcher.fetch(&jwks, Kind::KeySet, Start::Verified).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let refreshed = r.fetcher.refresh(&jwks, Start::Verified).await.unwrap();
    assert_eq!(&*refreshed.body, b"keys");
    assert_eq!(&*first.await.unwrap().unwrap().body, b"keys");
    assert_eq!(r.transport.calls().len(), 1);
}

/// Panics on its first call, then answers like the stub it wraps.
struct PanicsOnce {
    stub: StubTransport,
    panicked: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl Transport for PanicsOnce {
    async fn get(
        &self,
        u: &Url,
        addr: SocketAddr,
        connect_within: Duration,
        limits: &Limits,
    ) -> Result<Answer, TransportError> {
        if !self
            .panicked
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            panic!("the host's transport failed");
        }
        self.stub.get(u, addr, connect_within, limits).await
    }
}

#[tokio::test]
async fn a_fetch_task_that_panics_does_not_fail_its_address_afterwards() {
    let resolver = Arc::new(StubResolver::default().with("pub.example", &[&[PUBLIC]]));
    let transport = Arc::new(PanicsOnce {
        stub: StubTransport::default().ok("https://pub.example/card", "profile", DAY),
        panicked: Default::default(),
    });
    let fetcher = Fetcher::new(
        resolver,
        transport,
        Arc::new(Policy(vec![])),
        Vec::new(),
        Limits::default(),
    );
    let card = url("https://pub.example/card");
    assert!(fetcher
        .fetch(&card, Kind::Profile, Start::Verified)
        .await
        .is_err());
    let got = fetcher
        .fetch(&card, Kind::Profile, Start::Verified)
        .await
        .unwrap();
    assert_eq!(&*got.body, b"profile");
}

#[test]
fn a_fetch_task_whose_runtime_ends_does_not_fail_its_address_afterwards() {
    let gate = Arc::new(Semaphore::new(0));
    let r = rig(
        StubResolver::default().with("pub.example", &[&[PUBLIC]]),
        StubTransport {
            gate: Some(gate.clone()),
            ..Default::default()
        }
        .ok("https://pub.example/card", "profile", DAY),
    );
    let card = url("https://pub.example/card");
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    // A task that ran until it waited on the transport, then a task that never ran at all: each
    // runtime ends with its task unfinished.
    for wait in [Duration::from_millis(50), Duration::ZERO] {
        let first = runtime();
        let left = first.block_on(async {
            tokio::time::timeout(wait, r.fetcher.fetch(&card, Kind::Profile, Start::Verified)).await
        });
        // The caller leaves before any answer; joining a dead fetch would fail it at once.
        assert!(left.is_err(), "joined a fetch whose task is gone: {left:?}");
        drop(first);
    }
    gate.add_permits(100);
    let got = runtime()
        .block_on(r.fetcher.fetch(&card, Kind::Profile, Start::Verified))
        .unwrap();
    assert_eq!(&*got.body, b"profile");
}

// ---- Third round: bounded fetches after a token verifies ----

#[tokio::test(start_paused = true)]
async fn callers_who_leave_leave_at_most_32_fetches_running() {
    let mut resolver = StubResolver::default();
    let mut transport = StubTransport {
        delay: Some(Duration::from_secs(1)),
        ..Default::default()
    };
    for i in 0..1000 {
        resolver = resolver.with(&format!("h{i}.example"), &[&[PUBLIC]]);
        transport = transport.ok(&format!("https://h{i}.example/card"), "profile", DAY);
    }
    let r = Arc::new(rig(resolver, transport));
    let mut callers = Vec::new();
    for i in 0..1000 {
        let r = r.clone();
        callers.push(tokio::spawn(async move {
            let card = url(&format!("https://h{i}.example/card"));
            // The caller hangs up after a millisecond; its fetch goes on without it.
            let _ = tokio::time::timeout(
                Duration::from_millis(1),
                r.fetcher.fetch(&card, Kind::Profile, Start::Verified),
            )
            .await;
        }));
    }
    for caller in callers {
        caller.await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(r.transport.peak.load(Ordering::SeqCst), 32);
    assert_eq!(r.transport.running.load(Ordering::SeqCst), 0);
    // The wait for a place counts inside the 5 seconds: 32 at a time, one second each.
    assert_eq!(r.transport.calls().len(), 32 * 5);
}

#[tokio::test(start_paused = true)]
async fn a_thousand_profiles_at_one_host_fetch_at_most_4_at_once() {
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let mut transport = StubTransport {
        delay: Some(Duration::from_millis(10)),
        ..Default::default()
    };
    for i in 0..1000 {
        transport = transport.ok(&format!("https://pub.example/{i}"), "profile", DAY);
    }
    let r = Arc::new(rig(resolver, transport));
    let mut callers = Vec::new();
    for i in 0..1000 {
        let r = r.clone();
        callers.push(tokio::spawn(async move {
            let card = url(&format!("https://pub.example/{i}"));
            r.fetcher.fetch(&card, Kind::Profile, Start::Verified).await
        }));
    }
    for caller in callers {
        caller.await.unwrap().unwrap();
    }
    assert_eq!(r.transport.peak.load(Ordering::SeqCst), 4);
    assert_eq!(r.transport.calls().len(), 1000);
}

#[tokio::test(start_paused = true)]
async fn a_redirect_between_two_full_hosts_gives_back_the_first_place() {
    // Four fetches fill each host, and every one redirects to the other host. Holding a host's
    // place while waiting for the other's would leave all eight waiting until the time ran out.
    let resolver = StubResolver::default()
        .with("a.example", &[&[PUBLIC]])
        .with("b.example", &[&[PUBLIC_2]]);
    let mut transport = StubTransport {
        delay: Some(Duration::from_millis(100)),
        ..Default::default()
    };
    for i in 0..4 {
        transport = transport
            .redirect(
                &format!("https://a.example/{i}"),
                &format!("https://b.example/from-a/{i}"),
            )
            .redirect(
                &format!("https://b.example/{i}"),
                &format!("https://a.example/from-b/{i}"),
            )
            .ok(&format!("https://b.example/from-a/{i}"), "b", DAY)
            .ok(&format!("https://a.example/from-b/{i}"), "a", DAY);
    }
    let r = Arc::new(rig(resolver, transport));
    let began = tokio::time::Instant::now();
    let mut callers = Vec::new();
    for host in ["a", "b"] {
        for i in 0..4 {
            let r = r.clone();
            callers.push(tokio::spawn(async move {
                let u = url(&format!("https://{host}.example/{i}"));
                r.fetcher.fetch(&u, Kind::Profile, Start::Verified).await
            }));
        }
    }
    for caller in callers {
        caller.await.unwrap().unwrap();
    }
    assert!(
        began.elapsed() < Duration::from_secs(1),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(r.transport.peak.load(Ordering::SeqCst), 8);
    assert_eq!(r.transport.calls().len(), 16);
}

// ---- Third round: a silent address, and a bound on the addresses tried ----

#[tokio::test(start_paused = true)]
async fn a_silent_first_address_leaves_time_for_the_next() {
    let v6 = "2606:4700:4700::1111";
    let resolver = StubResolver::default().with("dual.example", &[&[v6, PUBLIC]]);
    let transport = StubTransport {
        silent: vec![SocketAddr::new(ip(v6), 443)],
        ..Default::default()
    }
    .ok("https://dual.example/card", "profile", DAY);
    let r = rig(resolver, transport);
    let began = tokio::time::Instant::now();
    let got = r
        .fetcher
        .fetch(
            &url("https://dual.example/card"),
            Kind::Profile,
            Start::Verified,
        )
        .await
        .unwrap();
    assert_eq!(&*got.body, b"profile");
    // Two addresses: the first had half of the 5 seconds, the second all that was left.
    assert_eq!(
        *r.transport.shares.lock().unwrap(),
        vec![Duration::from_millis(2500), Duration::from_millis(2500)]
    );
    assert_eq!(began.elapsed(), Duration::from_millis(2500));
}

#[tokio::test(start_paused = true)]
async fn every_address_is_checked_and_at_most_4_are_tried() {
    let many: Vec<String> = (0..4000)
        .map(|i| format!("93.184.{}.{}", 200 + i / 256, i % 256))
        .collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let resolver = StubResolver::default().with("many.example", &[&refs]);
    let transport = StubTransport {
        refuse_all: true,
        ..Default::default()
    };
    let r = rig(resolver, transport);
    let card = url("https://many.example/card");
    assert_eq!(
        r.fetcher.fetch(&card, Kind::Profile, Start::Verified).await,
        Err(FetchError::Connection(card.clone()))
    );
    assert_eq!(r.transport.calls().len(), 4);
    // Every address is still checked first: one private address among them refuses the name.
    let mut with_private = refs.clone();
    with_private.push("10.0.0.1");
    let resolver = StubResolver::default().with("many.example", &[&with_private]);
    let r = rig(resolver, StubTransport::default());
    assert!(matches!(
        r.fetcher.fetch(&card, Kind::Profile, Start::Verified).await,
        Err(FetchError::NotPublic(_, NotPublic::Private))
    ));
    assert!(r.transport.calls().is_empty());
}

// ---- Third round: the cache bounded by bytes, failures dropped before keys ----

#[tokio::test(start_paused = true)]
async fn four_thousand_failed_profiles_do_not_switch_the_limits_off() {
    let mut resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    for i in 0..4096 {
        resolver = resolver.with(&format!("p{i}.example"), &[&[PUBLIC]]);
    }
    // No answer for any profile: each fails and the failure is kept.
    let transport = StubTransport::default().ok("https://idp.example/jwks", "keys", None);
    let r = rig(resolver, transport);
    for i in 0..4096 {
        let card = url(&format!("https://p{i}.example/card"));
        r.fetcher
            .fetch(&card, Kind::Profile, Start::Verified)
            .await
            .unwrap_err();
    }
    let jwks = url("https://idp.example/jwks");
    r.fetcher
        .fetch(&jwks, Kind::KeySet, Start::Verified)
        .await
        .unwrap();
    r.fetcher
        .fetch(&jwks, Kind::KeySet, Start::Verified)
        .await
        .unwrap();
    r.fetcher.refresh(&jwks, Start::Verified).await.unwrap();
    assert_eq!(r.transport.calls().len(), 4096 + 1);
}

#[tokio::test(start_paused = true)]
async fn the_cache_is_bounded_by_bytes_and_drops_profiles_before_keys() {
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let body = "x".repeat(1000);
    let mut transport = StubTransport::default().ok("https://pub.example/jwks", &body, DAY);
    for i in 0..20 {
        transport = transport.ok(&format!("https://pub.example/{i}"), &body, DAY);
    }
    let limits = Limits {
        max_cache_bytes: 10_000,
        ..Limits::default()
    };
    let r = rig_full(resolver, transport, Vec::new(), limits);
    let jwks = url("https://pub.example/jwks");
    r.fetcher
        .fetch(&jwks, Kind::KeySet, Start::Verified)
        .await
        .unwrap();
    for i in 0..20 {
        let card = url(&format!("https://pub.example/{i}"));
        r.fetcher
            .fetch(&card, Kind::Profile, Start::Verified)
            .await
            .unwrap();
    }
    let count = |u: &str| r.transport.calls().iter().filter(|(c, _)| c == u).count();
    // Twenty-one kilobytes do not fit in ten: the key set stays and early profiles went.
    r.fetcher
        .fetch(&jwks, Kind::KeySet, Start::Verified)
        .await
        .unwrap();
    assert_eq!(count("https://pub.example/jwks"), 1);
    r.fetcher
        .fetch(
            &url("https://pub.example/0"),
            Kind::Profile,
            Start::Verified,
        )
        .await
        .unwrap();
    assert_eq!(count("https://pub.example/0"), 2);
    r.fetcher
        .fetch(
            &url("https://pub.example/19"),
            Kind::Profile,
            Start::Verified,
        )
        .await
        .unwrap();
    assert_eq!(count("https://pub.example/19"), 1);
}

#[tokio::test(start_paused = true)]
async fn a_full_record_of_key_set_refreshes_drops_its_oldest() {
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let mut transport = StubTransport::default();
    for i in 0..3 {
        transport = transport.ok(&format!("https://idp.example/jwks{i}"), "keys", None);
    }
    // A cache that keeps no key set, and room to record two refreshes.
    let limits = Limits {
        issuer_floor: Duration::ZERO,
        max_entries: 2,
        ..Limits::default()
    };
    let r = rig_full(resolver, transport, Vec::new(), limits);
    for i in 0..3 {
        r.fetcher
            .refresh(
                &url(&format!("https://idp.example/jwks{i}")),
                Start::Verified,
            )
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    let newest = url("https://idp.example/jwks2");
    assert_eq!(
        r.fetcher.refresh(&newest, Start::Verified).await,
        Err(FetchError::RefreshedRecently(newest.clone()))
    );
    assert_eq!(r.transport.calls().len(), 3);
}

#[tokio::test]
async fn a_redirect_location_over_2048_bytes_is_refused() {
    let base = "https://pub.example/";
    let fits = format!("{base}{}", "a".repeat(2048 - base.len()));
    let over = format!("{base}{}", "b".repeat(2049 - base.len()));
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let transport = StubTransport::default()
        .redirect("https://pub.example/fits", &fits)
        .redirect("https://pub.example/over", &over)
        .ok(&fits, "profile", DAY)
        .ok(&over, "profile", DAY);
    let r = rig(resolver, transport);
    r.fetcher
        .fetch(
            &url("https://pub.example/fits"),
            Kind::Profile,
            Start::Verified,
        )
        .await
        .unwrap();
    let from = url("https://pub.example/over");
    assert_eq!(
        r.fetcher.fetch(&from, Kind::Profile, Start::Verified).await,
        Err(FetchError::BadRedirect(from.clone()))
    );
}

// ---- Third round: an issuer with a user name or password ----

/// Admits every issuer, and records each one it was asked about.
#[derive(Default)]
struct RecordingPolicy(Mutex<Vec<String>>);

impl IssuerPolicy for RecordingPolicy {
    fn admits(&self, issuer: &Url) -> bool {
        self.0.lock().unwrap().push(issuer.to_string());
        true
    }
}

#[tokio::test]
async fn an_issuer_with_a_user_name_or_password_is_refused_before_the_policy() {
    let policy = Arc::new(RecordingPolicy::default());
    let transport = Arc::new(StubTransport::default());
    let fetcher = Fetcher::new(
        Arc::new(StubResolver::default().with("idp.example", &[&[PUBLIC]])),
        transport.clone(),
        policy.clone(),
        Vec::new(),
        Limits::default(),
    );
    let jwks = url("https://idp.example/jwks");
    for given in [
        "https://alice:hunter2@idp.example/",
        "https://alice@idp.example/",
        "https://:hunter2@idp.example/",
    ] {
        let issuer = url(given);
        let err = fetcher
            .fetch(
                &jwks,
                Kind::KeySet,
                Start::Unauthenticated { issuer: &issuer },
            )
            .await
            .unwrap_err();
        assert_eq!(err, FetchError::Credentials(url("https://idp.example/")));
        let said = format!("{} {} {err:?}", err, err.detail(&Limits::default()));
        assert!(
            !said.contains("alice") && !said.contains("hunter2"),
            "{said}"
        );
    }
    assert!(policy.0.lock().unwrap().is_empty());
    assert!(transport.calls().is_empty());
}

// ---- Third round: rules no test held ----

#[tokio::test]
async fn one_fetch_at_a_time_per_issuer_for_two_different_addresses() {
    let gate = Arc::new(Semaphore::new(0));
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let transport = StubTransport {
        gate: Some(gate.clone()),
        ..Default::default()
    }
    .ok(
        "https://idp.example/.well-known/openid-configuration",
        "{}",
        DAY,
    )
    .ok("https://idp.example/jwks", "keys", DAY);
    let r = Arc::new(rig(resolver, transport));
    let mut running = Vec::new();
    for (path, kind) in [
        (".well-known/openid-configuration", Kind::Discovery),
        ("jwks", Kind::KeySet),
    ] {
        let r = r.clone();
        running.push(tokio::spawn(async move {
            let issuer = url("https://idp.example/");
            let u = url(&format!("https://idp.example/{path}"));
            r.fetcher
                .fetch(&u, kind, Start::Unauthenticated { issuer: &issuer })
                .await
        }));
    }
    while r.transport.calls().is_empty() {
        tokio::task::yield_now().await;
    }
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert_eq!(r.transport.calls().len(), 1, "the second address waits");
    gate.add_permits(10);
    for task in running {
        task.await.unwrap().unwrap();
    }
    assert_eq!(r.transport.calls().len(), 2);
    assert_eq!(r.transport.peak.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_queued_request_checks_again_that_its_issuer_failed() {
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let transport = StubTransport {
        delay: Some(Duration::from_secs(1)),
        ..Default::default()
    }
    .status("https://idp.example/.well-known/openid-configuration", 500)
    .ok("https://idp.example/jwks", "keys", DAY);
    let r = Arc::new(rig(resolver, transport));
    let idp = url("https://idp.example/");
    let failing = {
        let r = r.clone();
        tokio::spawn(async move {
            let issuer = url("https://idp.example/");
            let u = url("https://idp.example/.well-known/openid-configuration");
            r.fetcher
                .fetch(
                    &u,
                    Kind::Discovery,
                    Start::Unauthenticated { issuer: &issuer },
                )
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Queued behind the discovery fetch, which then fails.
    let jwks = url("https://idp.example/jwks");
    assert_eq!(
        r.fetcher
            .fetch(&jwks, Kind::KeySet, Start::Unauthenticated { issuer: &idp })
            .await,
        Err(FetchError::IssuerFailedRecently(idp.clone()))
    );
    failing.await.unwrap().unwrap_err();
    assert_eq!(r.transport.calls().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn the_wait_for_an_issuers_place_is_limited_to_5_seconds() {
    // Each fetch takes 4.9 seconds. The second request gets the issuer's place after 4.8
    // seconds of waiting; the third has waited 5 seconds before the second is done.
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let mut transport = StubTransport {
        delay: Some(Duration::from_millis(4900)),
        ..Default::default()
    };
    for path in ["discovery", "jwks", "jwks2"] {
        transport = transport.ok(&format!("https://idp.example/{path}"), "{}", DAY);
    }
    let r = Arc::new(rig(resolver, transport));
    let mut running = Vec::new();
    for (path, kind) in [
        ("discovery", Kind::Discovery),
        ("jwks", Kind::KeySet),
        ("jwks2", Kind::KeySet),
    ] {
        let r = r.clone();
        running.push(tokio::spawn(async move {
            let issuer = url("https://idp.example/");
            let u = url(&format!("https://idp.example/{path}"));
            r.fetcher
                .fetch(&u, kind, Start::Unauthenticated { issuer: &issuer })
                .await
        }));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let results: Vec<_> = futures_join(running).await;
    assert!(results[0].is_ok() && results[1].is_ok(), "{results:?}");
    assert_eq!(
        results[2],
        Err(FetchError::TimedOut(url("https://idp.example/jwks2")))
    );
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(r.transport.calls().len(), 2);
}

async fn futures_join<T>(tasks: Vec<tokio::task::JoinHandle<T>>) -> Vec<T> {
    let mut out = Vec::new();
    for task in tasks {
        out.push(task.await.unwrap());
    }
    out
}

#[tokio::test]
async fn the_system_resolver_returns_every_address() {
    let found = ikigai_solid::fetch::SystemResolver
        .lookup("localhost", 443)
        .await
        .unwrap();
    let system: Vec<IpAddr> = tokio::net::lookup_host(("localhost", 443))
        .await
        .unwrap()
        .map(|a| a.ip())
        .collect();
    assert_eq!(found, system);
    // Here and on the CI runners `localhost` is both 127.0.0.1 and ::1.
    assert!(found.len() >= 2, "{found:?}");
}

#[tokio::test]
async fn a_password_with_no_user_name_is_refused() {
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let transport = StubTransport::default().ok("https://pub.example/card", "profile", DAY);
    let r = rig(resolver, transport);
    let given = url("https://:hunter2@pub.example/card");
    assert_eq!(given.username(), "");
    let err = r
        .fetcher
        .fetch(&given, Kind::Profile, Start::Verified)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        FetchError::Credentials(url("https://pub.example/card"))
    );
    assert!(!format!("{err:?}").contains("hunter2"));
    assert!(r.transport.calls().is_empty());
}

#[tokio::test]
async fn only_a_failed_connection_moves_to_the_next_address() {
    let first = SocketAddr::new(ip(PUBLIC), 443);
    for (failure, expected) in [
        (TransportError::TooLarge, "too large"),
        (TransportError::TimedOut, "timed out"),
    ] {
        let resolver = StubResolver::default().with("dual.example", &[&[PUBLIC, PUBLIC_2]]);
        let transport = StubTransport {
            fail_at: vec![(first, failure)],
            ..Default::default()
        }
        .ok("https://dual.example/card", "profile", DAY);
        let r = rig(resolver, transport);
        let card = url("https://dual.example/card");
        let got = r.fetcher.fetch(&card, Kind::Profile, Start::Verified).await;
        assert!(got.is_err(), "{expected}: {got:?}");
        assert_eq!(r.transport.calls().len(), 1, "{expected}");
    }
    // An answer, even a failed status, is the answer.
    let resolver = StubResolver::default().with("dual.example", &[&[PUBLIC, PUBLIC_2]]);
    let transport = StubTransport::default().status("https://dual.example/card", 503);
    let r = rig(resolver, transport);
    let card = url("https://dual.example/card");
    assert_eq!(
        r.fetcher.fetch(&card, Kind::Profile, Start::Verified).await,
        Err(FetchError::Status(card.clone(), 503))
    );
    assert_eq!(r.transport.calls().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_caller_that_goes_away_still_leaves_its_failure_recorded() {
    let gate = Arc::new(Semaphore::new(0));
    let resolver = StubResolver::default().with("idp.example", &[&[PUBLIC]]);
    let transport = StubTransport {
        gate: Some(gate.clone()),
        ..Default::default()
    }
    .status("https://idp.example/.well-known/openid-configuration", 500);
    let r = rig(resolver, transport);
    let idp = url("https://idp.example/");
    let start = Start::Unauthenticated { issuer: &idp };
    let discovery = url("https://idp.example/.well-known/openid-configuration");
    let left = tokio::time::timeout(
        Duration::from_millis(1),
        r.fetcher.fetch(&discovery, Kind::Discovery, start),
    )
    .await;
    assert!(left.is_err(), "the caller left first");
    gate.add_permits(10);
    while r.transport.running.load(Ordering::SeqCst) > 0 || r.transport.calls().is_empty() {
        tokio::task::yield_now().await;
    }
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    // The address's failure and its issuer's are both kept.
    assert_eq!(
        r.fetcher.fetch(&discovery, Kind::Discovery, start).await,
        Err(FetchError::Status(discovery.clone(), 500))
    );
    let jwks = url("https://idp.example/jwks");
    assert_eq!(
        r.fetcher.fetch(&jwks, Kind::KeySet, start).await,
        Err(FetchError::IssuerFailedRecently(idp.clone()))
    );
    assert_eq!(r.transport.calls().len(), 1);
}

// ---- Fourth round: a busy fetcher refuses nobody for a minute ----

#[tokio::test(start_paused = true)]
async fn a_fetch_that_found_no_place_is_not_kept_and_does_not_blame_the_host() {
    // Two hundred people at one provider that answers in 300 ms: four at a time, sixteen rounds
    // finish within the 5 seconds, the seventeenth is cut off while the provider is asked, and
    // the rest never got a place.
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let mut transport = StubTransport {
        delay: Some(Duration::from_millis(300)),
        ..Default::default()
    };
    for i in 0..200 {
        transport = transport.ok(&format!("https://pub.example/{i}"), "profile", DAY);
    }
    let r = Arc::new(rig(resolver, transport));
    let mut callers = Vec::new();
    for i in 0..200 {
        let r = r.clone();
        callers.push(tokio::spawn(async move {
            let card = url(&format!("https://pub.example/{i}"));
            r.fetcher.fetch(&card, Kind::Profile, Start::Verified).await
        }));
    }
    let results = futures_join(callers).await;
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let timed_out = results
        .iter()
        .filter(|r| matches!(r, Err(FetchError::TimedOut(_))))
        .count();
    let no_place: Vec<usize> = results
        .iter()
        .enumerate()
        .filter(|(_, r)| matches!(r, Err(FetchError::NoPlace(_))))
        .map(|(i, _)| i)
        .collect();
    assert_eq!((ok, timed_out, no_place.len()), (64, 4, 132));
    assert_eq!(r.transport.calls().len(), 68);
    // The operator's sentence says the fetcher was busy, not that the provider was slow.
    let limits = Limits::default();
    let refused = results[no_place[0]].clone().unwrap_err();
    let detail = refused.detail(&limits).to_string();
    assert!(!detail.contains("took longer"), "{detail}");
    assert_eq!(refused.to_string(), PUBLIC_SENTENCE);
    // Five seconds later, the provider idle, the same person asks again and is answered.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let again = url(&format!("https://pub.example/{}", no_place[0]));
    let got = r
        .fetcher
        .fetch(&again, Kind::Profile, Start::Verified)
        .await
        .unwrap();
    assert_eq!(&*got.body, b"profile");
    assert_eq!(r.transport.calls().len(), 69);
}

#[tokio::test(start_paused = true)]
async fn callers_who_leave_leave_at_most_32_lookups_running() {
    let mut resolver = StubResolver {
        delay: Some(Duration::from_secs(1)),
        ..Default::default()
    };
    let mut transport = StubTransport::default();
    for i in 0..1000 {
        resolver = resolver.with(&format!("h{i}.example"), &[&[PUBLIC]]);
        transport = transport.ok(&format!("https://h{i}.example/card"), "profile", DAY);
    }
    let r = Arc::new(rig(resolver, transport));
    let mut callers = Vec::new();
    for i in 0..1000 {
        let r = r.clone();
        callers.push(tokio::spawn(async move {
            let card = url(&format!("https://h{i}.example/card"));
            let _ = tokio::time::timeout(
                Duration::from_millis(1),
                r.fetcher.fetch(&card, Kind::Profile, Start::Verified),
            )
            .await;
        }));
    }
    for caller in callers {
        caller.await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(10)).await;
    // A place is taken before the name is looked up: 32 lookups at once, one second each.
    assert_eq!(r.resolver.peak.load(Ordering::SeqCst), 32);
    assert_eq!(r.resolver.running.load(Ordering::SeqCst), 0);
    assert_eq!(r.resolver.lookups().len(), 32 * 5);
}

#[tokio::test(start_paused = true)]
async fn a_redirect_is_still_checked_after_the_place_is_taken() {
    let resolver = StubResolver::default()
        .with("pub.example", &[&[PUBLIC]])
        .with("evil.example", &[&["10.0.0.1"]]);
    let transport = StubTransport::default()
        .redirect("https://pub.example/card", "https://evil.example/card")
        .ok("https://evil.example/card", "secret", DAY);
    let r = rig(resolver, transport);
    let card = url("https://pub.example/card");
    assert_eq!(
        r.fetcher.fetch(&card, Kind::Profile, Start::Verified).await,
        Err(FetchError::NotPublic(
            url("https://evil.example/card"),
            NotPublic::Private
        ))
    );
    assert_eq!(r.transport.calls().len(), 1);
    assert_eq!(r.resolver.lookups(), vec!["pub.example", "evil.example"]);
}

#[tokio::test(start_paused = true)]
async fn ipv6_and_ipv4_alternate_before_4_are_taken() {
    let v6: Vec<String> = (1..=4).map(|i| format!("2606:4700:4700::{i}")).collect();
    let mut answer: Vec<&str> = v6.iter().map(String::as_str).collect();
    answer.push(PUBLIC);
    let resolver = StubResolver::default().with("dual.example", &[&answer]);
    let transport = StubTransport {
        silent: v6.iter().map(|a| SocketAddr::new(ip(a), 443)).collect(),
        ..Default::default()
    }
    .ok("https://dual.example/card", "profile", DAY);
    let r = rig(resolver, transport);
    let got = r
        .fetcher
        .fetch(
            &url("https://dual.example/card"),
            Kind::Profile,
            Start::Verified,
        )
        .await
        .unwrap();
    assert_eq!(&*got.body, b"profile");
    let tried: Vec<SocketAddr> = r.transport.calls().into_iter().map(|(_, a)| a).collect();
    assert_eq!(
        tried,
        vec![
            SocketAddr::new(ip(&v6[0]), 443),
            SocketAddr::new(ip(PUBLIC), 443)
        ]
    );
    // Starting with the resolver's first family, then the other, while both last.
    let resolver = StubResolver::default().with(
        "dual.example",
        &[&[PUBLIC, PUBLIC_2, &v6[0], &v6[1], &v6[2]]],
    );
    let r = rig(
        resolver,
        StubTransport {
            refuse_all: true,
            ..Default::default()
        },
    );
    let _ = r
        .fetcher
        .fetch(
            &url("https://dual.example/card"),
            Kind::Profile,
            Start::Verified,
        )
        .await;
    let tried: Vec<IpAddr> = r
        .transport
        .calls()
        .into_iter()
        .map(|(_, a)| a.ip())
        .collect();
    assert_eq!(
        tried,
        vec![ip(PUBLIC), ip(&v6[0]), ip(PUBLIC_2), ip(&v6[1])]
    );
}

#[test]
fn a_fetch_task_never_polled_does_not_fail_its_address_afterwards() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};
    let r = rig(
        StubResolver::default().with("pub.example", &[&[PUBLIC]]),
        StubTransport::default().ok("https://pub.example/card", "profile", DAY),
    );
    let card = url("https://pub.example/card");
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let first = runtime();
    {
        let _inside = first.enter();
        // The caller is polled once, which starts the fetch's task, and then leaves. Nothing
        // runs the runtime, so the task is polled zero times before the runtime ends.
        let mut fetch = std::pin::pin!(r.fetcher.fetch(&card, Kind::Profile, Start::Verified));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(fetch.as_mut().poll(&mut cx), Poll::Pending));
    }
    drop(first);
    assert!(r.transport.calls().is_empty());
    let got = runtime()
        .block_on(r.fetcher.fetch(&card, Kind::Profile, Start::Verified))
        .unwrap();
    assert_eq!(&*got.body, b"profile");
}

#[tokio::test(start_paused = true)]
async fn a_full_cache_keeps_a_60_second_key_set_over_10_minute_profiles() {
    // The key set lapses first, yet a full cache drops profiles before it.
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let body = "x".repeat(1000);
    let mut transport = StubTransport::default()
        .ok("https://pub.example/jwks", &body, None)
        .ok("https://pub.example/jwks2", &body, None);
    for i in 0..20 {
        transport = transport.ok(&format!("https://pub.example/{i}"), &body, DAY);
    }
    let limits = Limits {
        max_cache_bytes: 10_000,
        ..Limits::default()
    };
    let r = rig_full(resolver, transport, Vec::new(), limits);
    let jwks = url("https://pub.example/jwks");
    r.fetcher
        .fetch(&jwks, Kind::KeySet, Start::Verified)
        .await
        .unwrap();
    for i in 0..20 {
        let card = url(&format!("https://pub.example/{i}"));
        r.fetcher
            .fetch(&card, Kind::Profile, Start::Verified)
            .await
            .unwrap();
    }
    // A second key set, into the full cache, makes its room from profiles too.
    r.fetcher
        .fetch(
            &url("https://pub.example/jwks2"),
            Kind::KeySet,
            Start::Verified,
        )
        .await
        .unwrap();
    r.fetcher
        .fetch(&jwks, Kind::KeySet, Start::Verified)
        .await
        .unwrap();
    let count = |u: &str| r.transport.calls().iter().filter(|(c, _)| c == u).count();
    assert_eq!(count("https://pub.example/jwks"), 1);
    // Its 60 seconds still hold: after them it is fetched again.
    tokio::time::sleep(Duration::from_secs(61)).await;
    r.fetcher
        .fetch(&jwks, Kind::KeySet, Start::Verified)
        .await
        .unwrap();
    assert_eq!(count("https://pub.example/jwks"), 2);
}

#[tokio::test(start_paused = true)]
async fn a_lapsed_entry_gives_its_bytes_back() {
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let body = "x".repeat(1000);
    let mut transport = StubTransport::default().ok("https://pub.example/jwks", &body, DAY);
    for i in 0..8 {
        transport = transport.ok(
            &format!("https://pub.example/{i}"),
            &body,
            Some(Duration::from_secs(1)),
        );
    }
    let limits = Limits {
        max_cache_bytes: 10_000,
        ..Limits::default()
    };
    let r = rig_full(resolver, transport, Vec::new(), limits);
    // Eight profiles fill most of the ten kilobytes, for one second.
    for i in 0..8 {
        let card = url(&format!("https://pub.example/{i}"));
        r.fetcher
            .fetch(&card, Kind::Profile, Start::Verified)
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    // They have lapsed, so their bytes are free for the key set, which is then kept.
    let jwks = url("https://pub.example/jwks");
    for _ in 0..2 {
        r.fetcher
            .fetch(&jwks, Kind::KeySet, Start::Verified)
            .await
            .unwrap();
    }
    let count = |u: &str| r.transport.calls().iter().filter(|(c, _)| c == u).count();
    assert_eq!(count("https://pub.example/jwks"), 1);
}

#[tokio::test(start_paused = true)]
async fn a_refresh_that_found_no_place_does_not_start_the_refresh_interval() {
    let gate = Arc::new(Semaphore::new(0));
    let resolver = StubResolver::default().with("pub.example", &[&[PUBLIC]]);
    let transport = StubTransport {
        gate: Some(gate.clone()),
        ..Default::default()
    }
    .ok("https://pub.example/card", "profile", DAY)
    .ok("https://pub.example/jwks", "keys", DAY);
    let limits = Limits {
        per_host_at_once: 1,
        ..Limits::default()
    };
    let r = Arc::new(rig_full(resolver, transport, Vec::new(), limits));
    // A profile holds the host's one place for its whole 5 seconds.
    let holder = {
        let r = r.clone();
        tokio::spawn(async move {
            let card = url("https://pub.example/card");
            r.fetcher.fetch(&card, Kind::Profile, Start::Verified).await
        })
    };
    while r.transport.calls().is_empty() {
        tokio::task::yield_now().await;
    }
    let jwks = url("https://pub.example/jwks");
    assert_eq!(
        r.fetcher.refresh(&jwks, Start::Verified).await,
        Err(FetchError::NoPlace(jwks.clone()))
    );
    assert!(matches!(
        holder.await.unwrap(),
        Err(FetchError::TimedOut(_))
    ));
    // The key set was never asked, so a refresh now is no refresh too soon.
    gate.add_permits(10);
    let got = r.fetcher.refresh(&jwks, Start::Verified).await.unwrap();
    assert_eq!(&*got.body, b"keys");
}

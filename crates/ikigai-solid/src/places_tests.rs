//! The fetcher's record of remote hosts, which only the crate can see.
//!
//! The rule pinned here is the Solid host note's, section 3, "Outbound fetches" (ikigai-core
//! `docs/design/solid-host.md`, accepted 2026-12-29): at most 4 fetches at once to one remote
//! host. No Solid document states it.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Semaphore;
use url::Url;

use super::{
    Answer, FetchError, Fetcher, IssuerPolicy, Kind, Limits, Resolver, Start, Transport,
    TransportError,
};

struct Public;

#[async_trait]
impl Resolver for Public {
    async fn lookup(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, ()> {
        Ok(vec!["93.184.215.14".parse().unwrap()])
    }
}

/// Answers every address after a permit from its gate.
struct Gated(Arc<Semaphore>);

#[async_trait]
impl Transport for Gated {
    async fn get(
        &self,
        _url: &Url,
        _addr: SocketAddr,
        _connect_within: Duration,
        _limits: &Limits,
    ) -> Result<Answer, TransportError> {
        let _permit = self.0.acquire().await.unwrap();
        Ok(Answer {
            status: 200,
            location: None,
            expires_in: None,
            body: b"profile".to_vec(),
        })
    }
}

struct Nobody;

impl IssuerPolicy for Nobody {
    fn admits(&self, _issuer: &Url) -> bool {
        false
    }
}

fn hosts(fetcher: &Fetcher) -> usize {
    fetcher.inner.lock().host_places.len()
}

#[tokio::test(start_paused = true)]
async fn a_remote_host_with_no_fetches_is_forgotten() {
    let gate = Arc::new(Semaphore::new(0));
    let fetcher = Fetcher::new(
        Arc::new(Public),
        Arc::new(Gated(gate.clone())),
        Arc::new(Nobody),
        Vec::new(),
        Limits {
            per_host_at_once: 1,
            ..Limits::default()
        },
    );
    let mut running = Vec::new();
    // Three hosts; the first has a second fetch waiting for its one place.
    for u in ["a/1", "a/2", "b/1", "c/1"] {
        let fetcher = fetcher.clone();
        let u = Url::parse(&format!("https://{}.example/{}", &u[..1], &u[2..])).unwrap();
        running.push(tokio::spawn(async move {
            fetcher.fetch(&u, Kind::Profile, Start::Verified).await
        }));
    }
    while hosts(&fetcher) < 3 {
        tokio::task::yield_now().await;
    }
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(hosts(&fetcher), 3);
    // `a.example`'s second fetch waits until its time runs out, the place never given back.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let mut results = Vec::new();
    for task in running {
        results.push(task.await.unwrap());
    }
    assert!(
        matches!(results[1], Err(FetchError::NoPlace(_))),
        "{results:?}"
    );
    assert_eq!(hosts(&fetcher), 0);
    // A fetch that finishes forgets its host too.
    gate.add_permits(10);
    let u = Url::parse("https://d.example/1").unwrap();
    fetcher
        .fetch(&u, Kind::Profile, Start::Verified)
        .await
        .unwrap();
    assert_eq!(hosts(&fetcher), 0);
}

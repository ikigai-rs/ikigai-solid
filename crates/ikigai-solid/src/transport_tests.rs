//! The real transport against a loopback TLS server whose key is made in the test.
//!
//! The rules pinned here are the Solid host note's, section 3, "Outbound fetches" (ikigai-core
//! `docs/design/solid-host.md`, accepted 2026-12-29). No Solid document states them.
//!
//! The server reads each request's bytes up to the blank line only to record them; it parses
//! nothing.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use super::{Limits, ReqwestTransport, Transport, TransportError};

const NAME: &str = "pinned.test";

/// The share of the time to connect each test gives.
const CONNECT: Duration = Duration::from_millis(1500);

/// What the server sends after reading a request.
#[derive(Clone)]
enum Reply {
    /// These bytes, at once.
    Now(Vec<u8>),
    /// These bytes after a pause.
    After(Duration, Vec<u8>),
    /// The head at once, then the body one byte per pause.
    Trickle(Vec<u8>, Vec<u8>, Duration),
}

struct Server {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    root: Vec<u8>,
}

// The ring provider is the one reqwest uses; its deprecation is about post-quantum key exchange.
#[allow(deprecated)]
async fn server(replies: Vec<Reply>) -> Server {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let key = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let cert_der = key.cert.der().to_vec();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    tokio::spawn(async move {
        for reply in replies {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && head.len() < 64 * 1024 {
                if tls.read(&mut byte).await.unwrap_or(0) == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            recorded
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&head).to_lowercase());
            let _ = match reply {
                Reply::Now(bytes) => tls.write_all(&bytes).await,
                Reply::After(pause, bytes) => {
                    tokio::time::sleep(pause).await;
                    tls.write_all(&bytes).await
                }
                Reply::Trickle(head, body, pause) => {
                    let _ = tls.write_all(&head).await;
                    for b in body {
                        tokio::time::sleep(pause).await;
                        if tls.write_all(&[b]).await.is_err() {
                            break;
                        }
                    }
                    Ok(())
                }
            };
            let _ = tls.shutdown().await;
        }
    });
    Server {
        addr,
        requests,
        root: cert_der,
    }
}

fn ok(body: &[u8]) -> Reply {
    let mut bytes = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nSet-Cookie: session=1\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    Reply::Now(bytes)
}

fn chunked(body: &[u8]) -> Reply {
    let mut bytes =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for chunk in body.chunks(8192) {
        bytes.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        bytes.extend_from_slice(chunk);
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(b"0\r\n\r\n");
    Reply::Now(bytes)
}

fn transport(server: &Server) -> ReqwestTransport {
    ReqwestTransport {
        test_root: Some(server.root.clone()),
    }
}

fn at(server: &Server, path: &str) -> Url {
    Url::parse(&format!("https://{NAME}:{}{path}", server.addr.port())).unwrap()
}

fn limits() -> Limits {
    Limits {
        timeout: Duration::from_millis(1500),
        ..Limits::default()
    }
}

#[tokio::test]
async fn the_name_is_pinned_to_the_checked_address() {
    // `pinned.test` resolves nowhere: the fetch succeeds only by the pin.
    let s = server(vec![ok(b"pinned")]).await;
    let answer = transport(&s)
        .get(&at(&s, "/card"), s.addr, CONNECT, &limits())
        .await
        .unwrap();
    assert_eq!(answer.status, 200);
    assert_eq!(answer.body, b"pinned");
}

#[tokio::test]
async fn a_redirect_is_returned_not_followed() {
    let s = server(vec![
        Reply::Now(
            b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
        ),
        ok(b"followed"),
    ])
    .await;
    let answer = transport(&s)
        .get(&at(&s, "/card"), s.addr, CONNECT, &limits())
        .await
        .unwrap();
    assert_eq!(answer.status, 302);
    assert_eq!(answer.location.as_deref(), Some("/next"));
    assert_eq!(s.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn proxy_variables_are_ignored() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let reached = Arc::new(AtomicUsize::new(0));
    let counter = reached.clone();
    tokio::spawn(async move {
        while proxy.accept().await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    for var in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::set_var(var, format!("http://{proxy_addr}"));
    }
    let s = server(vec![ok(b"direct")]).await;
    let answer = transport(&s)
        .get(&at(&s, "/card"), s.addr, CONNECT, &limits())
        .await;
    for var in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::remove_var(var);
    }
    assert_eq!(answer.unwrap().body, b"direct");
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_exact_size_passes_and_one_byte_more_is_refused_with_and_without_a_length() {
    let max = Limits::default().max_bytes;
    let exact = vec![b'x'; max];
    let over = vec![b'x'; max + 1];
    for (reply, expected) in [
        (ok(&exact), Ok(max)),
        (ok(&over), Err(TransportError::TooLarge)),
        (chunked(&exact), Ok(max)),
        (chunked(&over), Err(TransportError::TooLarge)),
    ] {
        let s = server(vec![reply]).await;
        let got = transport(&s)
            .get(&at(&s, "/keys"), s.addr, CONNECT, &limits())
            .await
            .map(|a| a.body.len());
        assert_eq!(got, expected);
    }
}

#[tokio::test]
async fn a_stated_length_over_the_limit_is_refused_before_the_body() {
    // The body never comes: only the stated length can refuse it before the time runs out.
    let s = server(vec![Reply::Trickle(
        b"HTTP/1.1 200 OK\r\nContent-Length: 10000000\r\n\r\n".to_vec(),
        vec![b'x'; 100],
        Duration::from_secs(1),
    )])
    .await;
    let got = transport(&s)
        .get(&at(&s, "/keys"), s.addr, CONNECT, &limits())
        .await
        .map(|a| a.body.len());
    assert_eq!(got, Err(TransportError::TooLarge));
}

#[tokio::test]
async fn slow_headers_and_a_slow_body_time_out() {
    let s = server(vec![Reply::After(
        Duration::from_secs(5),
        b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
    )])
    .await;
    let got = transport(&s)
        .get(&at(&s, "/card"), s.addr, CONNECT, &limits())
        .await
        .map(|a| a.status);
    assert_eq!(got, Err(TransportError::TimedOut));
    let s = server(vec![Reply::Trickle(
        b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n".to_vec(),
        vec![b'x'; 20],
        Duration::from_millis(500),
    )])
    .await;
    let got = transport(&s)
        .get(&at(&s, "/card"), s.addr, CONNECT, &limits())
        .await
        .map(|a| a.status);
    assert_eq!(got, Err(TransportError::TimedOut));
}

#[tokio::test]
async fn no_cookie_and_no_credential_is_sent() {
    let s = server(vec![ok(b"one"), ok(b"two")]).await;
    let t = transport(&s);
    let mut with_user = at(&s, "/card");
    with_user.set_username("user").unwrap();
    with_user.set_password(Some("secret")).unwrap();
    t.get(&with_user, s.addr, CONNECT, &limits()).await.unwrap();
    // The first answer set a cookie; the second request does not carry it.
    t.get(&at(&s, "/card"), s.addr, CONNECT, &limits())
        .await
        .unwrap();
    let requests = s.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert!(!request.contains("authorization:"), "{request}");
        assert!(!request.contains("cookie:"), "{request}");
        assert!(!request.contains("secret"), "{request}");
        assert!(!request.contains("user@"), "{request}");
    }
}

#[tokio::test]
async fn a_plain_http_address_is_never_connected_to() {
    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = plain.local_addr().unwrap();
    let reached = Arc::new(AtomicUsize::new(0));
    let counter = reached.clone();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = plain.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = tcp
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nplain")
                .await;
        }
    });
    let u = Url::parse(&format!("http://{NAME}:{}/card", addr.port())).unwrap();
    let got = ReqwestTransport::default()
        .get(&u, addr, CONNECT, &limits())
        .await
        .map(|a| a.status);
    assert_eq!(got, Err(TransportError::Connection));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_address_that_never_finishes_connecting_fails_within_its_share() {
    // The listener accepts the TCP connection and never answers the TLS handshake.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((tcp, _)) = silent.accept().await {
            held.push(tcp);
        }
    });
    let u = Url::parse(&format!("https://{NAME}:{}/card", addr.port())).unwrap();
    let began = std::time::Instant::now();
    let got = ReqwestTransport::default()
        .get(&u, addr, Duration::from_millis(200), &limits())
        .await
        .map(|a| a.status);
    assert_eq!(got, Err(TransportError::Connection));
    assert!(
        began.elapsed() < Duration::from_millis(1000),
        "{:?}",
        began.elapsed()
    );
}

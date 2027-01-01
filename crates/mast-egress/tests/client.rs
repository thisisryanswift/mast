use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mast_core::MastError;
use mast_egress::{
    EgressClient, EgressClientPool, EgressPolicy, EgressTimeouts, GuardedResolver, blocked_error,
};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

/// Gives the nth lookup the nth answer, then repeats the last one.
struct Script {
    answers: Vec<Vec<SocketAddr>>,
    lookups: AtomicUsize,
}

impl Script {
    fn new(answers: &[&[&str]]) -> Arc<Self> {
        Arc::new(Self {
            answers: answers
                .iter()
                .map(|ips| {
                    ips.iter()
                        .map(|ip| SocketAddr::new(ip.parse().unwrap(), 0))
                        .collect()
                })
                .collect(),
            lookups: AtomicUsize::new(0),
        })
    }
}

impl Resolve for Script {
    fn resolve(&self, _: Name) -> Resolving {
        let n = self.lookups.fetch_add(1, Ordering::SeqCst);
        let answer = self.answers[n.min(self.answers.len() - 1)].clone();
        Box::pin(async move { Ok(Box::new(answer.into_iter()) as Addrs) })
    }
}

/// Counts TCP connections. Keeps them alive and answers every request with `reply`.
async fn server(reply: &'static str) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buffer = [0; 4096];
                while stream.read(&mut buffer).await.is_ok_and(|n| n > 0) {
                    stream.write_all(reply.as_bytes()).await.unwrap();
                }
            });
        }
    });
    (port, connections)
}

const OK: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

fn loopback() -> EgressPolicy {
    EgressPolicy::new(Vec::new(), true)
}

fn client(pool: &EgressClientPool, policy: &EgressPolicy) -> EgressClient {
    pool.client(policy, EgressTimeouts::default()).unwrap()
}

async fn get(client: &EgressClient, url: &str) -> Result<String, reqwest::Error> {
    let request = client.get(Url::parse(url).unwrap()).unwrap();
    request.send().await?.text().await
}

#[tokio::test]
async fn one_blocked_or_missing_address_refuses_the_whole_dns_answer() {
    let public = "8.8.8.8";
    for (answer, allowed) in [
        (&[public, "2606:4700:4700::1111"][..], true),
        (&[public, "10.0.0.1"], false),
        (&["10.0.0.1", public], false),
        (&[public, "::ffff:127.0.0.1"], false),
        (&["169.254.169.254"], false),
        (&[], false),
    ] {
        let resolver = GuardedResolver::new(EgressPolicy::default(), Script::new(&[answer]));
        let result = resolver.resolve("example.test".parse().unwrap()).await;
        assert_eq!(result.is_ok(), allowed, "{answer:?}");
        if let Ok(addresses) = result {
            assert_eq!(addresses.count(), answer.len());
        }
    }
}

#[tokio::test]
async fn a_name_that_starts_resolving_privately_is_refused() {
    let resolver = GuardedResolver::new(
        EgressPolicy::default(),
        Script::new(&[&["8.8.8.8"], &["127.0.0.1"]]),
    );
    let name = || "rebind.example.test".parse().unwrap();
    assert!(resolver.resolve(name()).await.is_ok());
    assert!(resolver.resolve(name()).await.is_err());
}

#[tokio::test]
async fn blocked_names_never_receive_a_connection_and_say_why() {
    let (port, connections) = server(OK).await;
    let pool = EgressClientPool::with_resolver(Script::new(&[&["127.0.0.1"]]));
    let url = format!("http://internal.example.test:{port}/");
    let error = get(&client(&pool, &EgressPolicy::default()), &url)
        .await
        .unwrap_err();
    assert!(matches!(
        blocked_error(&error),
        Some(MastError::EgressForbidden(_))
    ));
    assert_eq!(connections.load(Ordering::SeqCst), 0);
    assert_eq!(get(&client(&pool, &loopback()), &url).await.unwrap(), "ok");

    // The operating system's resolver is guarded the same way.
    let pool = EgressClientPool::new();
    let url = format!("http://localhost:{port}/");
    let error = get(&client(&pool, &EgressPolicy::default()), &url)
        .await
        .unwrap_err();
    assert!(blocked_error(&error).is_some());

    // An ordinary connection failure is not reported as a policy refusal.
    let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", unused.local_addr().unwrap());
    drop(unused);
    let error = get(&client(&pool, &loopback()), &url).await.unwrap_err();
    assert!(blocked_error(&error).is_none());
}

#[tokio::test]
async fn ip_literals_are_refused_before_sending() {
    let (port, connections) = server(OK).await;
    let pool = EgressClientPool::new();
    for host in ["127.0.0.1", "[::ffff:127.0.0.1]", "[::1]"] {
        let url = Url::parse(&format!("http://{host}:{port}/")).unwrap();
        let strict = client(&pool, &EgressPolicy::default());
        assert!(
            matches!(strict.get(url), Err(MastError::EgressForbidden(_))),
            "{host}"
        );
    }
    let mapped = Url::parse(&format!("http://[::ffff:127.0.0.1]:{port}/")).unwrap();
    assert!(client(&pool, &loopback()).get(mapped).is_err());
    assert_eq!(connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn connections_are_reused_within_a_policy_and_never_across_policies() {
    let (port, connections) = server(OK).await;
    let resolver = Script::new(&[&["127.0.0.1"]]);
    let pool = EgressClientPool::with_resolver(resolver.clone());
    let url = format!("http://shared.example.test:{port}/");
    let cidrs = |list: &[&str]| EgressPolicy {
        allow_cidrs: list.iter().map(|c| c.parse().unwrap()).collect(),
        allow_loopback: false,
    };
    // Two spellings of one policy.
    get(&client(&pool, &cidrs(&["127.0.0.0/8", "10.0.0.0/8"])), &url)
        .await
        .unwrap();
    get(&client(&pool, &cidrs(&["10.9.9.9/8", "127.0.0.1/8"])), &url)
        .await
        .unwrap();
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    // Another policy opens its own connection.
    get(&client(&pool, &loopback()), &url).await.unwrap();
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    // A strict caller cannot pick up either idle connection.
    let lookups = resolver.lookups.load(Ordering::SeqCst);
    assert!(
        get(&client(&pool, &EgressPolicy::default()), &url)
            .await
            .is_err()
    );
    assert_eq!(resolver.lookups.load(Ordering::SeqCst), lookups + 1);
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    // Neither can a caller with other timeouts.
    let timeouts = EgressTimeouts {
        total: Some(Duration::from_secs(9)),
        ..EgressTimeouts::default()
    };
    let other = pool.client(&loopback(), timeouts).unwrap();
    get(&other, &url).await.unwrap();
    assert_eq!(connections.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn redirects_are_returned_not_followed() {
    let (port, connections) =
        server("HTTP/1.1 302 Found\r\nlocation: /next\r\ncontent-length: 0\r\n\r\n").await;
    let request = client(&EgressClientPool::new(), &loopback())
        .get(Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap())
        .unwrap();
    assert_eq!(request.send().await.unwrap().status(), 302);
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn tls_offers_the_post_quantum_hybrid_group() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/", listener.local_addr().unwrap());
    let hello = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut header = [0; 5];
        stream.read_exact(&mut header).await.unwrap();
        let mut hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        stream.read_exact(&mut hello).await.unwrap();
        hello
    });
    assert!(
        get(&client(&EgressClientPool::new(), &loopback()), &url)
            .await
            .is_err()
    );
    // A key share: X25519MLKEM768 (0x11ec) followed by its 1216-byte length.
    let share = [0x11, 0xec, 0x04, 0xc0];
    assert!(hello.await.unwrap().windows(4).any(|w| w == share));
}

#[tokio::test]
async fn idle_connections_are_bounded() {
    const REQUESTS: usize = 20;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let open = Arc::new(AtomicUsize::new(0));
    let count = open.clone();
    // Answers only once every connection is open, so none can be reused early.
    let all_open = Arc::new(tokio::sync::Barrier::new(REQUESTS));
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (count, all_open) = (count.clone(), all_open.clone());
            tokio::spawn(async move {
                count.fetch_add(1, Ordering::SeqCst);
                let mut buffer = [0; 4096];
                let _ = stream.read(&mut buffer).await;
                all_open.wait().await;
                stream.write_all(OK.as_bytes()).await.unwrap();
                while stream.read(&mut buffer).await.is_ok_and(|n| n > 0) {}
                count.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    let pool = EgressClientPool::new();
    let client = client(&pool, &loopback());
    let requests: Vec<_> = (0..REQUESTS)
        .map(|_| tokio::spawn(client.get(url.clone()).unwrap().send()))
        .collect();
    for request in requests {
        request.await.unwrap().unwrap().bytes().await.unwrap();
    }
    for _ in 0..200 {
        if open.load(Ordering::SeqCst) <= 8 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{} idle connections", open.load(Ordering::SeqCst));
}

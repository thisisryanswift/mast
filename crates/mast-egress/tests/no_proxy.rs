//! Alone in its own process because it changes the environment.

use mast_egress::{EgressClientPool, EgressPolicy, EgressTimeouts};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

async fn serve(listener: TcpListener, body: &'static str) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = stream.read(&mut [0; 4096]).await;
        let reply =
            format!("HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 5\r\n\r\n{body}");
        stream.write_all(reply.as_bytes()).await.unwrap();
    }
}

/// A proxy would resolve and connect on MAST's behalf, outside the policy.
#[test]
fn proxy_environment_variables_are_ignored() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        let url = Url::parse(&format!("http://{}/", direct.local_addr().unwrap())).unwrap();
        for name in ["NO_PROXY", "no_proxy"] {
            // SAFETY: as below. An inherited exemption would bypass the proxy by itself.
            unsafe { std::env::remove_var(name) };
        }
        for name in [
            "http_proxy",
            "HTTP_PROXY",
            "https_proxy",
            "HTTPS_PROXY",
            "ALL_PROXY",
        ] {
            // SAFETY: the only test in this binary, and no other thread is running code
            // that reads the environment.
            unsafe { std::env::set_var(name, &proxy_url) };
        }
        tokio::spawn(serve(proxy, "proxy"));
        tokio::spawn(serve(direct, "plain"));

        // The variables do take effect on an ordinary client.
        mast_crypto::install_pq_crypto_provider().unwrap();
        let ordinary = reqwest::get(url.clone()).await.unwrap();
        assert_eq!(ordinary.text().await.unwrap(), "proxy");

        let client = EgressClientPool::new()
            .client(
                &EgressPolicy::new(Vec::new(), true),
                EgressTimeouts::default(),
            )
            .unwrap();
        let guarded = client.get(url).unwrap().send().await.unwrap();
        assert_eq!(guarded.text().await.unwrap(), "plain");
    });
}

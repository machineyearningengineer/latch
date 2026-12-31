//! A Hub that looks like version 0.3.0 to the laptop, for `push_e2e.rs`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use latch::pipe::tunnel::{load_sealed_hub_session, save_sealed_hub_session};

use super::Paired;

/// Puts a relay in front of the Hub that makes it look like 0.3.0: it names no versions, and
/// knows nothing of what a push says of them. Returns how many times a push called off transfers.
pub async fn as_an_older_hub(team: &Paired) -> Arc<AtomicUsize> {
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use latch::hub::tls::{build_hub_client_config, build_hub_server_config};
    type Json = serde_json::Map<String, serde_json::Value>;

    let pem = team.hub.cert_pem.clone();
    let key = std::fs::read(team.tmp.join("hub-state/hub-tls.key")).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(build_hub_server_config(&pem, &key).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut sess = load_sealed_hub_session(&team.paths.root, &team.mk, "team")
        .unwrap()
        .unwrap();
    sess.endpoint = format!("https://127.0.0.1:{port}");
    save_sealed_hub_session(&team.paths.root, &team.mk, &sess).unwrap();

    let hub = team.hub.addr.port();
    let called_off = Arc::new(AtomicUsize::new(0));
    let counted = called_off.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let connector =
                tokio_rustls::TlsConnector::from(build_hub_client_config(Some(&pem)).unwrap());
            let Ok(client) = acceptor.accept(sock).await else {
                continue;
            };
            let to_hub = tokio::net::TcpStream::connect(("127.0.0.1", hub))
                .await
                .unwrap();
            let name = "127.0.0.1".try_into().unwrap();
            let to_hub = TokioIo::new(connector.connect(name, to_hub).await.unwrap());
            let (sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), to_hub)
                    .await
                    .unwrap();
            tokio::spawn(conn);
            let counted = counted.clone();
            let relay =
                hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let (mut sender, counted) = (sender.clone(), counted.clone());
                    async move {
                        let (mut head, body) = req.into_parts();
                        let mut body = body.collect().await?.to_bytes();
                        if let Ok(mut push) = serde_json::from_slice::<Json>(&body) {
                            push.remove("replaces");
                            push.remove("no_replace");
                            counted.fetch_add(push.contains_key("cancel").into(), Relaxed);
                            body = serde_json::to_vec(&push).unwrap().into();
                        }
                        head.headers.remove("content-length");
                        let req = http::Request::from_parts(head, Full::new(body));
                        let (mut head, body) = sender.send_request(req).await?.into_parts();
                        let mut body = body.collect().await?.to_bytes();
                        if let Ok(mut answer) = serde_json::from_slice::<Json>(&body) {
                            answer.remove("credential_versions");
                            for result in answer
                                .get_mut("results")
                                .into_iter()
                                .flat_map(|r| r.as_array_mut().unwrap())
                            {
                                result.as_object_mut().unwrap().remove("kept_other");
                            }
                            body = serde_json::to_vec(&answer).unwrap().into();
                        }
                        head.headers.remove("content-length");
                        Ok::<_, hyper::Error>(http::Response::from_parts(head, Full::new(body)))
                    }
                });
            tokio::spawn(
                hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(client), relay),
            );
        }
    });
    called_off
}

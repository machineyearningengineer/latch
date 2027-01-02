use super::*;

pub(super) fn spawn_mock_upstream(listener: TcpListener, expected_secret: &'static str) {
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let path = req.uri().path().to_owned();
                    let auth = req
                        .headers()
                        .get(http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();

                    if auth != format!("Bearer {expected_secret}") {
                        let resp = Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .body(latch::pipe::http_proxy::ProxyBody::full(Bytes::from(
                                "missing expected secret",
                            )))
                            .unwrap();
                        return Ok::<_, std::convert::Infallible>(resp);
                    }

                    if path == "/stream" {
                        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(8);
                        tokio::spawn(async move {
                            // 30 s: longer than any test waits for the stream to be cut.
                            for i in 0..600 {
                                let msg = format!("data: chunk-{i}\n\n");
                                if tx.send(Ok(Frame::data(Bytes::from(msg)))).await.is_err() {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        });
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .body(latch::pipe::http_proxy::ProxyBody::stream(rx))
                            .unwrap();
                        return Ok(resp);
                    }

                    let payload = serde_json::json!({
                        "ok": true,
                        "method": req.method().as_str(),
                        "path": path,
                        "secret_verified": true,
                        "usage": {"prompt_tokens": 50, "completion_tokens": 50},
                    });
                    let payload = match path.as_str() {
                        "/v1/models" => serde_json::json!({"data":[]}),
                        "/v1/messages/count_tokens" => serde_json::json!({"input_tokens": 3}),
                        _ => payload,
                    };
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(latch::pipe::http_proxy::ProxyBody::full(Bytes::from(
                            payload.to_string(),
                        )))
                        .unwrap();
                    Ok(resp)
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
}

// Reproduce the v0.1.x wire behavior. The per-request holder signs a proof
// without the new optional claim. The unsigned version header has no authority.
pub(super) async fn legacy_budget(h2: &mut HubH2Client, token: &str, parent: &SigningKey) {
    use latch_kernel::{
        CaveatSpec, LeaseId, PublicKeyBytes, decode_lease_chain, encode_lease_chain,
    };
    let chain = decode_lease_chain(&URL_SAFE_NO_PAD.decode(token).unwrap()).unwrap();
    let (expiry, _, routes, read_only) = chain.effective_bounds().unwrap();
    let path = "/v1/up/dev-api/v1/run-check";
    for (seed, expected) in [(95, StatusCode::OK), (96, StatusCode::PAYMENT_REQUIRED)] {
        let holder = SigningKey::from_bytes(&[seed; 32]);
        let child = chain
            .attenuate(
                parent,
                CaveatSpec {
                    jti: LeaseId(*Uuid::now_v7().as_bytes()),
                    next_holder_pk: PublicKeyBytes(holder.verifying_key().to_bytes()),
                    expires_at_ms: expiry,
                    budget_micros: Some(50),
                    routes: routes.clone(),
                    read_only_only: read_only,
                    extra_needs: Default::default(),
                },
            )
            .unwrap();
        let token = URL_SAFE_NO_PAD.encode(encode_lease_chain(&child));
        let proof = create_dpop_proof(
            &holder,
            "POST",
            &h2.full_request_url(path),
            &token,
            now_unix_ms() / 1000,
            &Uuid::now_v7().to_string(),
        )
        .unwrap();
        let mut parts = proof.split('.');
        let header = parts.next().unwrap();
        let mut claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap())
                .unwrap();
        claims.as_object_mut().unwrap().remove("latch_stable_lease");
        let input = format!(
            "{header}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        let signature = URL_SAFE_NO_PAD.encode(holder.sign(input.as_bytes()).to_bytes());
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("DPoP {token}").parse().unwrap());
        headers.insert("dpop", format!("{input}.{signature}").parse().unwrap());
        headers.insert("x-latch-version", "0.2.0".parse().unwrap());
        let (status, _) = h2
            .send_json(
                Method::POST,
                path,
                Some(Bytes::from_static(
                    br#"{"model":"gpt-4o-mini","max_tokens":64}"#,
                )),
                headers,
            )
            .await
            .unwrap();
        assert_eq!(status, expected);
    }
}

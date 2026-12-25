#![allow(clippy::unwrap_used)]

use super::*;

/// The listener's backlog accepts the connection, and nothing answers the TLS hello.
#[tokio::test]
async fn a_hub_that_never_answers_is_given_up_on() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let limit = Duration::from_millis(200);
    let connect = HubH2Client::connect_within(&url, None, limit);
    let result = tokio::time::timeout(Duration::from_secs(5), connect).await;
    let error = result.expect("still connecting").err().unwrap().to_string();
    assert!(error.contains("no connection within 200ms"), "{error}");
}

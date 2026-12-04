//! DNS over HTTPS (DOH) client implementation.

use anyhow::{Context, Result};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use hickory_proto::op::Message;
use hickory_proto::serialize::binary::BinDecodable;
use reqwest::header::CONTENT_TYPE;
use reqwest::{Client, Response, StatusCode};
use std::time::Duration;
use tracing::{debug, trace};

use super::UpstreamClient;
use crate::config::{ProxyConfig, redact_proxy_url, reqwest_proxy};

/// DNS over HTTPS client
pub struct DohClient {
    name: String,
    url: String,
    client: Client,
}

impl DohClient {
    /// Create a new DOH client without proxy
    #[allow(dead_code)]
    pub fn new(name: String, url: String) -> Result<Self> {
        Self::with_proxy(name, url, None)
    }

    /// Create a new DOH client with optional proxy
    pub fn with_proxy(name: String, url: String, proxy: Option<&ProxyConfig>) -> Result<Self> {
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(2)
            .use_rustls_tls();

        // Configure proxy if specified
        if let Some(proxy_config) = proxy {
            builder = builder.proxy(reqwest_proxy(&proxy_config.url)?);
            debug!(
                "DOH client '{}' using proxy: {}",
                name,
                redact_proxy_url(&proxy_config.url)
            );
        }

        let client = builder.build().context("Failed to create HTTP client")?;

        Ok(Self { name, url, client })
    }

    /// Send query using GET method (RFC 8484)
    async fn send_get(&self, message: &Message) -> Result<Response> {
        let wire_format = message.to_vec()?;
        let encoded = URL_SAFE_NO_PAD.encode(&wire_format);

        let url = format!("{}?dns={}", self.url, encoded);
        trace!("DOH GET request to {}", url);

        self.client
            .get(&url)
            .header("Accept", DNS_MESSAGE)
            .send()
            .await
            .context("DOH GET request failed")
    }

    /// Send a message using POST method (RFC 8484)
    async fn send_post(&self, wire_format: Vec<u8>) -> Result<Response> {
        trace!(
            "DOH POST request to {} ({} bytes)",
            self.url,
            wire_format.len()
        );

        self.client
            .post(&self.url)
            .header("Content-Type", DNS_MESSAGE)
            .header("Accept", DNS_MESSAGE)
            .body(wire_format)
            .send()
            .await
            .context("DOH POST request failed")
    }
}

/// Statuses that say the server does not take a DNS message by POST, so GET may work.
const POST_REJECTED: [StatusCode; 3] = [
    StatusCode::METHOD_NOT_ALLOWED,
    StatusCode::UNSUPPORTED_MEDIA_TYPE,
    StatusCode::NOT_IMPLEMENTED,
];

/// The media type of a DNS message over HTTPS (RFC 8484)
const DNS_MESSAGE: &str = "application/dns-message";

/// The DNS message in a DoH reply, or an error for any non-success status.
async fn read_message(response: Response) -> Result<Message> {
    let body = read_body(response).await?;
    Message::from_bytes(&body).context("Failed to parse DOH response")
}

/// The body of a DoH reply, or an error for any non-success status.
async fn read_body(response: Response) -> Result<Bytes> {
    let status = response.status();
    if !status.is_success() {
        anyhow::bail!("DOH server returned error status: {}", status);
    }
    response
        .bytes()
        .await
        .context("Failed to read DOH response body")
}

#[async_trait]
impl UpstreamClient for DohClient {
    async fn query(&self, message: Message) -> Result<Message> {
        debug!(
            "[{}] DOH query for {:?}",
            self.name,
            message.queries().first().map(|q| q.name().to_string())
        );

        // POST first (more reliable for larger queries). GET only when the server rejects
        // the method: retrying a timeout or a 429 would send the query twice on one
        // rate-limit token, to a server that may already be throttling us.
        let response = self.send_post(message.to_vec()?).await?;
        if POST_REJECTED.contains(&response.status()) {
            debug!(
                "[{}] DOH server rejected POST with {}, trying GET",
                self.name,
                response.status()
            );
            return read_message(self.send_get(&message).await?).await;
        }
        read_message(response).await
    }

    /// POST only: a GET may be cached, replayed, or logged with the whole message,
    /// signature included, in its URL. The reply is passed on unparsed, so its media type
    /// is what says it is DNS (a captive portal answers 200 with a web page).
    async fn relay(&self, wire: Vec<u8>) -> Result<Vec<u8>> {
        debug!("[{}] DOH relay of a {}-byte message", self.name, wire.len());
        let response = self.send_post(wire).await?;
        let media_type = response.headers().get(CONTENT_TYPE).cloned();
        let body = read_body(response).await?;
        let essence = media_type
            .as_ref()
            .and_then(|value| value.to_str().ok())
            .map(|value| value.split(';').next().unwrap_or("").trim());
        if !essence.is_some_and(|essence| essence.eq_ignore_ascii_case(DNS_MESSAGE)) {
            anyhow::bail!(
                "DOH reply is not a DNS message (Content-Type: {:?})",
                media_type
            );
        }
        Ok(body.to_vec())
    }

    fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RecordType};
    use std::sync::{Arc, Mutex};

    fn create_test_query(domain: &str) -> Message {
        let mut message = Message::new();
        message.set_id(1234);
        message.set_message_type(MessageType::Query);
        message.set_op_code(OpCode::Query);
        message.set_recursion_desired(true);

        let name = Name::from_ascii(domain).unwrap();
        let query = Query::query(name, RecordType::A);
        message.add_query(query);

        message
    }

    /// Start a local DoH server whose POST answers `post_status` and whose GET echoes the
    /// query back; returns its URL and the methods it received, in order.
    async fn fake_server(post_status: StatusCode) -> (String, Arc<Mutex<Vec<&'static str>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (on_post, on_get) = (seen.clone(), seen.clone());
        let app = axum::Router::new().route(
            "/dns-query",
            axum::routing::post(move || async move {
                on_post.lock().unwrap().push("POST");
                post_status
            })
            .get(
                move |axum::extract::RawQuery(query): axum::extract::RawQuery| async move {
                    on_get.lock().unwrap().push("GET");
                    let encoded = query.unwrap().strip_prefix("dns=").unwrap().to_string();
                    URL_SAFE_NO_PAD.decode(encoded).unwrap()
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/dns-query", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, seen)
    }

    #[tokio::test]
    async fn test_a_relayed_reply_that_is_not_a_dns_message_is_refused() {
        let (url, _seen) = fake_server(StatusCode::OK).await;
        let client = DohClient::new("fake".to_string(), url).unwrap();

        let err = client.relay(vec![0; 12]).await.unwrap_err();

        assert!(err.to_string().contains("not a DNS message"), "{err}");
    }

    #[tokio::test]
    async fn test_rejected_post_is_retried_once_with_get() {
        let (url, seen) = fake_server(StatusCode::METHOD_NOT_ALLOWED).await;
        let client = DohClient::new("fake".to_string(), url).unwrap();
        let response = client
            .query(create_test_query("example.com."))
            .await
            .unwrap();
        assert_eq!(response.id(), 1234);
        assert_eq!(*seen.lock().unwrap(), ["POST", "GET"]);
    }

    #[tokio::test]
    async fn test_a_relayed_message_whose_post_is_rejected_is_not_sent_by_get() {
        let (url, seen) = fake_server(StatusCode::METHOD_NOT_ALLOWED).await;
        let client = DohClient::new("fake".to_string(), url).unwrap();
        let mut update = create_test_query("example.com.");
        update.set_op_code(OpCode::Update);

        let err = client.relay(update.to_vec().unwrap()).await.unwrap_err();

        assert!(err.to_string().contains("405"), "{err}");
        assert_eq!(*seen.lock().unwrap(), ["POST"]);
    }

    #[tokio::test]
    async fn test_throttled_or_failed_post_is_not_retried() {
        for status in [StatusCode::TOO_MANY_REQUESTS, StatusCode::BAD_GATEWAY] {
            let (url, seen) = fake_server(status).await;
            let client = DohClient::new("fake".to_string(), url).unwrap();
            let err = client
                .query(create_test_query("example.com."))
                .await
                .unwrap_err();
            assert!(err.to_string().contains(status.as_str()), "{err}");
            assert_eq!(*seen.lock().unwrap(), ["POST"]);
        }
    }

    #[tokio::test]
    #[ignore] // Requires network access
    async fn test_doh_cloudflare() {
        let client = DohClient::new(
            "cloudflare".to_string(),
            "https://1.1.1.1/dns-query".to_string(),
        )
        .unwrap();

        let query = create_test_query("example.com");
        let response = client.query(query).await.unwrap();

        assert!(!response.answers().is_empty());
    }
}

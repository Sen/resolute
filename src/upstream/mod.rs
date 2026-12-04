//! Upstream DNS client implementations (DOH, DOT).

mod doh;
mod dot;

pub(crate) use dot::Socks5Proxy;

use anyhow::Result;
use async_trait::async_trait;
use hickory_proto::op::Message;
use std::sync::Arc;

use crate::config::{ProxyConfig, UpstreamConfig};
use doh::DohClient;
use dot::DotClient;

/// Trait for upstream DNS clients: transport only, the message is sent as given.
#[async_trait]
#[expect(
    clippy::double_must_use,
    reason = "async_trait adds #[must_use] to the boxed future it returns"
)]
pub trait UpstreamClient: Send + Sync {
    /// Send a DNS query and receive a response
    async fn query(&self, message: Message) -> Result<Message>;

    /// Send `wire`, a message exactly as a client sent it, once, and return the reply
    /// exactly as received. For a non-standard query, such as a signed UPDATE: re-encoding
    /// could change the bytes its signature covers, and a resend could apply it twice.
    async fn relay(&self, wire: Vec<u8>) -> Result<Vec<u8>>;

    /// Get the name/identifier of this upstream
    #[allow(dead_code)]
    fn name(&self) -> &str;
}

/// Build the network client for an upstream, optionally through a proxy.
pub fn connect(
    name: String,
    upstream: &UpstreamConfig,
    proxy: Option<&ProxyConfig>,
) -> Result<Arc<dyn UpstreamClient>> {
    Ok(match upstream {
        UpstreamConfig::Doh { url, .. } => {
            Arc::new(DohClient::with_proxy(name, url.clone(), proxy)?)
        }
        UpstreamConfig::Dot {
            server, hostname, ..
        } => Arc::new(DotClient::with_proxy(
            name,
            server.clone(),
            hostname.clone(),
            proxy,
        )?),
    })
}

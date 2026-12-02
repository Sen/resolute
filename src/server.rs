//! UDP/TCP DNS server implementation.

use anyhow::Result;
use hickory_proto::op::{Header, Message, ResponseCode};
use hickory_proto::serialize::binary::BinDecodable;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tracing::{debug, error, info, warn};

use crate::router::Router;

/// DNS Server that listens on UDP and TCP
pub struct DnsServer {
    listen_addrs: Vec<SocketAddr>,
    router: Arc<Router>,
}

impl DnsServer {
    pub fn new(listen_addrs: Vec<SocketAddr>, router: Arc<Router>) -> Self {
        Self {
            listen_addrs,
            router,
        }
    }

    /// Start the DNS server (both UDP and TCP on all addresses)
    pub async fn run(self: Arc<Self>) -> Result<()> {
        let mut handles = Vec::new();

        // Start UDP and TCP listeners for each address
        for addr in &self.listen_addrs {
            let server = self.clone();
            let addr = *addr;
            handles.push(tokio::spawn(async move { server.run_udp(addr).await }));

            let server = self.clone();
            handles.push(tokio::spawn(async move { server.run_tcp(addr).await }));
        }

        // Wait for any listener to finish (which would be an error)
        for handle in handles {
            handle.await??;
        }

        Ok(())
    }

    /// Run UDP DNS server on a specific address
    async fn run_udp(self: Arc<Self>, addr: SocketAddr) -> Result<()> {
        let socket = Arc::new(UdpSocket::bind(addr).await?);
        info!("UDP DNS server listening on {}", addr);

        let mut buf = vec![0u8; 4096];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, src)) => {
                    let data = buf[..len].to_vec();
                    let socket = socket.clone();
                    let router = self.router.clone();

                    tokio::spawn(async move {
                        if let Err(e) = handle_udp_query(&socket, src, &data, &router).await {
                            warn!("Failed to handle UDP query from {}: {}", src, e);
                        }
                    });
                }
                Err(e) => {
                    // On Windows, WSAECONNRESET (10054) occurs when a previous UDP send
                    // received an ICMP "Port Unreachable" response. This is harmless and
                    // happens when clients close their sockets before receiving responses.
                    // We only log at debug level to avoid log spam.
                    let is_connection_reset = e.raw_os_error() == Some(10054);
                    if is_connection_reset {
                        debug!("UDP recv ignored ICMP port unreachable on {}", addr);
                    } else {
                        error!("UDP recv error on {}: {}", addr, e);
                    }
                }
            }
        }
    }

    /// Run TCP DNS server on a specific address
    async fn run_tcp(self: Arc<Self>, addr: SocketAddr) -> Result<()> {
        let listener = TcpListener::bind(addr).await?;
        info!("TCP DNS server listening on {}", addr);

        loop {
            match listener.accept().await {
                Ok((stream, src)) => {
                    let router = self.router.clone();

                    tokio::spawn(async move {
                        if let Err(e) = handle_tcp_connection(stream, src, &router).await {
                            warn!("Failed to handle TCP connection from {}: {}", src, e);
                        }
                    });
                }
                Err(e) => {
                    error!("TCP accept error on {}: {}", addr, e);
                }
            }
        }
    }
}

/// Handle a single UDP DNS query
async fn handle_udp_query(
    socket: &UdpSocket,
    src: SocketAddr,
    data: &[u8],
    router: &Router,
) -> Result<()> {
    debug!("Received UDP query from {} ({} bytes)", src, data.len());

    let Some(response_bytes) = answer(data, async |request| {
        router.resolve(request, src.ip()).await
    })
    .await
    else {
        return Ok(());
    };
    socket.send_to(&response_bytes, src).await?;

    debug!(
        "Sent UDP response to {} ({} bytes)",
        src,
        response_bytes.len()
    );
    Ok(())
}

/// Handle a TCP DNS connection (may contain multiple queries)
async fn handle_tcp_connection(
    mut stream: TcpStream,
    src: SocketAddr,
    router: &Router,
) -> Result<()> {
    debug!("TCP connection from {}", src);

    loop {
        // Read the 2-byte length prefix
        let mut len_buf = [0u8; 2];
        match stream.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                // Client closed connection
                break;
            }
            Err(e) => return Err(e.into()),
        }

        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 {
            warn!("Invalid DNS message length from {}: {}", src, len);
            break;
        }

        // Read the DNS message
        let mut data = vec![0u8; len];
        stream.read_exact(&mut data).await?;

        let Some(response_bytes) = answer(&data, async |request| {
            router.resolve(request, src.ip()).await
        })
        .await
        else {
            continue;
        };
        let len_bytes = u16::try_from(response_bytes.len())?.to_be_bytes();

        stream.write_all(&len_bytes).await?;
        stream.write_all(&response_bytes).await?;

        debug!(
            "Sent TCP response to {} ({} bytes)",
            src,
            response_bytes.len()
        );
    }

    Ok(())
}

/// Turn one DNS request packet into its reply packet, whatever the transport.
/// A packet that does not parse gets FORMERR and a failed resolve gets SERVFAIL, so the
/// client hears back instead of timing out. Returns `None` only when there is nothing to
/// reply to (no readable header) or the reply cannot be serialized.
async fn answer(
    data: &[u8],
    resolve: impl AsyncFnOnce(&Message) -> Result<Message>,
) -> Option<Vec<u8>> {
    let response = match Message::from_bytes(data) {
        Ok(request) => match resolve(&request).await {
            Ok(response) => response,
            Err(e) => {
                warn!("Failed to resolve query: {:#}", e);
                error_response(&request, ResponseCode::ServFail)
            }
        },
        Err(e) => {
            warn!("Failed to parse DNS message: {}", e);
            let header = Header::from_bytes(data).ok()?;
            Message::error_msg(header.id(), header.op_code(), ResponseCode::FormErr)
        }
    };

    match response.to_vec() {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            warn!("Failed to serialize DNS response: {}", e);
            None
        }
    }
}

/// An error reply to `request` that echoes its ID, opcode, question, and RD flag.
fn error_response(request: &Message, rcode: ResponseCode) -> Message {
    let mut response = Message::error_msg(request.id(), request.op_code(), rcode);
    response.set_recursion_desired(request.recursion_desired());
    response.set_recursion_available(true);
    response.add_queries(request.queries().to_vec());
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, Query};
    use hickory_proto::rr::{Name, RecordType};
    use std::str::FromStr;

    fn request_bytes() -> Vec<u8> {
        let mut request = Message::new();
        request.set_id(777).set_recursion_desired(true);
        request.add_query(Query::query(
            Name::from_str("example.com.").unwrap(),
            RecordType::A,
        ));
        request.to_vec().unwrap()
    }

    async fn reply(data: &[u8], resolve: impl AsyncFnOnce(&Message) -> Result<Message>) -> Message {
        Message::from_vec(&answer(data, resolve).await.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn test_resolved_query_returns_the_resolver_response() {
        let response = reply(&request_bytes(), async |request: &Message| {
            let mut response = request.clone();
            response.set_message_type(MessageType::Response);
            Ok(response)
        })
        .await;
        assert_eq!(response.id(), 777);
        assert_eq!(response.response_code(), ResponseCode::NoError);
    }

    #[tokio::test]
    async fn test_failed_resolve_returns_servfail_with_the_question() {
        let response = reply(&request_bytes(), async |_: &Message| {
            anyhow::bail!("upstream down")
        })
        .await;
        assert_eq!(response.id(), 777);
        assert_eq!(response.message_type(), MessageType::Response);
        assert_eq!(response.response_code(), ResponseCode::ServFail);
        assert!(response.recursion_desired());
        assert_eq!(response.queries()[0].name().to_string(), "example.com.");
    }

    #[tokio::test]
    async fn test_unparseable_packet_with_a_header_returns_formerr() {
        // A valid header claiming one question, then garbage instead of the question.
        let mut data = request_bytes()[..12].to_vec();
        data.extend_from_slice(&[0xff, 0xff]);
        let response = reply(&data, async |_: &Message| anyhow::bail!("not called")).await;
        assert_eq!(response.id(), 777);
        assert_eq!(response.response_code(), ResponseCode::FormErr);
    }

    #[tokio::test]
    async fn test_packet_without_a_header_gets_no_reply() {
        assert!(
            answer(&[0x03], async |_: &Message| anyhow::bail!("not called"))
                .await
                .is_none()
        );
    }
}

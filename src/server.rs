//! UDP/TCP DNS server implementation.

use anyhow::Result;
use hickory_proto::op::{Header, Message, ResponseCode};
use hickory_proto::serialize::binary::BinDecodable;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};

use crate::router::Router;

/// How long a TCP client may take to send its next query before the connection is closed.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// TCP connections served at once per listen address; connections past it are closed.
const MAX_TCP_CONNECTIONS: usize = 256;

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

        let connections = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
        loop {
            match listener.accept().await {
                Ok((stream, src)) => {
                    let Ok(permit) = connections.clone().try_acquire_owned() else {
                        debug!(
                            "Refused TCP connection from {}: {} connections already open on {}",
                            src, MAX_TCP_CONNECTIONS, addr
                        );
                        continue;
                    };
                    let router = self.router.clone();

                    tokio::spawn(async move {
                        let _permit = permit;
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
    router: &Arc<Router>,
) -> Result<()> {
    debug!("Received UDP query from {} ({} bytes)", src, data.len());

    let Some(response_bytes) = answer(data, Transport::Udp, async |request| {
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
    router: &Arc<Router>,
) -> Result<()> {
    debug!("TCP connection from {}", src);

    while let Some(data) = read_tcp_query(&mut stream, src, TCP_IDLE_TIMEOUT).await? {
        let Some(response_bytes) = answer(&data, Transport::Tcp, async |request| {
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

/// Read the next length-prefixed query from a TCP client. Returns `None` when the
/// connection should close: the client closed it, sent a zero length, or did not send a
/// whole query within `idle_timeout`.
async fn read_tcp_query(
    stream: &mut (impl AsyncRead + Unpin),
    src: SocketAddr,
    idle_timeout: Duration,
) -> Result<Option<Vec<u8>>> {
    let read = async {
        let mut len_buf = [0u8; 2];
        match stream.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 {
            warn!("Invalid DNS message length from {}: {}", src, len);
            return Ok(None);
        }
        let mut data = vec![0u8; len];
        stream.read_exact(&mut data).await?;
        Ok(Some(data))
    };
    match tokio::time::timeout(idle_timeout, read).await {
        Ok(result) => Ok(result?),
        Err(_) => {
            debug!("Closing idle TCP connection from {}", src);
            Ok(None)
        }
    }
}

/// The transport a reply goes back over.
#[derive(Clone, Copy)]
enum Transport {
    Udp,
    Tcp,
}

impl Transport {
    /// The largest reply `request`'s sender accepts. Over UDP that is its EDNS payload
    /// size, or 512 bytes without EDNS (RFC 6891 treats sizes below 512 as 512).
    fn reply_limit(self, request: &Message) -> usize {
        match self {
            Transport::Udp => request
                .extensions()
                .as_ref()
                .map_or(512, |edns| edns.max_payload().max(512))
                .into(),
            Transport::Tcp => usize::from(u16::MAX),
        }
    }
}

/// Turn one DNS request packet into its reply packet for `transport`.
/// A packet that does not parse gets FORMERR and a failed resolve gets SERVFAIL, so the
/// client hears back instead of timing out. A reply larger than the client accepts over
/// UDP is cut to its header and question with TC set, so the client retries over TCP.
/// Returns `None` only when there is nothing to reply to (no readable header) or the
/// reply cannot be serialized.
async fn answer(
    data: &[u8],
    transport: Transport,
    resolve: impl AsyncFnOnce(&Message) -> Result<Message>,
) -> Option<Vec<u8>> {
    let request = match Message::from_bytes(data) {
        Ok(request) => request,
        Err(e) => {
            warn!("Failed to parse DNS message: {}", e);
            let header = Header::from_bytes(data).ok()?;
            return encode(&Message::error_msg(
                header.id(),
                header.op_code(),
                ResponseCode::FormErr,
            ));
        }
    };
    let response = match resolve(&request).await {
        Ok(response) => response,
        Err(e) => {
            warn!("Failed to resolve query: {:#}", e);
            error_response(&request, ResponseCode::ServFail)
        }
    };

    let bytes = encode(&response)?;
    let limit = transport.reply_limit(&request);
    if bytes.len() <= limit {
        return Some(bytes);
    }
    debug!(
        "Truncating {}-byte reply to the client's {}-byte limit",
        bytes.len(),
        limit
    );
    encode(&response.truncate())
}

fn encode(message: &Message) -> Option<Vec<u8>> {
    match message.to_vec() {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            warn!("Failed to serialize DNS response: {}", e);
            None
        }
    }
}

/// An error reply to `request` that echoes its ID, opcode, question, and RD flag.
pub(crate) fn error_response(request: &Message, rcode: ResponseCode) -> Message {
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
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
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
        Message::from_vec(&answer(data, Transport::Udp, resolve).await.unwrap()).unwrap()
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

    /// A request for example.com A, with EDNS advertising `udp_size` when given.
    fn request_with_edns(udp_size: Option<u16>) -> Vec<u8> {
        let mut request = Message::from_vec(&request_bytes()).unwrap();
        if let Some(size) = udp_size {
            let mut edns = hickory_proto::op::Edns::new();
            edns.set_max_payload(size);
            request.set_edns(edns);
        }
        request.to_vec().unwrap()
    }

    /// A reply to `request` with 40 A records, about 660 bytes on the wire.
    fn large_response(request: &Message) -> Message {
        let mut response = request.clone();
        response.set_message_type(MessageType::Response);
        for i in 0..40 {
            response.add_answer(Record::from_rdata(
                request.queries()[0].name().clone(),
                300,
                RData::A(A::new(192, 0, 2, i)),
            ));
        }
        response
    }

    async fn large_reply(request: Vec<u8>, transport: Transport) -> Vec<u8> {
        answer(&request, transport, async |request: &Message| {
            Ok(large_response(request))
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn test_udp_reply_over_512_bytes_without_edns_is_truncated() {
        let bytes = large_reply(request_with_edns(None), Transport::Udp).await;
        assert!(bytes.len() <= 512, "{} bytes", bytes.len());
        let response = Message::from_vec(&bytes).unwrap();
        assert!(response.truncated());
        assert_eq!(response.id(), 777);
        assert!(response.answers().is_empty());
        assert_eq!(response.queries()[0].name().to_string(), "example.com.");
    }

    #[tokio::test]
    async fn test_udp_reply_within_the_edns_size_is_whole() {
        let bytes = large_reply(request_with_edns(Some(1232)), Transport::Udp).await;
        let response = Message::from_vec(&bytes).unwrap();
        assert!(!response.truncated());
        assert_eq!(response.answers().len(), 40);
    }

    #[tokio::test]
    async fn test_udp_reply_over_the_edns_size_is_truncated() {
        let bytes = large_reply(request_with_edns(Some(600)), Transport::Udp).await;
        assert!(bytes.len() <= 600, "{} bytes", bytes.len());
        assert!(Message::from_vec(&bytes).unwrap().truncated());
    }

    #[tokio::test]
    async fn test_tcp_reply_is_never_truncated() {
        let bytes = large_reply(request_with_edns(None), Transport::Tcp).await;
        let response = Message::from_vec(&bytes).unwrap();
        assert!(!response.truncated());
        assert_eq!(response.answers().len(), 40);
    }

    const SRC: &str = "127.0.0.1:5353";
    const IDLE: Duration = Duration::from_millis(100);

    #[tokio::test]
    async fn test_tcp_reads_a_length_prefixed_query() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&[0, 3, 1, 2, 3]).await.unwrap();
        let query = read_tcp_query(&mut server, SRC.parse().unwrap(), IDLE).await;
        assert_eq!(query.unwrap(), Some(vec![1, 2, 3]));
    }

    #[tokio::test]
    async fn test_tcp_client_that_sends_nothing_is_dropped_after_idle_timeout() {
        let (_client, mut server) = tokio::io::duplex(64);
        let query = read_tcp_query(&mut server, SRC.parse().unwrap(), IDLE).await;
        assert_eq!(query.unwrap(), None);
    }

    #[tokio::test]
    async fn test_tcp_client_that_stalls_mid_query_is_dropped_after_idle_timeout() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&[0, 3, 1]).await.unwrap();
        let query = read_tcp_query(&mut server, SRC.parse().unwrap(), IDLE).await;
        assert_eq!(query.unwrap(), None);
    }

    #[tokio::test]
    async fn test_packet_without_a_header_gets_no_reply() {
        assert!(
            answer(&[0x03], Transport::Udp, async |_: &Message| anyhow::bail!(
                "not called"
            ))
            .await
            .is_none()
        );
    }
}

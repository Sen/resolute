//! UDP/TCP DNS server implementation.

use anyhow::{Context, Result};
use hickory_proto::op::{Edns, Header, Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::RecordType;
use hickory_proto::rr::rdata::opt::OPT;
use hickory_proto::serialize::binary::BinDecodable;
use socket2::{Domain, Socket, Type};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufStream};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};

use crate::router::{Resolved, Router};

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

    /// Start the DNS server (both UDP and TCP on all addresses). Every socket is bound
    /// before any is served, so a port that is already taken stops startup instead of
    /// leaving the other listeners running alone.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        let mut handles = Vec::new();
        for (addr, udp, tcp) in bind_all(&self.listen_addrs)? {
            let server = self.clone();
            handles.push(tokio::spawn(async move { server.run_udp(addr, udp).await }));

            let server = self.clone();
            handles.push(tokio::spawn(async move { server.run_tcp(addr, tcp).await }));
        }

        // The listeners serve until the process exits
        for handle in handles {
            handle.await?;
        }

        Ok(())
    }

    /// Serve UDP DNS queries on `socket`, bound to `addr`
    async fn run_udp(self: Arc<Self>, addr: SocketAddr, socket: UdpSocket) {
        let socket = Arc::new(socket);

        // The largest UDP payload: a relayed message, such as a signed UPDATE, may be large
        let mut buf = vec![0u8; 65535];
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

    /// Serve TCP DNS connections on `listener`, bound to `addr`
    async fn run_tcp(self: Arc<Self>, addr: SocketAddr, listener: TcpListener) {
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

/// Bind the UDP socket and TCP listener of every listen address.
fn bind_all(addrs: &[SocketAddr]) -> Result<Vec<(SocketAddr, UdpSocket, TcpListener)>> {
    let mut sockets = Vec::new();
    for &addr in addrs {
        let udp = bind_udp(addr)
            .with_context(|| format!("Failed to listen for DNS over UDP on {}", addr))?;
        info!("UDP DNS server listening on {}", addr);
        let tcp = bind_tcp(addr)
            .with_context(|| format!("Failed to listen for DNS over TCP on {}", addr))?;
        info!("TCP DNS server listening on {}", addr);
        sockets.push((addr, udp, tcp));
    }
    Ok(sockets)
}

/// A non-blocking socket for `addr`. An IPv6 socket takes IPv6 only, as on Windows: by
/// default Linux and macOS let `[::]` take IPv4 too, so it would clash with `0.0.0.0`
/// on the same port.
fn new_socket(addr: SocketAddr, kind: Type) -> std::io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), kind, None)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn bind_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let socket = new_socket(addr, Type::DGRAM)?;
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

/// Like tokio's `TcpListener::bind`: address reuse on Unix, so a restart can bind while
/// old connections linger, and a backlog of 1024.
fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = new_socket(addr, Type::STREAM)?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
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
        dispatch(router, request, data, src.ip()).await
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

/// Handle a TCP DNS connection (may contain multiple queries). Reads are buffered, so
/// queries a client sends back to back come in with one read, and a reply goes out in one
/// write with its length (one larger than the 8 KiB buffer takes two).
async fn handle_tcp_connection(
    stream: TcpStream,
    src: SocketAddr,
    router: &Arc<Router>,
) -> Result<()> {
    debug!("TCP connection from {}", src);
    // A reply must not wait for the client to acknowledge the previous one. Only a
    // client that already reset the connection makes this fail; reading it ends it.
    if let Err(e) = stream.set_nodelay(true) {
        debug!("Could not set TCP_NODELAY for {}: {}", src, e);
    }
    let mut stream = BufStream::new(stream);

    while let Some(data) = read_tcp_query(&mut stream, src, TCP_IDLE_TIMEOUT).await? {
        let Some(response_bytes) = answer(&data, Transport::Tcp, async |request| {
            dispatch(router, request, &data, src.ip()).await
        })
        .await
        else {
            continue;
        };
        let len_bytes = u16::try_from(response_bytes.len())?.to_be_bytes();

        stream.write_all(&len_bytes).await?;
        stream.write_all(&response_bytes).await?;
        stream.flush().await?;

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

/// The largest UDP reply sent: under the largest datagram every platform sends by default
/// (about 9 KiB on macOS), whatever payload size a client advertises.
const MAX_UDP_REPLY: usize = 8192;

impl Transport {
    /// The largest reply `request`'s sender accepts. Over UDP that is its EDNS payload
    /// size, or 512 bytes without EDNS (RFC 6891 treats sizes below 512 as 512), up to
    /// `MAX_UDP_REPLY`.
    fn reply_limit(self, request: &Message) -> usize {
        match self {
            Transport::Udp => request
                .edns
                .as_ref()
                .map_or(512, |edns| usize::from(edns.max_payload().max(512)))
                .min(MAX_UDP_REPLY),
            Transport::Tcp => usize::from(u16::MAX),
        }
    }
}

/// A reply to a client: a message to encode, pre-encoded wire bytes of a standard query
/// reply, or a relayed non-standard reply's bytes to send as they are.
enum Reply {
    Message(Message),
    CachedWire(Vec<u8>),
    Wire(Vec<u8>),
}

impl From<Message> for Reply {
    fn from(message: Message) -> Self {
        Reply::Message(message)
    }
}

impl From<Resolved> for Reply {
    fn from(resolved: Resolved) -> Self {
        match resolved {
            Resolved::Message(message) => Reply::Message(message),
            Resolved::Wire(bytes) => Reply::CachedWire(bytes),
        }
    }
}

/// Resolve a standard query; relay anything else, such as an UPDATE, as the bytes `wire`
/// the client sent (see `Router::relay`).
async fn dispatch(
    router: &Arc<Router>,
    request: &Message,
    wire: &[u8],
    client: IpAddr,
) -> Result<Reply> {
    if request.op_code == OpCode::Query {
        router.resolve(request, client).await.map(Reply::from)
    } else {
        router.relay(request, wire, client).await.map(Reply::Wire)
    }
}

/// Turn one DNS request packet into its reply packet for `transport`.
/// A packet that does not parse gets FORMERR and a failed resolve gets SERVFAIL, so the
/// client hears back instead of timing out. A reply larger than the client accepts over
/// UDP is cut to its header, question, and an OPT without options, with TC set, so the
/// client retries over TCP. A relayed reply goes back as it is when it fits.
/// Returns `None` only when there is nothing to reply to (no readable header, or a
/// response) or the reply cannot be serialized.
async fn answer<R: Into<Reply>>(
    data: &[u8],
    transport: Transport,
    resolve: impl AsyncFnOnce(&Message) -> Result<R>,
) -> Option<Vec<u8>> {
    let request = match Message::from_bytes(data) {
        Ok(request) => request,
        Err(e) => {
            let header = Header::from_bytes(data).ok()?;
            if header.message_type == MessageType::Response {
                debug!("Dropping a DNS response that fails to parse: {}", e);
                return None;
            }
            // Per packet, and any host can send one
            debug!("Failed to parse DNS message: {}", e);
            return encode(&Message::error_msg(
                header.id,
                header.op_code,
                ResponseCode::FormErr,
            ));
        }
    };
    // A response is never answered (nor one that fails to parse, above): replying to it
    // could start a loop, and forwarding it would spend an upstream's rate limit on a
    // stray packet.
    if request.message_type == MessageType::Response {
        debug!("Dropping a DNS response sent as a query");
        return None;
    }
    let reply = match resolve(&request).await {
        Ok(reply) => reply.into(),
        Err(e) => {
            warn!("Failed to resolve query: {:#}", e);
            Reply::Message(error_response(&request, ResponseCode::ServFail))
        }
    };

    let limit = transport.reply_limit(&request);
    let response = match reply {
        Reply::Message(response) => response,
        Reply::CachedWire(bytes) if bytes.len() <= limit => return Some(bytes),
        Reply::CachedWire(bytes) => return truncate_wire_reply(&request, &bytes, limit),
        Reply::Wire(bytes) if bytes.len() <= limit => return Some(bytes),
        Reply::Wire(bytes) => return oversized_relayed_reply(&request, bytes, transport),
    };
    let bytes = encode(&response)?;
    if bytes.len() <= limit {
        return Some(bytes);
    }
    truncate_response(&response, bytes.len(), limit)
}

/// Truncate a standard query reply to its header, question, and a bare OPT (if EDNS),
/// with TC set so the client retries over TCP.
fn truncate_response(response: &Message, wire_len: usize, limit: usize) -> Option<Vec<u8>> {
    debug!(
        "Truncating {}-byte reply to the client's {}-byte limit",
        wire_len, limit
    );
    // The OPT's options (padding, for one) could keep the cut reply over the limit, and
    // the client asks again over TCP anyway, so they are dropped.
    let mut truncated = response.truncate();
    if let Some(edns) = truncated.edns.as_mut() {
        *edns.options_mut() = OPT::new(Vec::new());
    }
    encode(&truncated)
}

/// Truncate an oversized cached wire reply the same way as a freshly encoded reply.
fn truncate_wire_reply(request: &Message, bytes: &[u8], limit: usize) -> Option<Vec<u8>> {
    if let Ok(response) = Message::from_vec(bytes) {
        return truncate_response(&response, bytes.len(), limit);
    }
    debug!(
        "Truncating unparsed {}-byte cached reply to the client's {}-byte limit",
        bytes.len(),
        limit
    );
    let rcode = Header::from_bytes(bytes).map_or(ResponseCode::ServFail, |h| h.response_code);
    let mut cut = error_response(request, rcode);
    cut.metadata.truncation = true;
    if request.edns.is_some() || rcode.high() != 0 {
        cut.set_edns(Edns::new());
    }
    encode(&cut)
}

/// A relayed reply over the client's limit. It is never re-encoded, which could change the
/// bytes a TSIG or SIG(0) signature covers and still fit.
fn oversized_relayed_reply(
    request: &Message,
    bytes: Vec<u8>,
    transport: Transport,
) -> Option<Vec<u8>> {
    debug!(
        "Relayed reply of {} bytes is over the client's limit",
        bytes.len()
    );
    // A client checks a signed reply's signature first, and a cut reply has none, so the
    // whole reply goes out, past the limit, which a client with a larger receive buffer
    // (BIND's nsupdate has one) still takes.
    let signed =
        request.additionals.last().is_some_and(|record| {
            matches!(record.record_type(), RecordType::TSIG | RecordType::SIG)
        }) || request.signature().is_some();
    // Over TCP the reply is past 65535 bytes, which the length prefix cannot carry
    if signed && bytes.len() <= MAX_UDP_REPLY && matches!(transport, Transport::Udp) {
        return Some(bytes);
    }
    // Otherwise cut to its header and full rcode, without TC: asking again (over TCP, or
    // after a failure) would send the message upstream a second time, where it may already
    // have been applied.
    let rcode = match Message::from_vec(&bytes) {
        Ok(reply) => reply.response_code,
        Err(_) => {
            Header::from_bytes(&bytes).map_or(ResponseCode::ServFail, |header| header.response_code)
        }
    };
    let mut cut = error_response(request, rcode);
    // An EDNS request gets an OPT back, which also carries the rcode's high bits
    if request.edns.is_some() || rcode.high() != 0 {
        cut.set_edns(Edns::new());
    }
    encode(&cut)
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
    let mut response = Message::error_msg(request.id, request.op_code, rcode);
    response.metadata.recursion_desired = request.recursion_desired;
    response.metadata.recursion_available = true;
    response.add_queries(request.queries.clone());
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::rdata::opt::EdnsOption;
    use hickory_proto::rr::rdata::tsig::{TSIG, TsigAlgorithm};
    use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
    use hickory_proto::serialize::binary::{BinEncodable, BinEncoder, NameEncoding};
    use std::str::FromStr;

    fn request_bytes() -> Vec<u8> {
        let mut request = Message::new(777, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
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
            response.metadata.message_type = MessageType::Response;
            Ok(response)
        })
        .await;
        assert_eq!(response.id, 777);
        assert_eq!(response.response_code, ResponseCode::NoError);
    }

    #[tokio::test]
    async fn test_failed_resolve_returns_servfail_with_the_question() {
        let response = reply(&request_bytes(), async |_: &Message| {
            anyhow::bail!("upstream down")
        })
        .await;
        assert_eq!(response.id, 777);
        assert_eq!(response.message_type, MessageType::Response);
        assert_eq!(response.response_code, ResponseCode::ServFail);
        assert!(response.recursion_desired);
        assert_eq!(response.queries[0].name().to_string(), "example.com.");
    }

    #[tokio::test]
    async fn test_unparseable_packet_with_a_header_returns_formerr() {
        // A valid header claiming one question, then garbage instead of the question.
        let mut data = request_bytes()[..12].to_vec();
        data.extend_from_slice(&[0xff, 0xff]);
        let response = reply(&data, async |_: &Message| anyhow::bail!("not called")).await;
        assert_eq!(response.id, 777);
        assert_eq!(response.response_code, ResponseCode::FormErr);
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
        response.metadata.message_type = MessageType::Response;
        for i in 0..40 {
            response.add_answer(Record::from_rdata(
                request.queries[0].name().clone(),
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
        assert!(response.truncation);
        assert_eq!(response.id, 777);
        assert!(response.answers.is_empty());
        assert_eq!(response.queries[0].name().to_string(), "example.com.");
    }

    #[tokio::test]
    async fn test_udp_reply_within_the_edns_size_is_whole() {
        let bytes = large_reply(request_with_edns(Some(1232)), Transport::Udp).await;
        let response = Message::from_vec(&bytes).unwrap();
        assert!(!response.truncation);
        assert_eq!(response.answers.len(), 40);
    }

    #[tokio::test]
    async fn test_udp_reply_over_the_edns_size_is_truncated() {
        let bytes = large_reply(request_with_edns(Some(600)), Transport::Udp).await;
        assert!(bytes.len() <= 600, "{} bytes", bytes.len());
        assert!(Message::from_vec(&bytes).unwrap().truncation);
    }

    #[tokio::test]
    async fn test_truncated_reply_drops_edns_options_that_would_exceed_the_limit() {
        let bytes = answer(
            &request_with_edns(Some(512)),
            Transport::Udp,
            async |request: &Message| {
                let mut response = large_response(request);
                let mut edns = hickory_proto::op::Edns::new();
                // A 600-byte padding option, as a DoT/DoH upstream may add
                edns.options_mut()
                    .insert(EdnsOption::Unknown(12, vec![0; 600]));
                response.set_edns(edns);
                Ok(response)
            },
        )
        .await
        .unwrap();
        assert!(bytes.len() <= 512, "{} bytes", bytes.len());
        let response = Message::from_vec(&bytes).unwrap();
        assert!(response.truncation);
        assert!(response.edns.is_some());
    }

    #[tokio::test]
    async fn test_tcp_reply_is_never_truncated() {
        let bytes = large_reply(request_with_edns(None), Transport::Tcp).await;
        let response = Message::from_vec(&bytes).unwrap();
        assert!(!response.truncation);
        assert_eq!(response.answers.len(), 40);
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
    async fn test_binding_fails_when_the_tcp_port_is_taken() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = taken.local_addr().unwrap();
        let error = bind_all(&[addr]).expect_err("bind should fail");
        assert_eq!(
            error.to_string(),
            format!("Failed to listen for DNS over TCP on {}", addr)
        );
    }

    #[tokio::test]
    async fn test_ipv6_and_ipv4_wildcards_bind_the_same_port() {
        // A free port for both protocols, released before bind_all takes it
        let port = {
            let tcp = std::net::TcpListener::bind("[::]:0").unwrap();
            let port = tcp.local_addr().unwrap().port();
            std::net::UdpSocket::bind(("::", port)).unwrap();
            port
        };
        let addrs = [
            SocketAddr::from(([0u16; 8], port)),
            SocketAddr::from(([0u8; 4], port)),
        ];
        bind_all(&addrs).unwrap();
    }

    #[tokio::test]
    async fn test_relayed_reply_bytes_go_back_as_they_are() {
        let relayed = vec![0x03, 0x09, 0xa8, 0x04, 0, 0, 0, 0, 0, 0, 0, 0];
        let bytes = answer(&request_bytes(), Transport::Udp, async |_: &Message| {
            Ok(Reply::Wire(relayed.clone()))
        })
        .await;
        assert_eq!(bytes, Some(relayed));
    }

    #[tokio::test]
    async fn test_a_response_gets_no_reply_and_goes_nowhere() {
        let mut response = Message::from_vec(&request_bytes()).unwrap();
        response.metadata.message_type = MessageType::Response;
        let reply = answer(
            &response.to_vec().unwrap(),
            Transport::Udp,
            async |_: &Message| -> Result<Message> { panic!("resolved") },
        )
        .await;
        assert!(reply.is_none());
    }

    #[tokio::test]
    async fn test_relayed_reply_too_large_is_cut_to_its_header_without_tc_parsed_or_not() {
        let request = Message::from_vec(&request_bytes()).unwrap();
        let mut unparsable = vec![0x03, 0x09, 0x84, 0x05, 0, 0, 0, 1, 0, 0, 0, 0];
        unparsable.resize(600, 0xff);
        // Parses, and sent without name compression: re-encoded, it would fit in 512 bytes
        let mut parsable = large_response(&request);
        parsable.answers.truncate(20);
        parsable.metadata.response_code = ResponseCode::Refused;
        assert!(parsable.to_vec().unwrap().len() <= 512);
        let mut uncompressed = Vec::new();
        let mut encoder = BinEncoder::new(&mut uncompressed);
        encoder.set_name_encoding(NameEncoding::Uncompressed);
        parsable.emit(&mut encoder).unwrap();
        let parsable = uncompressed;
        for relayed in [unparsable, parsable] {
            assert!(relayed.len() > 512);
            let bytes = answer(&request_bytes(), Transport::Udp, async |_: &Message| {
                Ok(Reply::Wire(relayed))
            })
            .await
            .unwrap();
            let reply = Message::from_vec(&bytes).unwrap();
            assert_eq!(
                (reply.id, reply.response_code, reply.truncation),
                (777, ResponseCode::Refused, false)
            );
            assert!(reply.answers.is_empty());
        }
        // An EDNS request's cut reply has an OPT
        let bytes = relayed_answer(
            &request_with_edns(Some(512)),
            Transport::Udp,
            oversized_wire(0),
        )
        .await;
        assert!(Message::from_vec(&bytes).unwrap().edns.is_some());
    }

    /// 600 bytes that parse only as far as the header, with QR set and rcode `rcode`
    fn oversized_wire(rcode: u8) -> Vec<u8> {
        let mut relayed = vec![0x03, 0x09, 0x84, rcode, 0, 0, 0, 1, 0, 0, 0, 0];
        relayed.resize(600, 0xff);
        relayed
    }

    async fn relayed_answer(request: &[u8], transport: Transport, wire: Vec<u8>) -> Vec<u8> {
        answer(request, transport, async |_: &Message| {
            Ok(Reply::Wire(wire))
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn test_oversized_relayed_reply_to_a_signed_request_goes_whole_up_to_8_kib() {
        let mut request = Message::from_vec(&request_bytes()).unwrap();
        let mut tsig = Record::from_rdata(
            Name::from_str("key.").unwrap(),
            0,
            RData::TSIG(TSIG::new(
                TsigAlgorithm::HmacSha256,
                0,
                300,
                vec![0; 32],
                777,
                None,
                Vec::new(),
            )),
        );
        tsig.dns_class = DNSClass::ANY;
        request.add_additional(tsig);
        let request = request.to_vec().unwrap();
        let wire = oversized_wire(0);
        let bytes = relayed_answer(&request, Transport::Udp, wire.clone()).await;
        assert_eq!(bytes, wire);
        // Past what a platform may send in one datagram, it is cut
        let mut wire = oversized_wire(0);
        wire.resize(MAX_UDP_REPLY + 1, 0xff);
        let bytes = relayed_answer(&request, Transport::Udp, wire).await;
        assert_eq!(Message::from_vec(&bytes).unwrap().answers.len(), 0);
        assert!(bytes.len() < 512);
    }

    #[test]
    fn test_udp_limit_is_capped_whatever_the_client_advertises() {
        let request = Message::from_vec(&request_with_edns(Some(65535))).unwrap();
        assert_eq!(Transport::Udp.reply_limit(&request), MAX_UDP_REPLY);
        let request = Message::from_vec(&request_with_edns(Some(1232))).unwrap();
        assert_eq!(Transport::Udp.reply_limit(&request), 1232);
    }

    #[tokio::test]
    async fn test_oversized_relayed_reply_over_tcp_is_cut_to_its_rcode_without_tc() {
        let mut wire = oversized_wire(5);
        wire.resize(70_000, 0xff);
        let bytes = relayed_answer(&request_bytes(), Transport::Tcp, wire).await;
        let reply = Message::from_vec(&bytes).unwrap();
        assert_eq!(
            (reply.response_code, reply.truncation),
            (ResponseCode::Refused, false)
        );
    }

    #[tokio::test]
    async fn test_cut_relayed_reply_keeps_an_extended_rcode() {
        let request = Message::from_vec(&request_bytes()).unwrap();
        let mut reply = large_response(&request);
        reply.set_edns(hickory_proto::op::Edns::new());
        reply.metadata.response_code = ResponseCode::BADCOOKIE;
        let bytes = relayed_answer(&request_bytes(), Transport::Udp, reply.to_vec().unwrap()).await;
        let cut = Message::from_vec(&bytes).unwrap();
        assert_eq!(
            (cut.response_code, cut.truncation),
            (ResponseCode::BADCOOKIE, false)
        );
    }

    #[tokio::test]
    async fn test_a_response_that_fails_to_parse_gets_no_reply() {
        let mut packet = request_bytes();
        packet[2] |= 0x80;
        packet.truncate(packet.len() - 2);
        let reply = answer(
            &packet,
            Transport::Udp,
            async |_: &Message| -> Result<Message> { panic!("resolved") },
        )
        .await;
        assert!(reply.is_none());
    }

    #[tokio::test]
    async fn test_packet_without_a_header_gets_no_reply() {
        assert!(
            answer(
                &[0x03],
                Transport::Udp,
                async |_: &Message| -> Result<Message> { anyhow::bail!("not called") }
            )
            .await
            .is_none()
        );
    }

    #[tokio::test]
    async fn test_oversized_cached_wire_reply_is_truncated_with_tc_over_udp() {
        let bytes = answer(
            &request_with_edns(None),
            Transport::Udp,
            async |request: &Message| {
                Ok(Reply::CachedWire(large_response(request).to_vec().unwrap()))
            },
        )
        .await
        .unwrap();
        assert!(bytes.len() <= 512, "{} bytes", bytes.len());
        let response = Message::from_vec(&bytes).unwrap();
        assert!(response.truncation);
        assert_eq!(response.id, 777);
        assert!(response.answers.is_empty());
        assert_eq!(response.queries[0].name().to_string(), "example.com.");
    }

    #[tokio::test]
    async fn test_oversized_cached_wire_reply_drops_edns_options_and_sets_tc() {
        let bytes = answer(
            &request_with_edns(Some(512)),
            Transport::Udp,
            async |request: &Message| {
                let mut response = large_response(request);
                let mut edns = Edns::new();
                edns.options_mut()
                    .insert(EdnsOption::Unknown(12, vec![0; 600]));
                response.set_edns(edns);
                Ok(Reply::CachedWire(response.to_vec().unwrap()))
            },
        )
        .await
        .unwrap();
        assert!(bytes.len() <= 512, "{} bytes", bytes.len());
        let response = Message::from_vec(&bytes).unwrap();
        assert!(response.truncation);
        assert!(response.answers.is_empty());
        let edns = response.edns.expect("bare OPT must remain");
        assert!(edns.options().as_ref().is_empty());
    }

    #[tokio::test]
    async fn test_cached_wire_reply_within_limit_goes_whole_and_tcp_never_truncates() {
        let udp_req = request_with_edns(Some(1232));
        let expected_wire = large_response(&Message::from_vec(&udp_req).unwrap())
            .to_vec()
            .unwrap();
        let udp_bytes = answer(&udp_req, Transport::Udp, async |_: &Message| {
            Ok(Reply::CachedWire(expected_wire.clone()))
        })
        .await
        .unwrap();
        assert_eq!(udp_bytes, expected_wire);

        let tcp_bytes = answer(
            &request_with_edns(None),
            Transport::Tcp,
            async |request: &Message| {
                Ok(Reply::CachedWire(large_response(request).to_vec().unwrap()))
            },
        )
        .await
        .unwrap();
        let response = Message::from_vec(&tcp_bytes).unwrap();
        assert!(!response.truncation);
        assert_eq!(response.answers.len(), 40);
    }
}

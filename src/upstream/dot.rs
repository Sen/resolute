//! DNS over TLS (DOT) client implementation.

use anyhow::{Context, Result};
use async_trait::async_trait;
use hickory_proto::op::{Message, Query};
use hickory_proto::serialize::binary::BinDecodable;
use rustls::pki_types::ServerName;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_socks::tcp::Socks5Stream;
use tracing::{debug, trace};

use super::UpstreamClient;
use crate::config::ProxyConfig;

/// Time a whole DoT query may take (connect, handshakes, and the reply), like DoH's limit.
const QUERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Most idle connections kept open per upstream for later queries. A connection carries
/// one query at a time, so a burst of concurrent queries opens one connection for each
/// query no idle one is left for; after the burst, connections past this many are closed,
/// and the next burst as wide pays the TCP and TLS handshakes again. 16 covers the bursts
/// a busy home network sends without holding many sockets open on a public resolver.
const MAX_IDLE_CONNECTIONS: usize = 16;

/// An idle connection older than this is closed instead of reused. Servers close idle DoT
/// connections, and a connection silently dropped on the way would stall the query.
const MAX_IDLE_TIME: Duration = Duration::from_secs(30);

type TlsConnection = TlsStream<Box<dyn AsyncReadWrite + Unpin + Send>>;

/// A connection waiting for its next query, and when it last finished one.
struct IdleConnection {
    stream: TlsConnection,
    since: Instant,
}

/// A SOCKS5 proxy a DoT connection goes through.
pub(crate) struct Socks5Proxy {
    /// `host:port`, safe to log
    addr: String,
    /// User and password, from the URL's user info
    credentials: Option<(String, String)>,
}

impl Socks5Proxy {
    /// Parse `socks5://[user:password@]host:port`. Errors never quote the URL, which may
    /// hold a password.
    pub(crate) fn parse(url: &str) -> Result<Self> {
        let url = reqwest::Url::parse(url).map_err(|e| anyhow::anyhow!("invalid URL: {e}"))?;
        let host = url.host_str().context("no host")?;
        // 1080 when none is given, as reqwest does for a DoH upstream's SOCKS5 proxy
        let port = url.port().unwrap_or(1080);
        let credentials = match (url.username(), url.password()) {
            ("", None) => None,
            (_, None) => anyhow::bail!("a user without a password"),
            (user, Some(password)) => {
                let user = percent_decode(user)?;
                let password = percent_decode(password)?;
                // SOCKS5 password auth (RFC 1929) carries each in 1 to 255 bytes
                if !(1..=255).contains(&user.len()) || !(1..=255).contains(&password.len()) {
                    anyhow::bail!("the user and the password must each be 1 to 255 bytes");
                }
                Some((user, password))
            }
        };
        Ok(Self {
            addr: format!("{host}:{port}"),
            credentials,
        })
    }
}

/// Decode the `%XX` escapes a URL's user info keeps them in. A `%` not followed by two hex
/// digits stays as it is, as reqwest reads a DoH proxy's user info.
fn percent_decode(text: &str) -> Result<String> {
    let bytes = text.as_bytes();
    let hex = |at: usize| bytes.get(at).and_then(|&b| char::from(b).to_digit(16));
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match (bytes[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(high), Some(low)) => {
                // Two hex digits make at most 0xFF
                decoded.push((high * 16 + low) as u8);
                i += 3;
            }
            (byte, ..) => {
                decoded.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(decoded).context("the user or the password is not UTF-8")
}

/// DNS over TLS client
pub struct DotClient {
    name: String,
    server: String,
    hostname: String,
    tls_connector: TlsConnector,
    socks5_proxy: Option<Socks5Proxy>,
    timeout: Duration,
    idle: Mutex<Vec<IdleConnection>>,
}

impl DotClient {
    /// Create a new DOT client without proxy
    #[allow(dead_code)]
    pub fn new(name: String, server: String, hostname: String) -> Result<Self> {
        Self::with_proxy(name, server, hostname, None)
    }

    /// Create a new DOT client with optional proxy
    pub fn with_proxy(
        name: String,
        server: String,
        hostname: String,
        proxy: Option<&ProxyConfig>,
    ) -> Result<Self> {
        // Build TLS config with default root certificates
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();

        let tls_connector = TlsConnector::from(Arc::new(tls_config));

        // Only a SOCKS5 proxy can carry a DoT connection. Refuse any other rather than
        // connect directly while the route says the query went through the proxy.
        let socks5_proxy = match proxy {
            Some(proxy_config) => {
                // `name` is "upstream@proxy"; the URL may hold a password, so it stays out
                if !proxy_config.url.starts_with("socks5://") {
                    anyhow::bail!(
                        "DoT upstream '{}' cannot use its proxy: DoT supports only socks5:// proxies",
                        name
                    );
                }
                let proxy = Socks5Proxy::parse(&proxy_config.url).with_context(|| {
                    format!("DoT upstream '{}': invalid SOCKS5 proxy URL", name)
                })?;
                debug!("DOT client '{}' using SOCKS5 proxy: {}", name, proxy.addr);
                Some(proxy)
            }
            None => None,
        };

        Ok(Self {
            name,
            server,
            hostname,
            tls_connector,
            socks5_proxy,
            timeout: QUERY_TIMEOUT,
            idle: Mutex::new(Vec::new()),
        })
    }

    /// Connect to the DOT server (directly or through SOCKS5 proxy)
    async fn connect(&self) -> Result<Box<dyn AsyncReadWrite + Unpin + Send>> {
        if let Some(proxy) = &self.socks5_proxy {
            // Connect through SOCKS5 proxy
            trace!(
                "Connecting to DOT server {} via SOCKS5 proxy {}",
                self.server, proxy.addr
            );
            let (proxy_addr, server) = (proxy.addr.as_str(), self.server.as_str());
            let stream = match &proxy.credentials {
                Some((user, password)) => {
                    Socks5Stream::connect_with_password(proxy_addr, server, user, password).await
                }
                None => Socks5Stream::connect(proxy_addr, server).await,
            }
            .with_context(|| {
                format!(
                    "Failed to connect to DOT server {} via SOCKS5 proxy {}",
                    self.server, proxy.addr
                )
            })?;
            stream
                .set_nodelay(true)
                .context("Failed to set TCP_NODELAY")?;
            Ok(Box::new(stream))
        } else {
            // Direct connection
            trace!("Connecting to DOT server {}", self.server);
            let stream = TcpStream::connect(&self.server)
                .await
                .with_context(|| format!("Failed to connect to DOT server {}", self.server))?;
            stream
                .set_nodelay(true)
                .context("Failed to set TCP_NODELAY")?;
            Ok(Box::new(stream))
        }
    }

    /// Open a new TLS connection to the server.
    async fn open(&self) -> Result<TlsConnection> {
        let tcp_stream = self.connect().await?;
        let server_name = ServerName::try_from(self.hostname.clone())
            .map_err(|_| anyhow::anyhow!("Invalid server name: {}", self.hostname))?;
        self.tls_connector
            .connect(server_name, tcp_stream)
            .await
            .context("TLS handshake failed")
    }

    /// The most recently used idle connection that is not too old, if any.
    fn take_idle(&self) -> Option<TlsConnection> {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        idle.retain(|connection| connection.since.elapsed() < MAX_IDLE_TIME);
        idle.pop().map(|connection| connection.stream)
    }

    /// Keep a connection that just finished a query for the next one.
    fn put_idle(&self, stream: TlsConnection) {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        if idle.len() < MAX_IDLE_CONNECTIONS {
            idle.push(IdleConnection {
                stream,
                since: Instant::now(),
            });
        }
    }

    /// Send a DNS query over an idle connection, or a new one. The server may have closed
    /// the idle connection, or left a reply to an earlier query on it, so a failure there
    /// is retried once on a new connection.
    async fn send_query(&self, message: &Message) -> Result<Message> {
        let framed = length_prefixed(&message.to_vec()?)?;

        if let Some(mut stream) = self.take_idle() {
            match ask(&mut stream, &framed, message).await {
                Ok(reply) => {
                    self.put_idle(stream);
                    return Ok(reply);
                }
                Err(e) => debug!(
                    "[{}] Reused DOT connection failed, retrying on a new one: {:#}",
                    self.name, e
                ),
            }
        }

        let mut stream = self.open().await?;
        let reply = ask(&mut stream, &framed, message).await?;
        self.put_idle(stream);
        Ok(reply)
    }

    /// Send `wire` once, on a new connection, where no reply to another query can wait, and
    /// read its reply. Only its QR bit is checked: the reply to an UPDATE may leave its zone
    /// section empty (RFC 2136 3.8), a server without UPDATE support may answer NOTIMP
    /// with another opcode, and the router gives the reply the client's ID.
    async fn relay_once(&self, wire: &[u8]) -> Result<Vec<u8>> {
        let framed = length_prefixed(wire)?;
        let mut stream = self.open().await?;
        let reply = exchange(&mut stream, &framed).await?;
        if reply.get(2).is_none_or(|flags| flags & 0x80 == 0) {
            anyhow::bail!("DOT reply is not a DNS response");
        }
        // Not kept for queries: a message such as a DSO one may leave state on it
        Ok(reply)
    }

    fn timed_out(&self) -> String {
        format!(
            "DOT query to {} timed out after {:?}",
            self.server, self.timeout
        )
    }
}

/// A message as DNS over TCP sends it: its length in two bytes, then the message. Built as
/// one buffer, so it goes out in one TLS record.
fn length_prefixed(wire: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(wire.len()).context("DNS query too long for DOT")?;
    let mut framed = Vec::with_capacity(2 + wire.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(wire);
    Ok(framed)
}

/// Ask `query` (`framed` on the wire, see `length_prefixed`) on `stream` and read its
/// reply. A reply
/// whose ID or question differs answers another query, such as a later frame of a
/// zone transfer, and fails: the connection is out of step and must not be reused.
async fn ask(stream: &mut TlsConnection, framed: &[u8], query: &Message) -> Result<Message> {
    let reply = Message::from_bytes(&exchange(stream, framed).await?)
        .context("Failed to parse DOT response")?;
    if reply.id() != query.id() || !same_questions(reply.queries(), query.queries()) {
        anyhow::bail!("DOT response does not answer the query sent");
    }
    Ok(reply)
}

/// Whether two question sections ask the same, ignoring name case and the root label.
fn same_questions(a: &[Query], b: &[Query]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(a, b)| {
            a.name().eq_ignore_root(b.name())
                && a.query_type() == b.query_type()
                && a.query_class() == b.query_class()
        })
}

/// Send one length-prefixed query on `stream` in one write and read the length-prefixed
/// reply.
async fn exchange(stream: &mut TlsConnection, framed: &[u8]) -> std::io::Result<Vec<u8>> {
    stream.write_all(framed).await?;
    stream.flush().await?;
    trace!("Sent DOT query ({} bytes)", framed.len());

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let mut reply = vec![0u8; u16::from_be_bytes(len_buf).into()];
    stream.read_exact(&mut reply).await?;
    trace!("Received DOT response ({} bytes)", reply.len());
    Ok(reply)
}

/// Trait alias for async read + write
trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}

#[async_trait]
impl UpstreamClient for DotClient {
    async fn query(&self, message: Message) -> Result<Message> {
        debug!(
            "[{}] DOT query for {:?}",
            self.name,
            message.queries().first().map(|q| q.name().to_string())
        );

        tokio::time::timeout(self.timeout, self.send_query(&message))
            .await
            .with_context(|| self.timed_out())?
    }

    async fn relay(&self, wire: Vec<u8>) -> Result<Vec<u8>> {
        debug!("[{}] DOT relay of a {}-byte message", self.name, wire.len());
        tokio::time::timeout(self.timeout, self.relay_once(&wire))
            .await
            .with_context(|| self.timed_out())?
    }

    fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::atomic::{AtomicUsize, Ordering};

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

    #[test]
    fn new_client_builds_tls_config() {
        assert!(
            DotClient::new(
                "quad9".to_string(),
                "9.9.9.9:853".to_string(),
                "dns.quad9.net".to_string(),
            )
            .is_ok()
        );
    }

    #[test]
    fn a_proxy_other_than_socks5_is_refused_instead_of_ignored() {
        let client = |url: &str| {
            let proxy = ProxyConfig {
                url: url.to_string(),
                outbound_ip: "203.0.113.1".parse().unwrap(),
                description: None,
            };
            DotClient::with_proxy(
                "quad9@p1".to_string(),
                "9.9.9.9:853".to_string(),
                "dns.quad9.net".to_string(),
                Some(&proxy),
            )
        };
        let error = client("http://127.0.0.1:8080").err().unwrap();
        assert!(error.to_string().contains("quad9@p1"), "{error}");
        assert!(client("https://127.0.0.1:8080").is_err());
        assert!(client("socks5://127.0.0.1:1080").is_ok());
    }

    #[test]
    fn a_socks5_url_is_split_into_its_address_and_decoded_credentials() {
        let proxy = Socks5Proxy::parse("socks5://alice:p%40ss%3Aw@127.0.0.1:1080").unwrap();
        assert_eq!(proxy.addr, "127.0.0.1:1080");
        assert_eq!(
            proxy.credentials,
            Some(("alice".to_string(), "p@ss:w".to_string()))
        );

        let proxy = Socks5Proxy::parse("socks5://[::1]:1080").unwrap();
        assert_eq!(
            (proxy.addr.as_str(), proxy.credentials),
            ("[::1]:1080", None)
        );

        let proxy = Socks5Proxy::parse("socks5://bob:50%off%+f@127.0.0.1:1080").unwrap();
        assert_eq!(proxy.credentials.unwrap().1, "50%off%+f");

        let proxy = Socks5Proxy::parse("socks5://127.0.0.1").unwrap();
        assert_eq!(proxy.addr, "127.0.0.1:1080");

        let error = Socks5Proxy::parse("socks5://alice:secret@127.0.0.1:99999")
            .err()
            .unwrap();
        assert!(!format!("{error:#}").contains("secret"), "{error:#}");
        for url in [
            "socks5://alice@127.0.0.1:1080",
            "socks5://:pw@127.0.0.1:1080",
            "socks5://u:%FF@127.0.0.1:1080",
        ] {
            assert!(Socks5Proxy::parse(url).is_err(), "{url}");
        }
    }

    #[test]
    fn query_goes_out_with_its_length_in_front() {
        let query = create_test_query("example.com");
        let wire = query.to_vec().unwrap();
        let framed = length_prefixed(&wire).unwrap();
        assert_eq!(
            framed[..2],
            u16::try_from(wire.len()).unwrap().to_be_bytes()
        );
        assert_eq!(framed[2..], wire);
    }

    /// What the local DoT server does after it answers a query.
    #[derive(Clone, Copy, PartialEq)]
    enum AfterReply {
        /// Wait for the next query on the same connection
        KeepOpen,
        /// Close the connection, the way a server drops an idle connection
        Close,
        /// Send the reply a second time, like the later frames of a zone transfer
        RepeatReply,
    }

    /// A local DoT server for `dot.test` that answers every query with an empty reply,
    /// then does `after_reply`. It answers an UPDATE as a resolver without UPDATE support
    /// may: NOTIMP, opcode QUERY, and an empty question section. Returns its address and a count of accepted connections.
    async fn local_dot_server(after_reply: AfterReply) -> (String, Arc<AtomicUsize>) {
        let cert = CertificateDer::from_pem_slice(include_bytes!("testdata/dot.crt")).unwrap();
        let key = PrivateKeyDer::from_pem_slice(include_bytes!("testdata/dot.key")).unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accepted = Arc::new(AtomicUsize::new(0));

        let count = accepted.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let mut tls = acceptor.accept(tcp).await.unwrap();
                    loop {
                        let mut len = [0u8; 2];
                        if tls.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut query = vec![0u8; u16::from_be_bytes(len).into()];
                        tls.read_exact(&mut query).await.unwrap();
                        let mut reply = Message::from_vec(&query).unwrap();
                        reply.set_message_type(MessageType::Response);
                        if reply.op_code() == OpCode::Update {
                            reply.take_queries();
                            reply.set_op_code(OpCode::Query);
                            reply.set_response_code(ResponseCode::NotImp);
                        }
                        let mut reply = reply.to_vec().unwrap();
                        reply.splice(0..0, (reply.len() as u16).to_be_bytes());
                        tls.write_all(&reply).await.unwrap();
                        if after_reply == AfterReply::RepeatReply {
                            tls.write_all(&reply).await.unwrap();
                        }
                        if after_reply == AfterReply::Close {
                            tls.shutdown().await.unwrap();
                            return;
                        }
                    }
                });
            }
        });
        (addr, accepted)
    }

    /// A client for the local server, trusting its test CA.
    fn local_client(server: String) -> DotClient {
        let mut client =
            DotClient::new("local".to_string(), server, "dot.test".to_string()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(include_bytes!("testdata/ca.crt")).unwrap())
            .unwrap();
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.tls_connector = TlsConnector::from(Arc::new(config));
        client
    }

    #[tokio::test]
    async fn sequential_queries_reuse_one_connection() {
        let (server, accepted) = local_dot_server(AfterReply::KeepOpen).await;
        let client = local_client(server);

        for domain in ["a.example.com", "b.example.com", "c.example.com"] {
            let response = client.query(create_test_query(domain)).await.unwrap();
            assert_eq!(
                response.queries()[0].name().to_string(),
                format!("{domain}.")
            );
        }

        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_second_burst_of_16_concurrent_queries_reuses_the_first_bursts_connections() {
        let (server, accepted) = local_dot_server(AfterReply::KeepOpen).await;
        let client = Arc::new(local_client(server));

        let mut opened = Vec::new();
        for _ in 0..2 {
            let mut burst = tokio::task::JoinSet::new();
            for i in 0..16 {
                let client = client.clone();
                let query = create_test_query(&format!("q{i}.example.com"));
                burst.spawn(async move { client.query(query).await });
            }
            while let Some(reply) = burst.join_next().await {
                reply.unwrap().unwrap();
            }
            opened.push(accepted.load(Ordering::SeqCst));
        }

        // Every connection the first burst opened was kept, so the second opened none
        assert_eq!(opened[1], opened[0]);
    }

    #[tokio::test]
    async fn query_on_a_connection_the_server_closed_retries_on_a_new_one() {
        let (server, accepted) = local_dot_server(AfterReply::Close).await;
        let client = local_client(server);

        client
            .query(create_test_query("a.example.com"))
            .await
            .unwrap();
        let response = client
            .query(create_test_query("b.example.com"))
            .await
            .unwrap();

        assert_eq!(response.queries()[0].name().to_string(), "b.example.com.");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_relayed_update_goes_on_a_new_connection_and_its_reply_comes_back_as_sent() {
        let (server, accepted) = local_dot_server(AfterReply::KeepOpen).await;
        let client = local_client(server);

        client
            .query(create_test_query("a.example.com"))
            .await
            .unwrap();
        let mut update = create_test_query("example.com");
        update.set_op_code(OpCode::Update);
        let reply = client.relay(update.to_vec().unwrap()).await.unwrap();

        // NOTIMP with opcode QUERY and no question: taken as the reply all the same
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(
            (reply.id(), reply.response_code(), reply.queries().len()),
            (1234, ResponseCode::NotImp, 0)
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_relays_connection_is_not_kept_for_queries() {
        let (server, accepted) = local_dot_server(AfterReply::KeepOpen).await;
        let client = local_client(server);
        let mut update = create_test_query("example.com");
        update.set_op_code(OpCode::Update);

        client.relay(update.to_vec().unwrap()).await.unwrap();
        client
            .query(create_test_query("a.example.com"))
            .await
            .unwrap();

        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn reply_left_over_from_an_earlier_query_is_not_taken_as_the_answer() {
        let (server, accepted) = local_dot_server(AfterReply::RepeatReply).await;
        let client = local_client(server);

        client
            .query(create_test_query("a.example.com"))
            .await
            .unwrap();
        let response = client
            .query(create_test_query("b.example.com"))
            .await
            .unwrap();

        assert_eq!(response.queries()[0].name().to_string(), "b.example.com.");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn query_times_out_when_the_server_never_replies() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap().to_string();
        // Accept connections and hold them open without ever answering the TLS handshake.
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let mut client =
            DotClient::new("stalled".to_string(), server, "stalled.test".to_string()).unwrap();
        client.timeout = Duration::from_millis(200);

        let error = client
            .query(create_test_query("example.com"))
            .await
            .unwrap_err();

        assert!(error.to_string().contains("timed out"), "{error:#}");
    }

    #[tokio::test]
    #[ignore] // Requires network access
    async fn test_dot_quad9() {
        let client = DotClient::new(
            "quad9".to_string(),
            "9.9.9.9:853".to_string(),
            "dns.quad9.net".to_string(),
        )
        .unwrap();

        let query = create_test_query("example.com");
        let response = client.query(query).await.unwrap();

        assert!(!response.answers().is_empty());
    }
}

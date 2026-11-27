//! Every HTTPS request Nimbra makes goes through an agent from here (ureq): certificates
//! checked as the system checks them (`tls::config`), no proxy taken from the environment,
//! no cookies, and statuses handed to the caller as answers rather than errors.
//!
//! A failure while looking up or connecting (TCP and the TLS handshake) is marked: nothing
//! of the request was written then, which is what `never_left` tells the senders.

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::time::{Duration as Budget, Instant as Moment};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, TcpConnector,
    Transport, TransportAdapter,
};
use ureq::{Agent, Error};

pub type Response = ureq::http::Response<ureq::Body>;

/// Looks up `host:port` for an agent that decides itself which addresses may be reached.
pub type Lookup = dyn Fn(&str) -> std::io::Result<Vec<SocketAddr>> + Send + Sync;

/// What an agent may do. Anything not set has no limit.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// Opening a connection, TLS handshake included.
    pub connect: Option<Duration>,
    /// How long a connected server may stay silent.
    pub read_stall: Option<Duration>,
    /// How long a connected server may go without taking more of what is sent.
    pub write_stall: Option<Duration>,
    /// Each request, from its lookup to the end of reading its body.
    pub total: Option<Duration>,
    pub redirects: u32,
    pub https_only: bool,
    /// Whether a connection is kept for the next request to the same host.
    pub keep_connections: bool,
    /// ureq's own when `None`.
    pub user_agent: Option<&'static str>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            connect: None,
            read_stall: None,
            write_stall: None,
            total: None,
            redirects: 5,
            https_only: false,
            keep_connections: true,
            user_agent: None,
        }
    }
}

/// An agent for requests that need nothing of their own: connections are kept for the next
/// request, and redirects followed.
pub fn shared() -> &'static Agent {
    static AGENT: OnceLock<Agent> = OnceLock::new();
    AGENT.get_or_init(|| agent(Settings::default()))
}

/// An agent looking hosts up as the system does.
pub fn agent(settings: Settings) -> Agent {
    Agent::with_parts(
        config(settings),
        Unsent(connector(crate::tls::config())),
        Unsent(DefaultResolver::default()),
    )
}

/// An agent that connects only to the addresses `lookup` returns, as it returned them: no
/// second lookup can swap one in.
pub fn agent_resolving(lookup: Arc<Lookup>, settings: Settings) -> Agent {
    Agent::with_parts(
        config(settings),
        Unsent(connector(crate::tls::config())),
        Unsent(Pinned(lookup)),
    )
}

fn config(settings: Settings) -> Config {
    let config = Agent::config_builder()
        .http_status_as_error(false)
        .proxy(None)
        .timeout_connect(settings.connect)
        .timeout_per_read(settings.read_stall)
        .timeout_per_write(settings.write_stall)
        .timeout_global(settings.total)
        .max_redirects(settings.redirects)
        .https_only(settings.https_only);
    let config = if settings.keep_connections {
        config
    } else {
        config.max_idle_connections(0)
    };
    match settings.user_agent {
        Some(user_agent) => config.user_agent(user_agent).build(),
        None => config.build(),
    }
}

fn connector(tls: Arc<ClientConfig>) -> impl Connector<(), Out = impl Transport> {
    ().chain(TcpConnector::default()).chain(Tls(tls))
}

/// A POST that is never redirected: following one would send it again, elsewhere. A 3xx
/// comes back as the answer.
pub fn post(agent: &Agent, url: &str) -> ureq::RequestBuilder<ureq::typestate::WithBody> {
    agent.post(url).config().max_redirects(0).build()
}

/// Whether a failed request certainly never left this Mac: it failed before a connection
/// was made, or was refused as it stood.
pub fn never_left(error: &Error) -> bool {
    match error {
        Error::Other(inner) => inner.is::<NotConnected>(),
        Error::BadUri(_)
        | Error::Http(_)
        | Error::HostNotFound
        | Error::RequireHttpsOnly(_)
        | Error::InvalidProxyUrl
        | Error::ConnectProxyFailed(_)
        | Error::TlsRequired => true,
        _ => false,
    }
}

/// Reads at most `limit` bytes of a body. `None` when there is more.
pub fn read_capped(reader: impl std::io::Read, limit: u64) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    reader.take(limit + 1).read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= limit).then_some(bytes))
}

/// A failure before the request could be written: no address, no connection, or a TLS
/// handshake that did not complete.
#[derive(Debug)]
struct NotConnected(Error);

impl fmt::Display for NotConnected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not connected: {}", self.0)
    }
}

impl std::error::Error for NotConnected {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

fn not_connected(error: Error) -> Error {
    Error::Other(Box::new(NotConnected(error)))
}

/// Marks whatever a resolver or connector fails with as `NotConnected`.
#[derive(Debug)]
struct Unsent<T>(T);

impl<C: Connector<()>> Connector<()> for Unsent<C> {
    type Out = C::Out;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<()>,
    ) -> Result<Option<Self::Out>, Error> {
        self.0.connect(details, chained).map_err(not_connected)
    }
}

impl<R: Resolver> Resolver for Unsent<R> {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, Error> {
        self.0.resolve(uri, config, timeout).map_err(not_connected)
    }
}

/// As many addresses as ureq keeps for a host.
const MOST_ADDRESSES: usize = 16;

struct Pinned(Arc<Lookup>);

impl fmt::Debug for Pinned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pinned")
    }
}

impl Resolver for Pinned {
    fn resolve(
        &self,
        uri: &Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, Error> {
        let (Some(scheme), Some(authority)) = (uri.scheme(), uri.authority()) else {
            return Err(Error::BadUri(uri.to_string()));
        };
        let netloc = DefaultResolver::host_and_port(scheme, authority)
            .ok_or_else(|| Error::BadUri(uri.to_string()))?;
        let mut found = self.empty();
        for address in (self.0)(&netloc)?.into_iter().take(MOST_ADDRESSES) {
            found.push(address);
        }
        if found.is_empty() {
            return Err(Error::HostNotFound);
        }
        Ok(found)
    }
}

/// TLS with its config: `tls::config` (the system's certificate checks) for every agent the
/// app makes.
struct Tls(Arc<ClientConfig>);

impl fmt::Debug for Tls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tls")
    }
}

impl<In: Transport> Connector<In> for Tls {
    type Out = Either<In, TlsTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, Error> {
        let Some(transport) = chained else {
            return Ok(None);
        };
        if !details.needs_tls() || transport.is_tls() {
            return Ok(Some(Either::A(transport)));
        }
        let host = details
            .uri
            .host()
            .ok_or_else(|| Error::BadUri(details.uri.to_string()))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let name =
            ServerName::try_from(host.to_string()).map_err(|_| Error::Tls("not a server name"))?;
        let mut connection = ClientConnection::new(self.0.clone(), name).map_err(tls_error)?;
        let mut socket = TransportAdapter::new(transport.boxed(), details.current_time.clone());
        socket.set_timeout(left_of(details));
        while connection.is_handshaking() {
            connection.complete_io(&mut socket)?;
        }
        Ok(Some(Either::B(TlsTransport {
            buffers: LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            stream: StreamOwned::new(connection, socket),
        })))
    }
}

/// What is left of the connect budget once the TCP connection is open: the handshake is
/// part of connecting.
fn left_of(details: &ConnectionDetails) -> NextTimeout {
    let mut timeout = details.timeout;
    if let (Budget::Exact(budget), Moment::Exact(now), Moment::Exact(start)) =
        (timeout.after, (details.current_time)(), details.now)
    {
        timeout.after = Budget::Exact(budget.saturating_sub(now.saturating_duration_since(start)));
    }
    timeout
}

fn tls_error(error: rustls::Error) -> Error {
    Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

struct TlsTransport {
    buffers: LazyBuffers,
    stream: StreamOwned<ClientConnection, TransportAdapter>,
}

impl fmt::Debug for TlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsTransport")
    }
}

impl Transport for TlsTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), Error> {
        use std::io::Write as _;
        self.stream.get_mut().set_timeout(timeout);
        self.stream.write_all(&self.buffers.output()[..amount])?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        use std::io::Read as _;
        self.stream.get_mut().set_timeout(timeout);
        let amount = self.stream.read(self.buffers.input_append_buf())?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_fake::{Reply, Server};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::TcpListener;
    use std::sync::Mutex;

    /// An HTTPS server on 127.0.0.1 presenting `leaf`, answering "secure" to every request
    /// that gets through the handshake, and counting them.
    fn serve_tls(
        leaf: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> (String, Arc<Mutex<usize>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let url = format!(
            "https://localhost:{}/",
            listener.local_addr().unwrap().port()
        );
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf], key)
                .unwrap(),
        );
        let served = Arc::new(Mutex::new(0));
        let count = served.clone();
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let Ok(tcp) = tcp else { return };
                let connection = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut stream = StreamOwned::new(connection, tcp);
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                    line.clear();
                }
                if line != "\r\n" {
                    continue;
                }
                *count.lock().unwrap() += 1;
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecure",
                );
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
        });
        (url, served)
    }

    fn agent_trusting(tls: Arc<ClientConfig>) -> Agent {
        Agent::with_parts(
            config(Settings::default()),
            Unsent(connector(tls)),
            Unsent(DefaultResolver::default()),
        )
    }

    #[test]
    fn https_from_an_unknown_authority_is_refused_before_anything_is_sent() {
        let (_, leaf, key) = crate::tls::tests::authority();
        let (url, served) = serve_tls(leaf, key);
        let error = agent_trusting(crate::tls::config())
            .get(&url)
            .call()
            .unwrap_err();
        assert!(
            never_left(&error) && *served.lock().unwrap() == 0,
            "{error}"
        );
    }

    #[test]
    fn https_from_a_trusted_authority_is_read() {
        let (ca, leaf, key) = crate::tls::tests::authority();
        let (url, _) = serve_tls(leaf, key);
        let tls = crate::tls::tests::trusting(vec![ca]);
        let mut response = agent_trusting(tls).get(&url).call().unwrap();
        assert_eq!(response.body_mut().read_to_string().unwrap(), "secure");
    }

    #[test]
    fn a_lookup_that_refuses_an_address_means_no_connection() {
        let server = Server::start(|_| Reply::ok("inside"));
        let url = server.base.replace("127.0.0.1", "localhost");
        let agent = agent_resolving(Arc::new(crate::rich::public_addresses), Settings::default());
        let error = agent.get(&url).call().unwrap_err();
        assert!(
            never_left(&error) && server.requests().is_empty(),
            "{error}"
        );
    }

    #[test]
    fn a_refused_connection_never_left() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        drop(listener);
        let error = shared().get(&url).call().unwrap_err();
        assert!(never_left(&error), "{error}");
    }

    #[test]
    fn a_reply_that_stalls_may_have_arrived() {
        let server = Server::start(|_| {
            let mut reply = Reply::ok(vec![b'x'; 64]);
            reply.drip = Some(std::time::Duration::from_secs(2));
            reply
        });
        let agent = agent(Settings {
            read_stall: Some(Duration::from_millis(200)),
            ..Settings::default()
        });
        let response = agent.get(&server.base).call().unwrap();
        let error = response
            .into_body()
            .read_to_vec()
            .expect_err("the stall timed out");
        assert!(!never_left(&error), "{error}");
    }

    #[test]
    fn a_body_at_the_cap_is_read() {
        assert_eq!(read_capped(&[7u8; 10][..], 10).unwrap(), Some(vec![7; 10]));
    }

    #[test]
    fn a_body_past_the_cap_is_refused() {
        assert_eq!(read_capped(&[7u8; 11][..], 10).unwrap(), None);
    }

    #[test]
    fn statuses_are_answers() {
        let server = Server::start(|_| Reply::status(503));
        let response = shared().get(&server.base).call().unwrap();
        assert_eq!(response.status().as_u16(), 503);
    }

    #[test]
    fn a_post_is_never_redirected() {
        let server = Server::start(|_| Reply::redirect("/elsewhere"));
        let response = post(shared(), &format!("{}/form", server.base))
            .send_form([("a", "b")])
            .unwrap();
        assert!(
            response.status().as_u16() == 302 && server.requests().len() == 1,
            "{} {}",
            response.status(),
            server.requests().len()
        );
    }

    #[test]
    fn redirects_stop_at_the_limit() {
        let server = Server::start(|r| {
            let n: u32 = r
                .line
                .rsplit('/')
                .next()
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            Reply::redirect(&format!("/{}", n + 1))
        });
        let result = shared().get(&format!("{}/0", server.base)).call();
        assert!(
            result.is_err()
                && server.requests().len() == Settings::default().redirects as usize + 1,
            "{}",
            server.requests().len()
        );
    }
}

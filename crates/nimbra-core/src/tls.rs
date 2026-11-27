//! TLS connections to mail servers (IMAP and SMTP), with rustls: the same TLS library and
//! crypto (ring) as the HTTPS requests to Gmail.
//!
//! Certificates are checked by the system (`rustls-platform-verifier`): on the Mac by its
//! trust settings, so a company's own certificate authority installed on the Mac is trusted,
//! a distrusted one is not, and revocation is checked as Safari checks it. Always against the
//! host name asked for; there is no setting to turn that off.

use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::mail::Offline;

/// How long a connection may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a server may stay silent once it is connected.
const IO_TIMEOUT: Duration = Duration::from_secs(60);

pub type TlsStream = StreamOwned<ClientConnection, TcpStream>;

/// The checks for every TLS connection: mail servers, and every HTTPS request (`net`).
pub(crate) fn config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| client_config(test_roots())).clone()
}

/// Development builds only: more roots (a test server's own CA) from NIMBRA_TEST_CA. A
/// release build trusts only what the system does.
fn test_roots() -> Vec<CertificateDer<'static>> {
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("NIMBRA_TEST_CA") {
        use rustls::pki_types::pem::PemObject as _;
        if let Ok(certs) = CertificateDer::pem_file_iter(&path) {
            return certs.flatten().collect();
        }
    }
    Vec::new()
}

/// Checks certificates as the system does, with `extra` roots trusted as well. Should the
/// system's verifier not start, Mozilla's roots built into the app check them instead:
/// never nothing.
fn client_config(extra: Vec<CertificateDer<'static>>) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions");
    let config =
        match rustls_platform_verifier::Verifier::new_with_extra_roots(extra.clone(), provider) {
            Ok(verifier) => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth(),
            Err(error) => {
                eprintln!("nimbra: the system's certificate check is unavailable ({error})");
                let mut roots = RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                for cert in extra {
                    let _ = roots.add(cert);
                }
                builder.with_root_certificates(roots).with_no_client_auth()
            }
        };
    Arc::new(config)
}

/// A plain TCP connection, with timeouts. Not being able to reach the server at all is
/// `Offline`: no network, most likely (or a wrong host, which setting up an account checks).
pub fn tcp(host: &str, port: u16) -> Result<TcpStream> {
    if !crate::servers::is_host(host) {
        bail!("unexpected server name");
    }
    let addresses: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|_| anyhow!(Offline))
        .with_context(|| format!("looking up {host}"))?
        .collect();
    let mut last = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(stream) => {
                stream.set_read_timeout(Some(IO_TIMEOUT))?;
                stream.set_write_timeout(Some(IO_TIMEOUT))?;
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Err(error) => last = Some(error),
        }
    }
    Err(anyhow!(Offline)).context(format!(
        "connecting to {host}:{port}{}",
        last.map(|e| format!(" ({e})")).unwrap_or_default()
    ))
}

/// Makes a connection secure: the TLS handshake, done now so that a certificate that does
/// not check out is said at once rather than on the first read.
pub fn upgrade(tcp: TcpStream, host: &str) -> Result<TlsStream> {
    upgrade_with(tcp, host, config())
}

fn upgrade_with(tcp: TcpStream, host: &str, config: Arc<ClientConfig>) -> Result<TlsStream> {
    let name = ServerName::try_from(host.to_string()).context("unexpected server name")?;
    let connection = ClientConnection::new(config, name)?;
    let mut stream = StreamOwned::new(connection, tcp);
    while stream.conn.is_handshaking() {
        if let Err(error) = stream.conn.complete_io(&mut stream.sock) {
            return Err(handshake_error(error, host));
        }
    }
    Ok(stream)
}

/// TLS from the first byte.
pub fn connect(host: &str, port: u16) -> Result<TlsStream> {
    upgrade(tcp(host, port)?, host)
}

fn handshake_error(error: io::Error, host: &str) -> anyhow::Error {
    let tls = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match tls {
        Some(rustls::Error::InvalidCertificate(why)) => anyhow!(
            "{host}’s certificate could not be verified ({why:?}), so Nimbra did not connect."
        ),
        Some(other) => anyhow!("A secure connection to {host} could not be made ({other})."),
        None => anyhow!(Offline).context(format!("connecting securely to {host}: {error}")),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::pki_types::PrivateKeyDer;
    use std::net::TcpListener;

    /// A config that trusts what the system does, and `extra` as well.
    pub(crate) fn trusting(extra: Vec<CertificateDer<'static>>) -> Arc<ClientConfig> {
        client_config(extra)
    }

    /// A certificate authority made for the test, and a server certificate for localhost
    /// it signed.
    pub(crate) fn authority() -> (
        CertificateDer<'static>,
        CertificateDer<'static>,
        PrivateKeyDer<'static>,
    ) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        (
            ca_cert.der().clone(),
            leaf.der().clone(),
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
    }

    /// A local TLS server presenting `leaf` to one client.
    fn serve(leaf: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> TcpStream {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf], key)
                .unwrap(),
        );
        std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let connection = rustls::ServerConnection::new(config).unwrap();
            let mut stream = StreamOwned::new(connection, tcp);
            while stream.conn.is_handshaking() {
                if stream.conn.complete_io(&mut stream.sock).is_err() {
                    return;
                }
            }
        });
        let tcp = TcpStream::connect(address).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp
    }

    #[test]
    fn a_certificate_from_an_authority_nobody_trusts_is_refused() {
        let (_, leaf, key) = authority();
        let refused = upgrade_with(serve(leaf, key), "localhost", client_config(Vec::new()));
        let error = refused.err().unwrap().to_string();
        assert!(error.contains("could not be verified"), "{error}");
    }

    #[test]
    fn a_certificate_from_a_trusted_authority_is_accepted() {
        let (ca, leaf, key) = authority();
        assert!(upgrade_with(serve(leaf, key), "localhost", client_config(vec![ca])).is_ok());
    }

    #[test]
    fn a_trusted_certificate_for_another_name_is_refused() {
        let (ca, leaf, key) = authority();
        let refused = upgrade_with(
            serve(leaf, key),
            "mail.example.com",
            client_config(vec![ca]),
        );
        assert!(refused.is_err());
    }
}

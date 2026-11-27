//! The one way Nimbra downloads from a host that mail named: an email's remote images
//! (`rich::fetch_image`) and sender pictures. https to a named public host only
//! (`rich::image_url`), every address it resolves to checked and connected to as checked
//! (no second lookup can swap them), certificates checked by the system (`tls`), redirects
//! followed by hand and checked again, a size cap, a stall timeout and an overall deadline.
//! No cookies, no Referer, and a User-Agent that says nothing about the Mac or the user.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};

const MAX_REDIRECTS: usize = 3;
const STALL: Duration = Duration::from_secs(10);
const USER_AGENT: &str = "Nimbra";

/// Who may be connected to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// The app: https, public hosts only.
    Public,
    /// Tests: http on 127.0.0.1 only.
    #[cfg(test)]
    Loopback,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub bytes: u64,
    /// The whole exchange, redirects and body included.
    pub deadline: Duration,
}

impl Limits {
    pub fn new(bytes: u64) -> Self {
        Limits {
            bytes,
            deadline: Duration::from_secs(20),
        }
    }
}

/// The server answered with an error status (other than 404 and 410).
#[derive(Debug)]
pub struct Refused(pub u16);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the image's server answered {}", self.0)
    }
}

impl std::error::Error for Refused {}

#[derive(Debug, PartialEq, Eq)]
pub enum Fetched {
    Body(Vec<u8>),
    /// 404 or 410: there is none, which may be kept as an answer.
    NotFound,
}

/// GETs `url`. Any other status than 2xx, 404 and 410 is an error, as is anything that
/// breaks the rules above.
pub fn get(url: &str, accept: &str, limits: Limits, policy: Policy) -> Result<Fetched> {
    let deadline = Instant::now() + limits.deadline;
    let mut url = checked(url, policy)?;
    let lookup = Arc::new(move |netloc: &str| resolve(netloc, policy));
    let agent = crate::net::agent_resolving(
        lookup,
        crate::net::Settings {
            connect: Some(STALL),
            read_stall: Some(STALL),
            redirects: 0,
            https_only: policy == Policy::Public,
            user_agent: Some(USER_AGENT),
            ..crate::net::Settings::default()
        },
    );
    let mut redirects = 0;
    let response = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!("the image took too long");
        }
        let Ok(response) = agent
            .get(url.as_str())
            .header("Accept", accept)
            .config()
            .timeout_global(Some(left))
            .build()
            .call()
        else {
            bail!("the image could not be loaded");
        };
        match response.status().as_u16() {
            404 | 410 => return Ok(Fetched::NotFound),
            300..=399 => {}
            code @ 400.. => return Err(Refused(code).into()),
            _ => break response,
        }
        redirects += 1;
        if redirects > MAX_REDIRECTS {
            bail!("the image was redirected too often");
        }
        let location = response
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| anyhow!("a redirect without a place"))?;
        url = checked(url.join(location)?.as_str(), policy)?;
    };
    let reader = Within {
        inner: response.into_body().into_reader(),
        deadline,
    };
    match crate::net::read_capped(reader, limits.bytes)? {
        Some(bytes) => Ok(Fetched::Body(bytes)),
        None => bail!("the image is too large"),
    }
}

fn checked(url: &str, policy: Policy) -> Result<url::Url> {
    match policy {
        Policy::Public => crate::rich::image_url(url),
        #[cfg(test)]
        Policy::Loopback => {
            let parsed = url::Url::parse(url)?;
            if parsed.host_str() != Some("127.0.0.1") {
                bail!("tests only reach this machine");
            }
            Ok(parsed)
        }
    }
}

fn resolve(netloc: &str, policy: Policy) -> std::io::Result<Vec<std::net::SocketAddr>> {
    match policy {
        Policy::Public => crate::rich::public_addresses(netloc),
        #[cfg(test)]
        Policy::Loopback => {
            use std::net::ToSocketAddrs as _;
            Ok(netloc
                .to_socket_addrs()?
                .filter(|a| a.ip().is_loopback())
                .collect())
        }
    }
}

/// A body that stops at the deadline, however slowly it keeps arriving.
struct Within<R> {
    inner: R,
    deadline: Instant,
}

impl<R: std::io::Read> std::io::Read for Within<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if Instant::now() > self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the image took too long",
            ));
        }
        self.inner.read(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_fake::{Reply, Server};

    fn loopback(server: &Server, path: &str, limits: Limits) -> Result<Fetched> {
        get(
            &format!("{}{path}", server.base),
            "image/*",
            limits,
            Policy::Loopback,
        )
    }

    #[test]
    fn a_body_is_returned() {
        let server = Server::start(|_| Reply::ok("picture"));
        assert_eq!(
            loopback(&server, "/a", Limits::new(100)).unwrap(),
            Fetched::Body(b"picture".to_vec())
        );
    }

    #[test]
    fn not_found_is_an_answer() {
        let server = Server::start(|_| Reply::status(404));
        assert_eq!(
            loopback(&server, "/a", Limits::new(100)).unwrap(),
            Fetched::NotFound
        );
    }

    #[test]
    fn a_server_error_is_an_error() {
        let server = Server::start(|_| Reply::status(503));
        assert!(loopback(&server, "/a", Limits::new(100)).is_err());
    }

    #[test]
    fn the_app_refuses_this_machine() {
        let server = Server::start(|_| Reply::ok("picture"));
        let url = format!("{}/a", server.base.replace("http://", "https://"));
        assert!(get(&url, "image/*", Limits::new(100), Policy::Public).is_err());
    }

    #[test]
    fn the_app_refuses_plain_http() {
        assert!(
            get(
                "http://example.com/a.png",
                "image/*",
                Limits::new(100),
                Policy::Public
            )
            .is_err()
        );
    }

    #[test]
    fn the_app_refuses_an_ip_literal() {
        assert!(
            get(
                "https://93.184.216.34/a.png",
                "image/*",
                Limits::new(100),
                Policy::Public
            )
            .is_err()
        );
    }

    #[test]
    fn a_redirect_is_followed() {
        let server = Server::start(|r| {
            if r.line.ends_with("/first") {
                Reply::redirect("/second")
            } else {
                Reply::ok("second")
            }
        });
        assert_eq!(
            loopback(&server, "/first", Limits::new(100)).unwrap(),
            Fetched::Body(b"second".to_vec())
        );
    }

    #[test]
    fn a_redirect_elsewhere_is_checked_again_and_refused() {
        let server = Server::start(|_| Reply::redirect("http://10.0.0.1/inside"));
        assert!(loopback(&server, "/a", Limits::new(100)).is_err());
    }

    #[test]
    fn a_redirect_to_a_private_address_is_never_followed() {
        let server = Server::start(|_| Reply::redirect("http://192.168.1.1/inside"));
        let result = loopback(&server, "/a", Limits::new(100));
        assert!(
            result.is_err() && server.requests().len() == 1,
            "{}",
            server.requests().len()
        );
    }

    fn gzipped(body: &[u8]) -> Reply {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(body).unwrap();
        let mut reply = Reply::ok(encoder.finish().unwrap());
        reply
            .headers
            .push(("Content-Encoding".into(), "gzip".into()));
        reply
    }

    #[test]
    fn a_compressed_body_is_read_unpacked() {
        let server = Server::start(|_| gzipped(&[b'x'; 1000]));
        assert_eq!(
            loopback(&server, "/a", Limits::new(1000)).unwrap(),
            Fetched::Body(vec![b'x'; 1000])
        );
    }

    #[test]
    fn a_compressed_body_over_the_cap_once_unpacked_is_refused() {
        let server = Server::start(|_| gzipped(&[b'x'; 100_000]));
        assert!(loopback(&server, "/a", Limits::new(1000)).is_err());
    }

    #[test]
    fn a_fourth_redirect_is_refused() {
        let server = Server::start(|r| {
            let n: u32 = r
                .line
                .rsplit('/')
                .next()
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            Reply::redirect(&format!("/{}", n + 1))
        });
        let result = loopback(&server, "/0", Limits::new(100));
        assert!(
            result.is_err() && server.requests().len() == MAX_REDIRECTS + 1,
            "{}",
            server.requests().len()
        );
    }

    #[test]
    fn a_body_over_the_cap_is_refused() {
        let server = Server::start(|_| Reply::ok(vec![b'x'; 101]));
        assert!(loopback(&server, "/a", Limits::new(100)).is_err());
    }

    #[test]
    fn a_slow_drip_stops_at_the_deadline() {
        let server = Server::start(|_| {
            let mut reply = Reply::ok(vec![b'x'; 16 * 40]);
            reply.drip = Some(Duration::from_millis(50));
            reply
        });
        let started = Instant::now();
        let limits = Limits {
            bytes: 10_000,
            deadline: Duration::from_millis(500),
        };
        let result = loopback(&server, "/a", limits);
        assert!(result.is_err() && started.elapsed() < Duration::from_millis(1500));
    }

    #[test]
    fn nothing_about_the_user_is_sent() {
        let server = Server::start(|_| Reply::ok("x"));
        loopback(&server, "/a", Limits::new(100)).unwrap();
        let request = &server.requests()[0];
        assert_eq!(
            (
                request.header("cookie"),
                request.header("referer"),
                request.header("user-agent")
            ),
            (None, None, Some(USER_AGENT))
        );
    }
}

//! Whether a message really is from the domain in its From line, as the receiving server
//! recorded it in `Authentication-Results` (RFC 8601).
//!
//! Anyone can write that header, so only the topmost one is read, and only where the
//! account's provider is known to add its own above whatever the sender wrote: Gmail, whose
//! servers sign theirs `mx.google.com`. Every other server gives `Unknown`.

use serde::{Deserialize, Serialize};

/// The longest header read; anything longer is not trusted.
const LIMIT: usize = 8 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Auth {
    /// DMARC (or, where the domain publishes none, DKIM) passed for the From domain.
    Pass,
    /// Authentication failed: the sender is likely forged.
    Fail,
    #[default]
    Unknown,
}

/// Whose `Authentication-Results` is believed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trusted {
    Google,
}

/// The verdict for a message, from its topmost `Authentication-Results` header and its From.
pub fn verdict(trusted: Trusted, topmost: Option<&str>, from: &str) -> Auth {
    let Some((domain, results)) = results_of(trusted, topmost, from) else {
        return Auth::Unknown;
    };
    let dmarc: Vec<&Resinfo> = results
        .iter()
        .filter(|r| r.method == "dmarc" && r.is_about("header.from", &domain))
        .collect();
    if dmarc.iter().any(|r| r.result == "fail") {
        return Auth::Fail;
    }
    if dmarc.iter().any(|r| r.result == "pass") {
        return Auth::Pass;
    }
    if results.iter().any(|r| r.method == "dmarc") {
        return Auth::Unknown;
    }
    let dkim = |r: &&Resinfo| {
        r.method == "dkim" && (r.is_about("header.d", &domain) || r.is_about("header.i", &domain))
    };
    if results.iter().filter(dkim).any(|r| r.result == "pass") {
        return Auth::Pass;
    }
    let passed = |method: &str| {
        results
            .iter()
            .any(|r| r.method == method && r.result == "pass")
    };
    let failed = |method: &str| {
        results
            .iter()
            .any(|r| r.method == method && matches!(r.result.as_str(), "fail" | "softfail"))
    };
    if failed("spf") && failed("dkim") && !passed("spf") && !passed("dkim") {
        return Auth::Fail;
    }
    Auth::Unknown
}

/// The From domain, when the trusted server's topmost header says DMARC passed for it and
/// nothing there says it failed. DKIM alone is not enough: this is the domain's own policy,
/// as a brand logo needs (`bimi`).
pub fn dmarc_domain(trusted: Trusted, topmost: Option<&str>, from: &str) -> Option<String> {
    let (domain, results) = results_of(trusted, topmost, from)?;
    let mut dmarc = results
        .iter()
        .filter(|r| r.method == "dmarc" && r.is_about("header.from", &domain))
        .peekable();
    dmarc.peek()?;
    dmarc.all(|r| r.result == "pass").then_some(domain)
}

/// The From address's domain and the results in the header, when the header is the trusted
/// server's own and within the limit.
fn results_of(
    trusted: Trusted,
    topmost: Option<&str>,
    from: &str,
) -> Option<(String, Vec<Resinfo>)> {
    let server = match trusted {
        Trusted::Google => "mx.google.com",
    };
    let header = topmost.filter(|h| h.len() <= LIMIT)?;
    let domain = domain_of(from)?;
    let text = without_comments(header).to_ascii_lowercase();
    let mut parts = text.split(';');
    let id = parts.next().unwrap_or("").split_whitespace().next();
    if id != Some(server) {
        return None;
    }
    Some((domain, parts.filter_map(Resinfo::parse).collect()))
}

/// The domain of a From line's address, lowercased.
fn domain_of(from: &str) -> Option<String> {
    let address = crate::mail::address_of(from).trim().to_lowercase();
    if !crate::mail::is_address(&address) {
        return None;
    }
    let (_, domain) = address.rsplit_once('@')?;
    Some(domain.to_string())
}

/// One `method=result` with its `ptype.property=value` pairs.
struct Resinfo {
    method: String,
    result: String,
    properties: Vec<(String, String)>,
}

impl Resinfo {
    fn parse(text: &str) -> Option<Self> {
        // `a = b` and `a=b` alike: join the equals signs to their neighbours first.
        let joined = text.split('=').map(str::trim).collect::<Vec<_>>().join("=");
        let mut words = joined.split_whitespace();
        let (method, result) = words.next()?.split_once('=')?;
        let method = method.split('/').next().unwrap_or(method);
        let properties = words
            .filter_map(|word| word.split_once('='))
            .map(|(k, v)| (k.to_string(), v.trim_matches('"').to_string()))
            .collect();
        Some(Resinfo {
            method: method.to_string(),
            result: result.to_string(),
            properties,
        })
    }

    fn property(&self, name: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Whether `property` names `domain` (an address's domain for `header.i`).
    fn is_about(&self, property: &str, domain: &str) -> bool {
        self.property(property)
            .map(|value| value.rsplit('@').next().unwrap_or(value))
            .is_some_and(|value| value.trim_end_matches('.') == domain)
    }
}

/// The header without its comments (in parentheses, nested, with `\` escapes), each
/// replaced by a space. Quoted strings are kept as they are.
fn without_comments(header: &str) -> String {
    let mut out = String::with_capacity(header.len());
    let (mut depth, mut quoted, mut escaped) = (0usize, false, false);
    for c in header.chars() {
        if escaped {
            escaped = false;
            if depth == 0 {
                out.push(c);
            }
            continue;
        }
        match c {
            '\\' => {
                escaped = true;
                if depth == 0 {
                    out.push(c);
                }
            }
            '"' if depth == 0 => {
                quoted = !quoted;
                out.push(c);
            }
            '(' if !quoted => depth += 1,
            ')' if !quoted && depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    out.push(' ');
                }
            }
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const GITHUB: &str = "mx.google.com;\r\n       dkim=pass header.i=@github.com header.s=pf2023 header.b=AbCd;\r\n       spf=pass (google.com: domain of noreply@github.com designates 192.30.252.1 as permitted sender) smtp.mailfrom=noreply@github.com;\r\n       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=github.com";

    #[test]
    fn gmail_dmarc_pass_for_the_from_domain_is_a_pass() {
        assert_eq!(
            verdict(Trusted::Google, Some(GITHUB), "GitHub <noreply@github.com>"),
            Auth::Pass
        );
    }

    #[test]
    fn dmarc_pass_for_another_domain_is_not_a_pass() {
        assert_eq!(
            verdict(Trusted::Google, Some(GITHUB), "noreply@github.co"),
            Auth::Unknown
        );
    }

    #[test]
    fn dmarc_fail_is_a_fail() {
        let header = "mx.google.com; spf=softfail smtp.mailfrom=boss@company.com; dmarc=fail (p=NONE) header.from=company.com";
        assert_eq!(
            verdict(Trusted::Google, Some(header), "boss@company.com"),
            Auth::Fail
        );
    }

    #[test]
    fn a_header_from_another_server_on_top_is_unknown() {
        let forged = "mx.goggle.com; dmarc=pass header.from=bank.com";
        assert_eq!(
            verdict(Trusted::Google, Some(forged), "alerts@bank.com"),
            Auth::Unknown
        );
    }

    #[test]
    fn no_header_is_unknown() {
        assert_eq!(
            verdict(Trusted::Google, None, "noreply@github.com"),
            Auth::Unknown
        );
    }

    #[test]
    fn dkim_pass_for_the_from_domain_counts_without_dmarc() {
        let header = "mx.google.com; dkim=pass header.d=northwind.studio header.s=s1; spf=neutral smtp.mailfrom=x@y.org";
        assert_eq!(
            verdict(Trusted::Google, Some(header), "mira@northwind.studio"),
            Auth::Pass
        );
    }

    #[test]
    fn dkim_pass_for_a_third_party_domain_does_not_count() {
        let header = "mx.google.com; dkim=pass header.d=sendgrid.net; spf=pass smtp.mailfrom=bounce@sendgrid.net";
        assert_eq!(
            verdict(Trusted::Google, Some(header), "ceo@company.com"),
            Auth::Unknown
        );
    }

    #[test]
    fn spf_and_dkim_both_failing_without_dmarc_is_a_fail() {
        let header = "mx.google.com; dkim=fail header.d=company.com; spf=fail smtp.mailfrom=boss@company.com";
        assert_eq!(
            verdict(Trusted::Google, Some(header), "boss@company.com"),
            Auth::Fail
        );
    }

    #[test]
    fn comments_cannot_smuggle_a_result() {
        let header = "mx.google.com; dmarc=fail (; dmarc=pass header.from=company.com) header.from=company.com";
        assert_eq!(
            verdict(Trusted::Google, Some(header), "boss@company.com"),
            Auth::Fail
        );
    }

    #[test]
    fn nested_comments_are_removed() {
        let header =
            "mx.google.com (a (nested) comment); dmarc=pass (p=REJECT (x)) header.from=github.com";
        assert_eq!(
            verdict(Trusted::Google, Some(header), "noreply@github.com"),
            Auth::Pass
        );
    }

    #[test]
    fn letter_case_and_spacing_do_not_matter() {
        let header = "  MX.Google.COM ;DMARC = Pass header.From = GitHub.com ";
        assert_eq!(
            verdict(Trusted::Google, Some(header), "noreply@github.com"),
            Auth::Pass
        );
    }

    #[test]
    fn an_oversized_header_is_unknown() {
        let header = format!(
            "mx.google.com; dmarc=pass header.from=github.com; x={}",
            "a".repeat(LIMIT)
        );
        assert_eq!(
            verdict(Trusted::Google, Some(&header), "noreply@github.com"),
            Auth::Unknown
        );
    }

    #[test]
    fn a_pass_and_a_fail_for_the_domain_is_a_fail() {
        let header =
            "mx.google.com; dmarc=pass header.from=company.com; dmarc=fail header.from=company.com";
        assert_eq!(
            verdict(Trusted::Google, Some(header), "boss@company.com"),
            Auth::Fail
        );
    }

    #[test]
    fn a_brand_domain_needs_dmarc_to_pass_for_the_from_domain() {
        assert_eq!(
            dmarc_domain(Trusted::Google, Some(GITHUB), "GitHub <noreply@github.com>"),
            Some("github.com".into())
        );
        let dkim_only = "mx.google.com; dkim=pass header.d=northwind.studio header.s=s1";
        assert_eq!(
            dmarc_domain(Trusted::Google, Some(dkim_only), "mira@northwind.studio"),
            None
        );
        assert_eq!(
            dmarc_domain(Trusted::Google, Some(GITHUB), "security@paypal.com"),
            None
        );
    }

    #[test]
    fn a_brand_domain_is_never_taken_from_another_servers_header() {
        let other = "mx.example.net; dmarc=pass header.from=github.com";
        assert_eq!(
            dmarc_domain(Trusted::Google, Some(other), "noreply@github.com"),
            None
        );
        let comment = "mx.example.net (mx.google.com); dmarc=pass header.from=github.com";
        assert_eq!(
            dmarc_domain(Trusted::Google, Some(comment), "noreply@github.com"),
            None
        );
    }

    #[test]
    fn a_brand_domain_with_a_dmarc_fail_beside_its_pass_is_refused() {
        let header =
            "mx.google.com; dmarc=pass header.from=company.com; dmarc=fail header.from=company.com";
        assert_eq!(
            dmarc_domain(Trusted::Google, Some(header), "boss@company.com"),
            None
        );
    }
}

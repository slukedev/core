//! The mail account's own contacts: Google (the People API: contacts and "Other contacts",
//! the people written to) and Microsoft (Outlook contacts, through Graph). Turned on per
//! account, as each needs its own consent.
//!
//! The whole list is synced into the account's encrypted store (`contact-index`) at most
//! once a day, Google's with sync tokens. Photos are fetched only for senders shown, and
//! kept as our own small copy (`pictures::disk::Key::Account`).

use std::collections::BTreeMap;

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use super::Contact;

/// The store record of an account's contacts.
pub const RECORD: &str = "contact-index";
pub const GOOGLE: &str = "https://people.googleapis.com/v1";
pub const GRAPH: &str = "https://graph.microsoft.com/v1.0";
/// Synced again after a day.
pub const DAILY: i64 = 24 * 60 * 60;
/// Google's sync tokens last 7 days; a full listing comes before that.
const FULL: i64 = 6 * 24 * 60 * 60;
/// Pages read per list at most (1,000 people each).
const PAGES: usize = 50;
/// The largest page read.
pub const PAGE_LIMIT: u64 = 8 * 1024 * 1024;

/// An answer from the account's API.
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

/// GETs with the account's own sign-in. Blocking.
pub trait Api: Send + Sync {
    fn get(&self, url: &str) -> Result<Reply>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Provider {
    #[default]
    Google,
    Microsoft,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Index {
    pub provider: Provider,
    /// The last sync and the last full listing, in seconds since 1970.
    pub synced_at: i64,
    pub full_at: i64,
    pub connections_token: Option<String>,
    pub other_token: Option<String>,
    /// By the provider's id for the person.
    pub people: BTreeMap<String, Person>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Person {
    pub name: String,
    /// Bare, lowercased.
    pub addresses: Vec<String>,
    /// Google: the photo's link. Microsoft: the contact's id, whose photo may exist.
    pub photo: Option<String>,
}

impl Index {
    pub fn new(provider: Provider) -> Self {
        Index {
            provider,
            ..Index::default()
        }
    }

    /// Whether it is time to sync again.
    pub fn due(&self, now: i64) -> bool {
        now - self.synced_at >= DAILY || now < self.synced_at
    }

    /// The photo of the first person with this address who has one.
    pub fn photo_of(&self, address: &str) -> Option<&str> {
        self.people
            .values()
            .filter(|p| p.addresses.iter().any(|a| a == address))
            .find_map(|p| p.photo.as_deref())
    }

    /// Everyone with an address, for suggestions.
    pub fn contacts(&self) -> Vec<Contact> {
        self.people
            .values()
            .filter(|p| !p.addresses.is_empty())
            .map(|p| Contact {
                name: p.name.clone(),
                addresses: p.addresses.clone(),
            })
            .collect()
    }
}

/// Why a sync stopped.
#[derive(Debug, PartialEq, Eq)]
pub enum Stopped {
    /// The sign-in does not allow it (consent missing or withdrawn).
    NotAllowed,
    /// Too many requests: tried again tomorrow, not now.
    RateLimited,
}

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Stopped::NotAllowed => "contacts are not allowed for this sign-in",
            Stopped::RateLimited => "too many contact requests for now",
        })
    }
}

impl std::error::Error for Stopped {}

fn status_error(status: u16, body: &[u8]) -> anyhow::Error {
    match status {
        401 | 403 => Stopped::NotAllowed.into(),
        429 => Stopped::RateLimited.into(),
        _ => anyhow!(
            "the contacts server answered {status} ({} bytes)",
            body.len()
        ),
    }
}

// ------------------------------------------------------------------ Google

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct GooglePage {
    #[serde(default)]
    connections: Vec<GooglePerson>,
    #[serde(default)]
    other_contacts: Vec<GooglePerson>,
    next_page_token: Option<String>,
    next_sync_token: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct GooglePerson {
    #[serde(default)]
    resource_name: String,
    #[serde(default)]
    metadata: Metadata,
    #[serde(default)]
    names: Vec<Name>,
    #[serde(default)]
    email_addresses: Vec<Email>,
    #[serde(default)]
    photos: Vec<Photo>,
}

#[derive(Deserialize, Default)]
struct Metadata {
    #[serde(default)]
    deleted: bool,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Name {
    #[serde(default)]
    display_name: String,
}

#[derive(Deserialize, Default)]
struct Email {
    #[serde(default)]
    value: String,
}

#[derive(Deserialize, Default)]
struct Photo {
    #[serde(default)]
    url: String,
    /// Google's drawn letter, not a photo.
    #[serde(default)]
    default: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum List {
    Connections,
    Other,
}

impl List {
    fn prefix(self) -> &'static str {
        match self {
            List::Connections => "people/",
            List::Other => "otherContacts/",
        }
    }
}

/// Syncs both Google lists into `index`: changes since the last sync, or everything when
/// there is no sync token, it expired, or the last full listing is old.
pub fn sync_google(api: &dyn Api, base: &str, index: &mut Index, now: i64) -> Result<()> {
    let full = now - index.full_at >= FULL || now < index.full_at;
    for list in [List::Connections, List::Other] {
        let token = match list {
            List::Connections => index.connections_token.clone(),
            List::Other => index.other_token.clone(),
        };
        let token = token.filter(|_| !full);
        let synced = match google_list(api, base, list, token.as_deref(), index) {
            Err(error) if token.is_some() && error.is::<Expired>() => {
                google_list(api, base, list, None, index)?
            }
            other => other?,
        };
        match list {
            List::Connections => index.connections_token = synced,
            List::Other => index.other_token = synced,
        }
    }
    if full {
        index.full_at = now;
    }
    index.synced_at = now;
    index.provider = Provider::Google;
    Ok(())
}

#[derive(Debug)]
struct Expired;

impl std::fmt::Display for Expired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the sync token expired")
    }
}

impl std::error::Error for Expired {}

/// One list, from `token` (changes) or from the start (everything). Returns the next token.
fn google_list(
    api: &dyn Api,
    base: &str,
    list: List,
    token: Option<&str>,
    index: &mut Index,
) -> Result<Option<String>> {
    let mut changed: Vec<GooglePerson> = Vec::new();
    let mut page: Option<String> = None;
    for _ in 0..PAGES {
        let mut url = match list {
            List::Connections => url::Url::parse(&format!("{base}/people/me/connections"))?,
            List::Other => url::Url::parse(&format!("{base}/otherContacts"))?,
        };
        {
            let mut query = url.query_pairs_mut();
            match list {
                List::Connections => {
                    query.append_pair("personFields", "names,emailAddresses,photos")
                }
                List::Other => query
                    .append_pair("readMask", "names,emailAddresses,photos")
                    .append_pair("sources", "READ_SOURCE_TYPE_CONTACT")
                    .append_pair("sources", "READ_SOURCE_TYPE_PROFILE"),
            };
            query
                .append_pair("pageSize", "1000")
                .append_pair("requestSyncToken", "true");
            if let Some(token) = token {
                query.append_pair("syncToken", token);
            }
            if let Some(page) = &page {
                query.append_pair("pageToken", page);
            }
        }
        let reply = api.get(url.as_str())?;
        match reply.status {
            200 => {}
            400 | 410
                if token.is_some()
                    && String::from_utf8_lossy(&reply.body).contains("EXPIRED_SYNC_TOKEN") =>
            {
                return Err(Expired.into());
            }
            status => return Err(status_error(status, &reply.body)),
        }
        let body: GooglePage = serde_json::from_slice(&reply.body)
            .map_err(|_| anyhow!("Google's contacts were not readable"))?;
        changed.extend(body.connections);
        changed.extend(body.other_contacts);
        match body.next_page_token {
            Some(next) if !next.is_empty() => page = Some(next),
            _ => {
                // Applied only once the whole list is read: a cut-off listing changes nothing.
                if token.is_none() {
                    index.people.retain(|id, _| !id.starts_with(list.prefix()));
                }
                for person in changed {
                    apply_google(index, list, person);
                }
                return Ok(body.next_sync_token);
            }
        }
    }
    bail!("Google's contacts did not end within {PAGES} pages")
}

fn apply_google(index: &mut Index, list: List, person: GooglePerson) {
    if !person.resource_name.starts_with(list.prefix()) {
        return;
    }
    if person.metadata.deleted {
        index.people.remove(&person.resource_name);
        return;
    }
    let addresses = clean(person.email_addresses.iter().map(|e| e.value.as_str()));
    let photo = person
        .photos
        .iter()
        .find(|p| !p.default && !p.url.is_empty())
        .map(|p| p.url.clone());
    let name = person
        .names
        .first()
        .map(|n| n.display_name.clone())
        .unwrap_or_default();
    index.people.insert(
        person.resource_name,
        Person {
            name,
            addresses,
            photo,
        },
    );
}

/// Bare, lowercased, valid addresses, each once.
fn clean<'a>(addresses: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for address in addresses {
        let address = address.trim().to_lowercase();
        if crate::mail::is_address(&address) && !kept.contains(&address) {
            kept.push(address);
        }
    }
    kept
}

/// A Google contact photo's link at `px`, only on Google's own image host over https.
pub fn google_photo(link: &str, px: u32) -> Option<String> {
    let url = url::Url::parse(link).ok()?;
    let host = url.host_str()?;
    if url.scheme() != "https"
        || !(host == "googleusercontent.com" || host.ends_with(".googleusercontent.com"))
    {
        return None;
    }
    // The size is a suffix of the path: `…/photo.jpg=s100` or `…/AAA=s100-c`.
    let text = url.as_str();
    let base = match text.rfind('=') {
        Some(at) if at > text.rfind('/').unwrap_or(0) => &text[..at],
        _ => text,
    };
    Some(format!("{base}=s{px}-c"))
}

// ------------------------------------------------------------------ Microsoft

#[derive(Deserialize, Default)]
struct GraphPage {
    #[serde(default)]
    value: Vec<GraphContact>,
    #[serde(rename = "@odata.nextLink")]
    next: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct GraphContact {
    #[serde(default)]
    id: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    email_addresses: Vec<GraphEmail>,
}

#[derive(Deserialize, Default)]
struct GraphEmail {
    #[serde(default)]
    address: String,
}

/// A Graph contact id: no path or query can be smuggled in with it.
fn is_graph_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 512
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
}

/// Lists every Outlook contact into `index` (personal lists are small: no delta query).
pub fn sync_microsoft(api: &dyn Api, base: &str, index: &mut Index, now: i64) -> Result<()> {
    let mut url = format!("{base}/me/contacts?$select=id,displayName,emailAddresses&$top=1000");
    let mut people = BTreeMap::new();
    for _ in 0..PAGES {
        let reply = api.get(&url)?;
        if reply.status != 200 {
            return Err(status_error(reply.status, &reply.body));
        }
        let page: GraphPage = serde_json::from_slice(&reply.body)
            .map_err(|_| anyhow!("Microsoft's contacts were not readable"))?;
        for contact in page.value {
            if !is_graph_id(&contact.id) {
                continue;
            }
            let addresses = clean(contact.email_addresses.iter().map(|e| e.address.as_str()));
            people.insert(
                contact.id.clone(),
                Person {
                    name: contact.display_name,
                    addresses,
                    photo: Some(contact.id),
                },
            );
        }
        match page.next {
            // Only ever to Graph itself.
            Some(next) if next.starts_with(&format!("{base}/")) => url = next,
            Some(_) => bail!("Microsoft pointed the contacts elsewhere"),
            None => {
                index.people = people;
                index.provider = Provider::Microsoft;
                index.synced_at = now;
                index.full_at = now;
                return Ok(());
            }
        }
    }
    bail!("Microsoft's contacts did not end within {PAGES} pages")
}

/// A GET to Graph with the account's Microsoft sign-in (its own Graph token, renewed under
/// the mail's lock). A refused token is renewed and the request made once more.
pub fn graph_get(tokens: &crate::microsoft::Tokens, url: &str) -> Result<Reply> {
    let parsed = url::Url::parse(url)?;
    if parsed.scheme() != "https" || parsed.host_str() != Some("graph.microsoft.com") {
        bail!("only Microsoft's contacts are asked with this sign-in");
    }
    let mut renewed = false;
    loop {
        let token = tokens.graph_access_token()?;
        let Ok(response) = graph_call(url, &token) else {
            return Err(crate::mail::Offline.into());
        };
        let status = response.status().as_u16();
        if status == 401 && !renewed {
            tokens.forget_graph(&token);
            renewed = true;
            continue;
        }
        let Some(body) = crate::net::read_capped(response.into_body().into_reader(), PAGE_LIMIT)
            .map_err(|_| anyhow::Error::from(crate::mail::Offline))?
        else {
            bail!("Microsoft's contacts page is too large");
        };
        return Ok(Reply { status, body });
    }
}

/// One GET with `token`. A redirect is answered as it is, never followed: Graph has no
/// reason to send contacts or photos anywhere else.
fn graph_call(url: &str, token: &str) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
    crate::net::shared()
        .get(url)
        .header("Authorization", &format!("Bearer {token}"))
        .config()
        .timeout_global(Some(std::time::Duration::from_secs(20)))
        .max_redirects(0)
        .build()
        .call()
}

/// The address of an Outlook contact's photo, at Graph.
pub fn graph_photo(base: &str, id: &str) -> Option<String> {
    is_graph_id(id).then(|| format!("{base}/me/contacts/{id}/photo/$value"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_fake::{Reply as Answer, Server};

    /// The account's API, against the local fake.
    struct Plain;

    impl Api for Plain {
        fn get(&self, url: &str) -> Result<Reply> {
            let response = crate::net::shared().get(url).call()?;
            let status = response.status().as_u16();
            let mut body = Vec::new();
            std::io::Read::read_to_end(&mut response.into_body().into_reader(), &mut body)?;
            Ok(Reply { status, body })
        }
    }

    #[test]
    fn a_graph_redirect_is_not_followed() {
        let server = Server::start(|_| Answer::redirect("http://127.0.0.1:9/elsewhere"));
        let response = graph_call(&format!("{}/me/contacts", server.base), "t").unwrap();
        assert_eq!(
            (response.status().as_u16(), server.requests().len()),
            (302, 1)
        );
    }

    fn person(
        id: &str,
        name: &str,
        address: &str,
        photo: Option<(&str, bool)>,
    ) -> serde_json::Value {
        let mut p = serde_json::json!({
            "resourceName": id,
            "names": [{"displayName": name}],
            "emailAddresses": [{"value": address}],
        });
        if let Some((url, default)) = photo {
            p["photos"] = serde_json::json!([{"url": url, "default": default}]);
        }
        p
    }

    const PHOTO: &str = "https://lh3.googleusercontent.com/a/abc=s100";

    fn google(
        route: impl Fn(&crate::http_fake::Request) -> Answer + Send + Sync + 'static,
    ) -> Server {
        Server::start(route)
    }

    fn plain_google() -> Server {
        google(|r| {
            if r.line.contains("/people/me/connections") {
                Answer::json(serde_json::json!({
                    "connections": [person("people/c1", "Mira Kovač", "Mira@Northwind.Studio", Some((PHOTO, false)))],
                    "nextSyncToken": "c-token",
                }))
            } else {
                Answer::json(serde_json::json!({
                    "otherContacts": [person("otherContacts/c2", "Jonah", "jonah@northwind.studio", Some((PHOTO, true)))],
                    "nextSyncToken": "o-token",
                }))
            }
        })
    }

    #[test]
    fn google_lists_both_lists_into_the_index() {
        let server = plain_google();
        let mut index = Index::default();
        sync_google(&Plain, &server.base, &mut index, 1000).unwrap();
        assert_eq!(index.people.len(), 2);
    }

    #[test]
    fn google_addresses_are_kept_bare_and_lowercased() {
        let server = plain_google();
        let mut index = Index::default();
        sync_google(&Plain, &server.base, &mut index, 1000).unwrap();
        assert_eq!(
            index.people["people/c1"].addresses,
            ["mira@northwind.studio"]
        );
    }

    #[test]
    fn google_drawn_letters_are_not_photos() {
        let server = plain_google();
        let mut index = Index::default();
        sync_google(&Plain, &server.base, &mut index, 1000).unwrap();
        assert_eq!(
            (
                index.photo_of("mira@northwind.studio"),
                index.photo_of("jonah@northwind.studio")
            ),
            (Some(PHOTO), None)
        );
    }

    #[test]
    fn google_keeps_the_sync_tokens() {
        let server = plain_google();
        let mut index = Index::default();
        sync_google(&Plain, &server.base, &mut index, 1000).unwrap();
        assert_eq!(
            (
                index.connections_token.as_deref(),
                index.other_token.as_deref()
            ),
            (Some("c-token"), Some("o-token"))
        );
    }

    #[test]
    fn google_reads_every_page() {
        let server = google(|r| {
            if !r.line.contains("/people/me/connections") {
                return Answer::json(serde_json::json!({"nextSyncToken": "o"}));
            }
            if r.line.contains("pageToken=two") {
                Answer::json(serde_json::json!({
                    "connections": [person("people/c2", "B", "b@example.com", None)],
                    "nextSyncToken": "c",
                }))
            } else {
                Answer::json(serde_json::json!({
                    "connections": [person("people/c1", "A", "a@example.com", None)],
                    "nextPageToken": "two",
                }))
            }
        });
        let mut index = Index::default();
        sync_google(&Plain, &server.base, &mut index, 1000).unwrap();
        assert_eq!(index.people.len(), 2);
    }

    #[test]
    fn google_asks_for_changes_with_the_sync_token() {
        let server = plain_google();
        let mut index = Index::default();
        sync_google(&Plain, &server.base, &mut index, 1000).unwrap();
        sync_google(&Plain, &server.base, &mut index, 1000 + DAILY).unwrap();
        let last = server.requests();
        assert!(
            last[2].line.contains("syncToken=c-token"),
            "{}",
            last[2].line
        );
    }

    #[test]
    fn google_removes_deleted_people() {
        let server = google(|r| {
            if !r.line.contains("/people/me/connections") {
                return Answer::json(serde_json::json!({"nextSyncToken": "o"}));
            }
            if r.line.contains("syncToken=") {
                let mut gone = person("people/c1", "", "", None);
                gone["metadata"] = serde_json::json!({"deleted": true});
                Answer::json(serde_json::json!({"connections": [gone], "nextSyncToken": "c2"}))
            } else {
                Answer::json(serde_json::json!({
                    "connections": [person("people/c1", "A", "a@example.com", None)],
                    "nextSyncToken": "c1",
                }))
            }
        });
        let mut index = Index::default();
        sync_google(&Plain, &server.base, &mut index, 1000).unwrap();
        sync_google(&Plain, &server.base, &mut index, 1000 + DAILY).unwrap();
        assert!(index.people.is_empty());
    }

    #[test]
    fn an_expired_sync_token_lists_everything_once() {
        let server = google(|r| {
            if !r.line.contains("/people/me/connections") {
                return Answer::json(serde_json::json!({"nextSyncToken": "o"}));
            }
            if r.line.contains("syncToken=") {
                let mut answer = Answer::json(
                    serde_json::json!({"error": {"status": "FAILED_PRECONDITION", "message": "EXPIRED_SYNC_TOKEN"}}),
                );
                answer.status = 400;
                answer
            } else {
                Answer::json(serde_json::json!({
                    "connections": [person("people/c1", "A", "a@example.com", None)],
                    "nextSyncToken": "fresh",
                }))
            }
        });
        let mut index = Index {
            connections_token: Some("old".into()),
            other_token: Some("o".into()),
            full_at: 1000,
            ..Index::default()
        };
        sync_google(&Plain, &server.base, &mut index, 2000).unwrap();
        let connections = server
            .requests()
            .iter()
            .filter(|r| r.line.contains("/people/me/connections"))
            .count();
        assert_eq!(
            (connections, index.connections_token.as_deref()),
            (2, Some("fresh"))
        );
    }

    #[test]
    fn too_many_requests_stops_without_retrying() {
        let server = google(|_| Answer::status(429));
        let mut index = Index::default();
        let error = sync_google(&Plain, &server.base, &mut index, 1000).unwrap_err();
        assert_eq!(
            (error.downcast_ref::<Stopped>(), server.requests().len()),
            (Some(&Stopped::RateLimited), 1)
        );
    }

    #[test]
    fn a_refused_sign_in_is_not_allowed() {
        let server = google(|_| Answer::status(403));
        let mut index = Index::default();
        let error = sync_google(&Plain, &server.base, &mut index, 1000).unwrap_err();
        assert_eq!(error.downcast_ref::<Stopped>(), Some(&Stopped::NotAllowed));
    }

    #[test]
    fn a_failed_sync_leaves_the_index_as_it_was() {
        let server = google(|r| {
            if r.line.contains("pageToken") {
                Answer::status(500)
            } else {
                Answer::json(serde_json::json!({
                    "connections": [person("people/c9", "Z", "z@example.com", None)],
                    "nextPageToken": "more",
                }))
            }
        });
        let mut index = Index::default();
        index.people.insert("people/c1".into(), Person::default());
        let before = index.clone();
        assert!(sync_google(&Plain, &server.base, &mut index, 1000).is_err());
        assert_eq!(index, before);
    }

    #[test]
    fn a_google_photo_link_is_sized_on_googles_host() {
        assert_eq!(
            google_photo(PHOTO, 64).as_deref(),
            Some("https://lh3.googleusercontent.com/a/abc=s64-c")
        );
    }

    #[test]
    fn a_photo_elsewhere_is_refused() {
        assert_eq!(
            google_photo("https://evil.example/googleusercontent.com/a", 64),
            None
        );
    }

    fn graph(
        route: impl Fn(&crate::http_fake::Request) -> Answer + Send + Sync + 'static,
    ) -> Server {
        Server::start(route)
    }

    #[test]
    fn microsoft_lists_every_page_of_contacts() {
        let server = graph(|r| {
            if r.line.contains("page=2") {
                Answer::json(serde_json::json!({"value": [
                    {"id": "B", "displayName": "B", "emailAddresses": [{"address": "b@example.com"}]}]}))
            } else {
                Answer::json(serde_json::json!({
                    "value": [{"id": "A", "displayName": "A", "emailAddresses": [{"address": "a@example.com"}]}],
                    "@odata.nextLink": "NEXT",
                }))
            }
        });
        // The fake's own address stands for Graph's.
        let base = server.base.clone();
        let next_base = base.clone();
        let wrapped = Rewrite(next_base);
        let mut index = Index::default();
        sync_microsoft(&wrapped, &base, &mut index, 1000).unwrap();
        assert_eq!(index.people.len(), 2);
    }

    /// Answers "NEXT" links with the fake's second page.
    struct Rewrite(String);

    impl Api for Rewrite {
        fn get(&self, url: &str) -> Result<Reply> {
            let mut reply = Plain.get(url)?;
            let text = String::from_utf8_lossy(&reply.body)
                .replace("\"NEXT\"", &format!("\"{}/me/contacts?page=2\"", self.0));
            reply.body = text.into_bytes();
            Ok(reply)
        }
    }

    #[test]
    fn microsoft_never_follows_a_link_elsewhere() {
        let server = graph(|_| {
            Answer::json(
                serde_json::json!({"value": [], "@odata.nextLink": "https://evil.example/me/contacts"}),
            )
        });
        let mut index = Index::default();
        assert!(sync_microsoft(&Plain, &server.base, &mut index, 1000).is_err());
    }

    #[test]
    fn microsoft_contact_ids_cannot_reach_another_path() {
        assert_eq!(graph_photo(GRAPH, "../me/messages"), None);
    }

    #[test]
    fn an_index_is_due_after_a_day() {
        let index = Index {
            synced_at: 1000,
            ..Index::default()
        };
        assert_eq!(
            (index.due(1000 + DAILY - 1), index.due(1000 + DAILY)),
            (false, true)
        );
    }

    #[test]
    fn contacts_for_suggestions_have_addresses() {
        let mut index = Index::default();
        index.people.insert(
            "people/a".into(),
            Person {
                name: "A".into(),
                addresses: vec!["a@x.com".into()],
                photo: None,
            },
        );
        index.people.insert(
            "people/b".into(),
            Person {
                name: "B".into(),
                addresses: vec![],
                photo: None,
            },
        );
        assert_eq!(index.contacts().len(), 1);
    }
}

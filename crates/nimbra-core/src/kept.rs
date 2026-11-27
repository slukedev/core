//! How a mailbox is kept in its account's store: its list as one small record (`list-…`,
//! rows without their messages) and each thread's messages as a record of their own
//! (`body-…`), at most `KEEP_BODIES` of them per account. Opening a thread writes that
//! thread only, and reading a mailbox reads its list only (`listing::stored` adds the
//! messages kept for it).
//!
//! Stores from before kept a mailbox's rows and messages together (`view-…`, `label-…`).
//! `list` and `migrate` move those over: the messages first, then the list, and only then
//! is the old record deleted, each step leaving what a later launch can read and finish.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::listing::{Earlier, Header, Row, Shared};
use crate::mail;
use crate::rich::Block;
use crate::store::Store;

/// Threads whose messages are kept, per account; the ones used longest ago go first.
pub const KEEP_BODIES: usize = 200;
const LIST: &str = "list-";
const BODY: &str = "body-";
/// What a mailbox was kept under before its messages were kept apart.
const OLD: [&str; 2] = ["view-", "label-"];

/// The record of a mailbox's list, from the mailbox's own name (`listing::record`).
pub fn list_name(mailbox: &str) -> String {
    format!("{LIST}{}", mailbox.strip_prefix("view-").unwrap_or(mailbox))
}

/// The record of a thread's messages. Hashed: thread ids are not all fit for a file name.
fn body_name(thread: &str) -> String {
    let hash = Sha256::digest(thread.as_bytes());
    let hex: String = hash[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("{BODY}{hex}")
}

/// A row as its list keeps it: without its messages.
pub fn listed(row: &Row) -> Row {
    row.without_content()
}

/// Which state of a thread its messages are of: the same test as `listing::merge`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Version {
    id: String,
    snippet: String,
    thread: Option<String>,
}

impl Version {
    pub fn of(row: &Row) -> Option<Self> {
        Some(Version {
            id: row.id.clone()?,
            snippet: row.snippet.clone(),
            thread: row.thread.clone(),
        })
    }
}

/// A thread's messages, and what was learned from them about the thread.
#[derive(Serialize, Deserialize)]
pub struct Body {
    of: Version,
    participants: String,
    header: Header,
    reply: Option<(String, mail::ReplyTo)>,
    reply_all: Vec<String>,
    html: Option<String>,
    body: Shared<Vec<Block>>,
    earlier: Shared<Vec<Earlier>>,
}

impl Body {
    /// The messages of a row that has them (`Row::loaded`).
    pub fn of(row: &Row) -> Option<Self> {
        if !row.loaded {
            return None;
        }
        Some(Body {
            of: Version::of(row)?,
            participants: row.participants.clone(),
            header: row.header.clone(),
            reply: row.reply.clone(),
            reply_all: row.reply_all.clone(),
            html: row.html.clone(),
            body: row.body.clone(),
            earlier: row.earlier.clone(),
        })
    }

    /// Fills in the row, if these are the messages of the thread as it is listed now.
    /// Whether they were.
    pub fn put_in(self, row: &mut Row) -> bool {
        if Version::of(row).as_ref() != Some(&self.of) {
            return false;
        }
        row.participants = self.participants;
        row.header = self.header;
        row.reply = self.reply;
        row.reply_all = self.reply_all;
        row.html = self.html;
        row.body = self.body;
        row.earlier = self.earlier;
        row.loaded = true;
        true
    }
}

/// Reads a mailbox's list; one kept the old way is moved over first. Blocking.
pub fn list(store: &Store, mailbox: &str) -> Option<Vec<Row>> {
    let name = list_name(mailbox);
    store
        .load(&name)
        .or_else(|| move_over(store, mailbox))
        // Moved over meanwhile by `migrate`.
        .or_else(|| store.load(&name))
}

/// Every mailbox's list, the old ones moved over first. Blocking.
pub fn lists(store: &Store) -> Vec<Vec<Row>> {
    if OLD.iter().any(|prefix| !store.names(prefix).is_empty()) {
        migrate(store);
    }
    store
        .names(LIST)
        .into_iter()
        .filter_map(|name| store.load(&name))
        .collect()
}

/// Saves a mailbox's list, without the rows' messages. Blocking.
pub fn save_list(store: &Store, mailbox: &str, rows: &[Row]) -> anyhow::Result<()> {
    let listed: Vec<Row> = rows.iter().map(listed).collect();
    store.save(&list_name(mailbox), &listed)
}

/// Saves the messages of a row just read from its server, and keeps the store to its limit,
/// on the store's writer.
pub fn save_body(store: &Arc<Store>, row: &Row) {
    let Some(body) = Body::of(row) else {
        return;
    };
    store.save_soon(&body_name(&body.of.id), body);
    store.prune_soon(BODY, KEEP_BODIES);
}

/// `save_body` here and now. Blocking.
pub fn keep_body(store: &Store, row: &Row) -> anyhow::Result<()> {
    let Some(body) = Body::of(row) else {
        return Ok(());
    };
    store.save(&body_name(&body.of.id), &body)?;
    store.prune(BODY, KEEP_BODIES);
    Ok(())
}

/// The messages kept for a thread, if they are of the thread as it is listed now. Blocking.
pub fn read_body(store: &Store, version: &Version) -> Option<Body> {
    let name = body_name(&version.id);
    let body = store
        .load::<Body>(&name)
        .filter(|body| body.of == *version)?;
    store.touch(&name, SystemTime::now());
    Some(body)
}

/// Fills in the rows whose messages are kept for the thread as it is listed now, reading
/// only the records there are. Blocking.
pub fn fill(store: &Store, rows: &mut [Row]) {
    let kept: HashSet<String> = store.names(BODY).into_iter().collect();
    for row in rows.iter_mut().filter(|row| !row.loaded) {
        let Some(version) = Version::of(row) else {
            continue;
        };
        if kept.contains(&body_name(&version.id))
            && let Some(body) = read_body(store, &version)
        {
            body.put_in(row);
        }
    }
}

/// Whether a mailbox's list is saved empty, as far as can be told without the key.
pub fn saved_empty(account: &str, mailbox: &str) -> bool {
    let name = list_name(mailbox);
    if Store::saved(account, &name) {
        Store::saved_empty(account, &name)
    } else {
        Store::saved_empty(account, mailbox)
    }
}

/// Deletes every kept list and thread, of either layout: another account's store.
pub fn forget_all(store: &Store) {
    for prefix in OLD.iter().chain(&[LIST, BODY]) {
        for name in store.names(prefix) {
            store.remove(&name);
        }
    }
}

/// `migrate` on the store's writer, so that clearing the store, handed over before or after
/// it, never meets a mailbox half moved.
pub fn migrate_soon(store: &Arc<Store>) {
    store.on_writer(migrate);
}

/// Moves every mailbox kept the old way over, then keeps the store to its limit. Blocking.
pub fn migrate(store: &Store) {
    let mut moved = 0;
    for prefix in OLD {
        for old in store.names(prefix) {
            match move_over(store, &old) {
                Some(_) => moved += 1,
                // Unreadable (another key, an older format): mail that is fetched again.
                None => store.remove(&old),
            }
        }
    }
    if moved > 0 {
        eprintln!("nimbra: moved {moved} stored mailboxes to the new layout");
    }
    store.prune(BODY, KEEP_BODIES);
}

/// Moves one mailbox kept the old way over: its messages, then its list, then the old
/// record goes. A step never replaces what is already there, which is as new or newer.
/// The list, or `None` when there was nothing to move.
fn move_over(store: &Store, old: &str) -> Option<Vec<Row>> {
    let rows: Vec<Row> = store.load(old)?;
    // Oldest first, each marked used when its mail arrived, so the newest are kept longest.
    for row in rows.iter().rev() {
        let Some(body) = Body::of(row) else {
            continue;
        };
        let name = body_name(&body.of.id);
        if store.save_new(&name, &body).unwrap_or(false) && row.timestamp_ms > 0 {
            let arrived = Duration::from_millis(row.timestamp_ms.unsigned_abs());
            store.touch(&name, UNIX_EPOCH + arrived);
        }
    }
    let list: Vec<Row> = rows.iter().map(listed).collect();
    match store.save_new(&list_name(old), &list) {
        Ok(_) => store.remove(old),
        Err(error) => eprintln!("nimbra: could not move a stored mailbox over: {error:#}"),
    }
    Some(list)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::time::Instant;

    use super::*;
    use crate::authentication::Auth;
    use crate::rich;

    const PARAGRAPH: &str = "Thanks for the notes on the draft. I went through each section again and \
        moved the timeline up, so the review can happen before the end of the month. ";

    fn loaded(id: &str, snippet: &str, at: i64) -> Row {
        Row {
            id: Some(id.into()),
            sender: "Ana".into(),
            subject: "Draft".into(),
            snippet: snippet.into(),
            timestamp_ms: at,
            thread: Some("3".into()),
            participants: "Ana, Jonah · 3 messages".into(),
            body: rich::from_text(vec![PARAGRAPH.repeat(4); 6]).into(),
            html: Some(format!("<div>{}</div>", PARAGRAPH.repeat(80))),
            earlier: vec![
                Earlier {
                    sender: "Jonah".into(),
                    snippet: snippet.to_string(),
                    blocks: rich::from_text(vec![PARAGRAPH.repeat(4); 3]),
                    expanded: false,
                    header: Header::default(),
                };
                2
            ]
            .into(),
            loaded: true,
            ..Row::default()
        }
    }

    /// A mailbox as stores before the split kept it: `rows` rows, the first `bodies` with
    /// their messages.
    fn old_mailbox(rows: usize, bodies: usize) -> Vec<Row> {
        (0..rows)
            .map(|i| {
                let at = 1_800_000_000_000 - i as i64 * 60_000;
                let row = loaded(&format!("t{i}"), &format!("snippet {i}"), at);
                if i < bodies { row } else { listed(&row) }
            })
            .collect()
    }

    /// Every file of the store with its contents.
    fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|entry| {
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    std::fs::read(entry.path()).unwrap(),
                )
            })
            .collect()
    }

    /// What can be read back, decrypted, for comparing stores.
    fn readable(store: &Store) -> (Vec<(String, bool)>, Vec<String>, bool) {
        let list: Vec<Row> = store.load("list-0").unwrap_or_default();
        let rows = list
            .iter()
            .map(|row| (row.id.clone().unwrap_or_default(), row.loaded))
            .collect();
        let mut bodies = store.names(BODY);
        bodies.sort();
        (rows, bodies, store.load::<Vec<Row>>("view-0").is_some())
    }

    fn held(store: Store) -> Arc<Store> {
        Arc::new(store)
    }

    fn flushed(store: &Store) {
        assert!(crate::store::flush_store(
            store,
            Instant::now() + Duration::from_secs(10)
        ));
    }

    #[test]
    fn migrating_twice_gives_the_same_result() {
        let store = held(Store::temp());
        store.save("view-0", &old_mailbox(5, 3)).unwrap();
        migrate(&store);
        flushed(&store);
        let once = readable(&store);
        migrate(&store);
        flushed(&store);
        assert_eq!(readable(&store), once);
        assert_eq!(once.1.len(), 3);
        assert!(!once.2, "the old record is gone");
    }

    #[test]
    fn a_migrated_list_has_no_messages_and_its_threads_read_back_whole() {
        let store = held(Store::temp());
        let old = old_mailbox(5, 3);
        store.save("view-0", &old).unwrap();
        let list = list(&store, "view-0").unwrap();
        assert!(
            list.iter()
                .all(|row| !row.loaded && row.body.is_empty() && row.html.is_none())
        );
        let mut row = list[1].clone();
        let body = read_body(&store, &Version::of(&row).unwrap()).unwrap();
        assert!(body.put_in(&mut row));
        assert_eq!(row.body, old[1].body);
        assert_eq!(row.html, old[1].html);
        assert!(row.loaded);
    }

    #[test]
    fn a_launch_killed_after_the_messages_were_moved_still_loads_and_finishes() {
        let store = held(Store::temp());
        let old = old_mailbox(5, 3);
        store.save("view-0", &old).unwrap();
        store
            .save(&body_name("t0"), &Body::of(&old[0]).unwrap())
            .unwrap();
        let list = list(&store, "view-0").unwrap();
        assert_eq!(list.len(), 5);
        assert_eq!(readable(&store).1.len(), 3);
        assert!(store.load::<Vec<Row>>("view-0").is_none());
    }

    #[test]
    fn a_launch_killed_before_the_old_record_went_still_loads_and_finishes() {
        let store = held(Store::temp());
        let old = old_mailbox(5, 3);
        store.save("view-0", &old).unwrap();
        for row in &old[..3] {
            let body = Body::of(row).unwrap();
            store.save(&body_name(&body.of.id), &body).unwrap();
        }
        let migrated: Vec<Row> = old.iter().map(listed).collect();
        store.save("list-0", &migrated).unwrap();
        assert_eq!(list(&store, "view-0").unwrap().len(), 5);
        migrate(&store);
        flushed(&store);
        let (rows, bodies, old_left) = readable(&store);
        assert_eq!(rows.len(), 5);
        assert_eq!(bodies.len(), 3);
        assert!(!old_left);
    }

    #[test]
    fn moving_over_never_replaces_a_newer_list() {
        let store = held(Store::temp());
        store.save("view-0", &old_mailbox(5, 3)).unwrap();
        let newer = vec![listed(&loaded("new", "newest", 1))];
        store.save("list-0", &newer).unwrap();
        migrate(&store);
        flushed(&store);
        let (rows, _, old_left) = readable(&store);
        assert_eq!(rows, [("new".to_string(), false)]);
        assert!(!old_left);
    }

    #[test]
    fn an_old_record_that_cannot_be_read_is_dropped() {
        let store = held(Store::temp());
        std::fs::write(store.dir().join("view-3.bin"), b"\x01not this format").unwrap();
        migrate(&store);
        assert!(store.names("view-").is_empty());
        assert!(store.names(LIST).is_empty());
    }

    #[test]
    fn migrating_leaves_the_users_own_work_alone() {
        let store = held(Store::temp());
        store.save("view-0", &old_mailbox(5, 3)).unwrap();
        for own in [
            "outbox",
            "scheduled",
            "snoozed",
            "blocked",
            "sending-1",
            "due-1",
            crate::cleared::RECORD,
        ] {
            store.save(own, &vec![own]).unwrap();
        }
        let before = files(store.dir());
        migrate(&store);
        flushed(&store);
        let after = files(store.dir());
        for (name, bytes) in before
            .iter()
            .filter(|(name, _)| crate::store::is_own(name.trim_end_matches(".bin")))
        {
            assert_eq!(after.get(name), Some(bytes), "{name}");
        }
    }

    #[test]
    fn messages_of_another_state_of_the_thread_are_not_used() {
        let store = held(Store::temp());
        let row = loaded("t1", "first reply", 5);
        save_body(&store, &row);
        flushed(&store);
        let mut changed = listed(&row);
        changed.snippet = "second reply".into();
        assert!(read_body(&store, &Version::of(&changed).unwrap()).is_none());
    }

    #[test]
    fn opening_a_thread_writes_its_messages_alone() {
        let store = held(Store::temp());
        store.save("view-0", &old_mailbox(300, 100)).unwrap();
        let list = list(&store, "view-0").unwrap();
        flushed(&store);
        let before = files(store.dir());
        let mut opened = list[150].clone();
        let fetched = loaded("t150", "snippet 150", opened.timestamp_ms);
        assert!(Body::of(&fetched).unwrap().put_in(&mut opened));
        save_body(&store, &opened);
        flushed(&store);
        let after = files(store.dir());
        let written: Vec<(&String, usize)> = after
            .iter()
            .filter(|(name, bytes)| before.get(*name) != Some(bytes))
            .map(|(name, bytes)| (name, bytes.len()))
            .collect();
        assert_eq!(written.len(), 1, "{written:?}");
        assert!(written[0].0.starts_with(BODY));
        let list_bytes = after["list-0.bin"].len();
        assert!(
            written[0].1 < list_bytes,
            "{} >= {list_bytes}",
            written[0].1
        );
    }

    #[test]
    fn the_store_keeps_only_the_messages_used_last() {
        let store = held(Store::temp());
        let first = loaded("first", "a", 1);
        save_body(&store, &first);
        flushed(&store);
        for i in 0..KEEP_BODIES + 5 {
            store.touch(
                &body_name("first"),
                SystemTime::now() + Duration::from_secs(60),
            );
            save_body(&store, &loaded(&format!("t{i}"), "b", 2));
        }
        flushed(&store);
        assert_eq!(store.names(BODY).len(), KEEP_BODIES);
        assert!(read_body(&store, &Version::of(&first).unwrap()).is_some());
    }

    #[test]
    fn clearing_the_mail_takes_lists_and_messages_and_keeps_own_work() {
        let store = held(Store::temp());
        store.save("view-0", &old_mailbox(5, 3)).unwrap();
        store.save("outbox", &vec!["queued"]).unwrap();
        store.save(crate::cleared::RECORD, &vec!["day"]).unwrap();
        migrate(&store);
        store.prune(BODY, 0);
        futures::executor::block_on(store.clear_mail_soon()).unwrap();
        assert!(store.names(LIST).is_empty());
        assert!(store.names(BODY).is_empty());
        assert_eq!(store.names("outbox"), ["outbox"]);
        assert_eq!(
            store.names(crate::cleared::RECORD),
            [crate::cleared::RECORD]
        );
    }

    #[test]
    fn list_names_stay_valid_record_names() {
        assert_eq!(list_name("view-0"), "list-0");
        let label = format!("label-{}", "x".repeat(50));
        assert!(list_name(&label).len() <= 64);
        assert_eq!(body_name("t1").len(), BODY.len() + 32);
    }

    #[test]
    fn rows_are_filled_only_with_their_threads_current_messages() {
        let store = held(Store::temp());
        let old = old_mailbox(4, 2);
        store.save("view-0", &old).unwrap();
        let mut rows = list(&store, "view-0").unwrap();
        rows[1].snippet = "a reply since".into();
        fill(&store, &mut rows);
        let filled: Vec<bool> = rows.iter().map(|row| row.loaded).collect();
        assert_eq!(filled, [true, false, false, false]);
        assert_eq!(rows[0].body, old[0].body);
    }

    fn authenticated(id: &str, at: i64) -> Row {
        Row {
            sender_address: "ana@example.com".into(),
            their_address: "ana@example.com".into(),
            their_auth: Auth::Pass,
            ..loaded(id, "snippet", at)
        }
    }

    #[test]
    fn a_kept_list_keeps_each_rows_sender_and_authentication() {
        let store = held(Store::temp());
        let mut rows = vec![authenticated("t1", 2), authenticated("t2", 1)];
        rows[1].their_auth = Auth::Fail;
        keep_body(&store, &rows[0]).unwrap();
        save_list(&store, "view-0", &rows).unwrap();
        let mut back = list(&store, "view-0").unwrap();
        fill(&store, &mut back);
        let kept: Vec<(&str, Auth, bool)> = back
            .iter()
            .map(|row| (row.their_address.as_str(), row.their_auth, row.loaded))
            .collect();
        assert_eq!(
            kept,
            [
                ("ana@example.com", Auth::Pass, true),
                ("ana@example.com", Auth::Fail, false)
            ]
        );
    }

    #[test]
    fn rows_kept_before_their_sender_was_known_read_as_unauthenticated() {
        // As this version writes a row, less what it added.
        let old = |row: &Row| {
            let mut value = serde_json::to_value(listed(row)).unwrap();
            let fields = value.as_object_mut().unwrap();
            assert!(fields.remove("their_address").is_some());
            assert!(fields.remove("their_auth").is_some());
            value
        };
        let store = held(Store::temp());
        let row = authenticated("t1", 1);
        // A split list, and a mailbox kept before the split (moved over as it is read).
        store.save("list-1", &[old(&row)]).unwrap();
        store.save("view-2", &[old(&row)]).unwrap();
        // And one written by hand, with only what rows had long ago.
        let written: Vec<Row> = serde_json::from_str(
            r#"[{"id":"t1","sender":"Ana","sender_address":"ana@example.com",
                 "subject":"Draft","snippet":"snippet","thread":null,"unread":true,
                 "starred":false,"timestamp_ms":1,"labels":["INBOX"],"account":null}]"#,
        )
        .unwrap();
        for rows in [
            list(&store, "view-1").unwrap(),
            list(&store, "view-2").unwrap(),
            written,
        ] {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].sender_address, "ana@example.com");
            assert_eq!(rows[0].their_address, "");
            assert_eq!(rows[0].their_auth, Auth::Unknown);
        }
    }

    /// Before and after on a mailbox of 300 rows with 100 threads' messages:
    /// `cargo test --release -p nimbra-core kept::tests::measure -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn measure() {
        const RUNS: u32 = 20;
        let store = held(Store::temp());
        let old = old_mailbox(300, 100);
        store.save("view-9", &old).unwrap();
        let old_bytes = std::fs::metadata(store.dir().join("view-9.bin"))
            .unwrap()
            .len();
        let started = Instant::now();
        for _ in 0..RUNS {
            let rows: Vec<Row> = store.load("view-9").unwrap();
            assert_eq!(rows.len(), 300);
        }
        let old_read = started.elapsed() / RUNS;

        store.save("view-0", &old).unwrap();
        list(&store, "view-0").unwrap();
        flushed(&store);
        let list_bytes = std::fs::metadata(store.dir().join("list-0.bin"))
            .unwrap()
            .len();
        let started = Instant::now();
        for _ in 0..RUNS {
            assert_eq!(list(&store, "view-0").unwrap().len(), 300);
        }
        let new_read = started.elapsed() / RUNS;

        let opened = &old[0];
        let body_bytes = std::fs::metadata(
            store
                .dir()
                .join(format!("{}.bin", body_name(opened.id.as_deref().unwrap()))),
        )
        .unwrap()
        .len();
        let started = Instant::now();
        for _ in 0..RUNS {
            assert!(read_body(&store, &Version::of(opened).unwrap()).is_some());
        }
        let body_read = started.elapsed() / RUNS;
        eprintln!(
            "before: first list {old_read:?}, {old_bytes} bytes written per thread opened\n\
             after: first list {new_read:?} ({list_bytes} bytes), \
             {body_bytes} bytes written per thread opened, its messages read in {body_read:?}"
        );
    }
}

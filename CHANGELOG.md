# nimbra-core changelog

Changes to the mail engine (the `nimbra-core` crate) and its Swift API (the `NimbraCore` package). The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org): while on 0.x, a minor version may break the crate or the Swift API, and every such change is marked **Breaking**.

## [Unreleased]

### Breaking
- Both crates need Rust 1.98 (`rust-version = "1.98"`): mail-parser 1, which the engine now parses mail with, needs it.
- ureq 2 is replaced by ureq 3.5 (held to `~3.5`). Code that named `ureq` types through the engine moves with it.
- `mail::SignedOut::account` is now an `Option<String>`: `None` for a sign-in that is no account's yet, made with `SignedOut::unclaimed()`; `SignedOut::of(id)` names an account (the first account's id is `""`). `SignedOut::ended` says whether an error ended the shown account's sign-in, another's, or none.
- `imap_mail::Client::new` takes the account id as an `Option<String>` (`None` while adding an account).
- `gmail::SignIn::start` and `gmail::Authorization::start` take the scopes to ask for (`gmail::scopes(granted, more)`) instead of `full: bool`; `gmail::BASE_SCOPES`, `gmail::MAIL_FULL` and `gmail::scopes` are public.
- `OutgoingFile::bytes` is an `Arc<[u8]>` (shared by the composer, its autosaves and a message being sent); `scheduled::send` takes `can_tell`, and `scheduled::Scheduled` has a new field, `out`.
- chacha20poly1305 0.11, getrandom 0.4 and base64 0.23; the store's format on disk is unchanged.
- `Settings` has new fields, `app` (every top-level key this build does not know, kept and written back as it was) and `unreadable_accounts`: code that builds a `Settings` field by field uses `..Settings::default()`.
- `AccountRef` has a new field, `granted`: code that builds one field by field sets it too (`Vec::new()`). `Provider` has a new method with a default, `granted`.
- `mail::Message` has a new field, `auth`, `mail::Summary` a new field, `sender_auth`, and `listing::Header` a new field, `auth`: code that builds them field by field sets them too (`Auth::Unknown`, `Vec::new()`).
- `AccountRef` has a new field, `contact_pictures`: code that builds one field by field sets it too (`false`). `Provider` has a new method with a default, `contacts_get`.
- `listing::Row` has new fields, `their_address` and `their_auth`: code that builds one field by field sets them too (`String::new()`, `Auth::Unknown`), or uses `..Row::default()`.

### Added
- `contain::locked` (a lock, even one a panicking thread held) and `contain::contained` (a panic turned into `None`), which the engine takes its locks through and the apps can share; and, with `test-support`, `hostile`, a seeded generator of hostile text for tests of the code that reads mail.
- `rich::text_of_html`: the text of an HTML body, a paragraph to a line, quoted history and form text included. Mail with only an HTML part is quoted and previewed through it.
- `blocking::is_unwanted`: whether a thread is in Spam or Blocked, where remote images never load and Unsubscribe is not offered. `mail::gmail_link`: where Gmail shows a thread for an account.
- `net`: the one HTTPS agent (`net::agent`, `net::shared`, `net::post`) with the system's certificate checks, no proxy from the environment, no cookies, capped and stall-timed reads (`net::read_capped`), and `net::never_left` for failures that certainly sent nothing. `fetch::get`: downloads from a host that mail named, to public addresses only, every redirect checked again, with `fetch::Refused` for a server's error status. With `test-support`, `http_fake`, a local HTTP server for tests.
- `gmail::Client::granted` and `gmail::revoke`.
- `mail::Replaced`, `mail::newest_sign_in` and `mail::still_newest`: a browser sign-in stops waiting once a newer one starts.
- `store::is_own` (records that hold the user's own work), `store::wipe_mail` (clears the mail kept for an account and keeps its own work), `Store::save_if`, `Store::clear_mail_soon`, `store::flush` and `store::writing`; `sending::NotRecorded`; `leaving::Steps::pending`.
- `settings::dir` (where the settings file is, for an app's own files beside it), `settings::recovery` and `settings::Recovery` (what loading had to recover from, to tell the user once).
- `accounts::sign_out`: what signing out on purpose does, `forget_secrets_and_mail` and then revoking the Google sign-in. `AccountRef::granted`: the scopes the last Google sign-in was granted, so the next one asks for all of them again.
- `authentication`: whether a message is from the domain in its From line (`Auth::Pass`, `Fail`, `Unknown`), from the topmost `Authentication-Results` of a server known to write its own there (`Trusted::Google`, `mx.google.com`); `authentication::dmarc_domain` for brand logos. Gmail messages and rows carry it (`Message::auth`, `Summary::sender_auth`, `Header::auth`).
- `bimi::kept(store, domain)`: a domain's logo from the store only, with no lookup, for a message being read.
- `contacts::account`: the mail account's own contacts, Google's (People API: contacts and "Other contacts", with sync tokens) and Microsoft's (Outlook contacts through Graph), synced into the account's store at most daily (`Index`, `sync_google`, `sync_microsoft`, `graph_get`), with photo links for the people shown. `Provider::contacts_get`, `gmail::Client::contacts_get`, `microsoft::Tokens::graph_access_token` and `microsoft::SignIn::start_with` (consent for Graph's contacts, `GRAPH_CONTACTS`). `AccountRef::contact_pictures`: the user turned the account's contacts on.
- `contacts::Contact` and `Contacts::set_people`: the people of the user's address books join the suggestions, after the people written to, lending their names.
- `cleared`: each account's day, kept in its store (`cleared::RECORD`): the threads it cleared from its inbox today (Done, Trash, Archive, Snooze, Spam or Move, each counted once, an undone one uncounted), the week before, when the inbox reached zero, and the run of days it did (`Day`, `streak_of_all` for every account together); `Inbox` and `left` for how many threads the inbox still holds. Pure: the caller passes the local date it reads when it asks.
- `Provider::inbox_threads`: every thread in the inbox where the server or a whole index can say (Gmail's label count; IMAP once its index holds the inbox back to its first message).
- `kept`: a mailbox's list kept as one small record (`list-…`, rows without their messages) and each thread's messages as a record of their own (`body-…`, with the state of the thread they are of), at most `kept::KEEP_BODIES` (200) per account, the ones used longest ago going first. `kept::list`, `save_list`, `save_body`/`keep_body`, `read_body`, `fill`, `migrate`/`migrate_soon`. `Store::save_new`, `touch`, `prune`, `prune_soon`, `on_writer` and `Store::saved`.
- `listing::Row::their_address` and `their_auth`: the latest sender who is not the user (`Summary::theirs`) and whether that message passed authentication, set by `Row::from_summary` and kept with the row's list, so stored, synced and All inboxes rows keep what sender pictures need. Rows kept before read with an empty address and `Auth::Unknown`.

### Changed
- MIME parsing moved from mail-parser 0.11 to 1.0.2. A corpus of 24 hard messages (encoded words, RFC 2231 names, broken boundaries, cut quoted-printable and base64, Latin-1, groups, forwarded mail) pins what `mime` reads from each, so any later parser change shows as a diff.
- Opening a thread (`listing::keep_thread`) writes that thread's messages only, instead of every mailbox record that lists it, and reading a mailbox reads its list and only the messages kept for it. `listing::stored` still gives each row its messages where they are kept for the thread as listed now; `listing::find_kept` gives rows without them.
- The rows' format (`listing::ROWS`) is 2: each kept mailbox is listed afresh once (its first page), and Gmail's kept summaries are read again once, so their rows gain `their_address` and `their_auth`.
- Mailboxes kept by 0.1.3 and earlier (`view-…`, `label-…`) are moved over when first read, or all at once with `kept::migrate`: the messages first, then the list, then the old record goes, no step replacing a newer record, so a move cut off anywhere is finished by the next read. A record that cannot be read is dropped (it held only mail that is downloaded again).

### Fixed
- A panic while a lock was held no longer makes every later use of that lock panic too (contacts, IMAP and Microsoft connections, the settings writer): what the locks guard stays usable.
- Hostile mail is read in bounded time and memory: HTML is cut where its elements would nest past 2,000 (deeper mail took the HTML parser hours), each text node and the whole text take at most 60,000 characters, and subjects and names at most 1,000.
- Bidi overrides and isolates and other characters that reorder or hide text are dropped from subjects, names, file names and the text shown; right-to-left text and its marks stay.
- Every certificate (IMAP, SMTP and HTTPS) is checked by the platform verifier (`rustls-platform-verifier`), so the system's trust settings, MDM-installed authorities and revocation apply; Mozilla's roots are used only when it cannot start.
- A write to Gmail or Microsoft never follows a redirect, and a redirect after one counts as may have arrived; profile photos and revocations follow none. A Gmail request stalls out after 20 s whatever its overall deadline, replies are read up to a cap, and connections are not reused after a failure.
- Brand logos are fetched through `fetch`: never from an address on this device or its network, not even through a redirect.
- An error that ends no account's sign-in (a sign-in being added) no longer counts as the first account's, whose id is `""`; the Swift API now passes `SignedOut(accountId: "")` for that account instead of `nil`.
- IMAP: a NO from a busy or unavailable server (RFC 5530) is no longer a sign-out.
- A message is sent only once the disk records it as out: a crash during the request no longer sends it again at the next launch, and one that cannot be recorded is not sent (`NotRecorded`). A scheduled message that may have reached the server (`Unsure`) is never sent again.
- Writes of the same record are ordered across every store of the folder and a write of an older copy never lands over a newer one; records of the user's own work are flushed to the disk with their folder; clearing the mail kept here keeps unsent, scheduled, snoozed and blocked records.
- Long headers are folded at 76 characters (never past 998), file names are written as RFC 2231 parameters, and over-long references are left out.
- A settings file with one value this build cannot read (a newer build's choice, say) no longer loses every account: each key is read alone and one that fails takes its default, an account this build cannot read is kept and written back, and a damaged file is set aside and the last good copy (`settings.json.bak`, or a save cut off between its moves) used instead.
- Recent searches are no longer written to `settings.json`; an older file's are still read once, for the app to move into the account's encrypted store.
- Signing out on purpose (`accounts::sign_out`) revokes the Google refresh token, so a copy of it taken earlier stops working too. The Swift API's `removeAccount` still only deletes what the device keeps (its documented behaviour).
- Brand logos are no longer shown for mail whose authentication a server other than Google's could have written: `brand_domain` (and `mail::dmarc_domain`) come only from Google's own topmost `Authentication-Results` (`mx.google.com`) when DMARC passed for the From domain, for Gmail accounts and IMAP accounts on `imap.gmail.com`. On a server that adds no header of its own, the sender writes the topmost one, so a forged From could show a real brand's logo. This also removes logos for other IMAP accounts in the iOS app.
- A brand logo with an `<image>` (which could draw local files), a DTD, or more than 16 `<use>` references is refused.
- IMAP: whether the server files sent mail in Sent itself is learnt once per connection, so later sends do not wait 1.5 s to look. A send from Drafts whose answer was lost and whose message is already in Sent is not delivered again; only its draft is removed.

## [0.1.3] - 2026-11-27

### Breaking
- `TextSize` has a new variant, `ExtraLarge`: a `match` on it covers that too.
- `Summary` has a new field, `brand_domain`: code that builds a `Summary` sets it too (`None` when unknown).
- `Meta` has a new field, `rows` (the rows' format, `listing::ROWS`): code that builds a `Meta` field by field sets it too.
- `Settings` has a new field, `interface_zoom`: code that builds a `Settings` field by field sets it too (or uses `..Settings::default()`).

### Added
- Brand logos (BIMI): `bimi::logo(store, domain)` gives a domain's logo (an SVG, at most 32 KB, kept in the store for a week) when its DMARC policy is enforced and its BIMI record names one; `Summary::brand_domain` and `Row::brand_domain` say whose logo may stand for the sender (the latest message passed DMARC for that domain, by the receiving server's own Authentication-Results); `mail::dmarc_domain`; `dns::txt`, and `Resolver::txt` (an app's resolver may answer TXT; by default it doesn't).
- `Store::open_shared(name)`: an app-wide store, no account's, encrypted with its own key; the Mac app keeps brand logos there, once for every account.
- `TextSize::ExtraLarge` (saved as `"extralarge"`): 19pt text on 32pt lines in the reader.
- `Settings::interface_zoom` (percent, saved as `interface_zoom`, 100 when missing) and `Settings::zoom()`, which keeps it to one of `ZOOM_STEPS` (90, 100, 110, 125): how large the whole interface is drawn.

## [0.1.2] - 2026-11-27

### Breaking
- In the crate, `View::AllInboxes` is now `View::ALL_INBOXES`, one of the new `View::Every` mailboxes (see Added). A `match` on `View` covers `View::Every(_)`.

### Added
- Every account's mailbox, not just the inbox: `Engine.everyMailbox(mailbox:perAccount:)` and `cachedEveryMailbox(mailbox:)` list one mailbox (Trash, Sent, Drafts, Primary…) of every account together, newest first, as `allInboxes` lists the inbox (which now calls them). Gmail's own mailboxes (the Split Inbox categories and Important) leave out the accounts with their own servers; a label is refused (labels are each account's own). `AllInboxesPage.unread` is each account's count of that mailbox: unread threads, or every draft for Drafts. Network / disk.
- In the crate: `View::Every`, `View::every`, `View::base`, `View::gmail_only`, `View::number`; `listing::account_view`, `takes_part`, `count_of`, `mailbox_count`, and `labels_by_name` (every account's labels, one per name).

## [0.1.1] - 2026-11-27

### Breaking
- `NimbraError.SignedOut(account:)` is now `SignedOut(accountId: String?)`: always an account id on this device, or `nil` when the address being added (`addImapAccount`, a new account's `finish…SignIn`) did not take the password or sign-in. It was an empty string there before. A refused SMTP password while adding is now `SignedOut` too, not `Failed`. Match on `accountId` instead of `account`.
- `ThreadRow` has a new field, `senderAddress` (see Added): code that builds a `ThreadRow` itself (previews, tests) passes it. In the crate, so does code that builds a `mail::Summary` (`sender_address`).

### Added
- `Engine.updateImapPassword(accountId:password:)`: signs in to an account with its own servers again with a new password, checked with its IMAP and SMTP servers as adding one is. The account keeps its id, its stored mail and its signatures; a refused password is `SignedOut` for that account and leaves the old one. Network.
- `ThreadRow.senderAddress`: the address of whoever `sender` names (the latest message's sender, or in Sent and Drafts its first recipient), so an avatar's tone and a quick reply are right before the thread is read. `nil` when there is none, and for rows kept by 0.1.0 until their thread changes. In the crate: `Summary::sender_address` and `Row::sender_address`.
- `accounts::check_password` in the crate: both servers' check that adding an account and a new password share.

### Fixed
- After a change-feed sync, `refreshMailbox`'s `nextPage` started after as many threads as were listed before the changes, so `loadMore` skipped a thread for each one that left the list. It now starts right after the threads returned, and nothing is kept if finding it fails.

## [0.1.0] - 2026-11-26

The first release: the engine the macOS app ran, split out of it so the iOS app can run it too.

### Added
- **The engine as its own crate,** moved out of the desktop app with its history and its tests, and no UI:
  - Providers: Gmail (with incremental sync from its change feed), Microsoft, and any IMAP and SMTP server (IDLE for live updates), behind one `Provider` interface, with TLS through rustls and certificates always checked.
  - MIME parsing of untrusted mail with limits, and HTML or text as styled blocks.
  - Server discovery: well-known providers, MX records (custom domains at Google, Microsoft or Zoho), and the usual host names when a domain publishes nothing.
  - The encrypted on-disk store, with its key in the Keychain.
  - Sending with undo send and send later, snooze and reminders ("only if nobody replies"), signatures per account, address suggestions, labels, blocked senders, email links and preferences.
- **The logic both apps share,** moved from the Mac app into the engine: the listing cache and offline mailboxes, All inboxes, the Split Inbox lists, the outbox (the offline queue and what quitting has to finish), the HTML sent and what a reply or forward starts with, accounts, live updates, the rules for notifications, the badge and mark-read timing, and contact ranking.
- **The `NimbraCore` Swift package** (`crates/nimbra-ffi`, through UniFFI):
  - One `Engine` for accounts and sign-in, mailboxes, reading, actions, snooze, drafts, sending, contacts, signatures and preferences. Every method blocks, and its doc says whether it goes to the network.
  - `SecretStore`, which the app implements: every secret (refresh tokens, passwords, the store's key) goes to the app's Keychain with the accessibility it chooses.
  - `DnsResolver`, which the app implements (`useDnsResolver`): discovery's MX lookups go through the system's resolver, since the iOS sandbox has none of its own.
  - The app's own data and cache folders, passed to `Engine`, with no default.
  - Sign-in through the app's own redirect (`begin`/`finishGoogleSignIn`, `begin`/`finishMicrosoftSignIn`, with PKCE): the app runs `ASWebAuthenticationSession` and passes in its client ids, as nothing is built in for iOS.
  - `NimbraFFI.xcframework` for iPhone and the Apple silicon simulator, attached to the release, so the package resolves by URL and checksum without building Rust.

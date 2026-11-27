//! Nimbra's mail engine, without any UI. The macOS app (GPUI) and the iOS app (through
//! `nimbra-ffi`) both run it.
//!
//! - `mail`: the model every provider gives (threads, messages, labels, changes, errors,
//!   building a message to send) and the `Provider` interface.
//! - `gmail`, `microsoft`, `imap_mail`, `smtp`, `tls`: the providers and their protocols;
//!   `oauth`: a sign-in that comes back to an app's own redirect (iOS).
//! - `net`, `fetch`: every HTTPS request, with the system's certificate checks; downloads
//!   from hosts that mail names, to public addresses only.
//! - `authentication`, `bimi`: whether a message is from its From domain, as Google's servers
//!   recorded it; brand logos for the domains that passed.
//! - `accounts`: each account's kind, its sign-in from the Keychain, its connection, and
//!   what removing it deletes.
//! - `servers`, `discover`, `dns`: an account's servers, found from its address (`dns` can
//!   be answered by the app: iOS).
//! - `mime`, `rich`: raw mail into the model, and HTML or text as styled blocks.
//! - `store`: the encrypted on-disk store. `listing`: mailboxes as kept in it (rows, sync
//!   from the change feed, All inboxes, the Split Inbox, labels); `kept`: their lists and
//!   each thread's messages as records of their own.
//! - `composing`: the HTML sent, a draft's signature, what a reply or forward starts with.
//! - `notifying`, `watching`: which new mail notifies, the badge, mark-read timing; live
//!   updates (IMAP IDLE, the check interval).
//! - `sending`, `outbox`, `scheduled`, `snooze`, `leaving`: a message from Send until the
//!   server has it, the offline queue and the decisions about a send, send later, snooze and
//!   reminders, and what quitting has to finish.
//! - `contacts`, `blocking`, `signature`, `signature_images`, `settings`, `mailto`,
//!   `signin_page`: address suggestions (and the account's own contacts,
//!   `contacts::account`), blocked senders, signatures, preferences, email links and the page
//!   a desktop sign-in ends on.
//! - `cleared`: each account's threads cleared today and its run of days at Inbox Zero.
//! - `contain`: locks that survive a panic, and reads of untrusted input that fail instead.
//! - `paths`: where the files go, for a front end other than the Mac app.
//! - `testing`, `http_fake`, `hostile` (with `test-support`): a mail server in memory, a
//!   local HTTP server, and hostile text, for tests.

pub mod accounts;
pub mod authentication;
pub mod bimi;
pub mod blocking;
pub mod cleared;
pub mod composing;
pub mod contacts;
pub mod contain;
pub mod discover;
pub mod dns;
pub mod fetch;
pub mod gmail;
#[cfg(any(test, feature = "test-support"))]
pub mod hostile;
#[cfg(any(test, feature = "test-support"))]
pub mod http_fake;
pub mod imap_mail;
pub mod kept;
pub mod leaving;
pub mod listing;
pub mod mail;
pub mod mailto;
pub mod microsoft;
pub mod mime;
pub mod net;
pub mod notifying;
pub mod oauth;
pub mod outbox;
pub mod paths;
pub mod rich;
pub mod scheduled;
pub mod sending;
pub mod servers;
pub mod settings;
pub mod signature;
pub mod signature_images;
pub mod signin_page;
pub mod smtp;
pub mod snooze;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;
pub mod tls;
pub mod watching;

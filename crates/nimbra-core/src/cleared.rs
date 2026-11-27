//! How far each account's day has come: the threads it cleared from its inbox today, and the
//! run of days its inbox reached zero. Pure: the caller says which local day it is, read from
//! the wall clock when it asks, so a Mac asleep over midnight, a clock change or a day of 23
//! or 25 hours needs no timer and no fix-up.

use std::collections::{BTreeSet, HashMap, VecDeque};

use chrono::{Datelike, NaiveDate, NaiveTime, Timelike};

/// The record each account's store keeps it in.
pub const RECORD: &str = "cleared";

/// The days `Day::week` covers.
pub const WEEK: usize = 7;

/// One account's record.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Day {
    /// The local day `cleared` and `zero_at` belong to, as a day number.
    day: Option<i32>,
    /// The threads cleared that day: a thread counts once, however often it is cleared.
    cleared: BTreeSet<String>,
    /// When the inbox first reached zero that day, in minutes after midnight.
    zero_at: Option<u16>,
    /// The latest day the inbox reached zero, and how many days in a row up to it did.
    last_zero: Option<i32>,
    run: u32,
    /// What earlier days of the last week cleared, as (day number, threads), oldest first.
    past: Vec<(i32, u32)>,
}

/// What happened to an account's inbox.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// A thread left the inbox by the user's hand: done, trash, snooze, spam or moved.
    Cleared(String),
    /// It came back: undone, refused by the server, or moved back to the inbox.
    Back(String),
    /// The inbox is empty, seen at this local time.
    Zero(NaiveTime),
}

impl Day {
    /// Records `event` on `today`. Whether anything changed (nothing to save otherwise).
    pub fn apply(&mut self, today: NaiveDate, event: &Event) -> bool {
        let today = number(today);
        // Any other day, a clock set back included, starts afresh.
        let mut changed = false;
        if self.day != Some(today) {
            changed = self.day.is_some() || !self.cleared.is_empty() || self.zero_at.is_some();
            if let Some(day) = self
                .day
                .filter(|day| *day < today && !self.cleared.is_empty())
            {
                self.past.push((day, self.cleared.len() as u32));
            }
            self.past
                .retain(|(day, _)| (today - WEEK as i32 + 1..today).contains(day));
            self.day = Some(today);
            self.cleared.clear();
            self.zero_at = None;
        }
        changed
            | match event {
                Event::Cleared(thread) => self.cleared.insert(thread.clone()),
                Event::Back(thread) => self.cleared.remove(thread),
                Event::Zero(time) => self.reach_zero(today, *time),
            }
    }

    fn reach_zero(&mut self, today: i32, time: NaiveTime) -> bool {
        let first_today = self.zero_at.is_none();
        if first_today {
            self.zero_at = Some(minutes(time));
        }
        match self.last_zero {
            // Already counted, or the clock was set back: the run stands as it is.
            Some(last) if last >= today => {}
            Some(last) if last == today - 1 => {
                self.run += 1;
                self.last_zero = Some(today);
            }
            _ => {
                self.run = 1;
                self.last_zero = Some(today);
            }
        }
        first_today
    }

    /// The threads cleared on `today`.
    pub fn done(&self, today: NaiveDate) -> usize {
        if self.day == Some(number(today)) {
            self.cleared.len()
        } else {
            0
        }
    }

    /// The threads cleared on each of the last seven days, `today` last.
    pub fn week(&self, today: NaiveDate) -> [usize; WEEK] {
        let today = number(today);
        let mut week = [0; WEEK];
        let current = self.day.map(|day| (day, self.cleared.len() as u32));
        for (day, cleared) in self.past.iter().copied().chain(current) {
            if let Ok(back) = usize::try_from(today - day)
                && back < WEEK
            {
                week[WEEK - 1 - back] = cleared as usize;
            }
        }
        week
    }

    /// When the inbox first reached zero on `today`.
    pub fn zero_at(&self, today: NaiveDate) -> Option<NaiveTime> {
        let minutes = self.zero_at.filter(|_| self.day == Some(number(today)))?;
        NaiveTime::from_hms_opt(u32::from(minutes / 60), u32::from(minutes % 60), 0)
    }

    /// Days in a row the inbox reached zero, up to today. A run that ended yesterday still
    /// stands: today is not over.
    pub fn streak(&self, today: NaiveDate) -> u32 {
        match self.last_zero {
            Some(last) if last >= number(today) - 1 => self.run,
            _ => 0,
        }
    }
}

/// The days in a row every one of `days` reached zero: the shortest run, as each run ends
/// today or yesterday.
pub fn streak_of_all<'a>(days: impl IntoIterator<Item = &'a Day>, today: NaiveDate) -> u32 {
    days.into_iter()
        .map(|day| day.streak(today))
        .min()
        .unwrap_or(0)
}

/// The local day and time now, from the wall clock.
pub fn now() -> (NaiveDate, NaiveTime) {
    let now = chrono::Local::now().naive_local();
    (now.date(), now.time())
}

/// The inbox's size as last counted whole (by the server, or an index that holds all of it),
/// kept true between counts by the threads that left or came back since the count was asked.
#[derive(Clone, Debug, Default)]
pub struct Inbox {
    threads: Option<u32>,
    /// Position, thread, and whether it is in the inbox after the move.
    moves: VecDeque<(u64, String, bool)>,
    seq: u64,
}

/// Moves kept while no count arrives; older ones are dropped.
const MOVES_KEPT: usize = 1000;

impl Inbox {
    /// A thread left the inbox or came back (`Zero` is no move).
    pub fn moved(&mut self, event: &Event) {
        let (thread, inside) = match event {
            Event::Cleared(thread) => (thread, false),
            Event::Back(thread) => (thread, true),
            Event::Zero(_) => return,
        };
        self.seq += 1;
        self.moves.push_back((self.seq, thread.clone(), inside));
        while self.moves.len() > MOVES_KEPT {
            self.moves.pop_front();
        }
    }

    /// Where a count asked now starts: moves after it are not in that count.
    pub fn asked(&self) -> u64 {
        self.seq
    }

    /// A count asked at `asked` came back; `None` when it could not be told.
    pub fn counted(&mut self, threads: Option<u32>, asked: u64) {
        self.threads = threads;
        self.moves.retain(|(seq, _, _)| *seq > asked);
    }

    /// Threads in the inbox now, if it was counted.
    pub fn threads(&self) -> Option<usize> {
        let counted = i64::from(self.threads?);
        // Each thread moved since: in or out at the count (its first move says) against now
        // (its last).
        let mut first: HashMap<&str, bool> = HashMap::new();
        let mut last: HashMap<&str, bool> = HashMap::new();
        for (_, thread, inside) in &self.moves {
            first.entry(thread).or_insert(!inside);
            last.insert(thread, *inside);
        }
        let change: i64 = last
            .iter()
            .map(|(thread, now)| i64::from(*now) - i64::from(first[thread]))
            .sum();
        usize::try_from((counted + change).max(0)).ok()
    }
}

/// What is left in an inbox: `listed` threads not cleared, and whether more were left
/// unlisted. A listing that holds all of the inbox is exact; otherwise the whole count is,
/// when there is one, and at least what was listed.
pub fn left(listed: usize, more: bool, whole: Option<usize>) -> (usize, bool) {
    match whole.filter(|_| more) {
        Some(whole) => (whole.max(listed), false),
        None => (listed, more),
    }
}

fn number(day: NaiveDate) -> i32 {
    day.num_days_from_ce()
}

fn minutes(time: NaiveTime) -> u16 {
    (time.hour() * 60 + time.minute()) as u16
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{FixedOffset, TimeZone};

    fn day(d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 11, d).unwrap()
    }

    fn at(h: u32, m: u32) -> NaiveTime {
        NaiveTime::from_hms_opt(h, m, 0).unwrap()
    }

    fn cleared(id: &str) -> Event {
        Event::Cleared(id.into())
    }

    #[test]
    fn a_thread_cleared_today_counts() {
        let mut record = Day::default();
        assert!(record.apply(day(26), &cleared("a")));
        record.apply(day(26), &cleared("b"));
        assert_eq!(record.done(day(26)), 2);
    }

    #[test]
    fn a_thread_cleared_twice_counts_once() {
        let mut record = Day::default();
        record.apply(day(26), &cleared("a"));
        assert!(!record.apply(day(26), &cleared("a")));
        assert_eq!(record.done(day(26)), 1);
    }

    #[test]
    fn an_undone_thread_is_uncounted() {
        let mut record = Day::default();
        record.apply(day(26), &cleared("a"));
        record.apply(day(26), &cleared("b"));
        assert!(record.apply(day(26), &Event::Back("a".into())));
        assert_eq!(record.done(day(26)), 1);
    }

    #[test]
    fn a_thread_back_that_was_never_cleared_changes_nothing() {
        let mut record = Day::default();
        record.apply(day(26), &cleared("a"));
        assert!(!record.apply(day(26), &Event::Back("z".into())));
        assert_eq!(record.done(day(26)), 1);
    }

    #[test]
    fn a_new_day_starts_at_nothing_without_being_told() {
        let mut record = Day::default();
        record.apply(day(26), &cleared("a"));
        // Asleep over midnight: read on waking, nothing was recorded since.
        assert_eq!(record.done(day(27)), 0);
        assert_eq!(record.done(day(26)), 1);
    }

    #[test]
    fn what_was_cleared_yesterday_is_not_uncounted_today() {
        let mut record = Day::default();
        record.apply(day(26), &cleared("a"));
        record.apply(day(27), &Event::Back("a".into()));
        record.apply(day(27), &cleared("b"));
        assert_eq!(record.done(day(27)), 1);
    }

    #[test]
    fn a_clock_set_back_a_day_starts_that_day_afresh() {
        let mut record = Day::default();
        record.apply(day(27), &cleared("a"));
        record.apply(day(26), &cleared("b"));
        assert_eq!(record.done(day(26)), 1);
        assert_eq!(record.done(day(27)), 0);
    }

    #[test]
    fn the_day_is_the_local_calendar_day_whatever_its_length() {
        // The night clocks go forward: 00:30 at +1 and 23:30 at +2 are one day, 22 hours
        // apart, and the next midnight starts the next day.
        let before = FixedOffset::east_opt(3600).unwrap();
        let after = FixedOffset::east_opt(7200).unwrap();
        let early = before.with_ymd_and_hms(2026, 3, 29, 0, 30, 0).unwrap();
        let late = after.with_ymd_and_hms(2026, 3, 29, 23, 30, 0).unwrap();
        let next = after.with_ymd_and_hms(2026, 3, 30, 0, 10, 0).unwrap();
        assert_eq!((late - early).num_hours(), 22);
        let mut record = Day::default();
        record.apply(early.date_naive(), &cleared("a"));
        record.apply(late.date_naive(), &cleared("b"));
        assert_eq!(record.done(late.date_naive()), 2);
        assert_eq!(record.done(next.date_naive()), 0);
    }

    #[test]
    fn the_week_keeps_what_each_earlier_day_cleared() {
        let mut record = Day::default();
        record.apply(day(20), &cleared("a"));
        record.apply(day(22), &cleared("b"));
        record.apply(day(22), &cleared("c"));
        record.apply(day(26), &cleared("d"));
        assert_eq!(record.week(day(26)), [1, 0, 2, 0, 0, 0, 1]);
        // Nothing yet today: yesterday's count is still the current one.
        assert_eq!(record.week(day(27)), [0, 2, 0, 0, 0, 1, 0]);
        record.apply(day(28), &cleared("e"));
        assert_eq!(record.week(day(28)), [2, 0, 0, 0, 1, 0, 1]);
    }

    #[test]
    fn the_week_forgets_older_days_and_a_clock_set_back() {
        let mut record = Day::default();
        record.apply(day(10), &cleared("a"));
        record.apply(day(20), &cleared("b"));
        assert_eq!(record.past, Vec::new());
        record.apply(day(21), &cleared("c"));
        record.apply(day(19), &cleared("d"));
        assert_eq!(record.past, Vec::new());
        assert_eq!(record.week(day(19)), [0, 0, 0, 0, 0, 0, 1]);
    }

    #[test]
    fn a_record_saved_before_the_week_was_kept_reads_as_empty() {
        let old = r#"{"day":739580,"cleared":["a"],"zero_at":null,"last_zero":null,"run":0}"#;
        let record: Day = serde_json::from_str(old).unwrap();
        assert_eq!(record.past, Vec::new());
        assert_eq!(
            record.done(NaiveDate::from_num_days_from_ce_opt(739580).unwrap()),
            1
        );
    }

    #[test]
    fn reaching_zero_on_following_days_makes_a_streak() {
        let mut record = Day::default();
        for d in 20..=26 {
            record.apply(day(d), &Event::Zero(at(17, 0)));
        }
        assert_eq!(record.streak(day(26)), 7);
    }

    #[test]
    fn reaching_zero_again_the_same_day_counts_one_day() {
        let mut record = Day::default();
        record.apply(day(26), &Event::Zero(at(9, 0)));
        assert!(!record.apply(day(26), &Event::Zero(at(15, 0))));
        assert_eq!(record.streak(day(26)), 1);
        assert_eq!(record.zero_at(day(26)), Some(at(9, 0)));
    }

    #[test]
    fn a_streak_still_stands_until_today_is_over() {
        let mut record = Day::default();
        record.apply(day(25), &Event::Zero(at(18, 0)));
        record.apply(day(26), &Event::Zero(at(18, 0)));
        assert_eq!(record.streak(day(27)), 2);
        assert_eq!(record.zero_at(day(27)), None);
    }

    #[test]
    fn a_day_without_zero_breaks_the_streak() {
        let mut record = Day::default();
        record.apply(day(24), &Event::Zero(at(18, 0)));
        record.apply(day(25), &Event::Zero(at(18, 0)));
        assert_eq!(record.streak(day(27)), 0);
        record.apply(day(27), &Event::Zero(at(8, 0)));
        assert_eq!(record.streak(day(27)), 1);
    }

    #[test]
    fn asleep_for_days_the_streak_is_over_on_waking() {
        let mut record = Day::default();
        record.apply(day(20), &Event::Zero(at(18, 0)));
        record.apply(day(21), &Event::Zero(at(18, 0)));
        assert_eq!(record.streak(day(22)), 2);
        assert_eq!(record.streak(day(23)), 0);
    }

    #[test]
    fn a_clock_set_back_keeps_the_streak() {
        let mut record = Day::default();
        record.apply(day(25), &Event::Zero(at(18, 0)));
        record.apply(day(26), &Event::Zero(at(18, 0)));
        record.apply(day(24), &Event::Zero(at(18, 0)));
        assert_eq!(record.streak(day(26)), 2);
    }

    #[test]
    fn every_inbox_together_has_the_shortest_streak() {
        let mut work = Day::default();
        let mut home = Day::default();
        for d in 22..=26 {
            work.apply(day(d), &Event::Zero(at(18, 0)));
        }
        for d in 24..=25 {
            home.apply(day(d), &Event::Zero(at(18, 0)));
        }
        assert_eq!(streak_of_all([&work, &home], day(26)), 2);
        assert_eq!(streak_of_all([&work, &home], day(27)), 0);
        assert_eq!(streak_of_all([], day(26)), 0);
    }

    #[test]
    fn an_inbox_counted_whole_follows_the_moves_since() {
        let mut inbox = Inbox::default();
        assert_eq!(inbox.threads(), None);
        let asked = inbox.asked();
        inbox.counted(Some(40), asked);
        assert_eq!(inbox.threads(), Some(40));
        inbox.moved(&cleared("a"));
        inbox.moved(&cleared("b"));
        inbox.moved(&Event::Zero(at(9, 0)));
        assert_eq!(inbox.threads(), Some(38));
        // Undone: back where it was.
        inbox.moved(&Event::Back("a".into()));
        assert_eq!(inbox.threads(), Some(39));
        // Moved into the inbox from elsewhere, then cleared again.
        inbox.moved(&Event::Back("z".into()));
        assert_eq!(inbox.threads(), Some(40));
        inbox.moved(&cleared("z"));
        inbox.moved(&cleared("z"));
        assert_eq!(inbox.threads(), Some(39));
    }

    #[test]
    fn a_new_count_takes_in_the_moves_before_it_was_asked() {
        let mut inbox = Inbox::default();
        inbox.counted(Some(10), inbox.asked());
        inbox.moved(&cleared("a"));
        let asked = inbox.asked();
        // Cleared while the count was on its way: not in the server's answer.
        inbox.moved(&cleared("b"));
        inbox.counted(Some(9), asked);
        assert_eq!(inbox.threads(), Some(8));
    }

    #[test]
    fn a_count_that_failed_is_unknown() {
        let mut inbox = Inbox::default();
        inbox.counted(Some(10), inbox.asked());
        inbox.counted(None, inbox.asked());
        assert_eq!(inbox.threads(), None);
    }

    #[test]
    fn a_count_never_goes_below_zero_and_moves_are_bounded() {
        let mut inbox = Inbox::default();
        inbox.counted(Some(1), inbox.asked());
        for i in 0..MOVES_KEPT + 10 {
            inbox.moved(&cleared(&i.to_string()));
        }
        assert_eq!(inbox.threads(), Some(0));
        assert_eq!(inbox.moves.len(), MOVES_KEPT);
    }

    #[test]
    fn whats_left_is_exact_when_listed_whole_or_counted() {
        assert_eq!(left(5, false, None), (5, false));
        assert_eq!(left(5, false, Some(80)), (5, false));
        assert_eq!(left(30, true, None), (30, true));
        assert_eq!(left(30, true, Some(212)), (212, false));
        // A count from before more arrived is never below what is listed.
        assert_eq!(left(30, true, Some(12)), (30, false));
    }

    #[test]
    fn the_record_survives_a_round_trip_through_json() {
        let mut record = Day::default();
        record.apply(day(26), &cleared("a"));
        record.apply(day(26), &Event::Zero(at(10, 52)));
        let text = serde_json::to_string(&record).unwrap();
        assert_eq!(serde_json::from_str::<Day>(&text).unwrap(), record);
        assert_eq!(serde_json::from_str::<Day>("{}").unwrap(), Day::default());
    }
}

//! Keeping one bug from ending the app. An app's executor may abort on a panic in a task
//! (GPUI's does), so code that reads mail from anyone turns a panic into a failure of that
//! one read, and a panic while a lock was held does not make every later user of that lock
//! panic too.

use std::sync::{Mutex, MutexGuard, PoisonError};

/// What `read` gives, or `None` if it panicked.
pub fn contained<T>(read: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(read)).ok()
}

/// The lock, even if a thread panicked while holding it: what it guards is plain data
/// that stays usable.
pub fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_while_reading_is_a_failed_read() {
        assert_eq!(contained(|| 2 + 2), Some(4));
        let failed = contained(|| -> u8 { panic!("crafted input") });
        assert_eq!(failed, None);
    }

    #[test]
    fn a_lock_held_by_a_thread_that_panicked_still_opens() {
        let shared = std::sync::Arc::new(Mutex::new(1));
        let held = shared.clone();
        let _ = std::thread::spawn(move || {
            let _guard = held.lock().unwrap_or_else(PoisonError::into_inner);
            panic!("while holding the lock");
        })
        .join();
        assert!(shared.is_poisoned());
        *locked(&shared) += 1;
        assert_eq!(*locked(&shared), 2);
    }
}

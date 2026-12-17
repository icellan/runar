//! Scoped panic silencing for tests that probe a refusal path with
//! `catch_unwind`.
//!
//! F-0373: the tests used to do `let prev = panic::take_hook();
//! panic::set_hook(Box::new(|_| {})); ...; panic::set_hook(prev);`. The panic
//! hook is process-global and libtest runs the `#[test]`s of one binary on
//! parallel threads, so (a) two overlapping swaps could each "restore" the
//! other's silent hook and leave the binary mute for good, and (b) any other
//! test panicking while the hook was swapped printed nothing, which loses the
//! failure message of a genuine assertion failure.
//!
//! `quiet` installs ONE chaining hook per process (a `Once`) and silences only
//! the calling thread, only while the closure runs. A panic on any other
//! thread, or on this thread outside the closure, still reaches the hook that
//! was installed before.
//!
//! Proves: see the test below. Does not prove: anything about the tests that
//! use it; it only keeps their diagnostics intact.
#![allow(dead_code)]

use std::cell::Cell;
use std::panic;
use std::sync::Once;

thread_local! {
    static QUIET: Cell<bool> = const { Cell::new(false) };
    /// How many panics on this thread reached the previously installed hook.
    static FORWARDED: Cell<usize> = const { Cell::new(0) };
}

static INSTALL: Once = Once::new();

/// Panics on the calling thread that reached the pre-existing hook so far.
pub fn forwarded() -> usize {
    FORWARDED.with(Cell::get)
}

/// Run `f` with panic messages suppressed on this thread only.
pub fn quiet<R>(f: impl FnOnce() -> R) -> R {
    INSTALL.call_once(|| {
        let prev = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if QUIET.with(Cell::get) {
                return;
            }
            FORWARDED.with(|n| n.set(n.get() + 1));
            prev(info);
        }));
    });
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            QUIET.with(|q| q.set(self.0));
        }
    }
    let _restore = Restore(QUIET.with(|q| q.replace(true)));
    f()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    /// A parks inside `quiet` while this thread panics: this thread's panic
    /// must still reach the previous hook, A's own panic must not, and both
    /// threads must be loud again once `quiet` returns.
    #[test]
    fn quiet_silences_only_its_own_thread_and_restores() {
        let (parked_tx, parked_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let a = std::thread::spawn(move || {
            quiet(|| {
                parked_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                let before = forwarded();
                let _ = panic::catch_unwind(|| panic!("expected: silenced probe panic"));
                assert_eq!(forwarded(), before, "a panic inside quiet() reached the hook");
            });
        });
        parked_rx.recv().unwrap();

        let before = forwarded();
        let _ = panic::catch_unwind(|| panic!("expected: unsilenced panic on a second thread"));
        assert_eq!(
            forwarded(),
            before + 1,
            "a panic on another thread while quiet() was active did not reach the hook"
        );
        release_tx.send(()).unwrap();
        a.join().unwrap();

        let before = forwarded();
        let _ = panic::catch_unwind(|| quiet(|| panic!("expected: unwinds out of quiet")));
        assert_eq!(forwarded(), before, "a panic unwinding out of quiet() reached the hook");
        let _ = panic::catch_unwind(|| panic!("expected: after quiet() returned"));
        assert_eq!(forwarded(), before + 1, "quiet() did not restore after an unwind");
    }
}

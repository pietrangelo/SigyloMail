//! Independent work on all cores. Results are in the order of the work, so they
//! are the same whatever the number of threads.

use std::{
    num::NonZero,
    panic::resume_unwind,
    sync::{
        LazyLock, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

/// Cores without a thread. Work inside other work takes only what is left, so that
/// there is never more than one busy thread for each core.
static IDLE: LazyLock<Mutex<usize>> = LazyLock::new(|| Mutex::new(cores() - 1));

/// Cores of this machine that the program may use.
pub fn cores() -> usize {
    thread::available_parallelism().map_or(1, NonZero::get)
}

/// A core taken from [`IDLE`], given back at the end.
struct Core;

impl Core {
    fn take() -> Option<Self> {
        let mut idle = IDLE.lock().unwrap_or_else(PoisonError::into_inner);
        *idle = idle.checked_sub(1)?;
        Some(Self)
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        *IDLE.lock().unwrap_or_else(PoisonError::into_inner) += 1;
    }
}

/// `f(0), f(1), ..., f(count - 1)`.
pub fn map<T: Send>(count: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    map_at_most(cores(), count, f)
}

/// The same, with at most `jobs` at a time.
pub fn map_at_most<T: Send>(jobs: usize, count: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            if index >= count {
                return done;
            }
            done.push((index, f(index)));
        }
    };
    let mut results: Vec<(usize, T)> = thread::scope(|scope| {
        let helpers: Vec<_> = (1..jobs.min(count))
            .map_while(|_| Core::take())
            .map(|core| {
                scope.spawn(move || {
                    // Given back as soon as there is nothing more to do.
                    let _core = core;
                    work()
                })
            })
            .collect();
        let mut results = work();
        for helper in helpers {
            results.extend(helper.join().unwrap_or_else(|panic| resume_unwind(panic)));
        }
        results
    });
    results.sort_unstable_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, result)| result).collect()
}

/// Changes every item on its own.
pub fn for_each_mut<T: Send>(items: &mut [T], f: impl Fn(&mut T) + Sync) {
    let share = items.len().div_ceil(cores() * 4).max(1);
    let parts: Vec<_> = items.chunks_mut(share).map(|part| Mutex::new(Some(part))).collect();
    map(parts.len(), |index| {
        let part = parts[index].lock().unwrap_or_else(PoisonError::into_inner).take();
        part.into_iter().flatten().for_each(&f);
    });
}

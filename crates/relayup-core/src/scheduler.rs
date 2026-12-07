use rand::Rng;
use std::time::{Duration, Instant};

/// Host-side automatic check schedule with optional jitter.
///
/// The scheduler is a pure clock helper: the host calls [`poll`](Self::poll) in
/// its own event loop and calls [`mark_done`](Self::mark_done) after a check.
#[derive(Debug, Clone)]
pub struct AutoCheckScheduler {
    interval: Duration,
    jitter: Duration,
    next_due: Option<Instant>,
    check_on_start: bool,
}

impl AutoCheckScheduler {
    pub fn new(interval: Duration, jitter: Duration, check_on_start: bool) -> Self {
        Self {
            interval,
            jitter,
            next_due: None,
            check_on_start,
        }
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    pub fn next_due(&self) -> Option<Instant> {
        self.next_due
    }

    /// Returns the due instant when a check should run now, otherwise `None`.
    pub fn poll(&self, now: Instant) -> Option<Instant> {
        match self.next_due {
            None if self.check_on_start => Some(now),
            Some(due) if now >= due => Some(due),
            _ => None,
        }
    }

    /// Schedules the next check using C++ `[-jitter, +jitter]` semantics.
    pub fn mark_done(&mut self, now: Instant) {
        let interval_ms = self.interval.as_millis().max(1) as u64;
        let jitter_ms = self.jitter.as_millis() as u64;
        let delta = if jitter_ms == 0 {
            0
        } else {
            rand::thread_rng().gen_range(0..=(jitter_ms.saturating_mul(2))) as i64
                - jitter_ms as i64
        };
        let delay_ms = (interval_ms as i64 + delta).max(1) as u64;
        self.next_due = Some(now + Duration::from_millis(delay_ms));
    }
}

use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

/// Owned background scheduler. `start`/`stop` are idempotent and `Drop` stops
/// and joins the worker. Callback panics are isolated from the timer thread.
pub struct BackgroundScheduler {
    options: BackgroundOptions,
    callback: Arc<dyn Fn() + Send + Sync>,
    state: Arc<BackgroundState>,
    worker: Option<JoinHandle<()>>,
}

#[derive(Debug, Clone)]
pub struct BackgroundOptions {
    pub interval: Duration,
    pub jitter: Duration,
    pub check_on_start: bool,
}

impl Default for BackgroundOptions {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(24 * 60 * 60),
            jitter: Duration::from_secs(30 * 60),
            check_on_start: true,
        }
    }
}

#[derive(Default)]
struct BackgroundState {
    mutex: Mutex<BackgroundWait>,
    wake: Condvar,
}

#[derive(Default)]
struct BackgroundWait {
    stopping: bool,
    trigger_pending: bool,
}

impl BackgroundScheduler {
    pub fn new(options: BackgroundOptions, callback: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            options,
            callback: Arc::new(callback),
            state: Arc::new(BackgroundState::default()),
            worker: None,
        }
    }

    pub fn start(&mut self) {
        if self.running() || self.worker.is_some() {
            return;
        }
        *self.state.mutex.lock().unwrap() = BackgroundWait::default();
        let options = self.options.clone();
        let callback = Arc::clone(&self.callback);
        let state = Arc::clone(&self.state);
        self.worker = Some(std::thread::spawn(move || {
            run_background(options, callback, state);
        }));
    }

    pub fn stop(&mut self) {
        {
            self.state.mutex.lock().unwrap().stopping = true;
        }
        self.state.wake.notify_all();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }

    pub fn running(&self) -> bool {
        self.worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
    }

    pub fn trigger(&self) {
        if self.running() {
            self.state.mutex.lock().unwrap().trigger_pending = true;
            self.state.wake.notify_one();
        }
    }
}

impl Drop for BackgroundScheduler {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_background(
    options: BackgroundOptions,
    callback: Arc<dyn Fn() + Send + Sync>,
    state: Arc<BackgroundState>,
) {
    let run_callback = || {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| callback()));
    };
    if options.check_on_start && !state.mutex.lock().unwrap().stopping {
        run_callback();
    }
    loop {
        let interval_ms = options.interval.as_millis().max(1) as u64;
        let jitter_ms = options.jitter.as_millis() as u64;
        let delta = if jitter_ms == 0 {
            0
        } else {
            rand::thread_rng().gen_range(0..=jitter_ms.saturating_mul(2)) as i64 - jitter_ms as i64
        };
        let delay = Duration::from_millis((interval_ms as i64 + delta).max(1) as u64);
        let deadline = std::time::Instant::now() + delay;
        let mut wait = state.mutex.lock().unwrap();
        loop {
            if wait.stopping {
                return;
            }
            if wait.trigger_pending {
                wait.trigger_pending = false;
                break;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                break;
            }
            let timeout = state.wake.wait_timeout(wait, deadline - now).unwrap();
            wait = timeout.0;
        }
        drop(wait);
        run_callback();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_on_start_when_requested() {
        let now = Instant::now();
        let scheduler = AutoCheckScheduler::new(Duration::from_secs(60), Duration::ZERO, true);
        assert_eq!(scheduler.poll(now), Some(now));
        let quiet = AutoCheckScheduler::new(Duration::from_secs(60), Duration::ZERO, false);
        assert_eq!(quiet.poll(now), None);
    }

    #[test]
    fn schedules_interval_and_jitter() {
        let now = Instant::now();
        let mut scheduler = AutoCheckScheduler::new(Duration::from_secs(30), Duration::ZERO, true);
        scheduler.mark_done(now);
        assert_eq!(scheduler.poll(now), None);
        assert_eq!(
            scheduler.poll(now + Duration::from_secs(30)),
            Some(now + Duration::from_secs(30))
        );

        let mut jittered =
            AutoCheckScheduler::new(Duration::from_secs(30), Duration::from_secs(5), true);
        jittered.mark_done(now);
        let due = jittered.next_due().unwrap();
        assert!(due >= now + Duration::from_secs(25));
        assert!(due <= now + Duration::from_secs(35));
    }

    fn wait_until(predicate: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if predicate() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("condition was not reached before timeout");
    }

    #[test]
    fn background_start_trigger_stop_and_restart_are_idempotent() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let mut scheduler = BackgroundScheduler::new(
            BackgroundOptions {
                interval: Duration::from_secs(60),
                jitter: Duration::ZERO,
                check_on_start: false,
            },
            move || {
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            },
        );
        scheduler.stop();
        scheduler.start();
        scheduler.start();
        assert!(scheduler.running());
        scheduler.trigger();
        wait_until(|| calls.load(std::sync::atomic::Ordering::SeqCst) == 1);
        scheduler.stop();
        scheduler.stop();
        assert!(!scheduler.running());
        scheduler.start();
        scheduler.trigger();
        wait_until(|| calls.load(std::sync::atomic::Ordering::SeqCst) == 2);
        scheduler.stop();
    }

    #[test]
    fn background_start_check_and_callback_panic_do_not_kill_worker() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let mut scheduler = BackgroundScheduler::new(
            BackgroundOptions {
                interval: Duration::from_secs(60),
                jitter: Duration::ZERO,
                check_on_start: true,
            },
            move || {
                if observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    panic!("isolated test callback failure");
                }
            },
        );
        scheduler.start();
        wait_until(|| calls.load(std::sync::atomic::Ordering::SeqCst) == 1);
        scheduler.trigger();
        wait_until(|| calls.load(std::sync::atomic::Ordering::SeqCst) == 2);
        assert!(scheduler.running());
    }
}

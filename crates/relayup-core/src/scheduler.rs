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

    /// Schedules the next check. Jitter is added deterministically upwards so a
    /// fleet does not hit the feed at the same second.
    pub fn mark_done(&mut self, now: Instant) {
        let jitter = if self.jitter.is_zero() {
            Duration::ZERO
        } else {
            Duration::from_millis(rand::thread_rng().gen_range(0..=self.jitter.as_millis() as u64))
        };
        self.next_due = Some(now + self.interval + jitter);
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
        assert!(due >= now + Duration::from_secs(30));
        assert!(due <= now + Duration::from_secs(35));
    }
}

//! Token bucket behind an upstream's `max_qps`.

use std::num::NonZeroU32;
use std::sync::Mutex;
use std::time::Instant;

/// Allows at most `max_qps` queries per second: holds up to `max_qps` tokens and gets one
/// back every `1 / max_qps` seconds, so a burst never exceeds one second's worth.
pub struct RateLimiter {
    max_qps: f64,
    bucket: Mutex<Bucket>,
}

struct Bucket {
    tokens: f64,
    refilled_at: Instant,
}

impl RateLimiter {
    pub fn new(max_qps: NonZeroU32) -> Self {
        let max_qps = f64::from(max_qps.get());
        Self {
            max_qps,
            bucket: Mutex::new(Bucket {
                tokens: max_qps,
                refilled_at: Instant::now(),
            }),
        }
    }

    /// Take a token if one is left; `false` means the limit is used up for now.
    pub fn try_acquire(&self) -> bool {
        self.try_acquire_at(Instant::now())
    }

    fn try_acquire_at(&self, now: Instant) -> bool {
        // A poisoned lock only means another thread panicked mid-update; the numbers stay usable.
        let mut bucket = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
        let elapsed = now
            .saturating_duration_since(bucket.refilled_at)
            .as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.max_qps).min(self.max_qps);
        bucket.refilled_at = bucket.refilled_at.max(now);
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn limiter(max_qps: u32) -> (RateLimiter, Instant) {
        let limiter = RateLimiter::new(NonZeroU32::new(max_qps).unwrap());
        let start = limiter.bucket.lock().unwrap().refilled_at;
        (limiter, start)
    }

    #[test]
    fn allows_a_full_second_then_refuses() {
        let (limiter, start) = limiter(3);
        let allowed: Vec<bool> = (0..5).map(|_| limiter.try_acquire_at(start)).collect();
        assert_eq!(allowed, [true, true, true, false, false]);
    }

    #[test]
    fn gives_one_token_back_every_one_over_max_qps_seconds() {
        let (limiter, start) = limiter(4);
        for _ in 0..4 {
            assert!(limiter.try_acquire_at(start));
        }
        let quarter = start + Duration::from_millis(250);
        assert!(limiter.try_acquire_at(quarter));
        assert!(!limiter.try_acquire_at(quarter));
    }

    #[test]
    fn idle_time_never_saves_more_than_one_second() {
        let (limiter, start) = limiter(2);
        let later = start + Duration::from_secs(60);
        let allowed: Vec<bool> = (0..3).map(|_| limiter.try_acquire_at(later)).collect();
        assert_eq!(allowed, [true, true, false]);
    }
}

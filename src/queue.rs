//! Pure wait policy for saturated nodes.
//!
//! Invariants: `next_step` only sleeps when some verdict is `Busy` and the deadline still has
//! room, and the sleep never exceeds `max_wait - waited`.

use std::time::Duration;

pub const DEFAULT_SLOT_WAIT_SECS: u64 = 600;

/// ZERO means `--no-wait`; the policy is passed in so the decision stays pure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitPolicy {
    pub max_wait: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Ineligible(String),
    Busy(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    Sleep(Duration),
    GiveUp,
}

/// Pure: exponential-ish backoff (1, 2, 4, 5 s) plus up to 399 ms of pid jitter so a fleet
/// retrying the same node does not wake in lockstep.
pub fn backoff(round: u32, pid: u32) -> Duration {
    let base_secs = match round {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 5,
    };
    Duration::from_secs(base_secs) + Duration::from_millis(u64::from(pid % 400))
}

/// Pure: waiting only helps when a node is actually `Busy`; with no busy node we give up at
/// once instead of burning the whole deadline.
pub fn next_step(
    policy: &WaitPolicy,
    waited: Duration,
    round: u32,
    pid: u32,
    verdicts: &[Verdict],
) -> Next {
    if !verdicts.iter().any(|v| matches!(v, Verdict::Busy(_))) {
        return Next::GiveUp;
    }
    if policy.max_wait.is_zero() || waited >= policy.max_wait {
        return Next::GiveUp;
    }
    let room = policy.max_wait.saturating_sub(waited);
    Next::Sleep(backoff(round, pid).min(room))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(secs: u64) -> WaitPolicy {
        WaitPolicy {
            max_wait: Duration::from_secs(secs),
        }
    }

    #[test]
    fn waiting_needs_at_least_one_busy_node() {
        let p = policy(DEFAULT_SLOT_WAIT_SECS);
        let waited = Duration::from_secs(1);
        assert_eq!(
            next_step(
                &p,
                waited,
                0,
                7,
                &[Verdict::Ineligible("tool missing".into())]
            ),
            Next::GiveUp
        );
        assert_eq!(next_step(&p, waited, 0, 7, &[]), Next::GiveUp);
    }

    #[test]
    fn no_wait_policy_gives_up_at_once() {
        let p = WaitPolicy {
            max_wait: Duration::ZERO,
        };
        let busy = [Verdict::Busy("max-concurrent".into())];
        assert_eq!(
            next_step(&p, Duration::ZERO, 0, 7, &busy),
            Next::GiveUp,
            "max_wait=0 with a busy node still gives up"
        );
    }

    #[test]
    fn sleep_never_overruns_the_deadline() {
        let p = policy(10);
        let busy = [Verdict::Busy("busy".into())];
        assert_eq!(
            next_step(&p, Duration::from_millis(9_500), 5, 7, &busy),
            Next::Sleep(Duration::from_millis(500))
        );
        assert_eq!(
            next_step(&p, Duration::from_secs(10), 5, 7, &busy),
            Next::GiveUp
        );
    }

    #[test]
    fn backoff_grows_then_holds() {
        let bases = [1u64, 2, 4, 5, 5];
        for (round, secs) in bases.iter().enumerate() {
            let round = round as u32;
            let base = backoff(round, 0);
            assert_eq!(base, Duration::from_secs(*secs), "round {round}");
            for pid in [1u32, 7, 399, 400, 9_999] {
                let jitter = backoff(round, pid) - base;
                assert!(jitter < Duration::from_millis(400), "pid {pid}");
                assert_eq!(jitter, Duration::from_millis(u64::from(pid % 400)));
            }
        }
    }
}

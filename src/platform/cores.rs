//! Which CPUs a job runs on when a phone mixes slow and fast cores.

const MASK_WORDS: usize = 16;

/// The fast CPUs of a node, for a job that needs no more threads than there are of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobCores {
    /// Laid out as `cpu_set_t`: CPU `n` is bit `n % 64` of word `n / 64`.
    pub mask: [u64; MASK_WORDS],
    /// CPUs the job could have used without the pin.
    pub unpinned: usize,
}

/// `"0-2,4-7"` as CPU numbers, or `None` for anything else.
pub fn parse_cpu_list(s: &str) -> Option<Vec<usize>> {
    let mut out = Vec::new();
    for part in s.trim().split(',') {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let (a, b) = (a.parse::<usize>().ok()?, b.parse::<usize>().ok()?);
        if a > b || b >= MASK_WORDS * 64 {
            return None;
        }
        out.extend(a..=b);
    }
    Some(out)
}

/// Pure: `capacity[n]` is the kernel's relative speed of CPU `n`. `None` leaves the job alone: all
/// cores are alike, only slow or only fast ones are allowed, or it asked for more threads than
/// there are fast cores.
pub fn pick(allowed: &str, capacity: &[u32], threads: u32) -> Option<JobCores> {
    let allowed = parse_cpu_list(allowed)?;
    let slowest = *capacity.iter().min()?;
    let mut mask = [0u64; MASK_WORDS];
    let mut fast = 0;
    for &n in &allowed {
        if *capacity.get(n)? > slowest {
            mask[n / 64] |= 1 << (n % 64);
            fast += 1;
        }
    }
    (fast > 0 && fast < allowed.len() && threads as usize <= fast).then_some(JobCores {
        mask,
        unpinned: allowed.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SD865: [u32; 8] = [322, 322, 322, 322, 801, 801, 801, 1024];

    #[test]
    fn jobs_get_the_fast_cores_while_they_fit() {
        for threads in [1, 4] {
            let c = pick("0-2,4-7", &SD865, threads).unwrap();
            assert_eq!((c.mask[0], c.unpinned), (0b1111_0000, 7));
            assert!(c.mask[1..].iter().all(|w| *w == 0));
        }
        assert_eq!(pick("0-2,4-7", &SD865, 5), None, "asked for more threads");
    }

    #[test]
    fn nothing_is_pinned_without_a_choice_between_slow_and_fast() {
        assert_eq!(pick("0-2", &SD865, 1), None, "trapped on slow cores");
        assert_eq!(pick("4-7", &SD865, 1), None, "only fast cores allowed");
        assert_eq!(pick("0-7", &[1024; 8], 4), None, "all cores alike");
        assert_eq!(pick("0-7", &[], 4), None, "speeds unreadable");
        assert_eq!(pick("0-7", &SD865[..6], 4), None, "speeds incomplete");
        for bad in ["", "unknown", "3-1", "0-", "0-1024"] {
            assert_eq!(pick(bad, &SD865, 1), None, "{bad:?}");
        }
    }

    #[test]
    fn cpus_past_the_first_word_land_in_the_right_bit() {
        let mut capacity = vec![100; 64];
        capacity.extend([200, 200]);
        let c = pick("0-65", &capacity, 2).unwrap();
        assert_eq!((c.mask[0], c.mask[1], c.unpinned), (0, 0b11, 66));
    }
}

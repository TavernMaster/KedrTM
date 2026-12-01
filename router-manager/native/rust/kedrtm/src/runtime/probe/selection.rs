use super::active::Measurement;

const ROUNDS: u8 = 2;

#[derive(Clone, Default)]
struct Availability {
    failures: u8,
    successes: u8,
    unavailable: bool,
}

impl Availability {
    fn observe(&mut self, sample: &Measurement, confirmed_alternative: bool) {
        if !sample.might_pass_half() || confirmed_alternative && sample.passed() == 0 {
            self.successes = 0;
            self.failures = (self.failures + 1).min(ROUNDS);
            if self.failures == ROUNDS {
                self.unavailable = true;
            }
        } else if passes_half(sample.passed(), sample.attempts + sample.unconfirmed) {
            self.failures = 0;
            self.successes = (self.successes + 1).min(ROUNDS);
            if self.successes == ROUNDS {
                self.unavailable = false;
            }
        } else {
            self.failures = 0;
            self.successes = 0;
        }
    }
}

#[derive(Clone, Default)]
struct Fallback {
    candidate: Option<usize>,
    rounds: u8,
    failed_all: bool,
}

impl Fallback {
    fn confirm(&mut self, candidate: usize) -> bool {
        if self.candidate != Some(candidate) {
            self.candidate = Some(candidate);
            self.rounds = 1;
        } else {
            self.rounds = (self.rounds + 1).min(ROUNDS);
        }
        self.rounds == ROUNDS
    }
}

#[derive(Clone)]
pub(super) struct Selection {
    pub selected: usize,
    availability: Vec<Availability>,
    fallback: Fallback,
}

pub(super) struct Round {
    available: Option<usize>,
    degraded: bool,
}

impl Selection {
    pub fn new(num_paths: usize) -> Self {
        Self {
            selected: 0,
            availability: vec![Availability::default(); num_paths],
            fallback: Fallback::default(),
        }
    }

    pub fn reset_streaks(&mut self) {
        for path in &mut self.availability {
            path.failures = 0;
            path.successes = 0;
        }
        self.fallback = Fallback::default();
    }

    pub fn available(&self, index: usize) -> bool {
        !self.availability[index].unavailable
    }

    pub fn route_changed(&self, next: &Self, balance: bool) -> bool {
        self.selected != next.selected
            || balance
                && self
                    .availability
                    .iter()
                    .zip(&next.availability)
                    .any(|(before, after)| before.unavailable != after.unavailable)
    }

    pub fn observe(&mut self, samples: &mut [Measurement]) -> Round {
        let degraded = !samples.iter().any(Measurement::might_pass_half);
        let confirmed = samples.iter().any(|sample| sample.passed() != 0);
        for (path, sample) in self.availability.iter_mut().zip(samples) {
            path.observe(sample, confirmed);
            sample.unavailable = path.unavailable;
        }
        Round {
            degraded,
            available: self.availability.iter().position(|path| !path.unavailable),
        }
    }

    pub fn needs_direct(&self, round: &Round, single: bool, kill_switch: bool) -> bool {
        !single
            && !kill_switch
            && (round.degraded
                || self.selected == self.availability.len() && round.available.is_none())
    }

    pub fn apply(
        &mut self,
        round: Round,
        samples: &[Measurement],
        targets: usize,
        single: bool,
        terminal_blocked: bool,
        mut rotate: impl FnMut() -> bool,
    ) -> bool {
        let terminal = self.availability.len();
        let full_failure = |sample: &Measurement| usize::from(sample.failed) == targets;
        if single {
            let failed = full_failure(&samples[0]);
            if self.fallback.failed_all && failed && rotate() {
                return true;
            }
            self.fallback.failed_all = failed;
            return false;
        }
        if round.degraded {
            let best = best_path(samples, terminal);
            let all_failed = samples
                .iter()
                .all(|s| s.passed() == 0 && s.unconfirmed == 0);
            if self.fallback.confirm(best) {
                if self.fallback.failed_all && all_failed && rotate() {
                    return true;
                }
                self.selected = best;
            }
            self.fallback.failed_all = all_failed;
            return false;
        }
        self.fallback.failed_all = false;
        if let Some(available) = round.available {
            self.fallback = Fallback::default();
            self.selected = available;
            return false;
        }
        let selected_proxy_passed =
            self.selected < terminal && samples[self.selected].passed() != 0;
        let direct_failed = samples.get(terminal).is_some_and(full_failure);
        if selected_proxy_passed || self.selected == terminal && !terminal_blocked && !direct_failed
        {
            self.fallback = Fallback::default();
            return false;
        }
        let best = best_path(samples, terminal);
        let best = if best == terminal {
            samples[..terminal]
                .iter()
                .position(Measurement::might_pass_half)
                .unwrap_or(terminal)
        } else {
            best
        };
        if best != terminal && self.fallback.confirm(best) {
            self.selected = best;
        }
        false
    }
}

fn passes_half(passed: u8, targets: u8) -> bool {
    passed != 0 && passed * 2 >= targets
}

impl Measurement {
    pub(super) fn passed(&self) -> u8 {
        self.attempts - self.failed
    }

    fn might_pass_half(&self) -> bool {
        passes_half(
            self.passed() + self.unconfirmed,
            self.attempts + self.unconfirmed,
        )
    }
}

pub(super) fn best_path(samples: &[Measurement], terminal: usize) -> usize {
    samples
        .iter()
        .enumerate()
        .filter(|(_, sample)| sample.passed() != 0)
        .max_by_key(|(index, sample)| {
            (
                sample.passed(),
                std::cmp::Reverse(sample.latency_ms.unwrap_or(u64::MAX)),
                std::cmp::Reverse(*index),
            )
        })
        .map_or(terminal, |(index, _)| index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(passed: u8, failed: u8, unconfirmed: u8, latency_ms: Option<u64>) -> Measurement {
        let mut sample = Measurement::new(String::new());
        sample.attempts = passed + failed;
        sample.failed = failed;
        sample.unconfirmed = unconfirmed;
        sample.latency_ms = latency_ms;
        sample
    }

    fn results(pattern: &[(u8, u8, u8, Option<u64>)]) -> Vec<Measurement> {
        pattern
            .iter()
            .map(|&(p, f, u, ms)| sample(p, f, u, ms))
            .collect()
    }

    fn round(
        selection: &mut Selection,
        pattern: &[(u8, u8, u8, Option<u64>)],
        n_targets: usize,
        blocked: bool,
    ) -> bool {
        let mut samples = results(pattern);
        let n = selection.availability.len();
        let round = selection.observe(&mut samples[..n]);
        let measured_direct = selection.needs_direct(&round, false, blocked);
        assert_eq!(samples.len() == n + 1, measured_direct);
        selection.apply(round, &samples, n_targets, false, blocked, || false);
        measured_direct
    }

    const LOST: (u8, u8, u8, Option<u64>) = (0, 3, 0, None);
    const PARTIAL: (u8, u8, u8, Option<u64>) = (1, 2, 0, Some(60));
    const GOOD: (u8, u8, u8, Option<u64>) = (2, 1, 0, Some(50));
    const UNKNOWN: (u8, u8, u8, Option<u64>) = (0, 1, 2, None);

    #[test]
    fn compares_third_proxy_and_direct_with_equal_loss() {
        let mut select = Selection::new(3);
        let quicker = (1, 2, 0, Some(23));
        for _ in 0..2 {
            assert!(round(
                &mut select,
                &[PARTIAL, LOST, quicker, PARTIAL],
                3,
                false
            ));
        }
        assert_eq!(select.selected, 2);
        for _ in 0..2 {
            assert!(round(
                &mut select,
                &[PARTIAL, LOST, PARTIAL, quicker],
                3,
                false
            ));
        }
        assert_eq!(select.selected, 3);
        for _ in 0..2 {
            assert!(round(
                &mut select,
                &[PARTIAL, LOST, PARTIAL, PARTIAL],
                3,
                false
            ));
        }
        assert_eq!(select.selected, 0);
    }

    #[test]
    fn kill_switch_blocks_then_recovers_without_direct() {
        let mut select = Selection::new(3);
        for _ in 0..2 {
            assert!(!round(&mut select, &[LOST, LOST, LOST], 3, true));
        }
        assert_eq!(select.selected, 3);
        for _ in 0..2 {
            round(&mut select, &[LOST, LOST, PARTIAL], 3, true);
        }
        assert_eq!(select.selected, 2);
        for _ in 0..2 {
            round(&mut select, &[GOOD, LOST, PARTIAL], 3, true);
        }
        assert_eq!(select.selected, 0);
    }

    #[test]
    fn preserves_confirmed_backup_while_priority_recovers_on_new_targets() {
        let mut select = Selection::new(2);
        for _ in 0..2 {
            round(&mut select, &[LOST, GOOD], 3, true);
        }
        assert_eq!(select.selected, 1);
        select.reset_streaks();
        round(&mut select, &[UNKNOWN, GOOD], 3, true);
        assert_eq!(select.selected, 1);
        round(&mut select, &[GOOD, GOOD], 3, true);
        assert_eq!(select.selected, 1);
        round(&mut select, &[GOOD, GOOD], 3, true);
        assert_eq!(select.selected, 0);
    }

    #[test]
    fn accepts_half_of_confirmed_targets_and_keeps_priority() {
        let mut select = Selection::new(2);
        for _ in 0..2 {
            round(
                &mut select,
                &[(1, 1, 0, Some(90)), (2, 0, 0, Some(10))],
                2,
                true,
            );
        }
        assert_eq!(select.selected, 0);
    }
}

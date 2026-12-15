use super::active::Measurement;
use crate::policy::BalanceMode;

const ROUNDS: u8 = 2;

#[derive(Clone, Default)]
struct Availability {
    failures: u8,
    successes: u8,
    unavailable: bool,
    last_failed: bool,
    loss_per_mille: u16,
}

impl Availability {
    fn observe(&mut self, sample: &Measurement, confirmed_alternative: bool, mode: BalanceMode) {
        self.last_failed = sample.failed != 0;
        let success = match mode {
            BalanceMode::Distribution => sample.healthy(mode),
            _ => sample.passes_half(),
        };
        if !sample.might_pass_half() || confirmed_alternative && sample.passed() == 0 {
            self.successes = 0;
            self.failures = (self.failures + 1).min(ROUNDS);
            if self.failures == ROUNDS {
                self.unavailable = true;
            }
        } else if success {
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
            path.last_failed = false;
            path.loss_per_mille = 0;
        }
        self.fallback = Fallback::default();
    }

    pub fn available(&self, index: usize) -> bool {
        !self.availability[index].unavailable
    }

    pub fn stable(&self, index: usize) -> bool {
        self.available(index) && !self.availability[index].last_failed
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

    pub fn promote_confirmed_reserve(
        &mut self,
        samples: &[Option<Measurement>],
        mode: BalanceMode,
        kill_switch: bool,
    ) -> bool {
        let current = self.selected;
        let blocked = kill_switch && current == self.availability.len();
        let incumbent = samples.get(current).and_then(Option::as_ref);
        if !blocked && !incumbent.is_some_and(|sample| sample.failed != 0) {
            return false;
        }
        // Keep the normal recovery streak while a previously healthy reserve may still pass.
        let can_recover = blocked
            || samples.iter().enumerate().all(|(index, sample)| {
                index == current
                    || !self.available(index)
                    || sample.as_ref().is_some_and(|sample| sample.failed != 0)
            });
        // Once the incumbent has failed every check, a reserve that passed
        // at least half can take over while unrelated checks finish.
        let incumbent_dead = incumbent.is_some_and(|s| !s.stale && s.fully_failed());
        let reserve = samples
            .iter()
            .enumerate()
            .filter_map(|(index, sample)| Some((index, sample.as_ref()?)))
            .filter(|(index, sample)| {
                (can_recover || self.available(*index))
                    && !sample.stale
                    && (sample.clean() || incumbent_dead && sample.passes_half())
            })
            .min_by_key(|(index, sample)| (!sample.clean(), self.rank(*index, sample, mode)));
        if let Some((index, _)) = reserve {
            if blocked || !self.available(index) {
                // A fresh clean check can replace a failing route when no healthy reserve remains.
                let path = &mut self.availability[index];
                path.unavailable = false;
                path.failures = 0;
            }
            if blocked {
                self.fallback = Fallback::default();
            } else {
                self.availability[current].unavailable = true;
                self.availability[current].successes = 0;
            }
            self.selected = index;
            return true;
        }
        false
    }

    pub fn exclude_failed_members(&mut self, samples: &[Option<Measurement>]) -> bool {
        let clean_member = samples.iter().enumerate().any(|(index, sample)| {
            self.available(index) && sample.as_ref().is_some_and(|s| !s.stale && s.clean())
        });
        if !clean_member {
            return false;
        }
        let mut changed = false;
        for (index, (path, sample)) in self.availability.iter_mut().zip(samples).enumerate() {
            if index != self.selected
                && !path.unavailable
                && sample.as_ref().is_some_and(|s| s.failed != 0)
            {
                path.unavailable = true;
                path.successes = 0;
                changed = true;
            }
        }
        changed
    }

    pub fn observe(&mut self, samples: &mut [Measurement], mode: BalanceMode) -> Round {
        let degraded = !samples.iter().any(Measurement::might_pass_half);
        let confirmed = samples.iter().any(|sample| sample.passed() != 0);
        let clean_alternative = samples.iter().any(|s| s.healthy(mode));
        let viable_alternative = samples.iter().any(Measurement::passes_half);
        let disqualified = |s: &Measurement| {
            clean_alternative
                && (s.failed != 0 || mode == BalanceMode::Distribution && s.passed() == 0)
                || viable_alternative && s.fully_failed()
        };
        let can_take_over = |s: &Measurement| {
            if clean_alternative {
                s.healthy(mode)
            } else {
                s.passes_half()
            }
        };
        for (path, sample) in self.availability.iter_mut().zip(samples.iter_mut()) {
            path.observe(sample, confirmed, mode);
            if sample.attempts != 0 {
                let loss = 1000 * u16::from(sample.failed) / u16::from(sample.attempts);
                path.loss_per_mille = (3 * path.loss_per_mille + loss) / 4;
            }
            if disqualified(sample) {
                path.unavailable = true;
                path.successes = 0;
            }
            sample.unavailable = path.unavailable;
        }
        if samples.get(self.selected).is_some_and(disqualified)
            && !samples.iter().any(|s| can_take_over(s) && !s.unavailable)
        {
            for (path, sample) in self.availability.iter_mut().zip(samples.iter_mut()) {
                if can_take_over(sample) {
                    path.unavailable = false;
                    sample.unavailable = false;
                }
            }
        }
        let first = self.availability.iter().position(|path| !path.unavailable);
        let available = self.ranked(samples, mode).or_else(|| {
            first.map(|first| {
                if self.selected < samples.len() && self.available(self.selected) {
                    self.selected
                } else {
                    first
                }
            })
        });
        Round {
            degraded,
            available,
        }
    }

    fn ranked(&self, samples: &[Measurement], mode: BalanceMode) -> Option<usize> {
        let eligible = |i: usize| self.available(i) && samples[i].passed() != 0;
        let best = (0..samples.len())
            .filter(|&i| eligible(i))
            .min_by_key(|&i| self.rank(i, &samples[i], mode))?;
        if self.selected < samples.len() && eligible(self.selected) {
            let current = self.selected;
            let retain = match mode {
                BalanceMode::Latency => {
                    let delay = samples[current].latency_ms.unwrap_or(u64::MAX);
                    samples[best]
                        .latency_ms
                        .unwrap_or(u64::MAX)
                        .saturating_add((delay / 8).max(5))
                        >= delay
                }
                BalanceMode::Stability => {
                    self.availability[best].loss_per_mille
                        == self.availability[current].loss_per_mille
                }
                _ => false,
            };
            if retain {
                return Some(current);
            }
        }
        Some(best)
    }

    pub(super) fn rank(&self, index: usize, sample: &Measurement, mode: BalanceMode) -> u64 {
        match mode {
            BalanceMode::Latency => sample.latency_ms.unwrap_or(u64::MAX),
            BalanceMode::Stability | BalanceMode::Distribution => {
                u64::from(self.availability[index].loss_per_mille)
            }
            _ => index as u64,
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
    fn healthy(&self, mode: BalanceMode) -> bool {
        // A catalog can mix TLS probes with IP targets whose SOCKS CONNECT is
        // inconclusive. Use confirmed probes to form the distribution pool.
        if mode == BalanceMode::Distribution {
            self.passed() != 0 && self.failed == 0
        } else {
            self.clean()
        }
    }

    fn passes_half(&self) -> bool {
        passes_half(self.passed(), self.attempts + self.unconfirmed)
    }

    fn fully_failed(&self) -> bool {
        self.failed != 0 && self.failed == self.attempts && self.unconfirmed == 0
    }

    pub(super) fn clean(&self) -> bool {
        self.passed() != 0 && self.failed == 0 && self.unconfirmed == 0
    }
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

    #[test]
    fn incomplete_round_promotes_only_a_confirmed_reserve_after_loss() {
        let mut selection = Selection::new(3);
        let mut samples = [None, Some(sample(2, 0, 1, Some(4))), None];
        assert!(!selection.promote_confirmed_reserve(&samples, BalanceMode::Latency, true));
        samples[0] = Some(sample(2, 1, 0, Some(2)));
        assert!(!selection.promote_confirmed_reserve(&samples, BalanceMode::Latency, true));
        samples[1] = Some(sample(3, 0, 0, Some(7)));
        assert!(selection.promote_confirmed_reserve(&samples, BalanceMode::Latency, true));
        assert_eq!(selection.selected, 1);
        assert!(!selection.available(0));
        assert!(selection.available(1));
        assert!(selection.available(2));
    }

    #[test]
    fn completely_failed_incumbent_can_use_a_finished_degraded_reserve() {
        let mut selection = Selection::new(3);
        let mut first = sample(0, 3, 0, None);
        let mut second = sample(2, 1, 0, Some(12));
        first.stale = true;
        let mut samples = [Some(first), Some(second.clone()), None];
        assert!(!selection.promote_confirmed_reserve(&samples, BalanceMode::Priority, true));

        samples[0].as_mut().unwrap().stale = false;
        second.stale = true;
        samples[1] = Some(second);
        assert!(!selection.promote_confirmed_reserve(&samples, BalanceMode::Priority, true));

        samples[1] = Some(sample(1, 2, 0, Some(3)));
        assert!(!selection.promote_confirmed_reserve(&samples, BalanceMode::Priority, true));

        samples[1] = Some(sample(2, 1, 0, Some(12)));
        let mut with_clean = selection.clone();
        samples[2] = Some(sample(3, 0, 0, Some(25)));
        assert!(with_clean.promote_confirmed_reserve(&samples, BalanceMode::Priority, true));
        assert_eq!(with_clean.selected, 2);

        samples[2] = None;
        assert!(selection.promote_confirmed_reserve(&samples, BalanceMode::Priority, true));
        assert_eq!(selection.selected, 1);
        assert!(!selection.available(0));
    }

    fn round(
        selection: &mut Selection,
        pattern: &[(u8, u8, u8, Option<u64>)],
        n_targets: usize,
        blocked: bool,
    ) -> bool {
        let mut samples = results(pattern);
        let n = selection.availability.len();
        let round = selection.observe(&mut samples[..n], BalanceMode::Priority);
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
    fn clean_recovered_reserve_can_replace_a_failing_route_during_an_incomplete_round() {
        let mut selection = Selection::new(3);
        const CLEAN: (u8, u8, u8, Option<u64>) = (3, 0, 0, Some(4));
        round(&mut selection, &[CLEAN, LOST, CLEAN], 3, true);
        assert!(!selection.available(1));
        let mut samples = [Some(sample(2, 1, 0, Some(2))), None, None];
        samples[1] = Some(sample(3, 0, 0, Some(4)));
        assert!(!selection.promote_confirmed_reserve(&samples, BalanceMode::Priority, true));

        round(&mut selection, &[CLEAN, LOST, LOST], 3, true);
        assert!(!selection.available(2));
        assert!(selection.promote_confirmed_reserve(&samples, BalanceMode::Priority, true));
        assert_eq!(selection.selected, 1);
        assert!(selection.available(1));
        assert!(!selection.available(0));
        assert!(!selection.available(2));
    }

    #[test]
    fn blocked_chain_reopens_on_a_fresh_complete_success() {
        let mut selection = Selection::new(2);
        for _ in 0..2 {
            round(&mut selection, &[LOST, LOST], 3, true);
        }
        assert_eq!(selection.selected, 2);
        let mut samples = [None, Some(sample(2, 0, 1, Some(3)))];
        assert!(!selection.promote_confirmed_reserve(&samples, BalanceMode::Priority, true));
        samples[1] = Some(sample(2, 1, 0, Some(3)));
        assert!(!selection.promote_confirmed_reserve(&samples, BalanceMode::Priority, true));
        let mut clean = sample(3, 0, 0, Some(4));
        clean.stale = true;
        samples[1] = Some(clean.clone());
        assert!(!selection.promote_confirmed_reserve(&samples, BalanceMode::Priority, true));
        clean.stale = false;
        samples[1] = Some(clean);
        assert!(!selection.promote_confirmed_reserve(&samples, BalanceMode::Priority, false));
        assert!(selection.promote_confirmed_reserve(&samples, BalanceMode::Priority, true));
        assert_eq!(selection.selected, 1);
        assert!(selection.available(1));
        assert!(!selection.available(0));
        round(&mut selection, &[LOST, (3, 0, 0, Some(4))], 3, true);
        assert_eq!(selection.selected, 1);
    }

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
    fn priority_moves_on_one_loss_when_a_reserve_reaches_every_target() {
        let mut select = Selection::new(2);
        round(
            &mut select,
            &[(1, 1, 0, Some(90)), (2, 0, 0, Some(10))],
            2,
            true,
        );
        assert_eq!(select.selected, 1);
        let healthy = [(2, 0, 0, Some(90)), (2, 0, 0, Some(10))];
        round(&mut select, &healthy, 2, true);
        assert_eq!(select.selected, 1);
        round(&mut select, &healthy, 2, true);
        assert_eq!(select.selected, 0);
    }

    #[test]
    fn total_loss_releases_a_partly_recovered_reserve_in_one_round() {
        let mut select = Selection::new(2);
        round(&mut select, &[GOOD, (3, 0, 0, Some(10))], 3, true);
        assert_eq!(select.selected, 1);
        assert!(!select.available(0));
        // A missing measurement alone does not disqualify the incumbent.
        round(&mut select, &[GOOD, UNKNOWN], 3, true);
        assert_eq!(select.selected, 1);
        round(&mut select, &[GOOD, (3, 0, 0, Some(10))], 3, true);
        round(&mut select, &[GOOD, LOST], 3, true);
        assert_eq!(select.selected, 0);
        assert!(!select.available(1));
    }

    #[test]
    fn distribution_filters_partial_loss_and_requires_two_clean_rounds_to_rejoin() {
        let mut selection = Selection::new(3);
        let mut check = |passed, failed| {
            let mut rows = [
                sample(1, 0, 2, Some(40)),
                sample(passed, failed, 1, Some(5)),
                sample(0, 0, 3, None),
            ];
            let round = selection.observe(&mut rows, BalanceMode::Distribution);
            selection.apply(round, &rows, 3, false, true, || false);
            rows.map(|s| !s.unavailable)
        };
        assert_eq!(check(1, 1), [true, false, false]);
        assert_eq!(check(2, 0), [true, false, false]);
        assert_eq!(check(1, 1), [true, false, false]);
        assert_eq!(check(2, 0), [true, false, false]);
        assert_eq!(check(2, 0), [true, true, false]);
    }

    #[test]
    fn ranked_modes_react_to_one_loss_and_keep_healthy_flows_stable() {
        let clean = |ms| (3, 0, 0, Some(ms));
        for mode in [BalanceMode::Latency, BalanceMode::Stability] {
            let mut select = Selection::new(2);
            let mut choose = |a, b| {
                let mut samples = results(&[a, b]);
                let round = select.observe(&mut samples, mode);
                select.apply(round, &samples, 3, false, true, || false);
                select.selected
            };
            assert_eq!(choose(clean(24), clean(22)), 0);
            assert_eq!(choose(GOOD, clean(22)), 1);
            assert_eq!(choose(clean(5), clean(22)), 1);
            assert_eq!(
                choose(clean(5), clean(22)),
                if mode == BalanceMode::Latency { 0 } else { 1 }
            );
        }
    }
}

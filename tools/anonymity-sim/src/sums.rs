//! F_k(t) and G_k(t): how well the frames of a client explain a moment. G is F
//! with time reversed, so that here a path is always a list of departures.

use crate::{
    adversary::{Level, RATIO_FLOOR},
    delay::RouteDelay,
    parallel,
    world::{EventTruth, LinkFrame},
};

/// The step of a grid, at most this and a twelfth of the mean hop.
const MAX_STEP_S: f64 = 5.0;
const STEPS_PER_HOP: f64 = 12.0;
/// Below this share of the peak a sum is only what rounding left behind.
const ROUNDING: f64 = 1e-12;

/// ln(F_k / F), floored; the floor also if no client explains the moment. The part
/// of the frames that is not `seen` could come from anyone: its ratio is 1.
fn ln_ratio(own: f64, mean: f64, seen: f64) -> f64 {
    let ratio = if mean > 0.0 { (own / mean).max(RATIO_FLOOR) } else { RATIO_FLOOR };
    (1.0 - seen + seen * ratio).ln()
}

/// The times at which the frames of each client leave, and those at which the
/// responses arrive, seen backwards.
#[derive(Debug, Clone)]
pub struct Paths {
    laws: Vec<RouteDelay>,
    sends: Vec<Vec<f64>>,
    /// Minus the arrival times, if the adversary sees them.
    returns: Option<Vec<Vec<f64>>>,
    /// Share of the frames of a client that is here.
    seen: f64,
}

/// One of the two ways of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// From the client to the mailbox.
    Forward,
    /// From the mailbox to the client.
    Backward,
}

impl Paths {
    /// No frames yet, for one client per law.
    pub fn new(laws: Vec<RouteDelay>, returns: bool, seen: f64) -> Self {
        let none = vec![Vec::new(); laws.len()];
        Self { laws, returns: returns.then(|| none.clone()), sends: none, seen }
    }

    /// Number of clients.
    pub fn clients(&self) -> usize {
        self.laws.len()
    }

    /// Adds a frame from a client.
    pub fn sent(&mut self, frame: &LinkFrame) {
        self.sends[frame.client.0 as usize].push(frame.time);
    }

    /// Adds a response to a client.
    pub fn returned(&mut self, frame: &LinkFrame) {
        if let Some(returns) = &mut self.returns {
            returns[frame.client.0 as usize].push(-frame.time);
        }
    }

    /// Adds what `level` sees of the way of a request.
    pub fn watch(&mut self, truth: &EventTruth, level: Level) {
        if level.sees_gateway(truth.gateway) {
            let frame =
                LinkFrame { client: truth.client, gateway: truth.gateway, time: truth.sent };
            self.sent(&frame);
            self.returned(&LinkFrame { time: truth.returned, ..frame });
        }
    }

    /// To call after adding, before any question.
    pub fn sort(&mut self) {
        for paths in [Some(&mut self.sends), self.returns.as_mut()].into_iter().flatten() {
            parallel::for_each_mut(paths, |path| path.sort_by(f64::total_cmp));
        }
    }

    /// Forgets what cannot explain any moment from `start` on.
    pub fn forget_before(&mut self, start: f64) {
        for (path, law) in self.sends.iter_mut().zip(&self.laws) {
            path.drain(..path.partition_point(|sent| *sent < start - law.cap_s()));
        }
        for path in self.returns.iter_mut().flatten() {
            path.truncate(path.partition_point(|returned| *returned < -start));
        }
    }

    /// The paths of one way, if the adversary sees it.
    fn way(&self, way: Way) -> Option<&[Vec<f64>]> {
        match way {
            Way::Forward => Some(&self.sends),
            Way::Backward => self.returns.as_deref(),
        }
    }

    /// For each of `clients` ln(F_k(t) / F(t)), without a grid, with F their mean;
    /// zero for a way unseen.
    pub fn ln_ratios(&self, way: Way, clients: &[usize], time: f64) -> Vec<f64> {
        let Some(paths) = self.way(way) else { return vec![0.0; clients.len()] };
        let time = way.moment(time);
        let sums: Vec<f64> = clients
            .iter()
            .map(|client| sum_at(&paths[*client], &self.laws[*client], time))
            .collect();
        let mean = sums.iter().sum::<f64>() / sums.len() as f64;
        sums.into_iter().map(|own| ln_ratio(own, mean, self.seen)).collect()
    }

    /// The score of each of `clients` for events that `(arrived, answered)`.
    pub fn scores(&self, clients: &[usize], events: impl Iterator<Item = (f64, f64)>) -> Vec<f64> {
        let mut scores = vec![0.0; clients.len()];
        for (arrived, answered) in events {
            let forward = self.ln_ratios(Way::Forward, clients, arrived);
            let backward = self.ln_ratios(Way::Backward, clients, answered);
            for (score, ratios) in scores.iter_mut().zip(forward.iter().zip(backward)) {
                *score += ratios.0 + ratios.1;
            }
        }
        scores
    }

    /// Prepares the answers for many moments of one way, all in `moments`, and for
    /// a few `clients`. Empty for a way unseen.
    pub fn curves(&self, way: Way, clients: &[usize], moments: &mut [Moment]) -> Vec<Curve<'_>> {
        let Some(paths) = self.way(way) else { return Vec::new() };
        let grid = Grid::over(moments, &self.laws);
        self.explain(paths, &grid, moments);
        let sparse = moments.len() < grid.cells;
        let seen = self.seen;
        parallel::map(clients.len(), |index| {
            let (path, law) = (&paths[clients[index]], &self.laws[clients[index]]);
            if sparse {
                return Curve { seen, values: Values::Exact { path, law } };
            }
            let sums = grid.sums(law, [path.as_slice()]);
            // A cell without explanation is far below any floor, but finite: its
            // neighbours are read together with it.
            let ln = |sum: f64| sum.max(f64::from(f32::MIN_POSITIVE)).ln() as f32;
            Curve { seen, values: Values::Sampled { ln: sums.into_iter().map(ln).collect() } }
        })
    }

    /// Gives each moment the mean of all the clients: term by term if the terms
    /// are fewer than the cells of the grid, or else on the grid.
    fn explain(&self, paths: &[Vec<f64>], grid: &Grid, moments: &mut [Moment]) {
        let mut by_law: Vec<(&RouteDelay, Vec<&[f64]>)> = Vec::new();
        for (path, law) in paths.iter().zip(&self.laws) {
            let path = grid.relevant(law, path);
            match by_law.iter_mut().find(|(other, _)| *other == law) {
                Some((_, own)) => own.push(path),
                None => by_law.push((law, vec![path])),
            }
        }
        let seconds = grid.cells as f64 * grid.step;
        let near = |(law, own): &(&RouteDelay, Vec<&[f64]>)| {
            own.iter().map(|path| path.len() as f64).sum::<f64>() * law.cap_s() / seconds
        };
        let terms = moments.len() as f64 * by_law.iter().map(near).sum::<f64>();

        let mut means = vec![0.0; moments.len()];
        for (law, own) in by_law {
            if terms < grid.cells as f64 {
                let mut all = own.concat();
                all.sort_unstable_by(f64::total_cmp);
                for (mean, moment) in means.iter_mut().zip(&*moments) {
                    *mean += sum_at(&all, law, moment.time);
                }
                continue;
            }
            // Fixed groups, not one per thread; one group alone if the grid is large.
            let groups = if grid.cells > 1_000_000 { 1 } else { 16 };
            let mut sums = vec![0.0; grid.cells];
            let of_group = |group| own.iter().copied().skip(group).step_by(groups);
            for part in parallel::map(groups, |group| grid.sums(law, of_group(group))) {
                sums.iter_mut().zip(part).for_each(|(sum, part)| *sum += part);
            }
            for (mean, moment) in means.iter_mut().zip(&*moments) {
                *mean += grid.read(&sums, moment.time);
            }
        }
        for (moment, sum) in moments.iter_mut().zip(means) {
            // Where nobody explains the moment, every client is at the floor.
            let mean = sum / paths.len() as f64;
            moment.ln_mean = if mean > 0.0 { mean.ln() as f32 } else { f32::INFINITY };
            let (cell, share) = grid.place(moment.time);
            (moment.cell, moment.share) = (cell as u32, share as f32);
        }
    }
}

impl Way {
    /// A time of the world as a time of this way.
    pub fn moment(self, time: f64) -> f64 {
        match self {
            Self::Forward => time,
            Self::Backward => -time,
        }
    }
}

/// F_k(t), term by term.
pub fn sum_at(path: &[f64], law: &RouteDelay, time: f64) -> f64 {
    let from = path.partition_point(|sent| *sent < time - law.cap_s());
    path[from..].iter().take_while(|sent| **sent < time).map(|sent| law.density(time - sent)).sum()
}

/// A moment to explain, with the mean of all clients.
#[derive(Debug, Clone, Copy)]
pub struct Moment {
    time: f64,
    ln_mean: f32,
    /// Its place on the grid of its curves.
    cell: u32,
    share: f32,
}

impl Moment {
    /// `time` is that of the way it will be asked for.
    pub fn at(time: f64) -> Self {
        Self { time, ln_mean: 0.0, cell: 0, share: 0.0 }
    }
}

/// F_k of one client, ready for many moments.
pub struct Curve<'a> {
    /// Share of the frames that it is made of.
    seen: f64,
    values: Values<'a>,
}

enum Values<'a> {
    /// Term by term, from the times at which the frames left: for few moments.
    Exact { path: &'a [f64], law: &'a RouteDelay },
    /// The logarithm on a grid: for many moments.
    Sampled { ln: Vec<f32> },
}

impl Curve<'_> {
    /// The sum over the moments of ln(F_k(t) / F(t)), each floored.
    pub fn ln_ratios(&self, moments: &[Moment]) -> f32 {
        match &self.values {
            Values::Exact { path, law } => {
                self.sum(moments, |m| sum_at(path, law, m.time).ln() as f32)
            }
            Values::Sampled { ln } => self.sum(moments, |m| {
                let (before, after) = (ln[m.cell as usize], ln[m.cell as usize + 1]);
                before + (after - before) * m.share
            }),
        }
    }

    fn sum(&self, moments: &[Moment], ln: impl Fn(&Moment) -> f32) -> f32 {
        let floor = RATIO_FLOOR.ln() as f32;
        let ratios = moments.iter().map(|m| (ln(m) - m.ln_mean).max(floor));
        if self.seen == 1.0 {
            return ratios.sum();
        }
        let seen = self.seen as f32;
        ratios.map(|ratio| (1.0 - seen + seen * ratio.exp()).ln()).sum()
    }
}

/// Equidistant times.
#[derive(Debug, Clone, Copy)]
pub struct Grid {
    start: f64,
    step: f64,
    cells: usize,
}

impl Grid {
    /// The grid that covers all the moments.
    fn over(moments: &[Moment], laws: &[RouteDelay]) -> Self {
        let step =
            laws.iter().map(|law| law.hop_mean_s() / STEPS_PER_HOP).fold(MAX_STEP_S, f64::min);
        let start = moments.iter().map(|moment| moment.time).fold(f64::INFINITY, f64::min);
        let end = moments.iter().map(|moment| moment.time).fold(start, f64::max);
        let cells = if moments.is_empty() { 0 } else { ((end - start) / step) as usize + 2 };
        Self { start, step, cells }
    }

    /// The cell before `time` and the way to the next one, from 0 to 1.
    fn place(&self, time: f64) -> (usize, f64) {
        let place = (time - self.start) / self.step;
        let cell = place as usize;
        (cell, place - cell as f64)
    }

    fn read(&self, values: &[f64], time: f64) -> f64 {
        let (cell, share) = self.place(time);
        values[cell] * (1.0 - share) + values[cell + 1] * share
    }

    /// The frames of a path that can explain a time of the grid.
    fn relevant<'a>(&self, law: &RouteDelay, path: &'a [f64]) -> &'a [f64] {
        let end = self.start + self.cells as f64 * self.step;
        let from = path.partition_point(|sent| *sent <= self.start - law.cap_s());
        &path[from..path.partition_point(|sent| *sent < end).max(from)]
    }

    /// The sum of F_k over the clients of these paths, at each time of the grid.
    ///
    /// Three moments of the age of the frames follow the density `x² e^-x` exactly
    /// from one time to the next. A frame enters at the first time after it leaves,
    /// and is taken away at the first one beyond the cap.
    fn sums<'a>(&self, law: &RouteDelay, paths: impl IntoIterator<Item = &'a [f64]>) -> Vec<f64> {
        let hop = law.hop_mean_s();
        let mut changes = vec![[0.0_f64; 3]; self.cells];
        let mut change = |cell: usize, sent: f64, sign: f64| {
            if let Some(change) = changes.get_mut(cell) {
                let age = (self.start + cell as f64 * self.step - sent) / hop;
                let weight = sign * (-age).exp();
                change[0] += weight;
                change[1] += weight * age;
                change[2] += weight * age * age;
            }
        };
        for path in paths {
            for &sent in self.relevant(law, path) {
                let cell_after = |time: f64| ((time - self.start) / self.step).max(-1.0) + 1.0;
                change(cell_after(sent) as usize, sent, 1.0);
                change(cell_after(sent + law.cap_s()) as usize, sent, -1.0);
            }
        }

        let step = self.step / hop;
        let decay = (-step).exp();
        let scale = law.density_scale();
        let mut state = [0.0_f64; 3];
        changes
            .iter()
            .map(|change| {
                let [count, age, square] = state;
                state = [
                    decay * count + change[0],
                    decay * (age + step * count) + change[1],
                    decay * (square + step * (2.0 * age + step * count)) + change[2],
                ];
                if state[2] > ROUNDING { scale * state[2] } else { 0.0 }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::{exponential, stream};

    #[test]
    fn the_grid_agrees_with_the_sum_term_by_term() {
        for hop in [1.0, 60.0, 240.0] {
            let laws = vec![RouteDelay::new(hop, 9.0 * hop); 3];
            let mut paths = Paths::new(laws, true, 1.0);
            let mut rng = stream(1, 0, 0);
            for path in paths.sends.iter_mut().chain(paths.returns.iter_mut().flatten()) {
                let mut time = -4000.0;
                while time < 4000.0 {
                    time += exponential(&mut rng, hop / 2.0);
                    path.push(time);
                }
            }
            for way in [Way::Forward, Way::Backward] {
                let times: Vec<f64> = (0..200_000).map(|i| f64::from(i) * 0.01 - 1000.0).collect();
                let mut moments: Vec<Moment> =
                    times.iter().map(|time| Moment::at(way.moment(*time))).collect();
                let curves = paths.curves(way, &[0, 1, 2], &mut moments);
                assert!(matches!(curves[0].values, Values::Sampled { .. }));
                for (moment, time) in moments.iter().zip(&times).step_by(997) {
                    let exact = paths.ln_ratios(way, &[0, 1, 2], *time);
                    for (curve, exact) in curves.iter().zip(exact) {
                        let sampled = f64::from(curve.ln_ratios(&[*moment]));
                        let gap = (sampled.exp() - exact.exp()).abs();
                        assert!(gap < 0.03, "{sampled} {exact} at {time}, hop {hop}");
                    }
                }
            }
        }
    }
}

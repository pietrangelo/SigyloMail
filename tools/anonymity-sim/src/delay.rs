//! The delay of a route: shared by the world, which draws it, and by the
//! adversary, who knows its law.

use rand::Rng;

use crate::{profile::Profile, random::unit};

/// Sum of three exponential hops, redrawn as a whole above a cap.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RouteDelay {
    hop_mean_s: f64,
    cap_s: f64,
    redrawn_share: f64,
}

impl RouteDelay {
    /// `cap_s` may be infinite: then nothing is redrawn.
    pub fn new(hop_mean_s: f64, cap_s: f64) -> Self {
        let hops = cap_s / hop_mean_s;
        let redrawn_share =
            if hops.is_finite() { (-hops).exp() * (1.0 + hops + hops * hops / 2.0) } else { 0.0 };
        Self { hop_mean_s, cap_s, redrawn_share }
    }

    /// The law a profile asks for.
    pub fn of(profile: &Profile) -> Self {
        Self::new(profile.hop_delay_s, profile.route_cap_hops * profile.hop_delay_s)
    }

    /// The longest delay it can give, in seconds.
    pub fn cap_s(&self) -> f64 {
        self.cap_s
    }

    /// Mean delay of one hop, in seconds.
    pub fn hop_mean_s(&self) -> f64 {
        self.hop_mean_s
    }

    /// One delay, in seconds.
    pub fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> f64 {
        loop {
            // The sum of three exponentials, with one logarithm.
            let delay = -(unit(rng) * unit(rng) * unit(rng)).ln() * self.hop_mean_s;
            if delay <= self.cap_s {
                return delay;
            }
        }
    }

    /// Probability density at `seconds`, normalised for the cap; zero outside `(0, cap]`.
    pub fn density(&self, seconds: f64) -> f64 {
        if seconds <= 0.0 || seconds > self.cap_s {
            return 0.0;
        }
        let hops = seconds / self.hop_mean_s;
        self.density_scale() * hops * hops * (-hops).exp()
    }

    /// The factor of `x² e^-x` in the density, with `x` the delay in hops.
    pub(crate) fn density_scale(&self) -> f64 {
        0.5 / (self.hop_mean_s * (1.0 - self.redrawn_share))
    }

    /// Share of the draws that the cap rejects.
    pub fn redrawn_share(&self) -> f64 {
        self.redrawn_share
    }
}

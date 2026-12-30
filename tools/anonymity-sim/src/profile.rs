//! The parameters under study.

/// Traffic and delay parameters of every client.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Profile {
    /// Name on the command line and in the tables.
    pub name: &'static str,
    /// Mean DEPOSIT ticks per day online.
    pub deposits_per_day: f64,
    /// Mean read ticks per day online, for FETCH and ACK_DELETE together.
    pub reads_per_day: f64,
    /// Flows each client reads, real and dummy.
    pub flows: usize,
    /// Mean delay of one mix, in seconds.
    pub hop_delay_s: f64,
    /// Route cap, in multiples of `hop_delay_s`. Above it all hops are redrawn.
    pub route_cap_hops: f64,
    /// Mean time a mailbox holds a response, in seconds.
    pub hold_mean_s: f64,
    /// Above this hold, in seconds, it is redrawn.
    pub hold_cap_s: f64,
    /// Bytes of a frame from the client.
    pub up_frame_bytes: u32,
    /// Bytes of a frame to the client.
    pub down_frame_bytes: u32,
    /// Frames to the client for each frame from it.
    pub down_factor: f64,
    /// Whether the client sends cover traffic.
    pub cover: bool,
    /// How a client with cover chooses what to deposit.
    pub cover_shape: CoverShape,
    /// Share of the FETCH that ask for the expected counter; the others look ahead.
    pub expected_share: f64,
}

/// How a client with cover chooses what to deposit at each tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverShape {
    /// Queued real replicas first, then dummy ones.
    Legacy,
    /// A uniform pick among the flows it writes, each with its own queue; a filler
    /// message where the queue is empty.
    Uniform,
}

/// The named profiles: every published table names one of them. Each profile with
/// cover has a twin with the suffix `-u` and the uniform cover.
pub const PROFILES: &[Profile] = &[
    Profile::CURRENT,
    HALF,
    QUARTER,
    HALF_SLOW,
    QUARTER_SLOW,
    FEW_FLOWS,
    QUICK_MIX,
    THIRD,
    COMBO,
    Profile { name: "mixnet-no-cover", cover: false, ..Profile::CURRENT },
    Profile {
        name: "tor-like",
        hop_delay_s: 0.1,
        hold_mean_s: 0.1,
        hold_cap_s: 0.4,
        cover: false,
        ..Profile::CURRENT
    },
    Profile::NO_PROTECTION,
    Profile::CURRENT.uniform("current-u"),
    HALF.uniform("half-u"),
    QUARTER.uniform("quarter-u"),
    HALF_SLOW.uniform("half-slow-u"),
    QUARTER_SLOW.uniform("quarter-slow-u"),
    FEW_FLOWS.uniform("few-flows-u"),
    QUICK_MIX.uniform("quick-mix-u"),
    THIRD.uniform("third-u"),
    COMBO.uniform("combo-u"),
];

const HALF: Profile =
    Profile { name: "half", deposits_per_day: 240.0, reads_per_day: 1080.0, ..Profile::CURRENT };
const QUARTER: Profile =
    Profile { name: "quarter", deposits_per_day: 120.0, reads_per_day: 540.0, ..Profile::CURRENT };
const HALF_SLOW: Profile = Profile {
    name: "half-slow",
    deposits_per_day: 240.0,
    reads_per_day: 1080.0,
    flows: 16,
    hop_delay_s: 120.0,
    ..Profile::CURRENT
};
const QUARTER_SLOW: Profile = Profile {
    name: "quarter-slow",
    deposits_per_day: 120.0,
    reads_per_day: 540.0,
    flows: 16,
    hop_delay_s: 240.0,
    ..Profile::CURRENT
};
const FEW_FLOWS: Profile = Profile { name: "few-flows", flows: 16, ..Profile::CURRENT };
const QUICK_MIX: Profile = Profile { name: "quick-mix", hop_delay_s: 20.0, ..Profile::CURRENT };
const THIRD: Profile = Profile {
    name: "third",
    deposits_per_day: 160.0,
    reads_per_day: 720.0,
    flows: 16,
    hop_delay_s: 180.0,
    ..Profile::CURRENT
};
const COMBO: Profile = Profile {
    name: "combo",
    deposits_per_day: 480.0,
    reads_per_day: 960.0,
    flows: 16,
    hop_delay_s: 150.0,
    ..Profile::CURRENT
};

impl Profile {
    /// The values of RFC 0001.
    pub const CURRENT: Self = Self {
        name: "current",
        deposits_per_day: 480.0,
        reads_per_day: 2160.0,
        flows: 32,
        hop_delay_s: 60.0,
        route_cap_hops: 9.0,
        hold_mean_s: 30.0,
        hold_cap_s: 120.0,
        up_frame_bytes: 16_384,
        down_frame_bytes: 16_384,
        down_factor: 1.25,
        cover: true,
        cover_shape: CoverShape::Legacy,
        expected_share: 0.75,
    };

    /// Almost no delay and no cover: the attack must win against it.
    pub const NO_PROTECTION: Self = Self {
        name: "no-protection",
        hop_delay_s: 1.0,
        hold_mean_s: 1.0,
        hold_cap_s: 4.0,
        cover: false,
        ..Self::CURRENT
    };

    /// The same with the uniform cover, under another name.
    const fn uniform(self, name: &'static str) -> Self {
        Self { name, cover_shape: CoverShape::Uniform, ..self }
    }

    /// The profile called `name` in [`PROFILES`].
    pub fn named(name: &str) -> Option<Self> {
        PROFILES.iter().find(|profile| profile.name == name).copied()
    }

    /// Bytes a client always online sends in a day, with cover.
    pub fn up_bytes_per_day(&self) -> f64 {
        self.up_bytes(self.deposits_per_day + self.reads_per_day)
    }

    /// Bytes a client always online receives in a day, with cover.
    pub fn down_bytes_per_day(&self) -> f64 {
        self.down_bytes(self.deposits_per_day + self.reads_per_day)
    }

    /// Bytes of `requests` from the client.
    pub(crate) fn up_bytes(&self, requests: f64) -> f64 {
        requests * f64::from(self.up_frame_bytes)
    }

    /// Bytes to the client for `requests` from it.
    pub(crate) fn down_bytes(&self, requests: f64) -> f64 {
        requests * self.down_factor * f64::from(self.down_frame_bytes)
    }
}

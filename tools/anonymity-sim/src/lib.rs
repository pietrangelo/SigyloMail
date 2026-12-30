//! Statistical model of SigyloWire's anonymity: clients, mixnet delay and
//! mailboxes, and a passive adversary who computes likelihoods.
//!
//! It does not run protocol code, and it models no loss, no active attack and no
//! epoch marking. Every output is a function of the parameters and of one seed.
#![forbid(unsafe_code)]
// Floating-point statistics over arrays indexed by client and time: a wrong index
// or cast stops a development tool, not a node.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)]

pub mod adversary;
mod attack;
mod chain;
mod clients;
pub mod delay;
pub mod known;
mod parallel;
pub mod profile;
mod random;
pub mod report;
mod shapes;
mod sums;
pub mod world;

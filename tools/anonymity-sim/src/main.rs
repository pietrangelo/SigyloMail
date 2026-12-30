//! Command line of the anonymity simulator.
//!
//! ```text
//! anonymity-sim validate [--seed <n>]
//! anonymity-sim run --scenario <name> --seed <n> [options]
//! ```
#![forbid(unsafe_code)]

use std::{process::ExitCode, str::FromStr};

use anonymity_sim::{
    adversary::{Chain, Level, Linking, Mailboxes},
    known::validate,
    profile::{CoverShape, PROFILES, Profile},
    report::{ONE_PAIR, Run, Study, study, validation},
    world::Online,
};

const USAGE: &str = "\
usage:
  anonymity-sim validate [--seed <n>]
  anonymity-sim run --scenario <name> --seed <n> [options]

world:
  --users <n>             clients (500)
  --days <n>              days (7)
  --contacts <n>          real contacts of each client (5)
  --messages <x>          messages per day in each real flow (2)
  --online-fraction <x>   share of the time online (1: always)
  --mean-online <s>       mean length of a period online (7200)
  --split <name>          profile of half of the clients
attack:
  --trials <n>            trials of each metric in each world (100), at most half
                          of its pairs of contacts
  --worlds <n>            independent worlds (6)
  --jobs <n>              worlds at the same time (as many as fit in memory)
  --after <d,d,...>       days after which to guess, besides the last (1,7,30)
  --level <l,l,...>       links, edges, pair (all)
  --linkage <l,l,...>     slot, flow-day, chain (slot, flow-day)
  --mailboxes <m>         mailboxes that pool their events to chain: all, one (all)
profile, instead of the values of the scenario:
  --deposits <x>  --reads <x>  --flows <n>  --hop-delay <s>  --route-cap <hops>
  --hold <s>  --hold-cap <s>  --up-frame <bytes>  --down-frame <bytes>
  --down-factor <x>  --cover <true|false>  --cover-shape <legacy|uniform>
";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match execute(&arguments) {
        Ok((text, ok)) => {
            print!("{text}");
            if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
        }
        Err(problem) => {
            eprintln!("{problem}\n\n{USAGE}scenarios:");
            for profile in PROFILES {
                eprintln!("  {}", profile.name);
            }
            ExitCode::from(2)
        }
    }
}

/// The output, and whether all went well.
fn execute(arguments: &[String]) -> Result<(String, bool), String> {
    let (command, options) = arguments.split_first().ok_or("no command")?;
    let options = pairs(options)?;
    match command.as_str() {
        "validate" => {
            let mut seed = 1;
            for (name, value) in options {
                match name {
                    "--seed" => seed = parse(name, value)?,
                    _ => return Err(format!("unknown option {name}")),
                }
            }
            let answers = validate(seed);
            Ok((validation(&answers), answers.iter().all(|answer| answer.pass)))
        }
        "run" => {
            let text = study(&read_study(&options)?).map_err(|error| error.to_string())?;
            Ok((text, true))
        }
        _ => Err(format!("unknown command {command}")),
    }
}

/// Every option has one value.
fn pairs(arguments: &[String]) -> Result<Vec<(&str, &str)>, String> {
    arguments.chunks(2).map(pair).collect()
}

fn pair(chunk: &[String]) -> Result<(&str, &str), String> {
    match chunk {
        [name, value] => Ok((name, value)),
        _ => Err(format!("no value for {}", chunk.concat())),
    }
}

fn parse<T: FromStr>(name: &str, value: &str) -> Result<T, String> {
    value.parse().map_err(|_| format!("wrong value for {name}: {value}"))
}

fn list<T>(name: &str, value: &str, item: impl Fn(&str) -> Option<T>) -> Result<Vec<T>, String> {
    let items: Option<Vec<T>> = value.split(',').map(item).collect();
    items.ok_or_else(|| format!("wrong value for {name}: {value}"))
}

fn scenario(name: &str) -> Result<Profile, String> {
    Profile::named(name).ok_or_else(|| format!("unknown scenario {name}"))
}

fn read_study(options: &[(&str, &str)]) -> Result<Study, String> {
    let required = |wanted: &str| {
        let found = options.iter().find(|(name, _)| *name == wanted);
        found.map(|(_, value)| *value).ok_or_else(|| format!("{wanted} is missing"))
    };
    let mut study = Study::from(Run {
        profile: scenario(required("--scenario")?)?,
        clients: 500,
        days: 7,
        trials: 100,
        seed: parse("--seed", required("--seed")?)?,
    });
    let (mut online_fraction, mut mean_online_s) = (1.0, 7200.0);
    let mut mailboxes = None;
    for &(name, value) in options {
        let config = &mut study.config;
        let profile = &mut config.profile;
        match name {
            "--scenario" | "--seed" => {}
            "--users" => config.clients = parse(name, value)?,
            "--days" => config.days = parse(name, value)?,
            "--contacts" => config.contacts = parse(name, value)?,
            "--messages" => config.messages_per_day = parse(name, value)?,
            "--online-fraction" => online_fraction = parse(name, value)?,
            "--mean-online" => mean_online_s = parse(name, value)?,
            "--split" => study.split = Some(scenario(value)?),
            "--trials" => study.trials = parse(name, value)?,
            "--worlds" => study.worlds = parse(name, value)?,
            "--jobs" => study.jobs = Some(parse(name, value)?),
            "--after" => study.after_days = list(name, value, |day| day.parse().ok())?,
            "--level" => study.levels = list(name, value, level)?,
            "--linkage" => study.linkings = list(name, value, linking)?,
            "--mailboxes" => mailboxes = Some(pooled(name, value)?),
            "--deposits" => profile.deposits_per_day = parse(name, value)?,
            "--reads" => profile.reads_per_day = parse(name, value)?,
            "--flows" => profile.flows = parse(name, value)?,
            "--hop-delay" => profile.hop_delay_s = parse(name, value)?,
            "--route-cap" => profile.route_cap_hops = parse(name, value)?,
            "--hold" => profile.hold_mean_s = parse(name, value)?,
            "--hold-cap" => profile.hold_cap_s = parse(name, value)?,
            "--up-frame" => profile.up_frame_bytes = parse(name, value)?,
            "--down-frame" => profile.down_frame_bytes = parse(name, value)?,
            "--down-factor" => profile.down_factor = parse(name, value)?,
            "--cover" => profile.cover = parse(name, value)?,
            "--cover-shape" => profile.cover_shape = cover_shape(name, value)?,
            _ => return Err(format!("unknown option {name}")),
        }
    }
    for linking in &mut study.linkings {
        if let (Linking::Chain(chain), Some(mailboxes)) = (linking, mailboxes) {
            chain.mailboxes = mailboxes;
        }
    }
    if online_fraction != 1.0 {
        study.config.online = Online::Sessions { online_fraction, mean_online_s };
    }
    Ok(study)
}

fn level(name: &str) -> Option<Level> {
    match name {
        "links" => Some(Level::LinksAndMailboxes),
        "edges" => Some(Level::AllEdges),
        "pair" => Some(ONE_PAIR),
        _ => None,
    }
}

fn linking(name: &str) -> Option<Linking> {
    match name {
        "slot" => Some(Linking::Slot),
        "flow-day" => Some(Linking::FlowDay),
        // The window and the lookahead are learned in each world.
        "chain" => {
            Some(Linking::Chain(Chain { window_s: 0, lookahead_s: 0, mailboxes: Mailboxes::All }))
        }
        _ => None,
    }
}

fn cover_shape(name: &str, value: &str) -> Result<CoverShape, String> {
    match value {
        "legacy" => Ok(CoverShape::Legacy),
        "uniform" => Ok(CoverShape::Uniform),
        _ => Err(format!("wrong value for {name}: {value}")),
    }
}

fn pooled(name: &str, value: &str) -> Result<Mailboxes, String> {
    match value {
        "all" => Ok(Mailboxes::All),
        "one" => Ok(Mailboxes::One),
        _ => Err(format!("wrong value for {name}: {value}")),
    }
}

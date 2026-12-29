//! `cargo run --locked -p architecture-guard [root]`: prints every violation.
//! Exit code 0 when there is none, 1 when there are some, 2 when it cannot tell.
#![forbid(unsafe_code)]

use std::{path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let root = std::env::args_os().nth(1).map_or_else(|| PathBuf::from("."), PathBuf::from);
    match architecture_guard::check_workspace(&root) {
        Ok(violations) if violations.is_empty() => {
            println!("architecture guard: the rosette is intact");
            ExitCode::SUCCESS
        }
        Ok(violations) => {
            for violation in &violations {
                eprintln!("{violation}");
            }
            eprintln!("architecture guard: {} violation(s)", violations.len());
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("architecture guard: {error}");
            ExitCode::from(2)
        }
    }
}

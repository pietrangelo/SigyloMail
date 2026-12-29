//! `cargo run --locked -p architecture-guard [root]`: prints every violation.
//! Exit code 0 when there is none, 1 when there are some, 2 when it cannot
//! tell, for instance because there is no domain to check.
#![forbid(unsafe_code)]

use std::{path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let root = std::env::args_os().nth(1).map_or_else(|| PathBuf::from("."), PathBuf::from);
    match architecture_guard::check_workspace(&root) {
        Ok(report) if report.violations.is_empty() => {
            println!("architecture guard: no violation, domains checked: {}", report.domains);
            // Without a domain nothing was proved.
            if report.domains == 0 { ExitCode::from(2) } else { ExitCode::SUCCESS }
        }
        Ok(report) => {
            for violation in &report.violations {
                eprintln!("{violation}");
            }
            eprintln!(
                "architecture guard: {} violation(s), domains checked: {}",
                report.violations.len(),
                report.domains
            );
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("architecture guard: {error}");
            ExitCode::from(2)
        }
    }
}

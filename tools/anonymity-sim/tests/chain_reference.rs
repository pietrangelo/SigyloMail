//! Chains against the independent NumPy program (model v5): too long for `validate`.

use anonymity_sim::{known::check_chain_reference, report::validation};

#[test]
#[ignore = "24 worlds of 30 days: run with --ignored"]
fn chains_agree_with_an_independent_program() {
    let answers = check_chain_reference(1);
    assert!(answers.iter().all(|answer| answer.pass), "{}", validation(&answers));
}

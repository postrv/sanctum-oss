# Bounded verification

Kani checks thirteen harnesses declared in the crate source under `#[cfg(kani)]`. The bounds below describe the inputs supplied by each harness. Ordinary Cargo tests do not run them.

| Crate | Kani harness | Checked inputs or property |
| --- | --- | --- |
| sanctum-budget | `picodollar_zero_cost_is_zero` | Both production rounding functions return zero at zero spend. |
| sanctum-budget | `picodollar_whole_units_are_exact` | Every whole-cent and whole-microdollar amount from 0 through 255 converts exactly. |
| sanctum-budget | `picodollar_fractional_cents_round_up` | Each combination of 0–255 cents and an additional 1–256 picodollars rounds up to the next cent. |
| sanctum-budget | `picodollar_fractional_microdollars_round_up` | The same fractional range rounds up to the next microdollar. |
| sanctum-budget | `picodollar_saturation_boundaries` | The first amount above each output limit and the maximum picodollar input saturate to the maximum representable output. |
| sanctum-sentinel | `pth_analyser_never_panics` | Classifies ASCII inputs from zero through five bytes. |
| sanctum-sentinel | `pure_path_is_always_benign` | Classifies inputs from zero through four bytes formed from `a`–`d`, slash, dot, underscore and hyphen as informational. |
| sanctum-sentinel | `exec_is_never_benign` | Classifies a seven-byte template containing a fixed `exec(` sequence and one symbolic character from a restricted alphabet on each side as critical. |
| sanctum-sentinel | `quarantine_state_transitions` | Checks the state-machine result for each combination of state and action. |
| sanctum-sentinel | `validate_id_rejects_traversal` | Checks the invalid-ID syntax predicate on valid UTF-8 inputs up to two bytes. |
| sanctum-sentinel | `exfiltration_record_bytes_never_panics` | Checks that accumulating two arbitrary `u64` byte counts never reduces the first count. |
| sanctum-firewall | `shannon_entropy_never_panics` | Checks the concrete empty-string result. |
| sanctum-firewall | `glob_matches_exact_match_works` | Checks three fixed literal match and mismatch cases. |

## CI jobs

`kani-core` runs the five budget harnesses on every full CI run with a 20-minute timeout. On a tag or manual full CI run, `kani-full` checks every harness in the firewall and sentinel crates in two jobs capped at 30 minutes each. A candidate-branch push runs only the bounded native checks. A completed Kani job reports the harnesses verified and any failures.

CI uses Kani 0.68.0. To run the same verifier locally, install its matching tools and select a crate or individual harness.

```sh
cargo install --locked kani-verifier --version 0.68.0
cargo kani setup
cargo kani -p sanctum-budget --default-unwind 10
cargo kani -p sanctum-sentinel --harness pure_path_is_always_benign --default-unwind 10
```

Filesystem operations, daemon scheduling, sandbox enforcement and proxy traffic require separate integration checks. Model-checker results apply to the assertions and input bounds in the corresponding source.

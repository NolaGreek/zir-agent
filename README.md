# zir-agent

[![CI](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml)
[![Kani Symbolic Proofs](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml)

Zero-dependency Rust **library (`zir_agent`) and CLI (`zir-agent`) for 2-axis Information-Flow Control (IFC) verification with structured `@if_eq / @else / @end` program-counter (`pc`) taint, strict RFC 8259 / I-JSON parsing, deterministic self-repair, randomized multi-tool manifest fuzzing, and Kani `0.68.0` symbolic proofs**.

Built as an isolated sibling repository to [`pipeseal` v0.1.2](https://github.com/NolaGreek/pipeseal) and [`pipeseal-zir` v0.2.0](https://github.com/NolaGreek/pipeseal-zir), applying default-deny capability security and deterministic taint tracking to the prompt-injection "lethal trifecta" (untrusted input + private data + external tool calls).

## Security Model & Verification Layers (v0.7.0)

* **Embeddable Rust library API (`src/lib.rs`, tested via `tests/library_api.rs`):** Exports `verify_source`, `execute_mock`, `repair_source`, `parse_json`, `validate_json_syntax_bytes`, `parse_manifest`, `parse_fixtures`, `parse_ir`, `run_fuzz`, `run_fuzz_random_manifests`, and `run_bench`, while `src/main.rs` stays a thin CLI wrapper.
* **Host-owned capability manifest (`--manifest host.toml`):** Default-deny. Agent-emitted `.zir` programs cannot mint capabilities; they may only bind (`use`) pre-granted sources and tools with linear `max_uses` budgets.
* **Two-axis IFC lattice + structured `pc` taint (`@if_eq / @else / @end`):**
  * **Confidentiality:** `Public < Private`; **Integrity:** `Trusted < Untrusted`.
  * **Strict delimited-release declassification (`E_DECLASSIFY_DENIED`):** Only structural `@redact %rec keep_fields(...)` lowers `Private -> Public`; pattern-based `mask_secrets` is defense-in-depth scrubbing for already-`Public` strings only.
  * **Side-effect `@call` gating (`E_PC_CONF_LEAK`, `E_PC_INTEG_VIOLATION`), control-flow provenance, and fallible-op rejection (`E_PC_FALLIBLE`):** Blocks secret/untrusted branches from steering public/trusted calls, laundering policies, or opening `@validate`/`@read` termination channels; merges branch capability usage via `max(then_used, else_used)`; caps nesting at `MAX_IF_DEPTH = 4`.
* **Strict RFC 8259 / I-JSON parser (`src/json.rs`) backing `zir-agent repair`:**
  * Rejects duplicate object keys **after** escape decoding (`{"a":1,"\u0061":2}` -> `DuplicateKey`).
  * Full `\uXXXX` + UTF-16 surrogate pair decoding, rejecting lone surrogates, invalid escapes, and unescaped control characters (`< 0x20`).
  * Enforces `MAX_JSON_DEPTH = 16` across both objects and arrays, strict RFC 8259 numbers (`Int(i64)` + finite `Float`), and trailing-garbage rejection.
  * `zir-agent repair` consumes only parsed `JsonValue` objects (immune to adversarial `"repair":` substrings inside diagnostic messages) across a 16-case CI corpus (**6 fixable** pass `check` + benign `run`, **10 unfixable** remain rejected).
* **Dual-Mode Paired Noninterference Fuzzer (`zir-agent fuzz`):**
  * **Fixed manifest (`--manifest examples/host.toml --seed 42 --cases 10000`):** Preserved bit-for-bit (0 counterexamples across 10,000 programs, exercising all 11 error codes).
  * **Randomized multi-tool manifests (`--random-manifests --seed 42 --cases 5000`):** Generates a fresh randomized host manifest per case (1–3 tools with consistent effect bounds, empty and full redactor/validator subsets, `max_uses` in `1..=3`, plus explicit 0-source and 0-tool edge cases) with dynamic paired noninterference checking (0 counterexamples).
* **Isolated Kani `0.68.0` Symbolic Proofs (`src/proofs.rs`, `.github/workflows/kani.yml`):** 14 verified harnesses behind `#[cfg(kani)]` run via `cargo kani --lib --output-format terse`:
  * **8 Exhaustive / Bounded-Depth proofs:** `proof_confidentiality_lattice_axioms`, `proof_integrity_lattice_axioms`, `proof_select_eq_4way_taint_soundness`, `proof_axis_separation_soundness`, `proof_redactor_declassification_soundness`, `proof_pc_stack_monotonicity_and_sink_soundness`, `proof_branch_capability_budget_soundness`, and `proof_json_depth_cap_enforced` (depth 16 accepted, depth 17 rejected for both `'['` and `'{'`).
  * **6 Bounded zero-allocation raw-byte proofs (`0x00..=0xFF`):** `proof_validate_domain_allowlist_bounded` (`len <= 6`), `proof_mask_secrets_into_slice_bounded` (`len <= 6`), `proof_format_single_pass_template_panic_free` (`len <= 5`), `proof_format_single_pass_no_placeholder_injection` (`len <= 8`), `proof_parse_placeholder_index_bounded` (`len <= 6`), and `proof_json_syntax_validator_bounded_panic_free` (`len <= 4`).
* **Zero external crates + `#![forbid(unsafe_code)]`:** Built purely on Rust `std`.

## Quick Start

```bash
# Run all 52 library unit tests + external crate integration test (warnings denied)
RUSTFLAGS="-D warnings" cargo test

# Verify & run straight-line, @select_eq, and structured @if_eq support-triage IRs
cargo run --release -- check examples/triage_if.zir --manifest examples/host.toml
cargo run --release -- run examples/triage_if.zir --manifest examples/host.toml --fixtures examples/fixtures_benign.toml

# Deterministically repair fixable IRs from strict RFC 8259 JSON diagnostics
cargo run --release -- repair examples/bad_if_branch_fixable.zir --manifest examples/host.toml --out /tmp/repaired.zir

# Run fixed-manifest (10,000 cases) AND randomized multi-tool manifest (5,000 cases) fuzzers
cargo run --release -- fuzz --manifest examples/host.toml --seed 42 --cases 10000
cargo run --release -- fuzz --random-manifests --seed 42 --cases 5000

# Run Kani 0.68.0 symbolic proofs on the library target (requires kani-verifier 0.68.0)
cargo kani --lib --output-format terse
```

## Explicit v0.7.0 Scope Boundary & Honest Limitations

* **Acyclic structured branching only:** Supports `@if_eq / @else / @end` (depth <= 4) with `pc` taint and value-level `@select_eq`. Fixed-capacity lists and statically bounded `@for_each` iteration are deferred cleanly to `v0.8.0`.
* **Offline deterministic repair & mocked execution:** No live LLM, MCP network proxy, HTTP, SMTP, subprocess, or arbitrary filesystem tool calls yet.
* **Bounded vs. exhaustive Kani scope:** Lattice algebra, `@select_eq`, declassification, `pc`-stack, budget-merge, and JSON depth-cap proofs are exhaustive over their stated domains; raw-byte kernel proofs (including `validate_json_syntax_bytes`) are bounded to the exact byte lengths listed above and do not symbolically verify the full IR parser or checker.

# zir-agent

[![CI](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml)
[![Kani Symbolic Proofs](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml)

Zero-dependency Rust **2-axis Information-Flow Control (IFC) verifier with structured `@if_eq / @else / @end` program-counter (`pc`) taint, strict delimited-release declassification, deterministic JSON-driven self-repair, paired noninterference soundness fuzzer, and Kani `0.68.0` symbolic proofs** for AI agent tool calls.

Built as an isolated sibling repository to [`pipeseal` v0.1.2](https://github.com/NolaGreek/pipeseal) and [`pipeseal-zir` v0.2.0](https://github.com/NolaGreek/pipeseal-zir), applying default-deny capability security and deterministic taint tracking to the prompt-injection "lethal trifecta" (untrusted input + private data + external tool calls).

## Security Model & Verification Layers (v0.6.0)

* **Host-owned capability manifest (`--manifest host.toml`):** Default-deny. Agent-emitted `.zir` programs cannot mint capabilities; they may only bind (`use`) pre-granted sources and tools with linear `max_uses` budgets.
* **Two-axis IFC lattice (Confidentiality + Integrity):**
  * **Confidentiality:** `Public < Private`
  * **Integrity:** `Trusted < Untrusted`
  * **Explicit `@fmt` & value-level `@select_eq` join rules:** Most-restrictive-wins joins (`Private` wins, `Untrusted` wins) plus provenance set unions (`redacted_by`, `validated_by`).
* **Structured control flow (`@if_eq / @else / @end`) & Program-Counter (`pc`) Taint:**
  * Lexically scoped branches with global SSA uniqueness, nesting capped at `MAX_IF_DEPTH = 4` (`E_NESTING_LIMIT`), and zero phi nodes (value merging stays on `@select_eq`).
  * **Side-effect `@call` gating:** Each tool's side-effect bounds `(effect_conf, effect_integ)` are derived strictly from its declared argument policies (`min` across arguments). Calling a public/trusted tool under a `Private` or `Untrusted` `pc` is statically rejected (`E_PC_CONF_LEAK`, `E_PC_INTEG_VIOLATION`, `repair: null`), while internal `Private/Untrusted` sinks like `audit_log` remain permitted.
  * **Control-flow policy laundering defense:** Every `pc` frame carries `redacted_by` and `validated_by` provenance sets checked against tools called inside the branch.
  * **Error / termination channel defense (`E_PC_FALLIBLE`):** Fallible runtime operations (`@validate`, `@read`) are statically disallowed inside any tainted `pc` (`Private` or `Untrusted`). Host fixtures are assumed total over manifest record schemas for `@get`.
  * **Branch-local taint & declassification floor:** Every definition inside a branch (`@const`, `@get`, `@fmt`, `@select_eq`, and `@redact`) joins the active `pc` labels and provenance, so `@redact keep_fields(...)` inside a `Private` branch can never lower confidentiality below `pc`.
  * **Branch-aware capability budgets:** Mutually exclusive branches merge capability usage via `max(then_used, else_used)`, allowing benign routing (`examples/triage_if.zir`) to call `max_uses = 1` tools once per branch.
* **Strict delimited-release declassification (`E_DECLASSIFY_DENIED`):** Only structural `@redact %rec keep_fields(...)` on a `Record` lowers `Private -> Public`; pattern-based `mask_secrets` is defense-in-depth scrubbing for already-`Public` strings only.
* **Deterministic JSON-driven self-repair (`zir-agent repair`):** Parses only serialized `--format json` diagnostics, re-verifies every patch, and is verified in CI across a 16-case corpus (**6 fixable cases** converge to passing `check` + benign `run`, including clean-`pc` `@if_eq` branches; **10 unfixable cases**, including all `pc`-taint attacks, stay rejected with 0 steps applied).
* **Paired Noninterference Soundness Fuzzer (`zir-agent fuzz`):** Deterministic `SplitMix64` two-stratum generator emitting `@if_eq / @else / @end`, `@select_eq`, and active secret-probe constants across 10,000 randomized programs (exercising all 11 security error codes with 0 counterexamples) plus **8 oracle mutation self-tests**.
* **Isolated Kani `0.68.0` Symbolic Proofs (`src/proofs.rs`, `.github/workflows/kani.yml`):** 12 verified harnesses behind `#[cfg(kani)]` so root `CI` stays zero-dependency (~20s):
  * **7 Exhaustive proofs:** `proof_confidentiality_lattice_axioms`, `proof_integrity_lattice_axioms`, `proof_select_eq_4way_taint_soundness`, `proof_axis_separation_soundness`, `proof_redactor_declassification_soundness`, `proof_pc_stack_monotonicity_and_sink_soundness`, and `proof_branch_capability_budget_soundness`.
  * **5 Bounded zero-allocation byte-kernel proofs (arbitrary raw bytes `0x00..=0xFF`):** `proof_validate_domain_allowlist_bounded` (`len <= 6`), `proof_mask_secrets_into_slice_bounded` (`len <= 6`), `proof_format_single_pass_template_panic_free` (`len <= 5`), `proof_format_single_pass_no_placeholder_injection` (`len <= 8`), and `proof_parse_placeholder_index_bounded` (`len <= 6`).
* **Zero external crates + `#![forbid(unsafe_code)]`:** Built purely on Rust `std`.

## Quick Start

```bash
# Run all 45 static IFC, pc-taint, repair corpus, fuzzer, and oracle mutation tests
cargo test

# Verify straight-line, @select_eq, and structured @if_eq support-triage IRs
cargo run --release -- check examples/triage.zir --manifest examples/host.toml
cargo run --release -- check examples/triage_branch.zir --manifest examples/host.toml
cargo run --release -- check examples/triage_if.zir --manifest examples/host.toml

# Inspect 2-axis IFC + pc-taint trace and branch-merged capability budgets
cargo run --release -- inspect examples/triage_if.zir --manifest examples/host.toml

# Execute verified @if_eq IR against benign fixtures
cargo run --release -- run examples/triage_if.zir --manifest examples/host.toml --fixtures examples/fixtures_benign.toml

# Deterministically repair fixable IRs (and refuse unfixable pc-taint attacks)
cargo run --release -- repair examples/bad_if_branch_fixable.zir --manifest examples/host.toml --out /tmp/repaired.zir
! cargo run --release -- repair examples/bad_pc_conf_call.zir --manifest examples/host.toml

# Run 10,000-case paired noninterference soundness fuzzer (with @if_eq, @select_eq, and secret probes)
cargo run --release -- fuzz --manifest examples/host.toml --seed 42 --cases 10000

# Benchmark parse + verify + offline mocked execution throughput
cargo run --release -- bench examples/triage_if.zir --manifest examples/host.toml --fixtures examples/fixtures_benign.toml --iterations 5000

# Run Kani 0.68.0 symbolic proofs (requires kani-verifier 0.68.0)
cargo kani --output-format terse
```

## Explicit v0.6.0 Scope Boundary & Honest Limitations

* **Acyclic structured branching only:** Supports `@if_eq / @else / @end` up to nesting depth 4 with `pc` taint and value-level `@select_eq`. Loops and dynamic collections/lists remain out of scope.
* **Total-fixture assumption for `@get`:** Runtime `@validate` and `@read` are blocked inside tainted `pc` to close termination channels; host fixtures are assumed total over manifest record schemas for `@get`.
* **Offline deterministic repair & mocked execution:** No live LLM, network, HTTP, SMTP, subprocess, or arbitrary filesystem tool access.
* **Bounded vs. exhaustive Kani scope:** Lattice algebra, `@select_eq`, redactor declassification, `pc`-stack monotonicity/gating, and branch capability budget merging are proven exhaustively over their domains (`0..=100` for budget integers); byte-kernel proofs are bounded to the exact byte lengths listed above and do not cover the full IR parser/checker.
* **Honest IFC limit:** IFC enforces confidentiality, integrity, and side-effect control-flow boundaries, but cannot stop pure text-to-text social engineering inside fields where host policy explicitly allows `Untrusted` prose (such as `send_email.body`).

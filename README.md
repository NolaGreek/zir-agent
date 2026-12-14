# zir-agent

[![CI](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml)
[![Kani Symbolic Proofs](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml)

Zero-dependency Rust **2-axis Information-Flow Control (IFC) verifier with value-level implicit-flow enforcement, offline mocked executor, paired noninterference soundness fuzzer, and Kani `0.68.0` symbolic proofs** for AI agent tool calls.

Built as an isolated sibling repository to [`pipeseal` v0.1.2](https://github.com/NolaGreek/pipeseal) and [`pipeseal-zir` v0.2.0](https://github.com/NolaGreek/pipeseal-zir), applying default-deny capability security and deterministic taint tracking to the prompt-injection "lethal trifecta" (untrusted input + private data + external tool calls).

## Security Model & Verification Layers (v0.4.0)

* **Host-owned capability manifest (`--manifest host.toml`):** Default-deny. Agent-emitted `.zir` programs cannot mint capabilities; they may only bind (`use`) pre-granted sources and tools with linear `max_uses` budgets.
* **Two-axis IFC lattice (Confidentiality + Integrity):**
  * **Confidentiality:** `Public < Private`
  * **Integrity:** `Trusted < Untrusted`
  * **Explicit `@fmt` join rule:** Combines registers with most-restrictive-wins joins (`Private` wins, `Untrusted` wins) and takes the **set union** of `redacted_by` and `validated_by` provenance sets.
* **Value-level implicit-flow tracking (`@select_eq %lhs %rhs %on_true %on_false`):**
  * Branchless conditional selection over `Str` operands that keeps the IR loop-free, flat acyclic SSA (8 opcodes total).
  * Enforces a **4-way lattice join** across `lhs`, `rhs`, `on_true`, and `on_false` on both Confidentiality and Integrity, plus a **4-way provenance set union**.
* **Strict axis separation:** `@redact %src policy` **only** lowers Confidentiality (`Private -> Public`) and statically tracks surviving fields after `keep_fields(...)` (`E_FIELD_REDACTED`). `@validate %src policy` **only** raises Integrity (`Untrusted -> Trusted`) via pure string-only runtime validators (`domain_allowlist`, `enum`) with zero external calls.
* **Paired Noninterference Soundness Fuzzer (`zir-agent fuzz`):** Deterministic `SplitMix64` two-stratum generator (emitting `@select_eq` across both strata) coupled to a mutation-tested differential execution oracle comparing only final manifest-projected tool arguments.
* **Isolated Kani `0.68.0` Symbolic Proofs (`src/proofs.rs`, `.github/workflows/kani.yml`):** Kept strictly behind `#[cfg(kani)]` so the crate stays zero-dependency and fast `CI` stays ~15–25 seconds. String redactor, validator, and formatter kernels are written as zero-allocation slice functions so Kani verifies them directly over arbitrary bytes (`0x00..=0xFF`, including control bytes and UTF-8) without heap-allocator state-space explosion:
  * **4 Exhaustive proofs (unbounded over entire enum domains):**
    1. `proof_confidentiality_lattice_axioms`: commutativity, associativity, idempotence, top/bottom identities, and policy-exceeds soundness.
    2. `proof_integrity_lattice_axioms`: same algebraic laws and policy-exceeds soundness for Integrity.
    3. `proof_select_eq_4way_taint_soundness`: 4-way `@select_eq` taint propagation and 1-bit implicit-leak impossibility across all symbolic label tuples.
    4. `proof_axis_separation_soundness`: `@redact` never alters Integrity checks and `@validate` never alters Confidentiality checks.
  * **5 Bounded proofs (panic-freedom, buffer-bound sufficiency, and postconditions over arbitrary byte sequences `0x00..=0xFF`):**
    5. `proof_validate_domain_allowlist_bounded` (arbitrary bytes `len <= 6`): zero panics/overflows; `true` guarantees printable ASCII, single `@`, non-empty local part, and exact case-insensitive domain match.
    6. `proof_mask_secrets_into_slice_bounded` (arbitrary bytes `len <= 6`): zero panics, proves `mask_max_out_len(len)` never overflows, and output never contains raw `sk-`, `SSN-`, or `KEY-` tokens.
    7. `proof_format_single_pass_template_panic_free` (arbitrary bytes `len <= 5`): zero panics/overflows and proves `format_max_out_len` never overflows on malformed or valid templates.
    8. `proof_format_single_pass_no_placeholder_injection` (arbitrary bytes `len <= 8`): exact anti-placeholder-injection (`format_single_pass_into_slice(b"{0}", &[v0, b"INJECTED"], ...) == v0`).
    9. `proof_parse_placeholder_index_bounded` (arbitrary bytes `len <= 6`): zero panics/overflows and `Some(_)` guarantees non-empty ASCII digits.
* **Zero external crates + `#![forbid(unsafe_code)]`:** Built purely on Rust `std`.

## Quick Start

```bash
# Run all 27 static IFC, implicit-flow, offline runtime, fuzzer, and oracle mutation tests
cargo test

# Verify straight-line and branching support-triage IRs
cargo run --release -- check examples/triage.zir --manifest examples/host.toml
cargo run --release -- check examples/triage_branch.zir --manifest examples/host.toml

# Run 10,000-case paired noninterference soundness fuzzer (including @select_eq)
cargo run --release -- fuzz --manifest examples/host.toml --seed 42 --cases 10000

# Benchmark parse + verify + offline mocked execution throughput
cargo run --release -- bench examples/triage_branch.zir --manifest examples/host.toml --fixtures examples/fixtures_benign.toml --iterations 5000

# Run Kani 0.68.0 symbolic proofs (requires kani-verifier 0.68.0)
cargo kani --output-format terse
```

## Explicit v0.4.0 Scope Boundary & Honest Limitations

* **Value-level implicit flows only:** `@select_eq` enforces implicit flows across branchless value selection. Side-effect implicit flows (conditional `@call` inside branches) and loops remain out of scope.
* **Bounded vs. exhaustive Kani scope:** Lattice algebra and `@select_eq` taint rules are proven exhaustively over all enum values; zero-allocation byte kernels (`validate_domain_allowlist_bytes`, `mask_secrets_into_slice`, `format_single_pass_into_slice`, `parse_placeholder_index`) are proven within the exact byte lengths listed above and do not prove properties beyond those bounds or for the full IR parser/checker.
* **Offline mocked execution & honest IFC limit:** No live network, HTTP, SMTP, subprocess, arbitrary filesystem access, or live LLM API calls. IFC enforces confidentiality and trusted-argument boundaries, but cannot stop pure text-to-text semantic social engineering inside fields where host policy explicitly permits `Untrusted` prose (such as `send_email.body`).

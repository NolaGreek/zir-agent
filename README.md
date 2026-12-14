# zir-agent

[![CI](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml)
[![Kani Symbolic Proofs](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml)

Zero-dependency Rust **2-axis Information-Flow Control (IFC) verifier with strict delimited-release declassification, value-level implicit-flow enforcement, deterministic JSON-driven self-repair, paired noninterference soundness fuzzer, and Kani `0.68.0` symbolic proofs** for AI agent tool calls.

Built as an isolated sibling repository to [`pipeseal` v0.1.2](https://github.com/NolaGreek/pipeseal) and [`pipeseal-zir` v0.2.0](https://github.com/NolaGreek/pipeseal-zir), applying default-deny capability security and deterministic taint tracking to the prompt-injection "lethal trifecta" (untrusted input + private data + external tool calls).

## Security Model & Verification Layers (v0.5.0)

* **Host-owned capability manifest (`--manifest host.toml`):** Default-deny. Agent-emitted `.zir` programs cannot mint capabilities; they may only bind (`use`) pre-granted sources and tools with linear `max_uses` budgets.
* **Two-axis IFC lattice (Confidentiality + Integrity):**
  * **Confidentiality:** `Public < Private`
  * **Integrity:** `Trusted < Untrusted`
  * **Explicit `@fmt` join rule:** Combines registers with most-restrictive-wins joins (`Private` wins, `Untrusted` wins) and takes the **set union** of `redacted_by` and `validated_by` provenance sets.
* **Strict delimited-release declassification (`E_DECLASSIFY_DENIED`):**
  * Only structural field projection (`@redact %rec keep_fields(...)` on a `Record`) performs host-approved delimited release (`Private -> Public`), statically dropping unapproved fields (`E_FIELD_REDACTED`).
  * Pattern-based `@redact %str mask_secrets` is **defense-in-depth scrubbing for already-`Public` strings only** and is statically rejected (`E_DECLASSIFY_DENIED`) on any `Private` register, closing both explicit non-prefixed bypasses (`crm.tier`) and 1-bit implicit bypasses (`@select_eq` on `crm.ssn` -> `"MATCH"/"NO_MATCH"`).
* **Value-level implicit-flow tracking (`@select_eq %lhs %rhs %on_true %on_false`):**
  * Branchless conditional selection over `Str` operands preserving loop-free flat SSA (8 opcodes total) with a 4-way lattice join and 4-way provenance set union.
* **Deterministic JSON-driven self-repair (`zir-agent repair`):**
  * Parses only the serialized `--format json` diagnostic payload emitted by `zir-agent check`.
  * Type-aware `RepairHint` filters allowed policies by `ValueType` (`Str` vs `Record`) and emits `repair: null` for unfixable security violations (such as `ssn` exfiltration, implicit secret leaks, `E_DECLASSIFY_DENIED`, forged capabilities, dropped fields, and budget exhaustion).
  * Verified in CI across a 12-case corpus: **5 fixable cases** converge to passing `check` + benign `run`, and **7 unfixable cases** remain rejected without laundering.
* **Paired Noninterference Soundness Fuzzer (`zir-agent fuzz`):** Deterministic `SplitMix64` two-stratum generator with active secret-probe constants (`"SSN-111-11-1111"`, `"KEY-ALPHA-0001"`, `"Gold"`, `"MATCH"`), checking delimited-release confidentiality, strict zero-`keep_fields` confidentiality (even when `mask_secrets` is present), integrity noninterference, and 5 oracle mutation self-tests.
* **Isolated Kani `0.68.0` Symbolic Proofs (`src/proofs.rs`, `.github/workflows/kani.yml`):** Kept behind `#[cfg(kani)]` so root `CI` stays zero-dependency (~15–25s):
  * **5 Exhaustive proofs (unbounded over enum domains):** `proof_confidentiality_lattice_axioms`, `proof_integrity_lattice_axioms`, `proof_select_eq_4way_taint_soundness`, `proof_axis_separation_soundness`, and `proof_redactor_declassification_soundness`.
  * **5 Bounded zero-allocation byte-kernel proofs (arbitrary bytes `0x00..=0xFF`):** `proof_validate_domain_allowlist_bounded` (`len <= 6`), `proof_mask_secrets_into_slice_bounded` (`len <= 6`), `proof_format_single_pass_template_panic_free` (`len <= 5`), `proof_format_single_pass_no_placeholder_injection` (`len <= 8`), and `proof_parse_placeholder_index_bounded` (`len <= 6`).
* **Zero external crates + `#![forbid(unsafe_code)]`:** Built purely on Rust `std`.

## Quick Start

```bash
# Run all 35 static IFC, declassification, repair corpus, fuzzer, and oracle mutation tests
cargo test

# Verify straight-line and branching support-triage IRs
cargo run --release -- check examples/triage.zir --manifest examples/host.toml
cargo run --release -- check examples/triage_branch.zir --manifest examples/host.toml

# Deterministically repair fixable IRs from JSON diagnostics (and refuse unfixable attacks)
cargo run --release -- repair examples/bad_multi_fix.zir --manifest examples/host.toml --out /tmp/repaired.zir
cargo run --release -- run /tmp/repaired.zir --manifest examples/host.toml --fixtures examples/fixtures_benign.toml
! cargo run --release -- repair examples/bad_implicit_mask_bypass.zir --manifest examples/host.toml

# Run 10,000-case paired noninterference soundness fuzzer (with @select_eq + secret probes)
cargo run --release -- fuzz --manifest examples/host.toml --seed 42 --cases 10000

# Benchmark parse + verify + offline mocked execution throughput
cargo run --release -- bench examples/triage_branch.zir --manifest examples/host.toml --fixtures examples/fixtures_benign.toml --iterations 5000

# Run Kani 0.68.0 symbolic proofs (requires kani-verifier 0.68.0)
cargo kani --output-format terse
```

## Explicit v0.5.0 Scope Boundary & Honest Limitations

* **Value-level implicit flows only:** `@select_eq` enforces implicit flows across branchless value selection. Side-effect implicit flows (structured `if_eq / else` with `pc` taint) and bounded loops are separate future milestones.
* **Offline deterministic repair only:** `zir-agent repair` is a pure-`std` mechanical rewriter driven strictly by `--format json` payloads; it never calls live LLMs, never guesses unapproved policies, and never launders unfixable leaks.
* **Bounded vs. exhaustive Kani scope:** Lattice algebra, `@select_eq` taint rules, and redactor declassification rules are proven exhaustively over enum domains; byte-kernel proofs are bounded to the exact byte lengths listed above and do not cover the full IR parser/checker.
* **Offline mocked execution & honest IFC limit:** No live network, HTTP, SMTP, subprocess, or arbitrary filesystem access. IFC enforces confidentiality and trusted-argument boundaries, but cannot stop pure text-to-text social engineering inside fields where host policy explicitly allows `Untrusted` prose (such as `send_email.body`).

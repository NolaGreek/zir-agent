# zir-agent

[![CI](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml)

Zero-dependency Rust **2-axis Information-Flow Control (IFC) verifier with value-level implicit-flow enforcement, offline mocked executor, and paired noninterference soundness fuzzer** for AI agent tool calls.

Built as an isolated sibling repository to [`pipeseal` v0.1.2](https://github.com/NolaGreek/pipeseal) and [`pipeseal-zir` v0.2.0](https://github.com/NolaGreek/pipeseal-zir), applying default-deny capability security and deterministic taint tracking to the prompt-injection "lethal trifecta" (untrusted input + private data + external tool calls).

## Security Model & Soundness Verification (v0.3.0)

* **Host-owned capability manifest (`--manifest host.toml`):** Default-deny. Agent-emitted `.zir` programs cannot mint capabilities; they may only bind (`use`) pre-granted sources and tools with linear `max_uses` budgets.
* **Two-axis IFC lattice (Confidentiality + Integrity):**
  * **Confidentiality:** `Public < Private`
  * **Integrity:** `Trusted < Untrusted`
  * **Explicit `@fmt` join rule:** Combines registers with most-restrictive-wins joins (`Private` wins, `Untrusted` wins) and takes the **set union** of `redacted_by` and `validated_by` provenance sets.
* **Value-level implicit-flow tracking (`@select_eq %lhs %rhs %on_true %on_false`):**
  * Branchless conditional selection over `Str` operands that keeps the IR loop-free, flat acyclic SSA (8 opcodes total).
  * Enforces a **4-way lattice join** across `lhs`, `rhs`, `on_true`, and `on_false` on both Confidentiality and Integrity, plus a **4-way provenance set union**. Comparing a `Private` secret or `Untrusted` input to choose between two `(Public, Trusted)` constants still taints the output so 1-bit implicit leaks (`examples/bad_implicit_conf.zir`, `examples/bad_implicit_integ.zir`) and condition-based policy laundering are rejected statically.
* **Strict axis separation:** `@redact %src policy` **only** lowers Confidentiality (`Private -> Public`) and statically tracks surviving fields after `keep_fields(...)` (`E_FIELD_REDACTED`). `@validate %src policy` **only** raises Integrity (`Untrusted -> Trusted`) via pure string-only runtime validators (`domain_allowlist`, `enum`) with zero external calls.
* **Paired Noninterference Soundness Fuzzer (`zir-agent fuzz`):** Deterministic `SplitMix64` two-stratum generator (now emitting `@select_eq` across both strata) coupled to a differential execution oracle comparing only final manifest-projected tool arguments:
  1. **Delimited-Release Confidentiality Noninterference** (varying secret values and lengths)
  2. **Strict Confidentiality Noninterference** (programs with zero `@redact`)
  3. **Integrity Noninterference & Runtime Malicious Injection Defense**
  4. **Mutation-tested oracle:** Unit tests inject deliberate explicit *and* 1-bit implicit (`@select_eq`) leaks directly into the oracle to prove it catches counterexamples.
* **Microbenchmark (`zir-agent bench`) & Structured Repair JSON (`--format json`):** Zero external crates + `#![forbid(unsafe_code)]`.

## Quick Start

```bash
# Run all 27 static IFC, implicit-flow, offline runtime, fuzzer, and oracle mutation tests
cargo test

# Verify straight-line and branching support-triage IRs
cargo run --release -- check examples/triage.zir --manifest examples/host.toml
cargo run --release -- check examples/triage_branch.zir --manifest examples/host.toml

# Inspect verified 2-axis Confidentiality/Integrity flow across @select_eq
cargo run --release -- inspect examples/triage_branch.zir --manifest examples/host.toml

# Execute verified branching IR against benign fixtures
cargo run --release -- run examples/triage_branch.zir --manifest examples/host.toml --fixtures examples/fixtures_benign.toml

# Run 10,000-case paired noninterference soundness fuzzer (including @select_eq)
cargo run --release -- fuzz --manifest examples/host.toml --seed 42 --cases 10000

# Benchmark parse + verify + offline mocked execution throughput
cargo run --release -- bench examples/triage_branch.zir --manifest examples/host.toml --fixtures examples/fixtures_benign.toml --iterations 5000
```

## Explicit v0.3.0 Scope Boundary & Honest Limitations

* **Value-level implicit flows only:** `@select_eq` enforces implicit flows across branchless value selection. Side-effect implicit flows (conditional `@call` inside branches) and loops remain out of scope.
* **Offline mocked execution:** No live network, HTTP, SMTP, subprocess, arbitrary filesystem access, or live LLM API calls.
* **Honest IFC limitation:** Static and runtime IFC deterministically enforce confidentiality boundaries and trusted-argument constraints, but cannot stop pure text-to-text semantic social engineering inside a field where the host policy explicitly allows `Untrusted` prose (such as `send_email.body`). The differential oracle assumes built-in redactors and validators are deterministic pure functions of their inputs.

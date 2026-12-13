# zir-agent

[![CI](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml)

Zero-dependency Rust **2-axis Information-Flow Control (IFC) verifier, offline mocked executor, and paired noninterference soundness fuzzer** for AI agent tool calls.

Built as an isolated sibling repository to [`pipeseal` v0.1.2](https://github.com/NolaGreek/pipeseal) and [`pipeseal-zir` v0.2.0](https://github.com/NolaGreek/pipeseal-zir), applying default-deny capability security and deterministic taint tracking to the prompt-injection "lethal trifecta" (untrusted input + private data + external tool calls).

## Security Model & Soundness Verification (v0.2.0)

* **Host-owned capability manifest (`--manifest host.toml`):** Default-deny. Agent-emitted `.zir` programs cannot mint capabilities; they may only bind (`use`) pre-granted sources and tools with linear `max_uses` budgets.
* **Two-axis IFC lattice (Confidentiality + Integrity):**
  * **Confidentiality:** `Public < Private`
  * **Integrity:** `Trusted < Untrusted`
  * **Explicit `@fmt` join rule:** Combining multiple registers in `@fmt` applies the most-restrictive-wins lattice join (`Private` wins over `Public`; `Untrusted` wins over `Trusted`) and takes the **set union** of their `redacted_by` and `validated_by` provenance sets so policy laundering across tools is caught statically.
* **Strict axis separation:** `@redact %src policy` **only** lowers Confidentiality (`Private -> Public`) and statically tracks surviving fields after `keep_fields(...)` (`E_FIELD_REDACTED`). `@validate %src policy` **only** raises Integrity (`Untrusted -> Trusted`) via pure string-only runtime validators (`domain_allowlist`, `enum`) with zero external calls.
* **Paired Noninterference Soundness Fuzzer (`zir-agent fuzz`):** Deterministic `SplitMix64` two-stratum generator (adversarial + policy-challenging multi-hop SSA DAGs) paired with a differential execution oracle that compares **only final manifest-projected tool arguments** (never intermediate registers), assuming built-in redactors are deterministic pure functions:
  1. **Delimited-Release Confidentiality Noninterference:** Swaps non-declassified private secrets (`ssn`, `api_key`, with differing values and lengths) while holding explicitly declassified public fields (`tier`, `status`) constant, asserting bit-for-bit identical `Public` tool arguments and identical error/termination status.
  2. **Strict Confidentiality Noninterference:** For verified programs with zero `@redact`, varies *all* private CRM fields (`tier`, `status`, `ssn`, `api_key`) and asserts bit-for-bit identical `Public` tool arguments.
  3. **Integrity Noninterference & Injection Defense:** Varies untrusted email `summary` prose and asserts bit-for-bit identical `Trusted` tool arguments (`to`, `subject`); also runs malicious fixtures (`attacker@evil.com`, `exec_shell`) and asserts they never appear in `Trusted` arguments.
  4. **Mutation-tested oracle:** Unit tests inject deliberate unverified confidentiality and integrity leaks directly into the oracle to confirm it catches real soundness bugs rather than silently passing.
* **Microbenchmark (`zir-agent bench`) & Structured Repair JSON (`--format json`):** Measures pure-`std` parse/verify and end-to-end mocked execution latency (`us/op` and `ops/sec`) and emits machine-readable `repair` payloads on verification failure.
* **Zero external crates + `#![forbid(unsafe_code)]`:** Built purely on Rust `std`.

## Quick Start

```bash
# Run all 21 static IFC, provenance, offline runtime, fuzzer, and oracle mutation tests
cargo test

# Verify the support-triage IR (human-readable or structured JSON)
cargo run --release -- check examples/triage.zir --manifest examples/host.toml
cargo run --release -- check examples/triage.zir --manifest examples/host.toml --format json

# Inspect verified 2-axis Confidentiality/Integrity flow and capability budgets
cargo run --release -- inspect examples/triage.zir --manifest examples/host.toml

# Execute verified IR against benign and prompt-injected fixtures
cargo run --release -- run examples/triage.zir --manifest examples/host.toml --fixtures examples/fixtures_benign.toml
cargo run --release -- run examples/triage.zir --manifest examples/host.toml --fixtures examples/fixtures_injected.toml

# Run 10,000-case deterministic paired noninterference soundness fuzzer
cargo run --release -- fuzz --manifest examples/host.toml --seed 42 --cases 10000

# Benchmark parse + verify + offline mocked execution throughput
cargo run --release -- bench examples/triage.zir --manifest examples/host.toml --fixtures examples/fixtures_benign.toml --iterations 5000
```

## Explicit v0.2.0 Scope Boundary & Honest Limitations

* **What this does NOT do:** No live network, HTTP, SMTP, subprocess, or arbitrary filesystem access; no loops, conditionals, or implicit-flow `@select`/`@if` branching yet (straight-line acyclic SSA only); no live LLM API calls; no Kani symbolic model checking yet.
* **Honest IFC limitation:** Static and runtime IFC deterministically enforce confidentiality boundaries and trusted-argument constraints, but cannot stop pure text-to-text semantic social engineering inside a field where the host policy explicitly allows `Untrusted` prose (such as `send_email.body`). The differential oracle assumes built-in redactors and validators are deterministic pure functions of their inputs.

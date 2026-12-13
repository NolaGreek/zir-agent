# zir-agent

[![CI](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml)

Zero-dependency Rust **2-axis Information-Flow Control (IFC) verifier and offline mocked executor** for AI agent tool calls.

Built as an isolated sibling repository to [`pipeseal` v0.1.2](https://github.com/NolaGreek/pipeseal) and [`pipeseal-zir` v0.1.0](https://github.com/NolaGreek/pipeseal-zir), applying default-deny capability security and deterministic taint tracking to the prompt-injection "lethal trifecta" (untrusted input + private data + external tool calls).

## Security Model (v0.1.0)

* **Host-owned capability manifest (`--manifest host.toml`):** Default-deny. Agent-emitted `.zir` programs cannot mint capabilities; they may only bind (`use`) pre-granted sources and tools with linear `max_uses` budgets.
* **Two-axis IFC lattice (Confidentiality + Integrity):**
  * **Confidentiality:** `Public < Private`
  * **Integrity:** `Trusted < Untrusted`
  * **Explicit `@fmt` join rule:** Combining multiple registers in `@fmt` applies the most-restrictive-wins lattice join (`Private` wins over `Public`; `Untrusted` wins over `Trusted`) and takes the **set union** of their `redacted_by` and `validated_by` provenance sets so policy laundering across tools is caught statically.
* **Strict axis separation (no magic bypass opcode):**
  * `@redact %src policy` **only** lowers Confidentiality (`Private -> Public`) and never changes Integrity. `keep_fields(...)` also narrows the `Record` type statically so extracting a dropped field (`@get %redacted ssn`) fails at compile time (`E_FIELD_REDACTED`).
  * `@validate %src policy` **only** raises Integrity (`Untrusted -> Trusted`) and never changes Confidentiality.
* **Pure offline runtime validators:** Built-in runtime validators (`domain_allowlist(...)`, `enum(...)`) and redactors (`keep_fields(...)`, `mask_secrets`) are pure functions over strings and records with zero external calls, network I/O, or subprocesses.
* **Machine-readable repair diagnostics (`--format json`):** On verification failure, `zir-agent` can emit structured JSON diagnostics containing `code`, `line`, `message`, `help`, and a `repair` object (`op`, `target_reg`, `target_cap`, `allowed_policies`) for automated single-turn agent repair loops.
* **Zero external crates + `#![forbid(unsafe_code)]`:** Built purely on Rust `std`.

## Quick Start

```bash
# Run all 16 static IFC, provenance, and offline runtime tests
cargo test

# Verify the support-triage IR (human-readable or structured JSON)
cargo run --release -- check examples/triage.zir --manifest examples/host.toml
cargo run --release -- check examples/triage.zir --manifest examples/host.toml --format json

# Inspect verified 2-axis Confidentiality/Integrity flow and capability budgets
cargo run --release -- inspect examples/triage.zir --manifest examples/host.toml

# Execute verified IR against offline benign fixtures (prints mocked tool transcript)
cargo run --release -- run examples/triage.zir --manifest examples/host.toml --fixtures examples/fixtures_benign.toml

# Execute the exact same verified IR against prompt-injected fixtures (halts before @call)
cargo run --release -- run examples/triage.zir --manifest examples/host.toml --fixtures examples/fixtures_injected.toml
```

## Example (`examples/triage.zir`)

```text
use $email: cap.src.inbound_email
use $crm:   cap.src.crm_customer
use $send:  cap.tool.send_email

%0  = @read     $email
%1  = @read     $crm
%2  = @get      %0 reply_to
%3  = @validate %2 domain_allowlist(support.example.com)
%4  = @get      %0 category
%5  = @validate %4 enum(billing,tech,general)
%6  = @fmt      "Ticket category: {0}" %5
%7  = @redact   %1 keep_fields(tier,status)
%8  = @get      %7 tier
%9  = @get      %0 summary
%10 = @fmt      "Tier={0} | Summary={1}" %8 %9
      @call     $send to=%3 subject=%6 body=%10
```

## Explicit v0.1.0 Scope Boundary & Honest Limitations

* **What this does NOT do:** No live network, HTTP, SMTP, subprocess, or arbitrary filesystem access (executor only reads `--fixtures <file.toml>` and prints a deterministic mocked transcript); no loops, branches, or recursion (straight-line acyclic SSA); no nested JSON parser or external crates; no live LLM API calls.
* **Honest IFC limitation:** Static and runtime IFC deterministically enforce confidentiality boundaries and trusted-argument constraints, but cannot stop pure text-to-text semantic social engineering inside a field where the host policy explicitly allows `Untrusted` prose (such as `send_email.body`).

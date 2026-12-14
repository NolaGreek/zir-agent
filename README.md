# zir-agent

[![CI](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml)
[![Kani Symbolic Proofs](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml)

Zero-dependency Rust **library (`zir_agent`), CLI (`zir-agent`), strict JSON tool-plan compiler (`zir-plan/v1`), and stateless MCP `2026-07-28` JSON-RPC 2.0 policy gate** for 2-axis Information-Flow Control (IFC) verification with structured `@if_eq / @else / @end`, fixed-capacity `List<Record>` and bounded `@for_each` iteration, program-counter (`pc`) taint, strict RFC 8259 / I-JSON parsing, deterministic self-repair, randomized differential fuzzing, and 18 Kani `0.68.0` symbolic proofs.

Built as an isolated sibling repository to [`pipeseal` v0.1.2](https://github.com/NolaGreek/pipeseal) and [`pipeseal-zir` v0.2.0](https://github.com/NolaGreek/pipeseal-zir), applying default-deny capability security and deterministic taint tracking to the prompt-injection "lethal trifecta" (untrusted input + private data + external tool calls).

## Security Model & Verification Layers (v1.0.0)

* **Single-Source-of-Truth JSON Tool-Plan Interface (`src/plan.rs`, `schemas/zir-plan-v1.schema.json`):**
  * Parses `schema_version: "zir-plan/v1"` plans exclusively via the strict RFC 8259 / I-JSON parser (`src/json.rs`) and compiles them straight into `ir::Program` so `checker::check_program` and `exec::execute_mock` remain the sole IFC core (zero duplicated policy logic).
  * Backed by a standalone JSON Schema Draft 2020-12 file (`schemas/zir-plan-v1.schema.json`) enforcing `additionalProperties: false` on root and every step (`E_PLAN_SCHEMA`), plus a **500-case randomized `.zir` <-> `zir-plan/v1` differential parity suite** (`run_plan_parity_check`) proving 100% agreement on static verdicts, error codes, `repair.is_some()`, capability usage, mocked tool-call transcripts, and runtime halt codes (`E_RUNTIME_VALIDATE`, `E_RUNTIME_LIST_LEN`).
  * Strict JSON fixtures (`parse_json_fixtures`, `--json-fixtures`) map flat string-valued objects to `Record` and arrays of flat string-valued objects to `List<Record>` with zero silent type coercion (`E_FIXTURE`).
* **Stateless MCP `2026-07-28` JSON-RPC 2.0 Policy Gate (`src/mcp.rs`, `zir-agent mcp-stdio`):**
  * Pure in-process `handle_mcp_request(raw_json, manifest, default_fixtures, config)` plus newline-delimited `zir-agent mcp-stdio`.
  * Exposes deterministic `tools/list` (JSON Schema 2020-12) and `tools/call` for **`zir.check_plan`**, **`zir.inspect_plan`**, and **`zir.run_plan`**, returning MCP `2026-07-28` `"resultType": "complete"`, `"structuredContent"`, and backwards-compatible `content` text blocks.
  * **Locked security boundaries:** Ignores `_meta` and all client-supplied metadata for policy decisions; separates JSON-RPC protocol errors (`-32700` duplicate-key/parse error, `-32600` batch arrays / notifications / `null` IDs, `-32601` unknown method, `-32602` unknown tool / invalid params) from IFC policy denials (`isError: true` with exact diagnostic `code` and `repair` hint); rejects inline `"fixtures"` in `zir.run_plan` with `-32602` unless the host explicitly passes `--allow-request-fixtures` (`McpConfig { allow_request_fixtures: true }`).
* **Embeddable Rust Library API (`src/lib.rs`, `tests/library_api.rs`):** Exports `verify_source`, `verify_json_plan`, `parse_json_plan`, `ir_to_json_plan`, `parse_json_fixtures`, `handle_mcp_request`, `McpConfig`, `execute_mock`, `repair_source`, `parse_json`, `parse_manifest`, `parse_fixtures`, `run_fuzz`, `run_fuzz_random_manifests`, `run_plan_parity_check`, and `run_bench`, with warning-free rustdoc and executable doctests.
* **Two-Axis IFC Lattice + Structured `pc` Taint (`@if_eq` & Bounded `@for_each`):**
  * **Confidentiality:** `Public < Private`; **Integrity:** `Trusted < Untrusted`; strict delimited-release declassification (`E_DECLASSIFY_DENIED`, no list-level `@redact`).
  * **Structured branching & bounded loops:** `MAX_CONTROL_DEPTH = 4`, `MAX_LOOP_DEPTH = 1`, `MAX_LIST_LEN = 16`, length-to-`pc` taint, lexical `%item` binding, branch `max(then, else)` and overflow-safe loop `before + max_len * body_delta` capability budgets, empty-list (`len == 0`) execution, and `E_RUNTIME_LIST_LEN` defense-in-depth.
* **Dual-Mode Paired Noninterference Fuzzer & 20-Case Repair Corpus:**
  * Fixed-manifest 10,000-case fuzzer (`examples/host.toml`, 0 counterexamples, bit-for-bit identical across v0.6.0–v1.0.0) + randomized multi-tool 5,000-case fuzzer (`--random-manifests` with `List<Record>`, `@for_each`, and empty-list oracle, 0 counterexamples) + 10 oracle mutation self-tests.
* **Isolated Kani `0.68.0` Symbolic Proofs (`src/proofs.rs`, `.github/workflows/kani.yml`):** 18 verified harnesses (2,338 CBMC checks, 0 failures) behind `#[cfg(kani)]` run via `cargo kani --lib --output-format terse`:
  * **12 Exhaustive / Boundary proofs:** `proof_confidentiality_lattice_axioms`, `proof_integrity_lattice_axioms`, `proof_select_eq_4way_taint_soundness`, `proof_axis_separation_soundness`, `proof_redactor_declassification_soundness`, `proof_pc_stack_monotonicity_and_sink_soundness`, `proof_branch_capability_budget_soundness`, `proof_json_depth_cap_enforced`, `proof_loop_capability_budget_soundness`, `proof_list_len_and_elem_pc_soundness`, `proof_mcp_id_and_error_classification_soundness`, and `proof_plan_depth_and_loop_caps_soundness`.
  * **6 Bounded zero-allocation raw-byte proofs (`0x00..=0xFF`):** `proof_validate_domain_allowlist_bounded` (`len <= 6`), `proof_mask_secrets_into_slice_bounded` (`len <= 6`), `proof_format_single_pass_template_panic_free` (`len <= 5`), `proof_format_single_pass_no_placeholder_injection` (`len <= 8`), `proof_parse_placeholder_index_bounded` (`len <= 6`), and `proof_json_syntax_validator_bounded_panic_free` (`len <= 4`).
* **Zero external crates + `#![forbid(unsafe_code)]`:** Built purely on Rust `std`.

## v1.0.0 Stability & SemVer Guarantee

Starting at `v1.0.0`, `zir-agent` follows Semantic Versioning (`MAJOR.MINOR.PATCH`):

* **Frozen in `1.x`:**
  * The `.zir` v1 opcode set (`@read`, `@const`, `@get`, `@fmt`, `@select_eq`, `@redact`, `@validate`, `@call`, `@if_eq/@else/@end`, `@for_each/@end`) and grammar.
  * The `zir-plan/v1` schema (`schemas/zir-plan-v1.schema.json`: `schema_version`, allowed keys, `additionalProperties: false`, and step `op` variants).
  * MCP `2026-07-28` tool names (`zir.check_plan`, `zir.inspect_plan`, `zir.run_plan`), JSON-RPC error code boundaries (`-32700`, `-32600`, `-32601`, `-32602`), and policy-denial `isError: true` semantics.
  * Diagnostic `E_*` error codes and the public `zir_agent` function signatures documented in `cargo doc`.
* **Explicitly excluded from the stability guarantee:**
  * Exact human-readable diagnostic `message` / `help` text and exact line/step numbers.
  * Internal AST representation details, fuzzer generator distributions, and the internal JSON shape of `repair` payloads beyond the presence or absence of a repair hint (`repair != null` vs. `repair: null`).
* **Additive minor versions (`1.y.0`):** Future minor releases may add new optional fields, new opt-in flags, or new MCP tools, but will not remove or change the meaning of any frozen item above.

## Quick Start

```bash
# Run all 70 library unit tests, external integration test, and executable doctests (warnings denied)
RUSTFLAGS="-D warnings" cargo test

# Build zero-warning rustdoc documentation
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

# Verify & run JSON tool plans directly without writing .zir
cargo run --release -- check --plan examples/plan_triage.json --manifest examples/host.toml
cargo run --release -- run --plan examples/plan_triage_batch.json --manifest examples/host_batch.toml --json-fixtures examples/fixtures_batch.json

# Run the stateless MCP 2026-07-28 JSON-RPC 2.0 policy gate over stdio
cargo run --release -- mcp-stdio --manifest examples/host.toml --fixtures examples/fixtures_benign.toml < examples/mcp_session.jsonl

# Run fixed-manifest (10,000 cases) AND randomized multi-tool + @for_each (5,000 cases) fuzzers
cargo run --release -- fuzz --manifest examples/host.toml --seed 42 --cases 10000
cargo run --release -- fuzz --random-manifests --seed 42 --cases 5000

# Run all 18 Kani 0.68.0 symbolic proofs on the library target (requires kani-verifier 0.68.0)
cargo kani --lib --output-format terse
```

## Explicit v1.0.0 Scope Boundary & Honest Limitations

* **Offline stateless policy gate only:** Provides embeddable Rust library `zir_agent`, strict JSON tool plans (`zir-plan/v1`), and newline-delimited MCP `2026-07-28` stdio JSON-RPC 2.0. No HTTP server, network sockets, OAuth, or live upstream tool forwarding.
* **Host-owned fixtures by default:** `zir.run_plan` refuses inline caller `"fixtures"` (`-32602`) unless explicitly enabled by the host via `--allow-request-fixtures`.
* **Statically bounded single-level loops (`MAX_LOOP_DEPTH = 1`, `MAX_LIST_LEN = 16`, `MAX_CONTROL_DEPTH = 4`):** No unbounded `while` loops, cross-iteration accumulators, or dynamic list mutation.
* **Bounded vs. exhaustive Kani scope:** Lattice, `@select_eq`, declassification, `pc`-stack, branch/loop budgets, list length/element `pc`, MCP ID/error/fixture-gate classification, plan depth/loop caps, and JSON depth-cap proofs are exhaustive over their stated domains; raw-byte kernel proofs are bounded to the exact byte lengths listed above and do not symbolically verify the full IR/JSON parser or checker.

# zir-agent

[![CI](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml)
[![Kani Symbolic Proofs](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml)

Zero-dependency Rust **library (`zir_agent`), CLI (`zir-agent`), strict JSON tool-plan compiler (`zir-plan/v1`), and stateless MCP `2026-07-28` JSON-RPC 2.0 policy gate** for 2-axis Information-Flow Control (IFC) verification with structured `@if_eq / @else / @end`, fixed-capacity `List<Record>` and bounded `@for_each` iteration, program-counter (`pc`) taint, strict RFC 8259 / I-JSON parsing, deterministic self-repair, randomized multi-tool manifest fuzzing, and 18 Kani `0.68.0` symbolic proofs.

Built as an isolated sibling repository to [`pipeseal` v0.1.2](https://github.com/NolaGreek/pipeseal) and [`pipeseal-zir` v0.2.0](https://github.com/NolaGreek/pipeseal-zir), applying default-deny capability security and deterministic taint tracking to the prompt-injection "lethal trifecta" (untrusted input + private data + external tool calls).

## Security Model & Verification Layers (v0.9.0)

* **Single-Source-of-Truth JSON Tool-Plan Interface (`src/plan.rs`):**
  * Parses `schema_version: "zir-plan/v1"` plans exclusively via the strict RFC 8259 / I-JSON parser (`src/json.rs`) and compiles them straight into `ir::Program` so `checker::check_program` and `exec::execute_mock` remain the sole IFC core (zero duplicated policy logic).
  * Enforces `additionalProperties: false` across the root object and every step (`E_PLAN_SCHEMA`), blocking parameter smuggling (`confidentiality`, `integrity`, `max_uses`, etc.).
  * Strict JSON fixtures (`parse_json_fixtures`, `--json-fixtures`) map flat string-valued objects to `Record` and arrays of flat string-valued objects to `List<Record>` with zero silent type coercion (`E_FIXTURE`).
* **Stateless MCP `2026-07-28` JSON-RPC 2.0 Policy Gate (`src/mcp.rs`, `zir-agent mcp-stdio`):**
  * Pure in-process `handle_mcp_request(raw_json, manifest, default_fixtures, config)` plus newline-delimited `zir-agent mcp-stdio`.
  * Exposes deterministic `tools/list` (JSON Schema 2020-12) and `tools/call` for **`zir.check_plan`**, **`zir.inspect_plan`**, and **`zir.run_plan`**, returning MCP `2026-07-28` `"resultType": "complete"`, `"structuredContent"`, and backwards-compatible `content` text blocks.
  * **Locked security boundaries:** Ignores `_meta` and all client-supplied metadata for policy decisions; separates JSON-RPC protocol errors (`-32700` duplicate-key/parse error, `-32600` batch arrays / notifications / `null` IDs, `-32601` unknown method, `-32602` unknown tool / invalid params) from IFC policy denials (`isError: true` with exact diagnostic `code` and `repair` hint); rejects inline `"fixtures"` in `zir.run_plan` with `-32602` unless the host explicitly passes `--allow-request-fixtures` (`McpConfig { allow_request_fixtures: true }`).
* **Embeddable Rust Library API (`src/lib.rs`, tested via `tests/library_api.rs`):** Exports `verify_source`, `verify_json_plan`, `parse_json_plan`, `parse_json_fixtures`, `handle_mcp_request`, `McpConfig`, `execute_mock`, `repair_source`, `parse_json`, `parse_manifest`, `parse_fixtures`, `run_fuzz`, `run_fuzz_random_manifests`, and `run_bench`.
* **Two-Axis IFC Lattice + Structured `pc` Taint (`@if_eq` & Bounded `@for_each`):**
  * **Confidentiality:** `Public < Private`; **Integrity:** `Trusted < Untrusted`; strict delimited-release declassification (`E_DECLASSIFY_DENIED`, no list-level `@redact`).
  * **Structured branching & bounded loops:** `MAX_CONTROL_DEPTH = 4`, `MAX_LOOP_DEPTH = 1`, `MAX_LIST_LEN = 16`, length-to-`pc` taint, lexical `%item` binding, branch `max(then, else)` and overflow-safe loop `before + max_len * body_delta` capability budgets, empty-list (`len == 0`) execution, and `E_RUNTIME_LIST_LEN` defense-in-depth.
* **Dual-Mode Paired Noninterference Fuzzer & 20-Case Repair Corpus:**
  * Fixed-manifest 10,000-case fuzzer (`examples/host.toml`, 0 counterexamples, bit-for-bit identical across v0.6.0–v0.9.0) + randomized multi-tool 5,000-case fuzzer (`--random-manifests` with `List<Record>`, `@for_each`, and empty-list oracle, 0 counterexamples) + 10 oracle mutation self-tests.
* **Isolated Kani `0.68.0` Symbolic Proofs (`src/proofs.rs`, `.github/workflows/kani.yml`):** 18 verified harnesses behind `#[cfg(kani)]` run via `cargo kani --lib --output-format terse`:
  * **12 Exhaustive / Boundary proofs:** `proof_confidentiality_lattice_axioms`, `proof_integrity_lattice_axioms`, `proof_select_eq_4way_taint_soundness`, `proof_axis_separation_soundness`, `proof_redactor_declassification_soundness`, `proof_pc_stack_monotonicity_and_sink_soundness`, `proof_branch_capability_budget_soundness`, `proof_json_depth_cap_enforced`, `proof_loop_capability_budget_soundness`, `proof_list_len_and_elem_pc_soundness`, `proof_mcp_id_and_error_classification_soundness`, and `proof_plan_depth_and_loop_caps_soundness`.
  * **6 Bounded zero-allocation raw-byte proofs (`0x00..=0xFF`):** `proof_validate_domain_allowlist_bounded` (`len <= 6`), `proof_mask_secrets_into_slice_bounded` (`len <= 6`), `proof_format_single_pass_template_panic_free` (`len <= 5`), `proof_format_single_pass_no_placeholder_injection` (`len <= 8`), `proof_parse_placeholder_index_bounded` (`len <= 6`), and `proof_json_syntax_validator_bounded_panic_free` (`len <= 4`).
* **Zero external crates + `#![forbid(unsafe_code)]`:** Built purely on Rust `std`.

## Quick Start

```bash
# Run all 67 library unit tests + external crate integration test (warnings denied)
RUSTFLAGS="-D warnings" cargo test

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

## Explicit v0.9.0 Scope Boundary & Honest Limitations

* **Offline stateless policy gate only:** Provides embeddable Rust API (`zir_agent`), strict JSON tool plans (`zir-plan/v1`), and newline-delimited MCP `2026-07-28` stdio JSON-RPC 2.0. No HTTP server, network sockets, OAuth, or live upstream tool forwarding.
* **Host-owned fixtures by default:** `zir.run_plan` refuses inline caller `"fixtures"` (`-32602`) unless explicitly enabled via `--allow-request-fixtures`.
* **Statically bounded single-level loops (`MAX_LOOP_DEPTH = 1`, `MAX_LIST_LEN = 16`, `MAX_CONTROL_DEPTH = 4`):** No unbounded `while` loops, cross-iteration accumulators, or dynamic list mutation.
* **Bounded vs. exhaustive Kani scope:** Lattice, `@select_eq`, declassification, `pc`-stack, branch/loop budgets, list length/element `pc`, MCP ID/error/fixture-gate classification, plan depth/loop caps, and JSON depth-cap proofs are exhaustive over their stated domains; raw-byte kernel proofs are bounded to the exact byte lengths listed above and do not symbolically verify the full IR/JSON parser or checker.

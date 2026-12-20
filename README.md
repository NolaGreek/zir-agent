# zir-agent

[![CI](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml)
[![Kani Symbolic Proofs](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml)

Zero-dependency Rust **library (`zir_agent`), CLI (`zir-agent`), strict JSON tool-plan compiler (`zir-plan/v1`), and stateless MCP `2026-07-28` JSON-RPC 2.0 policy gate** for 2-axis Information-Flow Control (IFC) verification with structured `@if_eq / @else / @end`, fixed-capacity `List<Record>` and bounded `@for_each` iteration, program-counter (`pc`) taint, strict RFC 8259 / I-JSON parsing, deterministic self-repair, randomized differential fuzzing, host-owned 3-lock `SessionState`, `check-drift`, and 25 Kani `0.68.0` symbolic proofs.

Built as an isolated sibling repository to [`pipeseal` v0.4.0](https://github.com/NolaGreek/pipeseal) and [`pipeseal-zir` v0.6.0](https://github.com/NolaGreek/pipeseal-zir), providing a **deterministic policy-enforcement boundary** against the prompt-injection "lethal trifecta" (untrusted input + private data + external tool calls). If your host-owned `host.toml` forbids a data flow or capability, `zir-agent` rejects the plan before any tool executes; security still depends on keeping `host.toml` tight rather than granting wide-open outbound permissions.

> **Ecosystem Overview**
> - **[`pipeseal`](https://github.com/NolaGreek/pipeseal) (`v0.4.0`):** User-facing Python-syntax DSL for ML inference pipelines (compiles via `pipeseal-zir`).
> - **[`pipeseal-zir`](https://github.com/NolaGreek/pipeseal-zir) (`v0.6.0`):** Zero-dependency Rust SSA compiler, static verifier, Kani-proved core, and 4-target code generator powering `pipeseal`.
> - **[`zir-agent`](https://github.com/NolaGreek/zir-agent) (`v1.3.0`):** Independent, standalone AI-agent 2-axis IFC security gate, 3-lock `SessionState`, and MCP policy proxy built with the same formal-verification approach.

## 30-Second Quickstart (Pre-Built Binaries)

Download a pre-built archive for Linux (`x86_64`), macOS (`aarch64` / `x86_64`), or Windows (`x86_64`) from [GitHub Releases](https://github.com/NolaGreek/zir-agent/releases/latest) along with `SHA256SUMS`. Each archive bundles the standalone `zir-agent` binary, licenses, and `templates/` so you can run the check immediately without cloning the repo or installing Rust:

```bash
# Example: Linux x86_64 (swap target for aarch64-apple-darwin or x86_64-apple-darwin)
curl -fsSLO https://github.com/NolaGreek/zir-agent/releases/download/v1.3.0/zir-agent-v1.3.0-x86_64-unknown-linux-gnu.tar.gz
curl -fsSLO https://github.com/NolaGreek/zir-agent/releases/download/v1.3.0/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS   # on macOS: grep aarch64-apple-darwin SHA256SUMS | shasum -a 256 -c -
tar -xzf zir-agent-v1.3.0-x86_64-unknown-linux-gnu.tar.gz

# Verify a valid plan (exit 0) and confirm an unsafe plan is blocked (exit 1)
./zir-agent check --plan templates/email_triage/allow.json --manifest templates/email_triage/host.toml
./zir-agent check --plan templates/email_triage/deny.json --manifest templates/email_triage/host.toml --format json
```

> **Unsigned binary notice (macOS Gatekeeper / Windows SmartScreen) & Rust fallback:** Pre-built release binaries are currently unsigned, so macOS or Windows may prompt on first launch. If you have Rust installed, you can install directly from source (zero external crates) instead:
>
> ```bash
> cargo install --git https://github.com/NolaGreek/zir-agent --tag v1.3.0
> ```

### First Run & Starter Manifests (`templates/`)

Place `host.toml` in a **host-owned directory that the LLM cannot modify** (for example, `./policy/host.toml`), then gate every candidate plan with `zir-agent check --plan <plan.json> --manifest ./policy/host.toml --format json`. Four CI-verified starter policies with paired allow/deny plans live in `templates/`:

| Template | Posture | `allow.json` | `deny.json` Rejection |
| :--- | :--- | :--- | :--- |
| `templates/email_triage/` | Inbound email (`Untrusted`) + CRM (`Private`) -> allowlisted `send_email` | Passes (`0` violations) | `E_INTEG_VIOLATION` (unvalidated `reply_to`, includes `repair` hint) |
| `templates/local_file_reader/` | Local file (`Private`/`Untrusted`) -> local `display_summary` (no network tools) | Passes (`0` violations) | `E_CONF_LEAK` (raw `secret_notes`, `repair: null`) |
| `templates/reply_only/` | Single `user_prompt` -> single `reply_user` (`max_uses = 1`, no external tools) | Passes (`0` violations) | `E_CAP_EXHAUSTED` (second call exceeds budget, `repair: null`) |
| `templates/deny_all/` | Empty default-deny manifest (blocks every capability until you edit it) | *(none — edit manifest first)* | `E_CAP_DENIED` (`repair: null`) |

When your first custom plan gets rejected (for example `E_CAP_DENIED` against `templates/deny_all/host.toml`), uncomment or add only the specific `[caps."..."]` section your host permits with `max_uses >= 1`, then re-run `zir-agent check`. For LLM system-prompt snippets, `max_retries = 2` wrapper hygiene, frozen `--format json` schemas, and `schemas/zir-plan-v1.schema.json` provider compatibility, see [`docs/LLM_INTEGRATION.md`](docs/LLM_INTEGRATION.md).

## Security Model & Verification Layers (v1.3.0)

* **Single-Source-of-Truth JSON Tool-Plan Interface (`src/plan.rs`, `schemas/zir-plan-v1.schema.json`):**
  * Parses `schema_version: "zir-plan/v1"` plans exclusively via the strict RFC 8259 / I-JSON parser (`src/json.rs`) and compiles them straight into `ir::Program` so `checker::check_program` and `exec::execute_mock` remain the sole IFC core (zero duplicated policy logic).
  * Backed by a standalone JSON Schema Draft 2020-12 file (`schemas/zir-plan-v1.schema.json`) enforcing `additionalProperties: false` on root and every step (`E_PLAN_SCHEMA`), plus a **500-case randomized `.zir` <-> `zir-plan/v1` differential parity suite** (`run_plan_parity_check`) proving 100% agreement on static verdicts, error codes, `repair.is_some()`, capability usage, mocked tool-call transcripts, and runtime halt codes (`E_RUNTIME_VALIDATE`, `E_RUNTIME_LIST_LEN`).
  * Strict JSON fixtures (`parse_json_fixtures`, `--json-fixtures`) map flat string-valued objects to `Record` and arrays of flat string-valued objects to `List<Record>` with zero silent type coercion (`E_FIXTURE`).
* **Stateless MCP `2026-07-28` JSON-RPC 2.0 Policy Gate (`src/mcp.rs`, `zir-agent mcp-stdio`):**
  * Pure in-process `handle_mcp_request(raw_json, manifest, default_fixtures, config)` plus newline-delimited `zir-agent mcp-stdio`.
  * Exposes deterministic `tools/list` (JSON Schema 2020-12) and `tools/call` for **`zir.check_plan`**, **`zir.inspect_plan`**, and **`zir.run_plan`**, returning MCP `2026-07-28` `"resultType": "complete"`, `"structuredContent"`, and backwards-compatible `content` text blocks.
  * **Locked security boundaries:** Ignores `_meta` and all client-supplied metadata for policy decisions; separates JSON-RPC protocol errors (`-32700` duplicate-key/parse error, `-32600` batch arrays / notifications / `null` IDs, `-32601` unknown method, `-32602` unknown tool / invalid params) from IFC policy denials (`isError: true` with exact diagnostic `code` and `repair` hint); rejects inline `"fixtures"` in `zir.run_plan` with `-32602` unless the host explicitly passes `--allow-request-fixtures` (`McpConfig { allow_request_fixtures: true }`).
* **Safe-by-Default Discovery & Narrow Public Egress Secret Scanner (`v1.1.0`, `src/manifest.rs`, `src/scanner.rs`):**
  * `synthesize_safe_manifest` preserves explicit host rules, defaults unconfigured discovered sources to `Private` + `Untrusted` (`max_uses = 1`), and keeps unconfigured outbound tools absent so default-deny `E_CAP_DENIED` fires (respecting source-vs-sink lattice polarity).
  * `scan_secrets_bytes` / `scan_secrets_str` provide zero-allocation detection for API-key prefixes (`sk-`, `ghp_`, `AKIA`, `xoxb-`), boundary-checked `DDD-DD-DDDD` SSN patterns, and boundary-checked 13..=19 digit `LuhnCandidate` heuristics (explicitly documented as candidates).
  * Opt-in egress guarding via SemVer-safe `#[non_exhaustive]` `ExecOptions` / `McpOptions` (`execute_mock_with_options`, `handle_mcp_request_with_options`, CLI `--scan-public-egress-secrets`) scans **only `Public` outbound tool arguments** (`E_RUNTIME_SECRET_EGRESS`), skipping `Private` arguments to avoid termination side channels and never lowering `Private -> Public`.
* **Host-Owned, Non-Serialized 3-Lock `SessionState` (`v1.3.0`, `src/session.rs`):**
  * Enforces cumulative `Public` egress byte caps (`--max-session-public-bytes` / `E_SESSION_PUBLIC_BYTES_EXCEEDED`), cumulative `Public`-effect call caps (`--max-session-public-calls` / `E_SESSION_PUBLIC_CALLS_EXCEEDED`), and per-sink untrusted-session blocking (`--deny-if-session-untrusted <cap.tool>` / `E_SESSION_UNTRUSTED_SINK`) via `SessionPolicy`, `SessionState`, `execute_mock_with_session`, and `handle_mcp_request_with_session`.
  * Strictly host-owned and non-serialized (no JSON import/export, never exposed or resettable via MCP/`_meta`). Executes turns transactionally (rolling back byte/call budgets on error) while monotonically latching `untrusted_seen` even on failed turns (closing error-echo taint escapes), and exempts all-`Private` sinks from Public budgets.
* **Policy & MCP Rug-Pull Drift Checker (`v1.3.0`, `src/drift.rs`, `zir-agent check-drift`):**
  * **Mode A (Manifest Policy Drift):** `zir-agent check-drift --baseline <old_host.toml> --candidate <new_host.toml> [--strict]` enforces exact source-vs-sink 2-axis lattice polarity (`E_DRIFT_EXPANSION` on relaxed sources/sinks, added tools/policies, or raised budgets; tightenings pass by default and fail under `--strict` with `E_DRIFT_STRICT`).
  * **Mode B (MCP `tools/list` Rug-Pull Drift):** `zir-agent check-drift --tools-baseline <old_tools.json> --tools-candidate <new_tools.json> [--strict]` parses strictly via `src/json.rs` and compares every tool field (`description`, `title`, `inputSchema`, `outputSchema`, `annotations`) using exact structural `JsonValue` equality (`E_DRIFT_TOOL_CHANGED`).
* **Thin Outer Stdio MCP/Proxy Adapter (`v1.3.0`, `adapters/zir_mcp_proxy.py`, `docs/MCP_CLIENTS.md`):**
  * Single-file, zero-dependency Python 3 stdlib adapter (MIT-licensed) bridging legacy `2025-11-25` desktop clients (Claude Desktop, Cursor, Claude Code) and `2026-07-28` (`server/discover`), swallowing silent `notifications/*`, exiting `0` cleanly on early `stdin` EOF, and keeping `zir-agent`'s frozen `1.x` Rust core and 3-lock `SessionState` intact in a persistent `zir-agent mcp-stdio` child process.
  * Supports upstream `tools/list` rug-pull pinning via `zir-agent check-drift` (`--tools-baseline`), structured JSONL audit logging (`--audit-log`), and client-error path sanitization.
* **Embeddable Rust Library API (`src/lib.rs`, `tests/library_api.rs`):** Exports `verify_source`, `verify_json_plan`, `parse_json_plan`, `ir_to_json_plan`, `parse_json_fixtures`, `handle_mcp_request`, `handle_mcp_request_with_options`, `McpConfig`, `McpOptions`, `execute_mock`, `execute_mock_with_options`, `ExecOptions`, `synthesize_safe_manifest`, `scan_secrets_bytes`, `repair_source`, `parse_json`, `parse_manifest`, `parse_fixtures`, `run_fuzz`, `run_fuzz_random_manifests`, `run_plan_parity_check`, and `run_bench`, with warning-free rustdoc and executable doctests.
* **Two-Axis IFC Lattice + Structured `pc` Taint (`@if_eq` & Bounded `@for_each`):**
  * **Confidentiality:** `Public < Private`; **Integrity:** `Trusted < Untrusted`; strict delimited-release declassification (`E_DECLASSIFY_DENIED`, no list-level `@redact`).
  * **Structured branching & bounded loops:** `MAX_CONTROL_DEPTH = 4`, `MAX_LOOP_DEPTH = 1`, `MAX_LIST_LEN = 16`, length-to-`pc` taint, lexical `%item` binding, branch `max(then, else)` and overflow-safe loop `before + max_len * body_delta` capability budgets, empty-list (`len == 0`) execution, and `E_RUNTIME_LIST_LEN` defense-in-depth.
* **Dual-Mode Paired Noninterference Fuzzer & 20-Case Repair Corpus:**
  * Fixed-manifest 10,000-case fuzzer (`examples/host.toml`, 0 counterexamples, bit-for-bit identical across v0.6.0–v1.0.0) + randomized multi-tool 5,000-case fuzzer (`--random-manifests` with `List<Record>`, `@for_each`, and empty-list oracle, 0 counterexamples) + 10 oracle mutation self-tests.
* **Isolated Kani `0.68.0` Symbolic Proofs (`src/proofs.rs`, `.github/workflows/kani.yml`):** 25 verified harnesses behind `#[cfg(kani)]` run via `cargo kani --lib --output-format terse`:
  * **17 Exhaustive / Boundary proofs:** `proof_confidentiality_lattice_axioms`, `proof_integrity_lattice_axioms`, `proof_select_eq_4way_taint_soundness`, `proof_axis_separation_soundness`, `proof_redactor_declassification_soundness`, `proof_pc_stack_monotonicity_and_sink_soundness`, `proof_branch_capability_budget_soundness`, `proof_json_depth_cap_enforced`, `proof_loop_capability_budget_soundness`, `proof_list_len_and_elem_pc_soundness`, `proof_mcp_id_and_error_classification_soundness`, `proof_plan_depth_and_loop_caps_soundness`, `proof_is_ssn_pattern_11_soundness`, `proof_session_three_locks_soundness`, `proof_session_transactional_commit_and_untrusted_latch`, `proof_manifest_drift_polarity_soundness`, and `proof_tool_effect_confidentiality_public_accounting`.
  * **8 Bounded zero-allocation raw-byte proofs (`0x00..=0xFF`):** `proof_validate_domain_allowlist_bounded` (`len <= 6`), `proof_mask_secrets_into_slice_bounded` (`len <= 6`), `proof_format_single_pass_template_panic_free` (`len <= 5`), `proof_format_single_pass_no_placeholder_injection` (`len <= 8`), `proof_parse_placeholder_index_bounded` (`len <= 6`), `proof_json_syntax_validator_bounded_panic_free` (`len <= 4`), `proof_luhn_digits_bounded_soundness` (`len <= 8` raw bytes + 6-digit single-error theorem + `13..=19` bounds), and `proof_scan_secrets_bytes_bounded_panic_free` (`len <= 8`).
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

## Developer & Verification Commands

```bash
# Run all 83 library unit tests, 3 external integration tests, and executable doctests (warnings denied)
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

# Run opt-in Public-argument egress secret scanning
cargo run --release -- run examples/triage.zir --manifest examples/host.toml --fixtures examples/fixtures_benign.toml --scan-public-egress-secrets
! cargo run --release -- run examples/triage.zir --manifest examples/host.toml --fixtures examples/fixtures_egress_secret.toml --scan-public-egress-secrets

# Run multi-turn 3-lock SessionState and check-drift (manifest + MCP tools/list rug-pull)
cargo run --release -- mcp-stdio --manifest examples/host.toml --fixtures examples/fixtures_benign.toml --max-session-public-calls 2 < examples/mcp_session_three_locks.jsonl
cargo run --release -- check-drift --baseline examples/host.toml --candidate examples/host_drift_tightened.toml
! cargo run --release -- check-drift --tools-baseline examples/mcp_tools_baseline.json --tools-candidate examples/mcp_tools_rugpull.json

# Run all 25 Kani 0.68.0 symbolic proofs on the library target (requires kani-verifier 0.68.0)
cargo kani --lib --output-format terse
```

## Explicit v1.3.0 Scope Boundary & Honest Limitations

* **Offline stateless policy gate only:** Provides embeddable Rust library `zir_agent`, strict JSON tool plans (`zir-plan/v1`), and newline-delimited MCP `2026-07-28` stdio JSON-RPC 2.0. No HTTP server, network sockets, OAuth, or live upstream tool forwarding.
* **Host-owned fixtures by default:** `zir.run_plan` refuses inline caller `"fixtures"` (`-32602`) unless explicitly enabled by the host via `--allow-request-fixtures`.
* **Statically bounded single-level loops (`MAX_LOOP_DEPTH = 1`, `MAX_LIST_LEN = 16`, `MAX_CONTROL_DEPTH = 4`):** No unbounded `while` loops, cross-iteration accumulators, or dynamic list mutation.
* **Bounded vs. exhaustive Kani scope:** Lattice, `@select_eq`, declassification, `pc`-stack, branch/loop budgets, list length/element `pc`, MCP ID/error/fixture-gate classification, plan depth/loop caps, and JSON depth-cap proofs are exhaustive over their stated domains; raw-byte kernel proofs are bounded to the exact byte lengths listed above and do not symbolically verify the full IR/JSON parser or checker.

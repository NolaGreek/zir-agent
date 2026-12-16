# Changelog

All notable changes to `zir-agent` are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) starting at `v1.0.0`.

## [1.1.0] - 2026-12-16

Strictly additive minor release preserving all frozen `v1.0.0` APIs, schemas, fuzzers, and 18 prior Kani proofs.

### Added
- **Safe-by-default manifest synthesizer (`synthesize_safe_manifest`, `DiscoveredCap`, `DiscoveredCapKind`, `SafeManifestSynthesis` in `src/manifest.rs`):** Respects 2-axis lattice polarity — explicitly configured host capabilities are preserved verbatim, unconfigured discovered sources default to `Private` + `Untrusted` (`max_uses = 1`), and unconfigured outbound tools stay omitted so default-deny `E_CAP_DENIED` fires without touching `checker.rs`.
- **Narrow zero-allocation secret scanner (`src/scanner.rs`):** Exports `scan_secrets_bytes`, `scan_secrets_str`, `is_ssn_pattern_11`, `luhn_checksum_mod10`, `is_luhn_candidate_digits`, `SecretKind`, and `SecretMatch` covering high-signal API-key prefixes (`sk-`, `ghp_`, `AKIA`, `xoxb-`), boundary-checked `DDD-DD-DDDD` SSN patterns, and boundary-checked 13..=19 digit `LuhnCandidate` heuristics. Never lowers `Private -> Public`.
- **SemVer-safe opt-in `Public`-argument egress guard:** Adds `#[non_exhaustive] ExecOptions` + `execute_mock_with_options`, `#[non_exhaustive] McpOptions` + `handle_mcp_request_with_options`, and CLI `--scan-public-egress-secrets` on `run` and `mcp-stdio` (leaving `McpConfig`, `handle_mcp_request`, `execute_mock`, and `CheckedProgram` unchanged). Strictly scans only `Public` outbound tool arguments (`E_RUNTIME_SECRET_EGRESS`), skipping `Private` arguments to avoid secret-dependent termination channels.
- **3 new decomposed Kani `0.68.0` symbolic proofs (21 harnesses total):** `proof_is_ssn_pattern_11_soundness`, `proof_luhn_digits_bounded_soundness`, and `proof_scan_secrets_bytes_bounded_panic_free`.

## [1.0.0] - 2026-12-14

Stability freeze release locking external contracts with zero changes to the verified IFC checker, executor, IR, JSON parser, MCP gate, repair engine, types, or Kani proof harnesses.

### Added
- **Randomized `.zir` <-> `zir-plan/v1` differential parity suite (`ir_to_json_plan`, `run_plan_parity_check`):** 500 randomized `(manifest, program)` cases verifying 100% agreement between text `.zir` and `zir-plan/v1` JSON on static verdicts, diagnostic error codes, `repair.is_some()`, normalized capability usage, mocked tool-call transcripts, and runtime halt error codes (`E_RUNTIME_VALIDATE`, `E_RUNTIME_LIST_LEN`).
- **Machine-readable JSON Schema (`schemas/zir-plan-v1.schema.json`):** Standalone JSON Schema Draft 2020-12 specification matching `src/plan.rs` (`additionalProperties: false`, all 10 opcodes, `$cap`/`%reg`/field patterns, nesting depth 6 <= `MAX_JSON_DEPTH`), validated by unit tests against `zir_agent::parse_json` and all bundled `examples/plan_*.json` files.
- **Rustdoc & executable doctests:** Crate-level and public API documentation with executable doctests and `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` enforced in CI.
- **Explicit SemVer stability contract** in `README.md` documenting frozen vs. non-frozen surfaces and additive minor-version guarantees.

## [0.9.0] - 2026-12-14

Path A interface milestone: strict JSON tool plans and stateless MCP `2026-07-28` JSON-RPC 2.0 policy gate.

### Added
- Strict `zir-plan/v1` JSON tool-plan compiler (`src/plan.rs`) compiling directly into `ir::Program` with `additionalProperties: false` (`E_PLAN_SCHEMA`) and strict flat-string JSON fixtures (`parse_json_fixtures`, zero silent type coercion).
- Stateless MCP `2026-07-28` JSON-RPC 2.0 policy gate (`src/mcp.rs`, `handle_mcp_request`, `zir-agent mcp-stdio`) exposing deterministic `tools/list` and `tools/call` for `zir.check_plan`, `zir.inspect_plan`, and `zir.run_plan` (omitting `zir.repair_plan`), default-deny inline request fixtures (`--allow-request-fixtures`), batch/notification/`null`-ID rejection (`-32600`), duplicate-key rejection (`-32700`), untrusted `_meta` ignoring, and clean protocol-error vs. IFC policy-denial (`isError: true`) separation.
- 2 new exhaustive Kani proofs (18 harnesses total, 2,338 CBMC checks, 0 failures): `proof_plan_depth_and_loop_caps_soundness` and `proof_mcp_id_and_error_classification_soundness`.

## [0.8.0] - 2026-12-14

Path B completion: fixed-capacity `List<Record>` sources and statically bounded `@for_each` iteration.

### Added
- `List<Record>` manifest sources (`1 <= max_len <= 16`) with separate container/length labels and element labels (`elem_confidentiality`, `elem_integrity`), `[[fixtures."..."]]` arrays-of-tables, explicit empty-list fixtures (`[]`), and `E_RUNTIME_LIST_LEN` runtime defense-in-depth.
- Statically bounded `@for_each %item in %batch` (`MAX_LOOP_DEPTH = 1`, `MAX_CONTROL_DEPTH = 4`) with length-to-`pc` taint, lexical `%item` binding, prohibition on list-level `@redact`, overflow-safe `before + max_len * body_delta` capability budget multiplication, empty-list execution (`len == 0`), and length-varying differential oracle checks.
- 2 new exhaustive Kani proofs (16 harnesses total, 2,193 CBMC checks, 0 failures): `proof_loop_capability_budget_soundness` and `proof_list_len_and_elem_pc_soundness`.

## [0.7.0] - 2026-12-14

Embeddable library surface, strict RFC 8259 / I-JSON parser, and randomized multi-tool manifest fuzzing.

### Added
- Public `[lib] name = "zir_agent"` (`src/lib.rs`) + thin 5-line CLI wrapper (`src/main.rs`) + external crate integration test (`tests/library_api.rs`).
- Strict RFC 8259 / I-JSON recursive-descent parser (`src/json.rs`) with zero-allocation byte validator, duplicate-key rejection after escape decoding, full `\uXXXX` + UTF-16 surrogate pair decoding, `MAX_JSON_DEPTH = 16` across objects and arrays, and finite number validation — replacing substring matching in `src/repair.rs`.
- Randomized multi-tool manifest fuzzer (`--random-manifests`, 5,000 cases, 0 counterexamples) preserving the fixed-manifest 10,000-case fuzzer bit-for-bit.
- 2 new Kani JSON proofs (14 harnesses total, 2,090 CBMC checks, 0 failures): `proof_json_depth_cap_enforced` and `proof_json_syntax_validator_bounded_panic_free`.

## [0.6.0] - 2026-12-14

Structured `@if_eq / @else / @end` control flow with 2-axis program-counter (`pc`) taint tracking.

### Added
- Structured branching (`MAX_IF_DEPTH = 4`) with side-effect `@call` gating (`E_PC_CONF_LEAK`, `E_PC_INTEG_VIOLATION`), control-flow provenance checking, fallible-op rejection under tainted `pc` (`E_PC_FALLIBLE`), `pc`-floor on redaction, and `max(then, else)` branch capability budget merging.
- 3 new Kani proofs (12 harnesses total, 1,412 CBMC checks, 0 failures), including `proof_pc_stack_monotonicity_and_sink_soundness` and `proof_branch_capability_budget_soundness`.

## [0.5.0] - 2026-12-14

Strict delimited-release declassification and deterministic JSON-driven offline self-repair.

### Added
- Strict declassification boundary (`E_DECLASSIFY_DENIED`): only structural `keep_fields(...)` lowers `Private -> Public`; `mask_secrets` is scrubbing-only on already-`Public` strings.
- Deterministic offline repair loop (`zir-agent repair`) driven by serialized JSON diagnostics with a verified fixable/unfixable corpus and 10,000-case differential fuzzer.

## [0.4.0] - 2026-12-14

First isolated Kani `0.68.0` / CBMC `6.11.0` symbolic proof suite (9 verified harnesses, 1,176 CBMC checks, 0 failures) over the 2-axis IFC lattice and zero-allocation raw-byte sanitization kernels.

## [0.3.0] - 2026-12-13

Implicit-flow protection (`@select_eq`), paired noninterference differential oracle fuzzer, and oracle mutation self-tests.

## [0.2.0] - 2026-12-13

Two-axis IFC SSA verifier (`Confidentiality` + `Integrity`), host-owned capability manifests, linear capability budgets, and mocked offline execution.

## [0.1.0] - 2026-12-13

Initial zero-dependency pure Rust (`#![forbid(unsafe_code)]`) prototype.

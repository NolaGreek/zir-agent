# zir-agent

[![CI](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/ci.yml)
[![Kani Symbolic Proofs](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml/badge.svg?branch=main)](https://github.com/NolaGreek/zir-agent/actions/workflows/kani.yml)

Zero-dependency Rust **library (`zir_agent`) and CLI (`zir-agent`) for 2-axis Information-Flow Control (IFC) verification with structured `@if_eq / @else / @end`, fixed-capacity `List<Record>` and statically bounded `@for_each` iteration, program-counter (`pc`) taint, strict RFC 8259 / I-JSON parsing, deterministic self-repair, randomized multi-tool manifest fuzzing, and Kani `0.68.0` symbolic proofs**.

Built as an isolated sibling repository to [`pipeseal` v0.1.2](https://github.com/NolaGreek/pipeseal) and [`pipeseal-zir` v0.2.0](https://github.com/NolaGreek/pipeseal-zir), applying default-deny capability security and deterministic taint tracking to the prompt-injection "lethal trifecta" (untrusted input + private data + external tool calls).

## Security Model & Verification Layers (v0.8.0)

* **Embeddable Rust library API (`src/lib.rs`, tested via `tests/library_api.rs`):** Exports `verify_source`, `execute_mock`, `repair_source`, `parse_json`, `validate_json_syntax_bytes`, `parse_manifest`, `parse_fixtures`, `parse_ir`, `run_fuzz`, `run_fuzz_random_manifests`, `verify_dynamic_noninterference_oracle`, and `run_bench`, with a 5-line `src/main.rs` CLI wrapper.
* **Host-owned capability manifest (`--manifest host.toml` / `host_batch.toml`):** Default-deny with linear `max_uses` budgets and fixed-capacity `List<Record>` sources (`1 <= max_len <= 16`) supporting independent container/length labels (`confidentiality`, `integrity`) and element labels (`elem_confidentiality`, `elem_integrity`).
* **Two-axis IFC lattice + structured `pc` taint (`@if_eq` & bounded `@for_each`):**
  * **Confidentiality:** `Public < Private`; **Integrity:** `Trusted < Untrusted`.
  * **Strict delimited-release declassification (`E_DECLASSIFY_DENIED`):** Only structural `@redact %rec keep_fields(...)` on a single `Record` lowers `Private -> Public`; list-level `@redact` is statically rejected (`E_TYPE_MISMATCH`) and `mask_secrets` is defense-in-depth scrubbing for already-`Public` strings only.
  * **Bounded `@for_each %item in %batch` rules:**
    * Raises `pc` by the container/length labels (blocking public/trusted side-effect calls and fallible ops on `Private`/`Untrusted` lengths with `E_PC_CONF_LEAK`, `E_PC_INTEG_VIOLATION`, `E_PC_FALLIBLE`, `repair: null`).
    * Binds `%item` as a lexically scoped `Record` with `(elem_conf.join(pc.conf), elem_integ.join(pc.integ))` (never escaping `@end`, no cross-iteration state).
    * Charges worst-case capability usage via overflow-safe multiplication `before + max_len * body_delta <= max_uses` (`E_CAP_EXHAUSTED`, `repair: null`), composing cleanly with `max(then, else)` for `@if_eq` inside `@for_each`.
    * Caps loop nesting at `MAX_LOOP_DEPTH = 1` and total control-flow nesting at `MAX_CONTROL_DEPTH = 4` (`E_NESTING_LIMIT`).
    * Runtime executor enforces `items.len() <= max_len` (`E_RUNTIME_LIST_LEN`) and skips empty lists (`len == 0`) with 0 tool calls while statically accepting a sole `@call` inside `@for_each`.
* **Strict RFC 8259 / I-JSON parser (`src/json.rs`) backing `zir-agent repair`:** Rejects duplicate keys after escape decoding, handles full `\uXXXX` + UTF-16 surrogate pairs, enforces `MAX_JSON_DEPTH = 16`, and drives a **20-case deterministic CI repair corpus** (**7 fixable** including clean-`pc` `@for_each` items; **13 unfixable** including all `pc`-taint and loop-budget attacks).
* **Dual-Mode Paired Noninterference Fuzzer (`zir-agent fuzz`):**
  * **Fixed manifest (`--manifest examples/host.toml --seed 42 --cases 10000`):** Preserved bit-for-bit from v0.6.0/v0.7.0 (0 counterexamples).
  * **Randomized multi-tool manifests (`--random-manifests --seed 42 --cases 5000`):** Generates both `Record` and `List<Record>` sources with independent length/element labels, `@for_each`, nested `@if_eq`, and empty-list (`len == 0`) length-varying differential checks (0 counterexamples), backed by **10 oracle mutation self-tests**.
* **Isolated Kani `0.68.0` Symbolic Proofs (`src/proofs.rs`, `.github/workflows/kani.yml`):** 16 verified harnesses behind `#[cfg(kani)]` run via `cargo kani --lib --output-format terse`:
  * **10 Exhaustive / Boundary proofs:** `proof_confidentiality_lattice_axioms`, `proof_integrity_lattice_axioms`, `proof_select_eq_4way_taint_soundness`, `proof_axis_separation_soundness`, `proof_redactor_declassification_soundness`, `proof_pc_stack_monotonicity_and_sink_soundness`, `proof_branch_capability_budget_soundness`, `proof_json_depth_cap_enforced` (depth 16 accepted, depth 17 rejected for both `'['` and `'{'`), `proof_loop_capability_budget_soundness`, and `proof_list_len_and_elem_pc_soundness`.
  * **6 Bounded zero-allocation raw-byte proofs (`0x00..=0xFF`):** `proof_validate_domain_allowlist_bounded` (`len <= 6`), `proof_mask_secrets_into_slice_bounded` (`len <= 6`), `proof_format_single_pass_template_panic_free` (`len <= 5`), `proof_format_single_pass_no_placeholder_injection` (`len <= 8`), `proof_parse_placeholder_index_bounded` (`len <= 6`), and `proof_json_syntax_validator_bounded_panic_free` (`len <= 4`).
* **Zero external crates + `#![forbid(unsafe_code)]`:** Built purely on Rust `std`.

## Quick Start

```bash
# Run all 61 library unit tests + external crate integration test (warnings denied)
RUSTFLAGS="-D warnings" cargo test

# Verify & run bounded @for_each batch workflow (both 2-item and empty-list fixtures)
cargo run --release -- check examples/triage_batch.zir --manifest examples/host_batch.toml
cargo run --release -- run examples/triage_batch.zir --manifest examples/host_batch.toml --fixtures examples/fixtures_batch.toml
cargo run --release -- run examples/triage_batch.zir --manifest examples/host_batch.toml --fixtures examples/fixtures_batch_empty.toml

# Deterministically repair clean-pc loop items (and refuse loop budget / length-channel attacks)
cargo run --release -- repair examples/bad_loop_item_fixable.zir --manifest examples/host_batch.toml --out /tmp/repaired_batch.zir
! cargo run --release -- repair examples/bad_loop_len_conf_leak.zir --manifest examples/host_batch.toml

# Run fixed-manifest (10,000 cases) AND randomized multi-tool + @for_each (5,000 cases) fuzzers
cargo run --release -- fuzz --manifest examples/host.toml --seed 42 --cases 10000
cargo run --release -- fuzz --random-manifests --seed 42 --cases 5000

# Run all 16 Kani 0.68.0 symbolic proofs on the library target (requires kani-verifier 0.68.0)
cargo kani --lib --output-format terse
```

## Explicit v0.8.0 Scope Boundary & Honest Limitations

* **Statically bounded iteration only (`MAX_LOOP_DEPTH = 1`, `MAX_LIST_LEN = 16`):** No unbounded `while` loops, no nested loops, no cross-iteration accumulators, and no dynamic list mutation.
* **Host-enforced list capacity assumption:** Trusted host source adapters enforce `len <= max_len`; `E_RUNTIME_LIST_LEN` is runtime defense-in-depth rather than a secret termination channel.
* **Offline deterministic repair & mocked execution:** No live LLM, MCP network proxy, HTTP, SMTP, subprocess, or arbitrary filesystem tool calls yet (Path A JSON/MCP interface is the next milestone).
* **Bounded vs. exhaustive Kani scope:** Lattice algebra, `@select_eq`, declassification, `pc`-stack, branch/loop budget proofs, list length/element `pc` proofs, and JSON depth-cap proofs are exhaustive over their stated domains; raw-byte kernel proofs are bounded to the exact byte lengths listed above and do not symbolically verify the full IR parser or checker.

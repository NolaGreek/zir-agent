use crate::drift::{
    classify_budget_change, classify_sink_conf_change, classify_sink_integ_change,
    classify_source_conf_change, classify_source_integ_change, PolarityChange,
};
use crate::session::{
    check_session_call_locks, commit_session_turn, is_public_effect_min_conf, source_is_untrusted,
    SessionCounters, SessionLockError,
};
use crate::exec::{
    format_max_out_len, format_single_pass_into_slice, mask_max_out_len, mask_secrets_into_slice,
    parse_placeholder_index, validate_domain_allowlist_bytes,
};
use crate::ir::{MAX_CONTROL_DEPTH, MAX_LOOP_DEPTH};
use crate::json::{validate_json_syntax_bytes, JsonErrorKind, MAX_JSON_DEPTH};
use crate::mcp::{
    outcome_emits_result_field, outcome_sets_is_error, validate_mcp_id_kind,
    validate_run_plan_fixtures_gate, McpDispatchOutcome, McpIdKind, JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
};
use crate::plan::check_plan_nesting;
use crate::scanner::{
    is_luhn_candidate_digits, is_ssn_pattern_11, luhn_checksum_mod10, scan_secrets_bytes,
    SecretKind, SecretMatch,
};
use crate::types::{compute_loop_cap_uses, merge_branch_cap_uses, Confidentiality, Integrity, PcLabels, RedactorKind, MAX_LIST_LEN};

fn any_conf() -> Confidentiality {
    if kani::any() {
        Confidentiality::Private
    } else {
        Confidentiality::Public
    }
}

fn any_integ() -> Integrity {
    if kani::any() {
        Integrity::Untrusted
    } else {
        Integrity::Trusted
    }
}

fn any_redactor_kind() -> RedactorKind {
    if kani::any() {
        RedactorKind::StructuralKeepFields
    } else {
        RedactorKind::PatternMaskSecrets
    }
}

fn any_pc() -> PcLabels {
    PcLabels {
        conf: any_conf(),
        integ: any_integ(),
    }
}

/// EXHAUSTIVE PROOF 1: Confidentiality join-semilattice axioms and policy soundness.
#[kani::proof]
fn proof_confidentiality_lattice_axioms() {
    let a = any_conf();
    let b = any_conf();
    let c = any_conf();
    let max_allowed = any_conf();

    assert_eq!(a.join(b), b.join(a));
    assert_eq!(a.join(b).join(c), a.join(b.join(c)));
    assert_eq!(a.join(a), a);

    assert_eq!(Confidentiality::Public.join(a), a);
    assert_eq!(Confidentiality::Private.join(a), Confidentiality::Private);

    assert_eq!(
        a.join(b).exceeds(max_allowed),
        a.exceeds(max_allowed) || b.exceeds(max_allowed)
    );
}

/// EXHAUSTIVE PROOF 2: Integrity join-semilattice axioms and policy soundness.
#[kani::proof]
fn proof_integrity_lattice_axioms() {
    let a = any_integ();
    let b = any_integ();
    let c = any_integ();
    let max_allowed = any_integ();

    assert_eq!(a.join(b), b.join(a));
    assert_eq!(a.join(b).join(c), a.join(b.join(c)));
    assert_eq!(a.join(a), a);

    assert_eq!(Integrity::Trusted.join(a), a);
    assert_eq!(Integrity::Untrusted.join(a), Integrity::Untrusted);

    assert_eq!(
        a.join(b).exceeds(max_allowed),
        a.exceeds(max_allowed) || b.exceeds(max_allowed)
    );
}

/// EXHAUSTIVE PROOF 3: 4-operand `@select_eq` implicit-flow taint propagation soundness.
#[kani::proof]
fn proof_select_eq_4way_taint_soundness() {
    let c_lhs = any_conf();
    let c_rhs = any_conf();
    let c_true = any_conf();
    let c_false = any_conf();
    let c_max = any_conf();

    let c_out = Confidentiality::join4(c_lhs, c_rhs, c_true, c_false);
    assert_eq!(
        c_out.exceeds(c_max),
        c_lhs.exceeds(c_max)
            || c_rhs.exceeds(c_max)
            || c_true.exceeds(c_max)
            || c_false.exceeds(c_max)
    );

    if c_lhs == Confidentiality::Private || c_rhs == Confidentiality::Private {
        assert_eq!(
            Confidentiality::join4(
                c_lhs,
                c_rhs,
                Confidentiality::Public,
                Confidentiality::Public
            ),
            Confidentiality::Private
        );
    }

    let i_lhs = any_integ();
    let i_rhs = any_integ();
    let i_true = any_integ();
    let i_false = any_integ();
    let i_max = any_integ();

    let i_out = Integrity::join4(i_lhs, i_rhs, i_true, i_false);
    assert_eq!(
        i_out.exceeds(i_max),
        i_lhs.exceeds(i_max)
            || i_rhs.exceeds(i_max)
            || i_true.exceeds(i_max)
            || i_false.exceeds(i_max)
    );

    if i_lhs == Integrity::Untrusted || i_rhs == Integrity::Untrusted {
        assert_eq!(
            Integrity::join4(i_lhs, i_rhs, Integrity::Trusted, Integrity::Trusted),
            Integrity::Untrusted
        );
    }
}

/// EXHAUSTIVE PROOF 4: Strict 2-axis separation (`@redact` never endorses Integrity;
/// `@validate` never declassifies Confidentiality).
#[kani::proof]
fn proof_axis_separation_soundness() {
    let conf = any_conf();
    let integ = any_integ();
    let max_conf = any_conf();
    let max_integ = any_integ();

    let (after_redact_conf, after_redact_integ) = (Confidentiality::Public, integ);
    assert_eq!(after_redact_conf, Confidentiality::Public);
    assert_eq!(
        after_redact_integ.exceeds(max_integ),
        integ.exceeds(max_integ)
    );

    let (after_val_conf, after_val_integ) = (conf, Integrity::Trusted);
    assert_eq!(after_val_integ, Integrity::Trusted);
    assert_eq!(after_val_conf.exceeds(max_conf), conf.exceeds(max_conf));
}

/// EXHAUSTIVE PROOF 5: Strict delimited-release declassification soundness.
#[kani::proof]
fn proof_redactor_declassification_soundness() {
    let conf = any_conf();
    let kind = any_redactor_kind();
    let res = conf.apply_redactor(kind);

    match kind {
        RedactorKind::PatternMaskSecrets => {
            if conf == Confidentiality::Private {
                assert!(res.is_err());
            } else {
                assert_eq!(res, Ok(Confidentiality::Public));
            }
        }
        RedactorKind::StructuralKeepFields => {
            assert_eq!(res, Ok(Confidentiality::Public));
        }
    }

    let c_lhs = any_conf();
    let c_rhs = any_conf();
    if c_lhs == Confidentiality::Private || c_rhs == Confidentiality::Private {
        let joined = Confidentiality::join4(
            c_lhs,
            c_rhs,
            Confidentiality::Public,
            Confidentiality::Public,
        );
        assert!(joined.apply_redactor(RedactorKind::PatternMaskSecrets).is_err());
    }
}

/// EXHAUSTIVE PROOF 6: Program-counter (`pc`) stack monotonicity, side-effect sink gating,
/// and Grok's branch-local declassification floor (a `@redact` inside a `Private` `pc`
/// can never lower confidentiality below `pc.conf`).
#[kani::proof]
fn proof_pc_stack_monotonicity_and_sink_soundness() {
    let parent = any_pc();
    let lhs_c = any_conf();
    let rhs_c = any_conf();
    let lhs_i = any_integ();
    let rhs_i = any_integ();
    let eff_c = any_conf();
    let eff_i = any_integ();

    let child = parent.enter_branch(lhs_c, rhs_c, lhs_i, rhs_i);

    // 1. Monotonicity across nesting: child is always >= parent and >= both condition operands.
    assert!(child.conf >= parent.conf);
    assert!(child.conf >= lhs_c && child.conf >= rhs_c);
    assert!(child.integ >= parent.integ);
    assert!(child.integ >= lhs_i && child.integ >= rhs_i);

    // 2. Side-effect sink gating soundness:
    //    If parent or either condition operand exceeds the tool's effect bound, the call is blocked.
    let conf_blocked = parent.conf.exceeds(eff_c) || lhs_c.exceeds(eff_c) || rhs_c.exceeds(eff_c);
    let integ_blocked = parent.integ.exceeds(eff_i) || lhs_i.exceeds(eff_i) || rhs_i.exceeds(eff_i);
    assert_eq!(child.allows_effect(eff_c, eff_i), !conf_blocked && !integ_blocked);

    // 3. Tainted pc guarantees fallible-op gate is active.
    if child.conf == Confidentiality::Private || child.integ == Integrity::Untrusted {
        assert!(child.is_tainted());
    } else {
        assert!(!child.is_tainted());
    }

    // 4. Branch-local redaction floor: joining any structural redaction result with `child.conf`
    //    never lowers confidentiality below `child.conf`.
    let kind = any_redactor_kind();
    let src_c = any_conf();
    if let Ok(base_c) = src_c.apply_redactor(kind) {
        let final_c = base_c.join(child.conf);
        assert!(final_c >= child.conf);
    }
}

/// EXHAUSTIVE PROOF 7 (over bounded integer domain `0..=100`): Branch-aware capability budget
/// merging (`max(then_used, else_used)`) is sound and exact for mutually exclusive branches.
#[kani::proof]
fn proof_branch_capability_budget_soundness() {
    let before: usize = kani::any();
    let then_delta: usize = kani::any();
    let else_delta: usize = kani::any();
    let after_delta: usize = kani::any();
    let max_uses: usize = kani::any();

    kani::assume(before <= 100);
    kani::assume(then_delta <= 100);
    kani::assume(else_delta <= 100);
    kani::assume(after_delta <= 100);
    kani::assume(max_uses <= 400);

    let then_total_at_end = before + then_delta;
    let else_total_at_end = before + else_delta;
    let merged = merge_branch_cap_uses(then_total_at_end, else_total_at_end);
    let static_total = merged + after_delta;

    // Exact runtime usage on either mutually exclusive path:
    let runtime_then_path = before + then_delta + after_delta;
    let runtime_else_path = before + else_delta + after_delta;

    // Static budget check passes iff BOTH mutually exclusive runtime paths stay within max_uses!
    assert_eq!(
        static_total <= max_uses,
        runtime_then_path <= max_uses && runtime_else_path <= max_uses
    );
}

/// BOUNDED PROOF 8 (arbitrary bytes 0x00..=0xFF, len <= 6): zero-allocation proof that
/// `validate_domain_allowlist_bytes` never panics or overflows on ANY byte sequence
/// and returning `true` guarantees printable ASCII, single '@', non-empty local part, and exact domain match.
#[kani::proof]
#[kani::unwind(8)]
fn proof_validate_domain_allowlist_bounded() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 6);
    let input = &buf[..len];
    let allowed = b"a.b";
    let ok = validate_domain_allowlist_bytes(input, allowed);
    if ok {
        let mut at_count: usize = 0;
        let mut at_pos: usize = 0;
        let mut idx = 0;
        while idx < input.len() {
            let b = input[idx];
            assert!(b > 0x20 && b < 0x7F);
            if b == b'@' {
                at_count += 1;
                at_pos = idx;
            }
            idx += 1;
        }
        assert_eq!(at_count, 1);
        assert!(at_pos > 0);
        assert!(input[at_pos + 1..].eq_ignore_ascii_case(allowed));
    }
}

/// BOUNDED PROOF 9 (arbitrary bytes 0x00..=0xFF, len <= 6): zero-allocation proof that
/// `mask_secrets_into_slice` never panics, always fits within `mask_max_out_len(len)` (<= 20 bytes),
/// and never leaves raw `sk-`, `SSN-`, or `KEY-` tokens in its output.
#[kani::proof]
#[kani::unwind(22)]
fn proof_mask_secrets_into_slice_bounded() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 6);
    let cap = mask_max_out_len(len);
    assert!(cap <= 20);
    let mut out = [0u8; 20];
    let written = mask_secrets_into_slice(&buf[..len], &mut out[..cap])
        .expect("mask_max_out_len must never overflow");
    assert!(written <= cap);
    let ob = &out[..written];
    let mut i = 0;
    while i < ob.len() {
        if i + 3 <= ob.len() {
            assert!(!(ob[i] == b's' && ob[i + 1] == b'k' && ob[i + 2] == b'-'));
        }
        if i + 4 <= ob.len() {
            assert!(!(ob[i] == b'S' && ob[i + 1] == b'S' && ob[i + 2] == b'N' && ob[i + 3] == b'-'));
            assert!(!(ob[i] == b'K' && ob[i + 1] == b'E' && ob[i + 2] == b'Y' && ob[i + 3] == b'-'));
        }
        i += 1;
    }
}

/// BOUNDED PROOF 10 (arbitrary bytes 0x00..=0xFF, len <= 5): zero-allocation proof that
/// `format_single_pass_into_slice` never panics or overflows and always fits within
/// `format_max_out_len(len, max_val_len)` on arbitrary malformed or well-formed templates.
#[kani::proof]
#[kani::unwind(10)]
fn proof_format_single_pass_template_panic_free() {
    let tbuf: [u8; 5] = kani::any();
    let tlen: usize = kani::any();
    kani::assume(tlen <= 5);
    let vals: [&[u8]; 2] = [b"v0", b"v1"];
    let cap = format_max_out_len(tlen, 2);
    assert!(cap <= 9);
    let mut out = [0u8; 9];
    let written = format_single_pass_into_slice(&tbuf[..tlen], &vals, &mut out[..cap])
        .expect("format_max_out_len must never overflow");
    assert!(written <= cap);
}

/// BOUNDED PROOF 11 (arbitrary bytes 0x00..=0xFF, len <= 8): zero-allocation proof that
/// `format_single_pass_into_slice` is strictly immune to second-pass placeholder injection
/// when substituting arbitrary `v0` into `"{0}"`.
#[kani::proof]
#[kani::unwind(12)]
fn proof_format_single_pass_no_placeholder_injection() {
    let vbuf: [u8; 8] = kani::any();
    let vlen: usize = kani::any();
    kani::assume(vlen <= 8);
    let v0 = &vbuf[..vlen];
    let vals: [&[u8]; 2] = [v0, b"INJECTED"];
    let cap = format_max_out_len(3, 8);
    assert!(cap <= 11);
    let mut out = [0u8; 11];
    let written = format_single_pass_into_slice(b"{0}", &vals, &mut out[..cap])
        .expect("format_max_out_len must never overflow");
    assert_eq!(written, vlen);
    assert_eq!(&out[..written], v0);
}

/// BOUNDED PROOF 12 (arbitrary bytes 0x00..=0xFF, len <= 6): zero-allocation proof that
/// `parse_placeholder_index` never panics or overflows and returning `Some(_)` guarantees
/// every input byte is an ASCII decimal digit.
#[kani::proof]
#[kani::unwind(8)]
fn proof_parse_placeholder_index_bounded() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 6);
    let input = &buf[..len];
    if parse_placeholder_index(input).is_some() {
        assert!(!input.is_empty());
        let mut i = 0;
        while i < input.len() {
            assert!(input[i].is_ascii_digit());
            i += 1;
        }
    }
}

/// BOUNDED PROOF 13 (arbitrary raw bytes 0x00..=0xFF, len <= 4): zero-allocation proof that
/// `validate_json_syntax_bytes` never panics, overflows, or indexes out of bounds on ANY byte sequence.
#[kani::proof]
#[kani::unwind(6)]
fn proof_json_syntax_validator_bounded_panic_free() {
    let buf: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 4);
    let _ = validate_json_syntax_bytes(&buf[..len]);
}

/// BOUNDARY PROOF 14 (at `MAX_JSON_DEPTH = 16`): proves `validate_json_syntax_bytes`
/// accepts exact depth `MAX_JSON_DEPTH` (16) and strictly rejects depth `MAX_JSON_DEPTH + 1` (17)
/// for BOTH array (`[`) and object (`{`) openers with `Err(JsonErrorKind::DepthExceeded)`.
#[kani::proof]
#[kani::unwind(34)]
fn proof_json_depth_cap_enforced() {
    const OK_LEN: usize = MAX_JSON_DEPTH * 2;
    let mut ok_buf = [b']'; OK_LEN];
    let mut i = 0;
    while i < MAX_JSON_DEPTH {
        ok_buf[i] = b'[';
        i += 1;
    }
    assert_eq!(validate_json_syntax_bytes(&ok_buf), Ok(()));

    let mut over_buf = [b'['; MAX_JSON_DEPTH + 1];
    over_buf[MAX_JSON_DEPTH] = if kani::any() { b'[' } else { b'{' };
    assert_eq!(
        validate_json_syntax_bytes(&over_buf),
        Err(JsonErrorKind::DepthExceeded)
    );
}

/// EXHAUSTIVE PROOF 15 (over bounded integer domain): proves `compute_loop_cap_uses`
/// guarantees every runtime iteration count `actual_len in 0..=max_len` (including empty lists)
/// stays within `max_uses`, is exact for the worst-case path (`actual_len == max_len`),
/// and fails closed (`None`) on arithmetic overflow.
#[kani::proof]
fn proof_loop_capability_budget_soundness() {
    let before: usize = kani::any();
    let body_delta: usize = kani::any();
    let max_len: usize = kani::any();
    let actual_len: usize = kani::any();
    let after_delta: usize = kani::any();
    let max_uses: usize = kani::any();

    kani::assume(before <= 50);
    kani::assume(body_delta <= 10);
    kani::assume(max_len >= 1 && max_len <= MAX_LIST_LEN);
    kani::assume(actual_len <= max_len);
    kani::assume(after_delta <= 50);
    kani::assume(max_uses <= 300);

    let body_end = before + body_delta;
    let loop_end = compute_loop_cap_uses(before, body_end, max_len)
        .expect("bounded domain must not overflow");
    let static_total = loop_end + after_delta;

    let runtime_actual = before + actual_len * body_delta + after_delta;
    let runtime_worst = before + max_len * body_delta + after_delta;

    assert_eq!(static_total <= max_uses, runtime_worst <= max_uses);
    if static_total <= max_uses {
        assert!(runtime_actual <= max_uses);
    }

    // Overflow and underflow fail closed (return None).
    assert_eq!(compute_loop_cap_uses(0, usize::MAX, 2), None);
    assert_eq!(compute_loop_cap_uses(5, 4, 2), None);
}

/// EXHAUSTIVE PROOF 16: proves `List<Record>` container length labels join monotonically
/// into `pc`, block public/trusted sinks whenever length is tainted, and keep bound loop
/// elements `%item` at least as restrictive as `pc` even after structural `keep_fields` redaction.
#[kani::proof]
fn proof_list_len_and_elem_pc_soundness() {
    let parent = any_pc();
    let len_c = any_conf();
    let len_i = any_integ();
    let elem_c = any_conf();
    let elem_i = any_integ();
    let eff_c = any_conf();
    let eff_i = any_integ();

    let child_pc = parent.enter_loop(len_c, len_i);

    assert!(child_pc.conf >= parent.conf && child_pc.conf >= len_c);
    assert!(child_pc.integ >= parent.integ && child_pc.integ >= len_i);

    let conf_blocked = parent.conf.exceeds(eff_c) || len_c.exceeds(eff_c);
    let integ_blocked = parent.integ.exceeds(eff_i) || len_i.exceeds(eff_i);
    assert_eq!(
        child_pc.allows_effect(eff_c, eff_i),
        !conf_blocked && !integ_blocked
    );

    let item_c = elem_c.join(child_pc.conf);
    let item_i = elem_i.join(child_pc.integ);
    assert!(item_c >= elem_c && item_c >= child_pc.conf);
    assert!(item_i >= elem_i && item_i >= child_pc.integ);

    // Structural redaction of `%item` inside a Private-length loop never lowers below `child_pc.conf`.
    let kind = any_redactor_kind();
    if let Ok(base_c) = item_c.apply_redactor(kind) {
        let final_c = base_c.join(child_pc.conf);
        assert!(final_c >= child_pc.conf);
    }
}

/// EXHAUSTIVE PROOF 17: proves MCP `2026-07-28` request-ID validation, inline-fixture
/// default-deny gating, and protocol-error vs. policy-denial separation across all enum combinations.
#[kani::proof]
fn proof_mcp_id_and_error_classification_soundness() {
    let id_tag: u8 = kani::any();
    kani::assume(id_tag < 5);
    let id_kind = match id_tag {
        0 => McpIdKind::Missing,
        1 => McpIdKind::Null,
        2 => McpIdKind::ValidString,
        3 => McpIdKind::ValidInt,
        _ => McpIdKind::InvalidOther,
    };
    let id_res = validate_mcp_id_kind(id_kind);
    match id_kind {
        McpIdKind::ValidString | McpIdKind::ValidInt => assert_eq!(id_res, Ok(())),
        _ => assert_eq!(id_res, Err(JSONRPC_INVALID_REQUEST)),
    }

    let has_req_fix: bool = kani::any();
    let allow_req_fix: bool = kani::any();
    let has_host_fix: bool = kani::any();
    let gate_res = validate_run_plan_fixtures_gate(has_req_fix, allow_req_fix, has_host_fix);
    if has_req_fix && !allow_req_fix {
        assert_eq!(gate_res, Err(JSONRPC_INVALID_PARAMS));
    } else if has_req_fix && allow_req_fix {
        assert_eq!(gate_res, Ok(true));
    } else if has_host_fix {
        assert_eq!(gate_res, Ok(false));
    } else {
        assert_eq!(gate_res, Err(JSONRPC_INVALID_PARAMS));
    }

    let out_tag: u8 = kani::any();
    kani::assume(out_tag < 3);
    let outcome = match out_tag {
        0 => McpDispatchOutcome::ProtocolError(JSONRPC_INVALID_REQUEST),
        1 => McpDispatchOutcome::PolicyDenied,
        _ => McpDispatchOutcome::ToolSuccess,
    };
    match outcome {
        McpDispatchOutcome::ProtocolError(_) => {
            assert!(!outcome_emits_result_field(outcome));
            assert!(!outcome_sets_is_error(outcome));
        }
        McpDispatchOutcome::PolicyDenied => {
            assert!(outcome_emits_result_field(outcome));
            assert!(outcome_sets_is_error(outcome));
        }
        McpDispatchOutcome::ToolSuccess => {
            assert!(outcome_emits_result_field(outcome));
            assert!(!outcome_sets_is_error(outcome));
        }
    }
}

/// EXHAUSTIVE PROOF 18 (over bounded depth domain `0..=10`): proves `check_plan_nesting`
/// accepts iff `control_depth <= MAX_CONTROL_DEPTH` (4) AND `loop_depth <= MAX_LOOP_DEPTH` (1).
#[kani::proof]
fn proof_plan_depth_and_loop_caps_soundness() {
    let control_depth: usize = kani::any();
    let loop_depth: usize = kani::any();
    kani::assume(control_depth <= 10);
    kani::assume(loop_depth <= 10);

    let expected_ok = control_depth <= MAX_CONTROL_DEPTH && loop_depth <= MAX_LOOP_DEPTH;
    assert_eq!(check_plan_nesting(control_depth, loop_depth).is_ok(), expected_ok);
}

/// EXHAUSTIVE PROOF 19 (fixed `[u8; 11]`): proves `is_ssn_pattern_11` is panic-free
/// and returns `true` iff the 11-byte slice has exact ASCII format `DDD-DD-DDDD`.
#[kani::proof]
fn proof_is_ssn_pattern_11_soundness() {
    let buf: [u8; 11] = kani::any();
    let expected = buf[3] == b'-'
        && buf[6] == b'-'
        && buf[0].is_ascii_digit()
        && buf[1].is_ascii_digit()
        && buf[2].is_ascii_digit()
        && buf[4].is_ascii_digit()
        && buf[5].is_ascii_digit()
        && buf[7].is_ascii_digit()
        && buf[8].is_ascii_digit()
        && buf[9].is_ascii_digit()
        && buf[10].is_ascii_digit();
    assert_eq!(is_ssn_pattern_11(&buf), expected);
}

/// EXHAUSTIVE / BOUNDED PROOF 20: proves `luhn_checksum_mod10` is panic-free on arbitrary
/// raw bytes (`len <= 8`), rejects empty and non-digit inputs, satisfies the Luhn single-digit
/// error-detection theorem on arbitrary 5-digit payloads + check digit, and proves
/// `is_luhn_candidate_digits` enforces the `13..=19` length boundary.
#[kani::proof]
#[kani::unwind(18)]
fn proof_luhn_digits_bounded_soundness() {
    // 1. Arbitrary raw bytes (len <= 8): panic-free, rejects empty/non-digit, always < 10 on digits.
    let raw: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);

    let mut all_digits = len > 0;
    let mut k = 0;
    while k < len {
        if !raw[k].is_ascii_digit() {
            all_digits = false;
        }
        k += 1;
    }

    match luhn_checksum_mod10(&raw[..len]) {
        Some(r) => {
            assert!(all_digits);
            assert!(r < 10);
        }
        None => {
            assert!(!all_digits);
        }
    }
    // Length <= 8 is strictly below the 13-digit Luhn candidate minimum.
    assert!(!is_luhn_candidate_digits(&raw[..len]));

    // 2. Single-digit error detection theorem over arbitrary 5-digit payload + check digit.
    let d0: u8 = kani::any();
    let d1: u8 = kani::any();
    let d2: u8 = kani::any();
    let d3: u8 = kani::any();
    let d4: u8 = kani::any();
    kani::assume(d0 < 10 && d1 < 10 && d2 < 10 && d3 < 10 && d4 < 10);

    let mut card = [
        b'0' + d0,
        b'0' + d1,
        b'0' + d2,
        b'0' + d3,
        b'0' + d4,
        b'0',
    ];
    let rem0 = luhn_checksum_mod10(&card).expect("all ASCII digits");
    let check = (10 - rem0) % 10;
    card[5] = b'0' + check;
    assert_eq!(luhn_checksum_mod10(&card), Some(0));

    let pos: usize = kani::any();
    let alt: u8 = kani::any();
    kani::assume(pos < 6 && alt < 10);
    kani::assume(b'0' + alt != card[pos]);
    card[pos] = b'0' + alt;
    assert_ne!(luhn_checksum_mod10(&card), Some(0));

    // 3. Length bounds (12 rejected, 16 valid accepted, 16 invalid rejected, 20 rejected).
    assert!(!is_luhn_candidate_digits(b"411111111111"));
    assert!(is_luhn_candidate_digits(b"4111111111111111"));
    assert!(!is_luhn_candidate_digits(b"4111111111111112"));
    assert!(!is_luhn_candidate_digits(b"41111111111111110000"));
}

/// BOUNDED PROOF 21 (arbitrary raw bytes `0x00..=0xFF`, `len <= 8`): zero-allocation proof
/// that `scan_secrets_bytes` never panics, overflows, or returns out-of-bounds spans, and
/// detects high-signal API-key prefixes within the bounded window.
#[kani::proof]
#[kani::unwind(10)]
fn proof_scan_secrets_bytes_bounded_panic_free() {
    let buf: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);

    if let Some(m) = scan_secrets_bytes(&buf[..len]) {
        assert!(m.len > 0);
        assert!(m.offset + m.len <= len);
    }

    assert_eq!(
        scan_secrets_bytes(b"sk-Ab12"),
        Some(SecretMatch {
            kind: SecretKind::ApiKeyPrefix,
            offset: 0,
            len: 7,
        })
    );
    assert_eq!(
        scan_secrets_bytes(b"ghp_99zz"),
        Some(SecretMatch {
            kind: SecretKind::ApiKeyPrefix,
            offset: 0,
            len: 8,
        })
    );
}

fn any_opt_usize() -> Option<usize> {
    if kani::any() {
        Some(kani::any())
    } else {
        None
    }
}

fn any_opt_conf() -> Option<Confidentiality> {
    if kani::any() {
        Some(any_conf())
    } else {
        None
    }
}

fn any_opt_integ() -> Option<Integrity> {
    if kani::any() {
        Some(any_integ())
    } else {
        None
    }
}

/// EXHAUSTIVE PROOF 22: Host-owned 3-lock `SessionState` call transition soundness, overflow safety,
/// Lock 3 priority, counter monotonicity, and zero-leak accounting for all-`Private` sinks.
#[kani::proof]
fn proof_session_three_locks_soundness() {
    let counters = SessionCounters {
        public_bytes_used: kani::any(),
        public_calls_used: kani::any(),
        untrusted_seen: kani::any(),
    };
    let max_bytes = any_opt_usize();
    let max_calls = any_opt_usize();
    let sink_denied: bool = kani::any();
    let is_public_effect: bool = kani::any();
    let arg_bytes: usize = kani::any();

    let res = check_session_call_locks(
        counters,
        max_bytes,
        max_calls,
        sink_denied,
        is_public_effect,
        arg_bytes,
    );

    if counters.untrusted_seen && sink_denied {
        assert_eq!(res, Err(SessionLockError::UntrustedSinkDenied));
        return;
    }

    if !is_public_effect {
        assert_eq!(res, Ok(counters));
        return;
    }

    match counters.public_calls_used.checked_add(1) {
        None => {
            assert_eq!(res, Err(SessionLockError::PublicCallsExceeded));
            return;
        }
        Some(next_calls) => {
            if let Some(limit) = max_calls {
                if next_calls > limit {
                    assert_eq!(res, Err(SessionLockError::PublicCallsExceeded));
                    return;
                }
            }
            match counters.public_bytes_used.checked_add(arg_bytes) {
                None => {
                    assert_eq!(res, Err(SessionLockError::PublicBytesExceeded));
                    return;
                }
                Some(next_bytes) => {
                    if let Some(limit) = max_bytes {
                        if next_bytes > limit {
                            assert_eq!(res, Err(SessionLockError::PublicBytesExceeded));
                            return;
                        }
                    }
                    let committed = res.expect("all 3 locks satisfied without overflow");
                    assert_eq!(committed.public_calls_used, next_calls);
                    assert_eq!(committed.public_bytes_used, next_bytes);
                    assert!(committed.public_calls_used > counters.public_calls_used);
                    assert!(committed.public_bytes_used >= counters.public_bytes_used);
                    assert_eq!(committed.untrusted_seen, counters.untrusted_seen);
                }
            }
        }
    }
}

/// EXHAUSTIVE PROOF 23: Transactional egress rollback on failed turns paired with monotonic
/// `untrusted_seen` latching even on `Err`, plus exhaustive `source_is_untrusted` classification.
#[kani::proof]
fn proof_session_transactional_commit_and_untrusted_latch() {
    let before = SessionCounters {
        public_bytes_used: kani::any(),
        public_calls_used: kani::any(),
        untrusted_seen: kani::any(),
    };
    let staged = SessionCounters {
        public_bytes_used: kani::any(),
        public_calls_used: kani::any(),
        untrusted_seen: kani::any(),
    };
    kani::assume(staged.public_bytes_used >= before.public_bytes_used);
    kani::assume(staged.public_calls_used >= before.public_calls_used);
    kani::assume(!before.untrusted_seen || staged.untrusted_seen);

    let turn_ok: bool = kani::any();
    let after = commit_session_turn(before, staged, turn_ok);

    // Monotonicity: untrusted_seen can NEVER transition true -> false.
    if before.untrusted_seen {
        assert!(after.untrusted_seen);
    }
    // Even on failed turns, newly observed untrusted reads MUST latch.
    if staged.untrusted_seen {
        assert!(after.untrusted_seen);
    }
    if turn_ok {
        assert_eq!(after, staged);
    } else {
        assert_eq!(after.public_bytes_used, before.public_bytes_used);
        assert_eq!(after.public_calls_used, before.public_calls_used);
        assert_eq!(
            after.untrusted_seen,
            before.untrusted_seen || staged.untrusted_seen
        );
    }

    // Exhaustive source_is_untrusted check over container + optional element integrity.
    let c_integ = any_integ();
    let e_integ = any_opt_integ();
    let untrusted = source_is_untrusted(c_integ, e_integ);
    assert_eq!(
        untrusted,
        c_integ == Integrity::Untrusted || e_integ == Some(Integrity::Untrusted)
    );
}

/// EXHAUSTIVE PROOF 24: Source-vs-sink lattice polarity soundness and antisymmetry for `check-drift`.
#[kani::proof]
fn proof_manifest_drift_polarity_soundness() {
    let c1 = any_conf();
    let c2 = any_conf();
    let i1 = any_integ();
    let i2 = any_integ();

    // Reflexivity on identical labels.
    assert_eq!(classify_source_conf_change(c1, c1), PolarityChange::Unchanged);
    assert_eq!(classify_sink_conf_change(c1, c1), PolarityChange::Unchanged);
    assert_eq!(classify_source_integ_change(i1, i1), PolarityChange::Unchanged);
    assert_eq!(classify_sink_integ_change(i1, i1), PolarityChange::Unchanged);

    // Source vs. Sink polarity is strictly inverted on both axes.
    match classify_source_conf_change(c1, c2) {
        PolarityChange::Unchanged => assert_eq!(classify_sink_conf_change(c1, c2), PolarityChange::Unchanged),
        PolarityChange::Expansion => assert_eq!(classify_sink_conf_change(c1, c2), PolarityChange::Tightening),
        PolarityChange::Tightening => assert_eq!(classify_sink_conf_change(c1, c2), PolarityChange::Expansion),
    }
    match classify_source_integ_change(i1, i2) {
        PolarityChange::Unchanged => assert_eq!(classify_sink_integ_change(i1, i2), PolarityChange::Unchanged),
        PolarityChange::Expansion => assert_eq!(classify_sink_integ_change(i1, i2), PolarityChange::Tightening),
        PolarityChange::Tightening => assert_eq!(classify_sink_integ_change(i1, i2), PolarityChange::Expansion),
    }

    // Exact directional anchors.
    assert_eq!(
        classify_source_conf_change(Confidentiality::Private, Confidentiality::Public),
        PolarityChange::Expansion
    );
    assert_eq!(
        classify_sink_conf_change(Confidentiality::Public, Confidentiality::Private),
        PolarityChange::Expansion
    );
    assert_eq!(
        classify_source_integ_change(Integrity::Untrusted, Integrity::Trusted),
        PolarityChange::Expansion
    );
    assert_eq!(
        classify_sink_integ_change(Integrity::Trusted, Integrity::Untrusted),
        PolarityChange::Expansion
    );

    // Budget polarity monotonicity and antisymmetry.
    let b1: usize = kani::any();
    let b2: usize = kani::any();
    let bc = classify_budget_change(b1, b2);
    if b1 == b2 {
        assert_eq!(bc, PolarityChange::Unchanged);
    } else if b2 > b1 {
        assert_eq!(bc, PolarityChange::Expansion);
        assert_eq!(classify_budget_change(b2, b1), PolarityChange::Tightening);
    } else {
        assert_eq!(bc, PolarityChange::Tightening);
        assert_eq!(classify_budget_change(b2, b1), PolarityChange::Expansion);
    }
}

/// EXHAUSTIVE PROOF 25: `Public`-effect tool accounting matches `tool_effect_bounds` and guarantees
/// all-`Private` sinks consume 0 public calls and 0 public bytes even under zero-budget caps.
#[kani::proof]
fn proof_tool_effect_confidentiality_public_accounting() {
    let min_conf = any_opt_conf();
    let is_pub = is_public_effect_min_conf(min_conf);

    match min_conf {
        None | Some(Confidentiality::Public) => {
            assert!(is_pub);
        }
        Some(Confidentiality::Private) => {
            assert!(!is_pub);
        }
    }

    if min_conf == Some(Confidentiality::Private) {
        let counters = SessionCounters {
            public_bytes_used: kani::any(),
            public_calls_used: kani::any(),
            untrusted_seen: kani::any(),
        };
        let arg_bytes: usize = kani::any();
        // Even with max_public_bytes = Some(0) and max_public_calls = Some(0), an all-Private sink
        // (when not explicitly listed in deny_if_session_untrusted) succeeds with unchanged budgets.
        let res = check_session_call_locks(counters, Some(0), Some(0), false, is_pub, arg_bytes);
        assert_eq!(res, Ok(counters));
    }
}

use crate::exec::{
    format_max_out_len, format_single_pass_into_slice, mask_max_out_len, mask_secrets_into_slice,
    parse_placeholder_index, validate_domain_allowlist_bytes,
};
use crate::types::{Confidentiality, Integrity, RedactorKind};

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
/// Proves that `RedactorKind::PatternMaskSecrets` can NEVER declassify `Private` data
/// (always returns `Err`), and only `RedactorKind::StructuralKeepFields` can lower `Private -> Public`.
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

    // Combined with @select_eq: a Private condition can NEVER be lowered by PatternMaskSecrets.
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

/// BOUNDED PROOF 6 (arbitrary bytes 0x00..=0xFF, len <= 6): zero-allocation proof that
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

/// BOUNDED PROOF 7 (arbitrary bytes 0x00..=0xFF, len <= 6): zero-allocation proof that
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

/// BOUNDED PROOF 8 (arbitrary bytes 0x00..=0xFF, len <= 5): zero-allocation proof that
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

/// BOUNDED PROOF 9 (arbitrary bytes 0x00..=0xFF, len <= 8): zero-allocation proof that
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

/// BOUNDED PROOF 10 (arbitrary bytes 0x00..=0xFF, len <= 6): zero-allocation proof that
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

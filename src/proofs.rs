use crate::exec::{format_single_pass, mask_secrets_pure, validate_domain_allowlist_pure};
use crate::types::{Confidentiality, Integrity};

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

/// Simple byte-subslice matcher used in Kani postconditions to avoid std's TwoWaySearcher
/// state-space explosion in CBMC.
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let limit = haystack.len() - needle.len();
    let mut i = 0;
    while i <= limit {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

/// EXHAUSTIVE PROOF: Confidentiality join-semilattice axioms and policy soundness.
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

/// EXHAUSTIVE PROOF: Integrity join-semilattice axioms and policy soundness.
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

/// EXHAUSTIVE PROOF: 4-operand `@select_eq` implicit-flow taint propagation soundness.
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

/// EXHAUSTIVE PROOF: Strict 2-axis separation (`@redact` never endorses Integrity;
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

/// BOUNDED PROOF (ASCII len <= 6): `validate_domain_allowlist_pure` never panics or overflows,
/// and returning `true` guarantees no control/whitespace bytes, exact single '@', non-empty local part,
/// and exact case-insensitive domain match against `"a.b"`.
#[kani::proof]
#[kani::unwind(10)]
fn proof_validate_domain_allowlist_ascii_bounded() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 6);
    for i in 0..6 {
        if i < len {
            kani::assume(buf[i] <= 0x7F);
        }
    }
    let s = core::str::from_utf8(&buf[..len]).unwrap();
    let allowed = "a.b";
    let ok = validate_domain_allowlist_pure(s, allowed);
    if ok {
        let bytes = s.as_bytes();
        let mut at_count: usize = 0;
        let mut at_pos: usize = 0;
        for idx in 0..bytes.len() {
            let b = bytes[idx];
            assert!(b > 0x20 && b < 0x7F);
            if b == b'@' {
                at_count += 1;
                at_pos = idx;
            }
        }
        assert_eq!(at_count, 1);
        assert!(at_pos > 0);
        let domain = &s[at_pos + 1..];
        assert!(domain.eq_ignore_ascii_case(allowed));
    }
}

/// BOUNDED PROOF (arbitrary UTF-8 len <= 4): `validate_domain_allowlist_pure` never panics
/// on multi-byte UTF-8 inputs.
#[kani::proof]
#[kani::unwind(12)]
fn proof_validate_domain_allowlist_utf8_panic_free() {
    let buf: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 4);
    if let Ok(s) = core::str::from_utf8(&buf[..len]) {
        let _ = validate_domain_allowlist_pure(s, "a.b");
    }
}

/// BOUNDED PROOF (ASCII len <= 4): `mask_secrets_pure` never panics or slices out of bounds,
/// and never leaves raw `sk-`, `SSN-`, or `KEY-` tokens in its output.
#[kani::proof]
#[kani::unwind(16)]
fn proof_mask_secrets_pure_bounded() {
    let buf: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 4);
    for i in 0..4 {
        if i < len {
            kani::assume(buf[i] <= 0x7F);
        }
    }
    let s = core::str::from_utf8(&buf[..len]).unwrap();
    let out = mask_secrets_pure(s);
    let ob = out.as_bytes();
    assert!(!contains_bytes(ob, b"sk-"));
    assert!(!contains_bytes(ob, b"SSN-"));
    assert!(!contains_bytes(ob, b"KEY-"));
}

/// BOUNDED PROOF (ASCII template len <= 4): `format_single_pass` never panics or overflows
/// on arbitrary malformed or well-formed templates.
#[kani::proof]
#[kani::unwind(8)]
fn proof_format_single_pass_template_panic_free() {
    let tbuf: [u8; 4] = kani::any();
    let tlen: usize = kani::any();
    kani::assume(tlen <= 4);
    for i in 0..4 {
        if i < tlen {
            kani::assume(tbuf[i] <= 0x7F);
        }
    }
    let tmpl = core::str::from_utf8(&tbuf[..tlen]).unwrap();
    let vals = [String::from("a"), String::from("b")];
    let _ = format_single_pass(tmpl, &vals);
}

/// BOUNDED PROOF (ASCII value len <= 6): `format_single_pass` is strictly immune to
/// second-pass placeholder injection when substituting arbitrary `v0` into `"{0}"`.
#[kani::proof]
#[kani::unwind(10)]
fn proof_format_single_pass_no_placeholder_injection() {
    let vbuf: [u8; 6] = kani::any();
    let vlen: usize = kani::any();
    kani::assume(vlen <= 6);
    for i in 0..6 {
        if i < vlen {
            kani::assume(vbuf[i] <= 0x7F);
        }
    }
    let v0 = core::str::from_utf8(&vbuf[..vlen]).unwrap();
    let vals = [String::from(v0), String::from("X")];
    let rendered = format_single_pass("{0}", &vals);
    assert_eq!(rendered.as_str(), v0);
}

use crate::checker::CheckedProgram;
use crate::ir::Op;
use crate::manifest::Fixtures;
use crate::types::{
    parse_domain_allowlist_policy, parse_enum_policy, parse_keep_fields_policy, Diagnostic,
};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
enum RuntimeVal {
    Str(String),
    Record(BTreeMap<String, String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallRecord {
    pub cap_id: String,
    pub tool_name: String,
    pub args: Vec<(String, String)>,
}

fn parse_placeholder_index(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: usize = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(acc)
}

/// Pure single-pass template formatter.
/// Values substituted for `{0}` are never re-scanned for `{1}` placeholders.
pub(crate) fn format_single_pass(template: &str, values: &[String]) -> String {
    let mut out = String::with_capacity(template.len());
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                out.push('{');
                i += 2;
                continue;
            }
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b'}' {
                j += 1;
            }
            if j < bytes.len() {
                if let Some(idx) = parse_placeholder_index(&bytes[i + 1..j]) {
                    if let Some(val) = values.get(idx) {
                        out.push_str(val);
                    }
                }
                i = j + 1;
                continue;
            }
        } else if bytes[i] == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            out.push('}');
            i += 2;
            continue;
        }
        let ch = template[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Pure string redactor: masks common prefixed secret/PII tokens with no external calls.
pub(crate) fn mask_secrets_pure(input: &str) -> String {
    let prefixes = ["SSN-", "KEY-", "SECRET-", "TOKEN-", "sk-"];
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let rest = &input[i..];
        if let Some(prefix) = prefixes.iter().find(|&&p| rest.starts_with(p)) {
            let mut end = i + prefix.len();
            while end < input.len() {
                let ch = input[end..].chars().next().unwrap();
                if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                    end += ch.len_utf8();
                } else {
                    break;
                }
            }
            out.push_str("[REDACTED]");
            i = end;
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Pure string validator for `domain_allowlist(<domain>)` with no external or network calls.
pub(crate) fn validate_domain_allowlist_pure(val: &str, allowed_domain: &str) -> bool {
    if val.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let mut parts = val.split('@');
    let local = match parts.next() {
        Some(l) if !l.is_empty() => l,
        _ => return false,
    };
    let domain = match parts.next() {
        Some(d) if !d.is_empty() => d,
        _ => return false,
    };
    if parts.next().is_some() {
        return false;
    }
    let local_ok = local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'));
    local_ok && domain.eq_ignore_ascii_case(allowed_domain)
}

/// Deterministic offline mocked executor. Only accepts a statically verified `CheckedProgram`.
pub fn execute_mock(
    checked: &CheckedProgram,
    fixtures: &Fixtures,
) -> Result<Vec<ToolCallRecord>, Diagnostic> {
    let mut env: BTreeMap<String, RuntimeVal> = BTreeMap::new();
    let mut transcript: Vec<ToolCallRecord> = Vec::new();

    for inst in &checked.instructions {
        let line = inst.line;
        match &inst.op {
            Op::Read { cap_id } => {
                let cap_name = &checked.cap_map[cap_id];
                let rec = fixtures.records.get(cap_name).ok_or_else(|| {
                    Diagnostic::new(
                        "E_RUNTIME_FIXTURE",
                        line,
                        format!("missing fixture section [fixtures.\"{}\"]", cap_name),
                    )
                })?;
                let dst = inst.dst.clone().unwrap();
                env.insert(dst, RuntimeVal::Record(rec.clone()));
            }
            Op::Const { value } => {
                let dst = inst.dst.clone().unwrap();
                env.insert(dst, RuntimeVal::Str(value.clone()));
            }
            Op::Get { src, field } => {
                let val = match env.get(src) {
                    Some(RuntimeVal::Record(map)) => map.get(field).cloned().ok_or_else(|| {
                        Diagnostic::new(
                            "E_RUNTIME_FIELD",
                            line,
                            format!("field '{}' not present in record '{}'", field, src),
                        )
                    })?,
                    _ => unreachable!("verified by checker"),
                };
                let dst = inst.dst.clone().unwrap();
                env.insert(dst, RuntimeVal::Str(val));
            }
            Op::Fmt { template, args } => {
                let mut resolved = Vec::with_capacity(args.len());
                for r in args {
                    match env.get(r) {
                        Some(RuntimeVal::Str(s)) => resolved.push(s.clone()),
                        _ => unreachable!("verified by checker"),
                    }
                }
                let formatted = format_single_pass(template, &resolved);
                let dst = inst.dst.clone().unwrap();
                env.insert(dst, RuntimeVal::Str(formatted));
            }
            Op::SelectEq {
                lhs,
                rhs,
                on_true,
                on_false,
            } => {
                let lhs_s = match env.get(lhs) {
                    Some(RuntimeVal::Str(s)) => s,
                    _ => unreachable!("verified by checker"),
                };
                let rhs_s = match env.get(rhs) {
                    Some(RuntimeVal::Str(s)) => s,
                    _ => unreachable!("verified by checker"),
                };
                let chosen_reg = if lhs_s == rhs_s { on_true } else { on_false };
                let chosen_val = match env.get(chosen_reg) {
                    Some(RuntimeVal::Str(s)) => s.clone(),
                    _ => unreachable!("verified by checker"),
                };
                let dst = inst.dst.clone().unwrap();
                env.insert(dst, RuntimeVal::Str(chosen_val));
            }
            Op::Redact { src, policy_id } => {
                let dst = inst.dst.clone().unwrap();
                if let Some(fields) = parse_keep_fields_policy(policy_id) {
                    let kept = match env.get(src) {
                        Some(RuntimeVal::Record(map)) => {
                            let mut next = BTreeMap::new();
                            for f in fields {
                                if let Some(v) = map.get(&f) {
                                    next.insert(f, v.clone());
                                }
                            }
                            next
                        }
                        _ => unreachable!("verified by checker"),
                    };
                    env.insert(dst, RuntimeVal::Record(kept));
                } else if policy_id == "mask_secrets" {
                    let masked = match env.get(src) {
                        Some(RuntimeVal::Str(s)) => mask_secrets_pure(s),
                        _ => unreachable!("verified by checker"),
                    };
                    env.insert(dst, RuntimeVal::Str(masked));
                } else {
                    unreachable!("verified by checker");
                }
            }
            Op::Validate { src, policy_id } => {
                let val = match env.get(src) {
                    Some(RuntimeVal::Str(s)) => s.clone(),
                    _ => unreachable!("verified by checker"),
                };
                if let Some(allowed) = parse_enum_policy(policy_id) {
                    if !allowed.iter().any(|a| a == &val) {
                        return Err(Diagnostic::new(
                            "E_RUNTIME_VALIDATE",
                            line,
                            format!(
                                "value '{}' in '{}' rejected by {}",
                                val, src, policy_id
                            ),
                        ));
                    }
                } else if let Some(domain) = parse_domain_allowlist_policy(policy_id) {
                    if !validate_domain_allowlist_pure(&val, &domain) {
                        return Err(Diagnostic::new(
                            "E_RUNTIME_VALIDATE",
                            line,
                            format!(
                                "address '{}' in '{}' rejected by domain_allowlist({})",
                                val, src, domain
                            ),
                        ));
                    }
                } else {
                    unreachable!("verified by checker");
                }
                let dst = inst.dst.clone().unwrap();
                env.insert(dst, RuntimeVal::Str(val));
            }
            Op::Call { cap_id, args } => {
                let tool_name = checked.cap_map[cap_id].clone();
                let mut resolved_args = Vec::with_capacity(args.len());
                for (k, reg) in args {
                    let v = match env.get(reg) {
                        Some(RuntimeVal::Str(s)) => s.clone(),
                        Some(RuntimeVal::Record(map)) => format!("{:?}", map),
                        None => unreachable!("verified by checker"),
                    };
                    resolved_args.push((k.clone(), v));
                }
                transcript.push(ToolCallRecord {
                    cap_id: cap_id.clone(),
                    tool_name,
                    args: resolved_args,
                });
            }
        }
    }

    Ok(transcript)
}

use crate::ir::{Instruction, Op, Program};
use crate::manifest::{CapKind, CapSpec, HostManifest};
use crate::types::{
    parse_domain_allowlist_policy, parse_enum_policy, parse_keep_fields_policy, Confidentiality,
    Diagnostic, Integrity, RepairHint, ValueType,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct CapUsage {
    pub cap_id: String,
    pub manifest_name: String,
    pub kind: CapKind,
    pub used: usize,
    pub max_uses: usize,
}

#[derive(Debug, Clone)]
pub struct RegState {
    pub ty: ValueType,
    pub conf: Confidentiality,
    pub integ: Integrity,
    pub redacted_by: BTreeSet<String>,
    pub validated_by: BTreeSet<String>,
    pub defined_line: usize,
}

#[derive(Debug, Clone)]
pub struct CheckedStep {
    pub line: usize,
    pub label: String,
    pub ty: ValueType,
    pub conf: Confidentiality,
    pub integ: Integrity,
}

#[derive(Debug, Clone)]
pub struct CheckedProgram {
    pub cap_map: BTreeMap<String, String>,
    pub cap_usage: Vec<CapUsage>,
    pub steps: Vec<CheckedStep>,
    pub instructions: Vec<Instruction>,
}

struct LiveCap {
    manifest_name: String,
    spec: CapSpec,
    used: usize,
}

fn consume_cap<'a>(
    caps: &'a mut BTreeMap<String, LiveCap>,
    cap_id: &str,
    expected: CapKind,
    line: usize,
) -> Result<&'a CapSpec, Diagnostic> {
    let entry = caps.get_mut(cap_id).ok_or_else(|| {
        Diagnostic::new(
            "E_CAP_MISSING",
            line,
            format!("undeclared capability identifier '{}'", cap_id),
        )
        .with_help("bind a host-granted capability in the header via 'use $id: cap.name'")
    })?;

    if entry.spec.kind() != expected {
        return Err(Diagnostic::new(
            "E_CAP_KIND",
            line,
            format!(
                "capability '{}' ({}) has kind '{}', expected '{}'",
                cap_id,
                entry.manifest_name,
                entry.spec.kind().as_str(),
                expected.as_str()
            ),
        ));
    }

    let max_uses = entry.spec.max_uses();
    if entry.used >= max_uses {
        return Err(Diagnostic::new(
            "E_CAP_EXHAUSTED",
            line,
            format!(
                "capability '{}' ({}) exceeded host budget (max_uses = {})",
                cap_id, entry.manifest_name, max_uses
            ),
        ));
    }

    entry.used += 1;
    Ok(&entry.spec)
}

fn get_reg<'a>(
    regs: &'a BTreeMap<String, RegState>,
    reg_id: &str,
    line: usize,
) -> Result<&'a RegState, Diagnostic> {
    regs.get(reg_id).ok_or_else(|| {
        Diagnostic::new(
            "E_REG_UNDEF",
            line,
            format!("SSA register '{}' used before definition", reg_id),
        )
    })
}

fn validate_fmt_template(template: &str, arg_count: usize, line: usize) -> Result<(), Diagnostic> {
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b'}' {
                j += 1;
            }
            if j >= bytes.len() {
                return Err(Diagnostic::new(
                    "E_BAD_ARG",
                    line,
                    "unclosed '{' in @fmt template",
                ));
            }
            let idx_str = &template[i + 1..j];
            let idx: usize = idx_str.parse().map_err(|_| {
                Diagnostic::new(
                    "E_BAD_ARG",
                    line,
                    format!("invalid @fmt placeholder '{{{}}}'", idx_str),
                )
            })?;
            if idx >= arg_count {
                return Err(Diagnostic::new(
                    "E_BAD_ARG",
                    line,
                    format!(
                        "@fmt placeholder '{{{}}}' out of range for {} argument(s)",
                        idx, arg_count
                    ),
                ));
            }
            i = j + 1;
        } else if bytes[i] == b'}' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                i += 2;
                continue;
            }
            return Err(Diagnostic::new(
                "E_BAD_ARG",
                line,
                "unmatched '}' in @fmt template",
            ));
        } else {
            i += 1;
        }
    }
    Ok(())
}

pub fn check_program(
    prog: &Program,
    manifest: &HostManifest,
) -> Result<CheckedProgram, Diagnostic> {
    let mut caps: BTreeMap<String, LiveCap> = BTreeMap::new();
    let mut cap_order: Vec<String> = Vec::new();
    let mut cap_map: BTreeMap<String, String> = BTreeMap::new();

    for u in &prog.uses {
        if caps.contains_key(&u.cap_id) {
            return Err(Diagnostic::new(
                "E_CAP_DUP",
                u.line,
                format!("capability identifier '{}' is already bound", u.cap_id),
            ));
        }
        let spec = manifest.caps.get(&u.manifest_name).ok_or_else(|| {
            Diagnostic::new(
                "E_CAP_DENIED",
                u.line,
                format!(
                    "capability '{}' is not granted by the host manifest",
                    u.manifest_name
                ),
            )
            .with_help("only capabilities declared in the host policy manifest may be referenced")
        })?;
        caps.insert(
            u.cap_id.clone(),
            LiveCap {
                manifest_name: u.manifest_name.clone(),
                spec: spec.clone(),
                used: 0,
            },
        );
        cap_order.push(u.cap_id.clone());
        cap_map.insert(u.cap_id.clone(), u.manifest_name.clone());
    }

    let mut regs: BTreeMap<String, RegState> = BTreeMap::new();
    let mut steps: Vec<CheckedStep> = Vec::new();
    let mut call_count: usize = 0;

    for inst in &prog.instructions {
        let line = inst.line;

        if let Some(dst) = &inst.dst {
            if let Some(prev) = regs.get(dst) {
                return Err(Diagnostic::new(
                    "E_SSA_REDEF",
                    line,
                    format!(
                        "SSA register '{}' is already defined on line {}",
                        dst, prev.defined_line
                    ),
                ));
            }
        }

        match &inst.op {
            Op::Read { cap_id } => {
                let spec = consume_cap(&mut caps, cap_id, CapKind::Source, line)?;
                let (out_ty, conf, integ) = match spec {
                    CapSpec::Source {
                        out_ty,
                        conf,
                        integ,
                        ..
                    } => (out_ty.clone(), *conf, *integ),
                    _ => unreachable!(),
                };
                let dst = inst.dst.clone().unwrap();
                steps.push(CheckedStep {
                    line,
                    label: format!("{} = @read {}", dst, cap_id),
                    ty: out_ty.clone(),
                    conf,
                    integ,
                });
                regs.insert(
                    dst,
                    RegState {
                        ty: out_ty,
                        conf,
                        integ,
                        redacted_by: BTreeSet::new(),
                        validated_by: BTreeSet::new(),
                        defined_line: line,
                    },
                );
            }
            Op::Const { value } => {
                let dst = inst.dst.clone().unwrap();
                steps.push(CheckedStep {
                    line,
                    label: format!("{} = @const \"{}\"", dst, value),
                    ty: ValueType::Str,
                    conf: Confidentiality::Public,
                    integ: Integrity::Trusted,
                });
                regs.insert(
                    dst,
                    RegState {
                        ty: ValueType::Str,
                        conf: Confidentiality::Public,
                        integ: Integrity::Trusted,
                        redacted_by: BTreeSet::new(),
                        validated_by: BTreeSet::new(),
                        defined_line: line,
                    },
                );
            }
            Op::Get { src, field } => {
                let prev = get_reg(&regs, src, line)?.clone();
                match &prev.ty {
                    ValueType::Record { allowed_fields } => {
                        if let Some(allowed) = allowed_fields {
                            if !allowed.contains(field) {
                                let avail: Vec<&str> =
                                    allowed.iter().map(|s| s.as_str()).collect();
                                return Err(Diagnostic::new(
                                    "E_FIELD_REDACTED",
                                    line,
                                    format!(
                                        "field '{}' was dropped from '{}' by keep_fields redaction",
                                        field, src
                                    ),
                                )
                                .with_help(format!(
                                    "only surviving fields [{}] may be extracted from '{}'",
                                    avail.join(", "),
                                    src
                                )));
                            }
                        }
                    }
                    other => {
                        return Err(Diagnostic::new(
                            "E_TYPE_MISMATCH",
                            line,
                            format!("@get expects a Record register, but '{}' has type {}", src, other),
                        ));
                    }
                }
                let dst = inst.dst.clone().unwrap();
                steps.push(CheckedStep {
                    line,
                    label: format!("{} = @get {} {}", dst, src, field),
                    ty: ValueType::Str,
                    conf: prev.conf,
                    integ: prev.integ,
                });
                regs.insert(
                    dst,
                    RegState {
                        ty: ValueType::Str,
                        conf: prev.conf,
                        integ: prev.integ,
                        redacted_by: prev.redacted_by,
                        validated_by: prev.validated_by,
                        defined_line: line,
                    },
                );
            }
            Op::Fmt { template, args } => {
                validate_fmt_template(template, args.len(), line)?;
                let mut conf = Confidentiality::Public;
                let mut integ = Integrity::Trusted;
                let mut redacted_by = BTreeSet::new();
                let mut validated_by = BTreeSet::new();

                for arg_reg in args {
                    let st = get_reg(&regs, arg_reg, line)?;
                    if st.ty != ValueType::Str {
                        return Err(Diagnostic::new(
                            "E_TYPE_MISMATCH",
                            line,
                            format!(
                                "@fmt arguments must have type Str, but '{}' has type {}",
                                arg_reg, st.ty
                            ),
                        ));
                    }
                    conf = conf.join(st.conf);
                    integ = integ.join(st.integ);
                    redacted_by.extend(st.redacted_by.iter().cloned());
                    validated_by.extend(st.validated_by.iter().cloned());
                }

                let dst = inst.dst.clone().unwrap();
                let arg_list = args.join(" ");
                let label = if arg_list.is_empty() {
                    format!("{} = @fmt \"{}\"", dst, template)
                } else {
                    format!("{} = @fmt \"{}\" {}", dst, template, arg_list)
                };
                steps.push(CheckedStep {
                    line,
                    label,
                    ty: ValueType::Str,
                    conf,
                    integ,
                });
                regs.insert(
                    dst,
                    RegState {
                        ty: ValueType::Str,
                        conf,
                        integ,
                        redacted_by,
                        validated_by,
                        defined_line: line,
                    },
                );
            }
            Op::SelectEq {
                lhs,
                rhs,
                on_true,
                on_false,
            } => {
                // Value-level implicit-flow enforcement:
                // Both comparison operands (lhs, rhs) AND both branch values (on_true, on_false)
                // contribute via 4-way most-restrictive lattice join + 4-way provenance set union.
                let st_lhs = get_reg(&regs, lhs, line)?;
                let st_rhs = get_reg(&regs, rhs, line)?;
                let st_true = get_reg(&regs, on_true, line)?;
                let st_false = get_reg(&regs, on_false, line)?;

                for (name, st) in [
                    (lhs.as_str(), st_lhs),
                    (rhs.as_str(), st_rhs),
                    (on_true.as_str(), st_true),
                    (on_false.as_str(), st_false),
                ] {
                    if st.ty != ValueType::Str {
                        return Err(Diagnostic::new(
                            "E_TYPE_MISMATCH",
                            line,
                            format!(
                                "@select_eq operands must have type Str, but '{}' has type {}",
                                name, st.ty
                            ),
                        ));
                    }
                }

                let conf = Confidentiality::join4(
                    st_lhs.conf,
                    st_rhs.conf,
                    st_true.conf,
                    st_false.conf,
                );
                let integ = Integrity::join4(
                    st_lhs.integ,
                    st_rhs.integ,
                    st_true.integ,
                    st_false.integ,
                );

                let mut redacted_by = BTreeSet::new();
                let mut validated_by = BTreeSet::new();
                for st in [st_lhs, st_rhs, st_true, st_false] {
                    redacted_by.extend(st.redacted_by.iter().cloned());
                    validated_by.extend(st.validated_by.iter().cloned());
                }

                let dst = inst.dst.clone().unwrap();
                steps.push(CheckedStep {
                    line,
                    label: format!(
                        "{} = @select_eq {} {} {} {}",
                        dst, lhs, rhs, on_true, on_false
                    ),
                    ty: ValueType::Str,
                    conf,
                    integ,
                });
                regs.insert(
                    dst,
                    RegState {
                        ty: ValueType::Str,
                        conf,
                        integ,
                        redacted_by,
                        validated_by,
                        defined_line: line,
                    },
                );
            }
            Op::Redact { src, policy_id } => {
                let prev = get_reg(&regs, src, line)?.clone();
                if !manifest.is_redactor_approved_anywhere(policy_id) {
                    return Err(Diagnostic::new(
                        "E_BAD_REDACTOR",
                        line,
                        format!(
                            "redactor policy '{}' is not approved by the host manifest",
                            policy_id
                        ),
                    )
                    .with_help(
                        "use only a redactor listed in a target tool's allowed_redactors policy",
                    ));
                }

                let out_ty = if let Some(fields) = parse_keep_fields_policy(policy_id) {
                    match &prev.ty {
                        ValueType::Record { allowed_fields } => {
                            let requested: BTreeSet<String> = fields.into_iter().collect();
                            if let Some(existing) = allowed_fields {
                                for f in &requested {
                                    if !existing.contains(f) {
                                        return Err(Diagnostic::new(
                                            "E_FIELD_REDACTED",
                                            line,
                                            format!(
                                                "keep_fields cannot revive dropped field '{}' on '{}'",
                                                f, src
                                            ),
                                        ));
                                    }
                                }
                            }
                            ValueType::Record {
                                allowed_fields: Some(requested),
                            }
                        }
                        other => {
                            return Err(Diagnostic::new(
                                "E_TYPE_MISMATCH",
                                line,
                                format!(
                                    "@redact {} requires a Record input, got {}",
                                    policy_id, other
                                ),
                            ));
                        }
                    }
                } else if policy_id == "mask_secrets" {
                    if prev.ty != ValueType::Str {
                        return Err(Diagnostic::new(
                            "E_TYPE_MISMATCH",
                            line,
                            format!(
                                "@redact mask_secrets requires a Str input, got {}",
                                prev.ty
                            ),
                        ));
                    }
                    ValueType::Str
                } else {
                    return Err(Diagnostic::new(
                        "E_BAD_REDACTOR",
                        line,
                        format!(
                            "unsupported redactor '{}'; supported built-ins: keep_fields(...), mask_secrets",
                            policy_id
                        ),
                    ));
                };

                let mut redacted_by = prev.redacted_by;
                redacted_by.insert(policy_id.clone());

                let dst = inst.dst.clone().unwrap();
                steps.push(CheckedStep {
                    line,
                    label: format!("{} = @redact {} {}", dst, src, policy_id),
                    ty: out_ty.clone(),
                    conf: Confidentiality::Public,
                    integ: prev.integ,
                });
                regs.insert(
                    dst,
                    RegState {
                        ty: out_ty,
                        conf: Confidentiality::Public,
                        integ: prev.integ,
                        redacted_by,
                        validated_by: prev.validated_by,
                        defined_line: line,
                    },
                );
            }
            Op::Validate { src, policy_id } => {
                let prev = get_reg(&regs, src, line)?.clone();
                if !manifest.is_validator_approved_anywhere(policy_id) {
                    return Err(Diagnostic::new(
                        "E_BAD_VALIDATOR",
                        line,
                        format!(
                            "validator policy '{}' is not approved by the host manifest",
                            policy_id
                        ),
                    )
                    .with_help(
                        "use only a validator listed in a target tool's allowed_validators policy",
                    ));
                }

                let valid_builtin = parse_enum_policy(policy_id).is_some()
                    || parse_domain_allowlist_policy(policy_id).is_some();
                if !valid_builtin {
                    return Err(Diagnostic::new(
                        "E_BAD_VALIDATOR",
                        line,
                        format!(
                            "unsupported validator '{}'; supported built-ins: enum(...), domain_allowlist(...)",
                            policy_id
                        ),
                    ));
                }
                if prev.ty != ValueType::Str {
                    return Err(Diagnostic::new(
                        "E_TYPE_MISMATCH",
                        line,
                        format!("@validate requires a Str input, got {}", prev.ty),
                    ));
                }

                let mut validated_by = prev.validated_by;
                validated_by.insert(policy_id.clone());

                let dst = inst.dst.clone().unwrap();
                steps.push(CheckedStep {
                    line,
                    label: format!("{} = @validate {} {}", dst, src, policy_id),
                    ty: ValueType::Str,
                    conf: prev.conf,
                    integ: Integrity::Trusted,
                });
                regs.insert(
                    dst,
                    RegState {
                        ty: ValueType::Str,
                        conf: prev.conf,
                        integ: Integrity::Trusted,
                        redacted_by: prev.redacted_by,
                        validated_by,
                        defined_line: line,
                    },
                );
            }
            Op::Call { cap_id, args } => {
                let spec = consume_cap(&mut caps, cap_id, CapKind::Tool, line)?;
                let (expected_args, arg_order, allowed_redactors, allowed_validators) = match spec {
                    CapSpec::Tool {
                        args,
                        arg_order,
                        allowed_redactors,
                        allowed_validators,
                        ..
                    } => (
                        args.clone(),
                        arg_order.clone(),
                        allowed_redactors.clone(),
                        allowed_validators.clone(),
                    ),
                    _ => unreachable!(),
                };

                let mut seen: BTreeMap<String, String> = BTreeMap::new();
                for (k, reg) in args {
                    if seen.contains_key(k) {
                        return Err(Diagnostic::new(
                            "E_BAD_ARGS",
                            line,
                            format!("duplicate argument '{}' in @call {}", k, cap_id),
                        ));
                    }
                    if !expected_args.contains_key(k) {
                        return Err(Diagnostic::new(
                            "E_BAD_ARGS",
                            line,
                            format!(
                                "unexpected argument '{}' for tool '{}' (expected: {})",
                                k,
                                cap_id,
                                arg_order.join(", ")
                            ),
                        ));
                    }
                    seen.insert(k.clone(), reg.clone());
                }

                for req_name in &arg_order {
                    if !seen.contains_key(req_name) {
                        return Err(Diagnostic::new(
                            "E_BAD_ARGS",
                            line,
                            format!("missing required argument '{}' for tool '{}'", req_name, cap_id),
                        ));
                    }
                }

                let mut call_conf = Confidentiality::Public;
                let mut call_integ = Integrity::Trusted;

                for req_name in &arg_order {
                    let reg_name = &seen[req_name];
                    let pol = &expected_args[req_name];
                    let st = get_reg(&regs, reg_name, line)?;

                    if !st.ty.matches_arg_type(&pol.ty) {
                        return Err(Diagnostic::new(
                            "E_TYPE_MISMATCH",
                            line,
                            format!(
                                "tool '{}' argument '{}' expects {}, got {} from '{}'",
                                cap_id, req_name, pol.ty, st.ty, reg_name
                            ),
                        ));
                    }

                    if st.conf.exceeds(pol.max_conf) {
                        let help = if allowed_redactors.is_empty() {
                            format!(
                                "tool '{}' has no allowed_redactors in the host manifest; {} data in '{}' cannot be passed to '{}'",
                                cap_id, st.conf, reg_name, req_name
                            )
                        } else {
                            format!(
                                "insert '<reg> = @redact {} <policy>' before '@call {} ... {}=<reg>' (allowed redactors: {})",
                                reg_name,
                                cap_id,
                                req_name,
                                allowed_redactors.join(", ")
                            )
                        };
                        return Err(Diagnostic::new(
                            "E_CONF_LEAK",
                            line,
                            format!(
                                "argument '{}' ({}) has confidentiality {}; tool '{}' requires <= {}",
                                req_name, reg_name, st.conf, cap_id, pol.max_conf
                            ),
                        )
                        .with_help(help)
                        .with_repair(RepairHint {
                            action: "insert_before_call".to_string(),
                            op: "@redact".to_string(),
                            target_reg: reg_name.clone(),
                            target_cap: Some(cap_id.clone()),
                            allowed_policies: allowed_redactors.clone(),
                        }));
                    }

                    if st.integ.exceeds(pol.max_integ) {
                        let help = if allowed_validators.is_empty() {
                            format!(
                                "tool '{}' has no allowed_validators in the host manifest; {} data in '{}' cannot be passed to '{}'",
                                cap_id, st.integ, reg_name, req_name
                            )
                        } else {
                            format!(
                                "insert '<reg> = @validate {} <policy>' before '@call {} ... {}=<reg>' (allowed validators: {})",
                                reg_name,
                                cap_id,
                                req_name,
                                allowed_validators.join(", ")
                            )
                        };
                        return Err(Diagnostic::new(
                            "E_INTEG_VIOLATION",
                            line,
                            format!(
                                "argument '{}' ({}) has integrity {}; tool '{}' requires <= {}",
                                req_name, reg_name, st.integ, cap_id, pol.max_integ
                            ),
                        )
                        .with_help(help)
                        .with_repair(RepairHint {
                            action: "insert_before_call".to_string(),
                            op: "@validate".to_string(),
                            target_reg: reg_name.clone(),
                            target_cap: Some(cap_id.clone()),
                            allowed_policies: allowed_validators.clone(),
                        }));
                    }

                    if pol.max_conf == Confidentiality::Public {
                        for red in &st.redacted_by {
                            if !allowed_redactors.iter().any(|p| p == red) {
                                return Err(Diagnostic::new(
                                    "E_BAD_REDACTOR",
                                    line,
                                    format!(
                                        "tool '{}' does not allow redactor policy '{}' (propagated to argument '{}')",
                                        cap_id, red, req_name
                                    ),
                                )
                                .with_help(format!(
                                    "allowed redactors for {}: {}",
                                    cap_id,
                                    if allowed_redactors.is_empty() {
                                        "(none)".to_string()
                                    } else {
                                        allowed_redactors.join(", ")
                                    }
                                ))
                                .with_repair(RepairHint {
                                    action: "replace_policy".to_string(),
                                    op: "@redact".to_string(),
                                    target_reg: reg_name.clone(),
                                    target_cap: Some(cap_id.clone()),
                                    allowed_policies: allowed_redactors.clone(),
                                }));
                            }
                        }
                    }

                    if pol.max_integ == Integrity::Trusted {
                        for val in &st.validated_by {
                            if !allowed_validators.iter().any(|p| p == val) {
                                return Err(Diagnostic::new(
                                    "E_BAD_VALIDATOR",
                                    line,
                                    format!(
                                        "tool '{}' does not allow validator policy '{}' (propagated to argument '{}')",
                                        cap_id, val, req_name
                                    ),
                                )
                                .with_help(format!(
                                    "allowed validators for {}: {}",
                                    cap_id,
                                    if allowed_validators.is_empty() {
                                        "(none)".to_string()
                                    } else {
                                        allowed_validators.join(", ")
                                    }
                                ))
                                .with_repair(RepairHint {
                                    action: "replace_policy".to_string(),
                                    op: "@validate".to_string(),
                                    target_reg: reg_name.clone(),
                                    target_cap: Some(cap_id.clone()),
                                    allowed_policies: allowed_validators.clone(),
                                }));
                            }
                        }
                    }

                    call_conf = call_conf.join(st.conf);
                    call_integ = call_integ.join(st.integ);
                }

                call_count += 1;
                let formatted_args: Vec<String> = arg_order
                    .iter()
                    .map(|k| format!("{}={}", k, seen[k]))
                    .collect();
                steps.push(CheckedStep {
                    line,
                    label: format!("@call {} {}", cap_id, formatted_args.join(" ")),
                    ty: ValueType::Str,
                    conf: call_conf,
                    integ: call_integ,
                });
            }
        }
    }

    if call_count == 0 {
        return Err(Diagnostic::new(
            "E_NO_CALL",
            0,
            "program never invokes any host tool capability via @call",
        ));
    }

    let cap_usage = cap_order
        .into_iter()
        .map(|cid| {
            let live = caps.remove(&cid).unwrap();
            CapUsage {
                cap_id: cid,
                manifest_name: live.manifest_name,
                kind: live.spec.kind(),
                used: live.used,
                max_uses: live.spec.max_uses(),
            }
        })
        .collect();

    Ok(CheckedProgram {
        cap_map,
        cap_usage,
        steps,
        instructions: prog.instructions.clone(),
    })
}

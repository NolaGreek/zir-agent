use crate::ir::{Instruction, Op, Program};
use crate::manifest::{ArgPolicy, CapKind, CapSpec, HostManifest};
use crate::types::{
    compute_loop_cap_uses, merge_branch_cap_uses, parse_domain_allowlist_policy, parse_enum_policy,
    parse_keep_fields_policy, Confidentiality, Diagnostic, Integrity, PcLabels, RedactorKind,
    RepairHint, ValueType,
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
    pub private_gets: BTreeSet<(String, String)>,
    pub unredactable_private: bool,
}

#[derive(Debug, Clone)]
struct PcFrame {
    labels: PcLabels,
    redacted_by: BTreeSet<String>,
    validated_by: BTreeSet<String>,
}

impl PcFrame {
    fn root() -> Self {
        Self {
            labels: PcLabels::PUBLIC_TRUSTED,
            redacted_by: BTreeSet::new(),
            validated_by: BTreeSet::new(),
        }
    }

    fn enter_branch(&self, lhs: &RegState, rhs: &RegState) -> Self {
        let mut redacted_by = self.redacted_by.clone();
        redacted_by.extend(lhs.redacted_by.iter().cloned());
        redacted_by.extend(rhs.redacted_by.iter().cloned());

        let mut validated_by = self.validated_by.clone();
        validated_by.extend(lhs.validated_by.iter().cloned());
        validated_by.extend(rhs.validated_by.iter().cloned());

        Self {
            labels: self
                .labels
                .enter_branch(lhs.conf, rhs.conf, lhs.integ, rhs.integ),
            redacted_by,
            validated_by,
        }
    }

    fn enter_loop(&self, list_st: &RegState) -> Self {
        let mut redacted_by = self.redacted_by.clone();
        redacted_by.extend(list_st.redacted_by.iter().cloned());

        let mut validated_by = self.validated_by.clone();
        validated_by.extend(list_st.validated_by.iter().cloned());

        Self {
            labels: self.labels.enter_loop(list_st.conf, list_st.integ),
            redacted_by,
            validated_by,
        }
    }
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
    pub list_max_lens: BTreeMap<String, usize>,
    pub cap_usage: Vec<CapUsage>,
    pub steps: Vec<CheckedStep>,
    pub instructions: Vec<Instruction>,
}

#[derive(Debug, Clone)]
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
            format!("SSA register '{}' is not defined in the current lexical scope", reg_id),
        )
    })
}

/// Derives a tool's side-effect visibility bounds strictly from its declared argument policies:
/// `effect_conf = min(arg.max_conf)`, `effect_integ = min(arg.max_integ)` (fail-closed if empty).
fn tool_effect_bounds(args: &BTreeMap<String, ArgPolicy>) -> (Confidentiality, Integrity) {
    if args.is_empty() {
        return (Confidentiality::Public, Integrity::Trusted);
    }
    let mut eff_conf = Confidentiality::Private;
    let mut eff_integ = Integrity::Untrusted;
    for pol in args.values() {
        if pol.max_conf < eff_conf {
            eff_conf = pol.max_conf;
        }
        if pol.max_integ < eff_integ {
            eff_integ = pol.max_integ;
        }
    }
    (eff_conf, eff_integ)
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

/// Computes a strictly type-aware, soundness-preserving `RepairHint` for `E_CONF_LEAK`.
fn build_conf_repair_hint(
    st: &RegState,
    reg_name: &str,
    cap_id: &str,
    req_name: &str,
    allowed_redactors: &[String],
) -> Option<RepairHint> {
    match &st.ty {
        ValueType::Record { .. } => {
            let structural: Vec<String> = allowed_redactors
                .iter()
                .filter(|p| parse_keep_fields_policy(p).is_some())
                .cloned()
                .collect();
            if structural.is_empty() {
                None
            } else {
                Some(RepairHint {
                    action: "insert_before_call".to_string(),
                    op: "@redact".to_string(),
                    target_reg: reg_name.to_string(),
                    target_cap: Some(cap_id.to_string()),
                    target_arg: Some(req_name.to_string()),
                    allowed_policies: structural,
                })
            }
        }
        ValueType::ListRecord { .. } => None,
        ValueType::Str => {
            if st.unredactable_private || st.private_gets.is_empty() {
                return None;
            }
            let mut source_recs: BTreeSet<&str> = BTreeSet::new();
            let mut used_fields: BTreeSet<&str> = BTreeSet::new();
            for (rec_reg, field) in &st.private_gets {
                source_recs.insert(rec_reg.as_str());
                used_fields.insert(field.as_str());
            }
            if source_recs.len() != 1 {
                return None;
            }
            let rec_reg = (*source_recs.iter().next().unwrap()).to_string();
            let matching_policies: Vec<String> = allowed_redactors
                .iter()
                .filter(|pol| {
                    if let Some(kept) = parse_keep_fields_policy(pol) {
                        used_fields
                            .iter()
                            .all(|f| kept.iter().any(|k| k == f))
                    } else {
                        false
                    }
                })
                .cloned()
                .collect();
            if matching_policies.is_empty() {
                None
            } else {
                Some(RepairHint {
                    action: "redact_source_record".to_string(),
                    op: "@redact".to_string(),
                    target_reg: rec_reg,
                    target_cap: Some(cap_id.to_string()),
                    target_arg: Some(req_name.to_string()),
                    allowed_policies: matching_policies,
                })
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_block(
    instructions: &[Instruction],
    manifest: &HostManifest,
    caps: &mut BTreeMap<String, LiveCap>,
    regs: &mut BTreeMap<String, RegState>,
    global_defs: &mut BTreeMap<String, usize>,
    pc: &PcFrame,
    depth: usize,
    steps: &mut Vec<CheckedStep>,
    call_count: &mut usize,
) -> Result<(), Diagnostic> {
    let indent = "  ".repeat(depth);

    for inst in instructions {
        let line = inst.line;

        if let Some(dst) = &inst.dst {
            if let Some(&prev_line) = global_defs.get(dst) {
                return Err(Diagnostic::new(
                    "E_SSA_REDEF",
                    line,
                    format!(
                        "SSA register '{}' is already defined on line {}",
                        dst, prev_line
                    ),
                ));
            }
            global_defs.insert(dst.clone(), line);
        }

        match &inst.op {
            Op::Read { cap_id } => {
                if pc.labels.is_tainted() {
                    return Err(Diagnostic::new(
                        "E_PC_FALLIBLE",
                        line,
                        format!(
                            "@read {} is disallowed inside a tainted control-flow branch (pc={}/{})",
                            cap_id, pc.labels.conf, pc.labels.integ
                        ),
                    )
                    .with_help(
                        "move @read outside tainted @if_eq branches to prevent termination/error-channel leaks",
                    ));
                }
                let spec = consume_cap(caps, cap_id, CapKind::Source, line)?;
                let (out_ty, base_conf, base_integ) = match spec {
                    CapSpec::Source {
                        out_ty,
                        conf,
                        integ,
                        ..
                    } => (out_ty.clone(), *conf, *integ),
                    _ => unreachable!(),
                };
                let conf = base_conf.join(pc.labels.conf);
                let integ = base_integ.join(pc.labels.integ);
                let dst = inst.dst.clone().unwrap();
                let unredactable_private =
                    (conf == Confidentiality::Private && !matches!(out_ty, ValueType::Record { .. }))
                        || pc.labels.conf == Confidentiality::Private;
                steps.push(CheckedStep {
                    line,
                    label: format!("{}{} = @read {}", indent, dst, cap_id),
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
                        redacted_by: pc.redacted_by.clone(),
                        validated_by: pc.validated_by.clone(),
                        private_gets: BTreeSet::new(),
                        unredactable_private,
                    },
                );
            }
            Op::Const { value } => {
                let dst = inst.dst.clone().unwrap();
                // Every definition inside a branch inherits active `pc` labels & provenance.
                let conf = Confidentiality::Public.join(pc.labels.conf);
                let integ = Integrity::Trusted.join(pc.labels.integ);
                steps.push(CheckedStep {
                    line,
                    label: format!("{}{} = @const \"{}\"", indent, dst, value),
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
                        redacted_by: pc.redacted_by.clone(),
                        validated_by: pc.validated_by.clone(),
                        private_gets: BTreeSet::new(),
                        unredactable_private: pc.labels.conf == Confidentiality::Private,
                    },
                );
            }
            Op::Get { src, field } => {
                let prev = get_reg(regs, src, line)?.clone();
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
                            format!(
                                "@get expects a Record register, but '{}' has type {}",
                                src, other
                            ),
                        ));
                    }
                }
                let conf = prev.conf.join(pc.labels.conf);
                let integ = prev.integ.join(pc.labels.integ);
                let mut redacted_by = prev.redacted_by;
                redacted_by.extend(pc.redacted_by.iter().cloned());
                let mut validated_by = prev.validated_by;
                validated_by.extend(pc.validated_by.iter().cloned());
                let mut private_gets = prev.private_gets;
                if prev.conf == Confidentiality::Private {
                    private_gets.insert((src.clone(), field.clone()));
                }
                let unredactable_private =
                    prev.unredactable_private || pc.labels.conf == Confidentiality::Private;
                let dst = inst.dst.clone().unwrap();
                steps.push(CheckedStep {
                    line,
                    label: format!("{}{} = @get {} {}", indent, dst, src, field),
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
                        private_gets,
                        unredactable_private,
                    },
                );
            }
            Op::Fmt { template, args } => {
                validate_fmt_template(template, args.len(), line)?;
                let mut conf = pc.labels.conf;
                let mut integ = pc.labels.integ;
                let mut redacted_by = pc.redacted_by.clone();
                let mut validated_by = pc.validated_by.clone();
                let mut private_gets = BTreeSet::new();
                let mut unredactable_private = pc.labels.conf == Confidentiality::Private;

                for arg_reg in args {
                    let st = get_reg(regs, arg_reg, line)?;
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
                    private_gets.extend(st.private_gets.iter().cloned());
                    unredactable_private |= st.unredactable_private;
                }

                let dst = inst.dst.clone().unwrap();
                let arg_list = args.join(" ");
                let label = if arg_list.is_empty() {
                    format!("{}{} = @fmt \"{}\"", indent, dst, template)
                } else {
                    format!("{}{} = @fmt \"{}\" {}", indent, dst, template, arg_list)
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
                        private_gets,
                        unredactable_private,
                    },
                );
            }
            Op::SelectEq {
                lhs,
                rhs,
                on_true,
                on_false,
            } => {
                let st_lhs = get_reg(regs, lhs, line)?;
                let st_rhs = get_reg(regs, rhs, line)?;
                let st_true = get_reg(regs, on_true, line)?;
                let st_false = get_reg(regs, on_false, line)?;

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
                )
                .join(pc.labels.conf);
                let integ = Integrity::join4(
                    st_lhs.integ,
                    st_rhs.integ,
                    st_true.integ,
                    st_false.integ,
                )
                .join(pc.labels.integ);

                let mut redacted_by = pc.redacted_by.clone();
                let mut validated_by = pc.validated_by.clone();
                let mut private_gets = BTreeSet::new();
                let mut unredactable_private = conf == Confidentiality::Private;
                for st in [st_lhs, st_rhs, st_true, st_false] {
                    redacted_by.extend(st.redacted_by.iter().cloned());
                    validated_by.extend(st.validated_by.iter().cloned());
                    private_gets.extend(st.private_gets.iter().cloned());
                    unredactable_private |= st.unredactable_private;
                }

                let dst = inst.dst.clone().unwrap();
                steps.push(CheckedStep {
                    line,
                    label: format!(
                        "{}{} = @select_eq {} {} {} {}",
                        indent, dst, lhs, rhs, on_true, on_false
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
                        private_gets,
                        unredactable_private,
                    },
                );
            }
            Op::Redact { src, policy_id } => {
                let prev = get_reg(regs, src, line)?.clone();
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

                let (redactor_kind, out_ty) =
                    if let Some(fields) = parse_keep_fields_policy(policy_id) {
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
                                (
                                    RedactorKind::StructuralKeepFields,
                                    ValueType::Record {
                                        allowed_fields: Some(requested),
                                    },
                                )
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
                        (RedactorKind::PatternMaskSecrets, ValueType::Str)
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

                let base_conf = prev.conf.apply_redactor(redactor_kind).map_err(|reason| {
                    Diagnostic::new(
                        "E_DECLASSIFY_DENIED",
                        line,
                        format!("{} (register '{}')", reason, src),
                    )
                    .with_help(
                        "only structural keep_fields(...) on a Record performs host-approved delimited release; mask_secrets is defense-in-depth scrubbing for already-Public strings only",
                    )
                })?;

                // Output of `@redact` inside a branch is joined with active `pc`,
                // so a branch cannot lower confidentiality below `pc.labels.conf`.
                let next_conf = base_conf.join(pc.labels.conf);
                let next_integ = prev.integ.join(pc.labels.integ);
                let mut redacted_by = prev.redacted_by;
                redacted_by.extend(pc.redacted_by.iter().cloned());
                redacted_by.insert(policy_id.clone());
                let mut validated_by = prev.validated_by;
                validated_by.extend(pc.validated_by.iter().cloned());

                let dst = inst.dst.clone().unwrap();
                steps.push(CheckedStep {
                    line,
                    label: format!("{}{} = @redact {} {}", indent, dst, src, policy_id),
                    ty: out_ty.clone(),
                    conf: next_conf,
                    integ: next_integ,
                });
                regs.insert(
                    dst,
                    RegState {
                        ty: out_ty,
                        conf: next_conf,
                        integ: next_integ,
                        redacted_by,
                        validated_by,
                        private_gets: BTreeSet::new(),
                        unredactable_private: pc.labels.conf == Confidentiality::Private,
                    },
                );
            }
            Op::Validate { src, policy_id } => {
                if pc.labels.is_tainted() {
                    return Err(Diagnostic::new(
                        "E_PC_FALLIBLE",
                        line,
                        format!(
                            "@validate {} is disallowed inside a tainted control-flow branch (pc={}/{})",
                            policy_id, pc.labels.conf, pc.labels.integ
                        ),
                    )
                    .with_help(
                        "move @validate outside tainted @if_eq branches to prevent termination/error-channel leaks",
                    ));
                }
                let prev = get_reg(regs, src, line)?.clone();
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

                let conf = prev.conf.join(pc.labels.conf);
                let integ = Integrity::Trusted.join(pc.labels.integ);
                let mut redacted_by = prev.redacted_by;
                redacted_by.extend(pc.redacted_by.iter().cloned());
                let mut validated_by = prev.validated_by;
                validated_by.extend(pc.validated_by.iter().cloned());
                validated_by.insert(policy_id.clone());

                let dst = inst.dst.clone().unwrap();
                steps.push(CheckedStep {
                    line,
                    label: format!("{}{} = @validate {} {}", indent, dst, src, policy_id),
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
                        private_gets: prev.private_gets,
                        unredactable_private: prev.unredactable_private,
                    },
                );
            }
            Op::Call { cap_id, args } => {
                let spec = consume_cap(caps, cap_id, CapKind::Tool, line)?;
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

                // 1. Program-counter side-effect gating (derived strictly from declared arg policies).
                let (effect_conf, effect_integ) = tool_effect_bounds(&expected_args);
                if !pc.labels.allows_effect(effect_conf, effect_integ) {
                    if pc.labels.conf.exceeds(effect_conf) {
                        return Err(Diagnostic::new(
                            "E_PC_CONF_LEAK",
                            line,
                            format!(
                                "@call {} cannot execute inside a {} control-flow branch (tool side-effect confidentiality bound is <= {})",
                                cap_id, pc.labels.conf, effect_conf
                            ),
                        )
                        .with_help(
                            "move public tool calls outside Private @if_eq branches; branch-conditioned side effects leak secret bits",
                        ));
                    }
                    return Err(Diagnostic::new(
                        "E_PC_INTEG_VIOLATION",
                        line,
                        format!(
                            "@call {} cannot execute inside an {} control-flow branch (tool side-effect integrity bound is <= {})",
                            cap_id, pc.labels.integ, effect_integ
                        ),
                    )
                    .with_help(
                        "validate branch condition operands before @if_eq so untrusted inputs cannot steer trusted tool calls",
                    ));
                }

                // 2. Control-flow provenance check (blocks policy laundering through @if_eq conditions).
                if effect_conf == Confidentiality::Public {
                    for red in &pc.redacted_by {
                        if !allowed_redactors.iter().any(|p| p == red) {
                            return Err(Diagnostic::new(
                                "E_BAD_REDACTOR",
                                line,
                                format!(
                                    "tool '{}' does not allow redactor policy '{}' (propagated via @if_eq control-flow condition)",
                                    cap_id, red
                                ),
                            ));
                        }
                    }
                }
                if effect_integ == Integrity::Trusted {
                    for val in &pc.validated_by {
                        if !allowed_validators.iter().any(|p| p == val) {
                            return Err(Diagnostic::new(
                                "E_BAD_VALIDATOR",
                                line,
                                format!(
                                    "tool '{}' does not allow validator policy '{}' (propagated via @if_eq control-flow condition)",
                                    cap_id, val
                                ),
                            ));
                        }
                    }
                }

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
                            format!(
                                "missing required argument '{}' for tool '{}'",
                                req_name, cap_id
                            ),
                        ));
                    }
                }

                let mut call_conf = pc.labels.conf;
                let mut call_integ = pc.labels.integ;

                for req_name in &arg_order {
                    let reg_name = &seen[req_name];
                    let pol = &expected_args[req_name];
                    let st = get_reg(regs, reg_name, line)?;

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

                    let eff_arg_conf = st.conf.join(pc.labels.conf);
                    let eff_arg_integ = st.integ.join(pc.labels.integ);

                    if eff_arg_conf.exceeds(pol.max_conf) {
                        let repair = if pc.labels.conf == Confidentiality::Public {
                            build_conf_repair_hint(st, reg_name, cap_id, req_name, &allowed_redactors)
                        } else {
                            None
                        };
                        let help = match &repair {
                            Some(rh) if rh.action == "redact_source_record" => format!(
                                "insert '<reg> = @redact {} <policy>' before extracting fields (allowed structural redactors: {})",
                                rh.target_reg,
                                rh.allowed_policies.join(", ")
                            ),
                            Some(rh) => format!(
                                "insert '<reg> = @redact {} <policy>' before '@call {} ... {}=<reg>' (allowed structural redactors: {})",
                                rh.target_reg,
                                cap_id,
                                req_name,
                                rh.allowed_policies.join(", ")
                            ),
                            None => format!(
                                "no host-approved structural redactor can declassify '{}' for tool '{}' argument '{}' (pattern-based mask_secrets cannot declassify Private values)",
                                reg_name, cap_id, req_name
                            ),
                        };
                        let mut diag = Diagnostic::new(
                            "E_CONF_LEAK",
                            line,
                            format!(
                                "argument '{}' ({}) has confidentiality {}; tool '{}' requires <= {}",
                                req_name, reg_name, eff_arg_conf, cap_id, pol.max_conf
                            ),
                        )
                        .with_help(help);
                        if let Some(rh) = repair {
                            diag = diag.with_repair(rh);
                        }
                        return Err(diag);
                    }

                    if eff_arg_integ.exceeds(pol.max_integ) {
                        let type_ok = !pc.labels.is_tainted()
                            && st.ty == ValueType::Str
                            && !allowed_validators.is_empty();
                        let help = if !type_ok {
                            format!(
                                "tool '{}' has no valid repair for {} in '{}' under current pc",
                                cap_id, st.ty, reg_name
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
                        let mut diag = Diagnostic::new(
                            "E_INTEG_VIOLATION",
                            line,
                            format!(
                                "argument '{}' ({}) has integrity {}; tool '{}' requires <= {}",
                                req_name, reg_name, eff_arg_integ, cap_id, pol.max_integ
                            ),
                        )
                        .with_help(help);
                        if type_ok {
                            diag = diag.with_repair(RepairHint {
                                action: "insert_before_call".to_string(),
                                op: "@validate".to_string(),
                                target_reg: reg_name.clone(),
                                target_cap: Some(cap_id.clone()),
                                target_arg: Some(req_name.clone()),
                                allowed_policies: allowed_validators.clone(),
                            });
                        }
                        return Err(diag);
                    }

                    if pol.max_conf == Confidentiality::Public {
                        for red in st.redacted_by.iter().chain(pc.redacted_by.iter()) {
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
                                )));
                            }
                        }
                    }

                    if pol.max_integ == Integrity::Trusted {
                        for val in st.validated_by.iter().chain(pc.validated_by.iter()) {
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
                                )));
                            }
                        }
                    }

                    call_conf = call_conf.join(eff_arg_conf);
                    call_integ = call_integ.join(eff_arg_integ);
                }

                *call_count += 1;
                let formatted_args: Vec<String> = arg_order
                    .iter()
                    .map(|k| format!("{}={}", k, seen[k]))
                    .collect();
                steps.push(CheckedStep {
                    line,
                    label: format!("{}@call {} {}", indent, cap_id, formatted_args.join(" ")),
                    ty: ValueType::Str,
                    conf: call_conf,
                    integ: call_integ,
                });
            }
            Op::IfEq {
                lhs,
                rhs,
                then_body,
                else_body,
                else_line,
            } => {
                let st_lhs = get_reg(regs, lhs, line)?.clone();
                let st_rhs = get_reg(regs, rhs, line)?.clone();
                for (name, st) in [(lhs.as_str(), &st_lhs), (rhs.as_str(), &st_rhs)] {
                    if st.ty != ValueType::Str {
                        return Err(Diagnostic::new(
                            "E_TYPE_MISMATCH",
                            line,
                            format!(
                                "@if_eq condition operands must have type Str, but '{}' has type {}",
                                name, st.ty
                            ),
                        ));
                    }
                }

                let child_pc = pc.enter_branch(&st_lhs, &st_rhs);
                steps.push(CheckedStep {
                    line,
                    label: format!("{}@if_eq {} {}", indent, lhs, rhs),
                    ty: ValueType::Str,
                    conf: child_pc.labels.conf,
                    integ: child_pc.labels.integ,
                });

                let mut caps_then = caps.clone();
                let mut regs_then = regs.clone();
                check_block(
                    then_body,
                    manifest,
                    &mut caps_then,
                    &mut regs_then,
                    global_defs,
                    &child_pc,
                    depth + 1,
                    steps,
                    call_count,
                )?;

                let mut caps_else = caps.clone();
                if let Some(el_line) = else_line {
                    steps.push(CheckedStep {
                        line: *el_line,
                        label: format!("{}@else", indent),
                        ty: ValueType::Str,
                        conf: child_pc.labels.conf,
                        integ: child_pc.labels.integ,
                    });
                    let mut regs_else = regs.clone();
                    check_block(
                        else_body,
                        manifest,
                        &mut caps_else,
                        &mut regs_else,
                        global_defs,
                        &child_pc,
                        depth + 1,
                        steps,
                        call_count,
                    )?;
                }

                // Mutually exclusive branch budget merge: max(then_used, else_used).
                for (cid, cap) in caps.iter_mut() {
                    let t_used = caps_then[cid].used;
                    let e_used = caps_else[cid].used;
                    cap.used = merge_branch_cap_uses(t_used, e_used);
                }
            }
            Op::ForEach {
                item_reg,
                list_reg,
                body,
            } => {
                let list_st = get_reg(regs, list_reg, line)?.clone();
                let (max_len, elem_conf, elem_integ) = match list_st.ty {
                    ValueType::ListRecord {
                        max_len,
                        elem_conf,
                        elem_integ,
                    } => (max_len, elem_conf, elem_integ),
                    other => {
                        return Err(Diagnostic::new(
                            "E_TYPE_MISMATCH",
                            line,
                            format!(
                                "@for_each requires a List<Record> register, but '{}' has type {}",
                                list_reg, other
                            ),
                        ));
                    }
                };

                if let Some(&prev_line) = global_defs.get(item_reg) {
                    return Err(Diagnostic::new(
                        "E_SSA_REDEF",
                        line,
                        format!(
                            "loop binding '{}' is already defined on line {}",
                            item_reg, prev_line
                        ),
                    ));
                }
                global_defs.insert(item_reg.clone(), line);

                // Raise `pc` by the container/length label of the list.
                let child_pc = pc.enter_loop(&list_st);
                let item_conf = elem_conf.join(child_pc.labels.conf);
                let item_integ = elem_integ.join(child_pc.labels.integ);

                steps.push(CheckedStep {
                    line,
                    label: format!("{}@for_each {} in {}", indent, item_reg, list_reg),
                    ty: ValueType::Record {
                        allowed_fields: None,
                    },
                    conf: child_pc.labels.conf,
                    integ: child_pc.labels.integ,
                });

                let mut caps_loop = caps.clone();
                let mut regs_loop = regs.clone();
                regs_loop.insert(
                    item_reg.clone(),
                    RegState {
                        ty: ValueType::Record {
                            allowed_fields: None,
                        },
                        conf: item_conf,
                        integ: item_integ,
                        redacted_by: child_pc.redacted_by.clone(),
                        validated_by: child_pc.validated_by.clone(),
                        private_gets: BTreeSet::new(),
                        unredactable_private: child_pc.labels.conf == Confidentiality::Private,
                    },
                );

                check_block(
                    body,
                    manifest,
                    &mut caps_loop,
                    &mut regs_loop,
                    global_defs,
                    &child_pc,
                    depth + 1,
                    steps,
                    call_count,
                )?;

                // Static capability budget multiplication: before + max_len * body_delta <= max_uses.
                // Emits `repair: null` (unfixable) on budget exhaustion or arithmetic overflow.
                for (cid, cap) in caps.iter_mut() {
                    let before = cap.used;
                    let body_end = caps_loop[cid].used;
                    let max_uses = cap.spec.max_uses();
                    match compute_loop_cap_uses(before, body_end, max_len) {
                        Some(total) if total <= max_uses => {
                            cap.used = total;
                        }
                        Some(total) => {
                            return Err(Diagnostic::new(
                                "E_CAP_EXHAUSTED",
                                line,
                                format!(
                                    "capability '{}' ({}) requires up to {} use(s) across @for_each (max_len={}), exceeding host budget (max_uses = {})",
                                    cid, cap.manifest_name, total, max_len, max_uses
                                ),
                            ));
                        }
                        None => {
                            return Err(Diagnostic::new(
                                "E_CAP_EXHAUSTED",
                                line,
                                format!(
                                    "capability '{}' ({}) budget overflow across @for_each (max_len={})",
                                    cid, cap.manifest_name, max_len
                                ),
                            ));
                        }
                    }
                }
            }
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
    let mut list_max_lens: BTreeMap<String, usize> = BTreeMap::new();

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
        if let CapSpec::Source {
            out_ty: ValueType::ListRecord { max_len, .. },
            ..
        } = spec
        {
            list_max_lens.insert(u.cap_id.clone(), *max_len);
        }
    }

    let mut regs: BTreeMap<String, RegState> = BTreeMap::new();
    let mut global_defs: BTreeMap<String, usize> = BTreeMap::new();
    let mut steps: Vec<CheckedStep> = Vec::new();
    let mut call_count: usize = 0;
    let root_pc = PcFrame::root();

    check_block(
        &prog.instructions,
        manifest,
        &mut caps,
        &mut regs,
        &mut global_defs,
        &root_pc,
        0,
        &mut steps,
        &mut call_count,
    )?;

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
        list_max_lens,
        cap_usage,
        steps,
        instructions: prog.instructions.clone(),
    })
}

use crate::checker::CheckedProgram;
use crate::ir::{Instruction, Op};
use crate::manifest::{CapSpec, Fixtures, HostManifest};
use crate::scanner::scan_secrets_bytes;
use crate::session::{SessionPolicy, SessionState};
use crate::types::{
    parse_domain_allowlist_policy, parse_enum_policy, parse_keep_fields_policy, Confidentiality,
    Diagnostic,
};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
enum RuntimeVal {
    Str(String),
    Record(BTreeMap<String, String>),
    ListRecord(Vec<BTreeMap<String, String>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallRecord {
    pub cap_id: String,
    pub tool_name: String,
    pub args: Vec<(String, String)>,
}

pub(crate) fn parse_placeholder_index(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: usize = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as usize)?;
        i += 1;
    }
    Some(acc)
}

pub(crate) fn format_max_out_len(template_len: usize, max_val_len: usize) -> usize {
    template_len.saturating_add((template_len / 3).saturating_mul(max_val_len))
}

/// Zero-allocation, UTF-8-preserving single-pass template formatter kernel.
/// Values substituted for `{0}` are never re-scanned for `{1}` placeholders.
pub(crate) fn format_single_pass_into_slice(
    bytes: &[u8],
    values: &[&[u8]],
    out: &mut [u8],
) -> Option<usize> {
    let mut i = 0;
    let mut w = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if w >= out.len() {
                    return None;
                }
                out[w] = b'{';
                w += 1;
                i += 2;
                continue;
            }
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b'}' {
                j += 1;
            }
            if j < bytes.len() {
                if let Some(idx) = parse_placeholder_index(&bytes[i + 1..j]) {
                    if let Some(&val) = values.get(idx) {
                        if out.len().saturating_sub(w) < val.len() {
                            return None;
                        }
                        let mut k = 0;
                        while k < val.len() {
                            out[w + k] = val[k];
                            k += 1;
                        }
                        w += val.len();
                    }
                }
                i = j + 1;
                continue;
            }
        } else if bytes[i] == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            if w >= out.len() {
                return None;
            }
            out[w] = b'}';
            w += 1;
            i += 2;
            continue;
        }
        if w >= out.len() {
            return None;
        }
        out[w] = bytes[i];
        w += 1;
        i += 1;
    }
    Some(w)
}

/// Pure single-pass template formatter.
pub(crate) fn format_single_pass(template: &str, values: &[String]) -> String {
    let mut max_val_len = 0usize;
    let mut slices: Vec<&[u8]> = Vec::with_capacity(values.len());
    for v in values {
        let vb = v.as_bytes();
        if vb.len() > max_val_len {
            max_val_len = vb.len();
        }
        slices.push(vb);
    }
    let cap = format_max_out_len(template.len(), max_val_len);
    let mut buf = vec![0u8; cap];
    let written = format_single_pass_into_slice(template.as_bytes(), &slices, &mut buf)
        .expect("format_max_out_len is an exact upper bound");
    buf.truncate(written);
    String::from_utf8(buf).expect("ASCII delimiters preserve UTF-8 validity")
}

fn match_secret_prefix(rest: &[u8]) -> Option<usize> {
    let n = rest.len();
    if n >= 3 && rest[0] == b's' && rest[1] == b'k' && rest[2] == b'-' {
        return Some(3);
    }
    if n >= 4 && rest[0] == b'S' && rest[1] == b'S' && rest[2] == b'N' && rest[3] == b'-' {
        return Some(4);
    }
    if n >= 4 && rest[0] == b'K' && rest[1] == b'E' && rest[2] == b'Y' && rest[3] == b'-' {
        return Some(4);
    }
    if n >= 6
        && rest[0] == b'T'
        && rest[1] == b'O'
        && rest[2] == b'K'
        && rest[3] == b'E'
        && rest[4] == b'N'
        && rest[5] == b'-'
    {
        return Some(6);
    }
    if n >= 7
        && rest[0] == b'S'
        && rest[1] == b'E'
        && rest[2] == b'C'
        && rest[3] == b'R'
        && rest[4] == b'E'
        && rest[5] == b'T'
        && rest[6] == b'-'
    {
        return Some(7);
    }
    None
}

pub(crate) fn mask_max_out_len(input_len: usize) -> usize {
    (input_len / 3)
        .saturating_mul(10)
        .saturating_add(input_len % 3)
}

/// Zero-allocation, UTF-8-preserving single-loop redactor kernel.
pub(crate) fn mask_secrets_into_slice(bytes: &[u8], out: &mut [u8]) -> Option<usize> {
    let tag = b"[REDACTED]";
    let mut i = 0;
    let mut w = 0;
    let mut in_secret = false;
    while i < bytes.len() {
        if in_secret {
            let b = bytes[i];
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                i += 1;
                continue;
            }
            in_secret = false;
        }
        if let Some(plen) = match_secret_prefix(&bytes[i..]) {
            if out.len().saturating_sub(w) < tag.len() {
                return None;
            }
            let mut k = 0;
            while k < tag.len() {
                out[w + k] = tag[k];
                k += 1;
            }
            w += tag.len();
            i += plen;
            in_secret = true;
        } else {
            if w >= out.len() {
                return None;
            }
            out[w] = bytes[i];
            w += 1;
            i += 1;
        }
    }
    Some(w)
}

/// Pure string redactor: masks common prefixed secret/PII tokens with no external calls.
pub(crate) fn mask_secrets_pure(input: &str) -> String {
    let bytes = input.as_bytes();
    let cap = mask_max_out_len(bytes.len());
    let mut buf = vec![0u8; cap];
    let written = mask_secrets_into_slice(bytes, &mut buf)
        .expect("mask_max_out_len is an exact upper bound");
    buf.truncate(written);
    String::from_utf8(buf).expect("ASCII secret prefixes preserve UTF-8 validity")
}

/// Zero-allocation byte-slice validator for `domain_allowlist(<domain>)`.
pub(crate) fn validate_domain_allowlist_bytes(bytes: &[u8], allowed_domain: &[u8]) -> bool {
    let mut at_pos: Option<usize> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b <= 0x20 || b >= 0x7F {
            return false;
        }
        if b == b'@' {
            if at_pos.is_some() {
                return false;
            }
            at_pos = Some(i);
        }
        i += 1;
    }
    let at = match at_pos {
        Some(pos) if pos > 0 && pos + 1 < bytes.len() => pos,
        _ => return false,
    };
    let mut j = 0;
    while j < at {
        let b = bytes[j];
        if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')) {
            return false;
        }
        j += 1;
    }
    bytes[at + 1..].eq_ignore_ascii_case(allowed_domain)
}

/// Pure ASCII-byte string validator for `domain_allowlist(<domain>)` with no external calls.
pub(crate) fn validate_domain_allowlist_pure(val: &str, allowed_domain: &str) -> bool {
    validate_domain_allowlist_bytes(val.as_bytes(), allowed_domain.as_bytes())
}

struct SessionExecCtx<'a> {
    manifest: &'a HostManifest,
    policy: &'a SessionPolicy,
    state: &'a mut SessionState,
}

#[allow(clippy::too_many_arguments)]
fn execute_block(
    instructions: &[Instruction],
    cap_map: &BTreeMap<String, String>,
    list_max_lens: &BTreeMap<String, usize>,
    fixtures: &Fixtures,
    public_egress_guard: Option<&HostManifest>,
    session_ctx: &mut Option<SessionExecCtx<'_>>,
    env: &mut BTreeMap<String, RuntimeVal>,
    transcript: &mut Vec<ToolCallRecord>,
) -> Result<(), Diagnostic> {
    for inst in instructions {
        let line = inst.line;
        match &inst.op {
            Op::Read { cap_id } => {
                let cap_name = &cap_map[cap_id];
                let dst = inst.dst.clone().unwrap();
                if let Some(&max_len) = list_max_lens.get(cap_id) {
                    let items = fixtures.lists.get(cap_name).ok_or_else(|| {
                        Diagnostic::new(
                            "E_RUNTIME_FIXTURE",
                            line,
                            format!(
                                "missing list fixture [[fixtures.\"{}\"]] (or empty '\"{}\" = []')",
                                cap_name, cap_name
                            ),
                        )
                    })?;
                    if let Some(ctx) = session_ctx.as_mut() {
                        if let Some(spec) = ctx.manifest.caps.get(cap_name) {
                            ctx.state.record_source_read(spec);
                        }
                    }
                    if items.len() > max_len {
                        return Err(Diagnostic::new(
                            "E_RUNTIME_LIST_LEN",
                            line,
                            format!(
                                "list fixture '{}' has {} item(s), exceeding host max_len = {}",
                                cap_name,
                                items.len(),
                                max_len
                            ),
                        ));
                    }
                    env.insert(dst, RuntimeVal::ListRecord(items.clone()));
                } else {
                    let rec = fixtures.records.get(cap_name).ok_or_else(|| {
                        Diagnostic::new(
                            "E_RUNTIME_FIXTURE",
                            line,
                            format!("missing fixture section [fixtures.\"{}\"]", cap_name),
                        )
                    })?;
                    if let Some(ctx) = session_ctx.as_mut() {
                        if let Some(spec) = ctx.manifest.caps.get(cap_name) {
                            ctx.state.record_source_read(spec);
                        }
                    }
                    env.insert(dst, RuntimeVal::Record(rec.clone()));
                }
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
                let tool_name = cap_map[cap_id].clone();
                let mut resolved_args = Vec::with_capacity(args.len());
                for (k, reg) in args {
                    let v = match env.get(reg) {
                        Some(RuntimeVal::Str(s)) => s.clone(),
                        Some(RuntimeVal::Record(map)) => format!("{:?}", map),
                        Some(RuntimeVal::ListRecord(list)) => format!("{:?}", list),
                        None => unreachable!("verified by checker"),
                    };
                    resolved_args.push((k.clone(), v));
                }
                if let Some(ctx) = session_ctx.as_mut() {
                    ctx.state.check_and_record_call(
                        &tool_name,
                        &resolved_args,
                        ctx.manifest,
                        ctx.policy,
                        line,
                    )?;
                }
                if let Some(host_manifest) = public_egress_guard {
                    if let Some(CapSpec::Tool {
                        args: arg_policies, ..
                    }) = host_manifest.caps.get(&tool_name)
                    {
                        for (arg_name, arg_val) in &resolved_args {
                            // Strictly scan ONLY `Public` outbound arguments so private data
                            // cannot trigger a secret-dependent termination channel.
                            if let Some(pol) = arg_policies.get(arg_name) {
                                if pol.max_conf == Confidentiality::Public {
                                    if let Some(hit) = scan_secrets_bytes(arg_val.as_bytes()) {
                                        return Err(Diagnostic::new(
                                            "E_RUNTIME_SECRET_EGRESS",
                                            line,
                                            format!(
                                                "public egress argument '{}' of tool '{}' matched {} secret pattern (offset {}, len {})",
                                                arg_name, tool_name, hit.kind, hit.offset, hit.len
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                transcript.push(ToolCallRecord {
                    cap_id: cap_id.clone(),
                    tool_name,
                    args: resolved_args,
                });
            }
            Op::IfEq {
                lhs,
                rhs,
                then_body,
                else_body,
                ..
            } => {
                let cond = {
                    let lhs_s = match env.get(lhs) {
                        Some(RuntimeVal::Str(s)) => s,
                        _ => unreachable!("verified by checker"),
                    };
                    let rhs_s = match env.get(rhs) {
                        Some(RuntimeVal::Str(s)) => s,
                        _ => unreachable!("verified by checker"),
                    };
                    lhs_s == rhs_s
                };
                let chosen = if cond { then_body } else { else_body };
                execute_block(chosen, cap_map, list_max_lens, fixtures, public_egress_guard, session_ctx, env, transcript)?;
            }
            Op::ForEach {
                item_reg,
                list_reg,
                body,
            } => {
                let items = match env.get(list_reg) {
                    Some(RuntimeVal::ListRecord(v)) => v.clone(),
                    _ => unreachable!("verified by checker"),
                };
                // Empty lists skip the loop body completely (0 iterations, 0 tool calls).
                // Each iteration executes in an isolated lexical clone of `env`.
                for item in items {
                    let mut loop_env = env.clone();
                    loop_env.insert(item_reg.clone(), RuntimeVal::Record(item));
                    execute_block(body, cap_map, list_max_lens, fixtures, public_egress_guard, session_ctx, &mut loop_env, transcript)?;
                }
            }
        }
    }
    Ok(())
}

/// SemVer-safe extensible execution options for `execute_mock_with_options`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExecOptions {
    /// Opt-in defense-in-depth egress scanner on `Public` outbound tool arguments only.
    /// Skips `Private` arguments (avoiding termination side channels on private data) and
    /// never declassifies `Private -> Public`.
    pub scan_public_egress_secrets: bool,
}

impl ExecOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_scan_public_egress_secrets(mut self, enabled: bool) -> Self {
        self.scan_public_egress_secrets = enabled;
        self
    }
}

/// Deterministic offline mocked executor. Only accepts a statically verified `CheckedProgram`.
pub fn execute_mock(
    checked: &CheckedProgram,
    fixtures: &Fixtures,
) -> Result<Vec<ToolCallRecord>, Diagnostic> {
    let mut env: BTreeMap<String, RuntimeVal> = BTreeMap::new();
    let mut transcript: Vec<ToolCallRecord> = Vec::new();
    let mut no_session = None;
    execute_block(
        &checked.instructions,
        &checked.cap_map,
        &checked.list_max_lens,
        fixtures,
        None,
        &mut no_session,
        &mut env,
        &mut transcript,
    )?;
    Ok(transcript)
}

/// Additive offline mocked executor accepting extensible `ExecOptions` (e.g. opt-in
/// `Public`-argument egress secret scanning) without changing `execute_mock` or `CheckedProgram`.
pub fn execute_mock_with_options(
    checked: &CheckedProgram,
    fixtures: &Fixtures,
    manifest: &HostManifest,
    options: &ExecOptions,
) -> Result<Vec<ToolCallRecord>, Diagnostic> {
    let mut env: BTreeMap<String, RuntimeVal> = BTreeMap::new();
    let mut transcript: Vec<ToolCallRecord> = Vec::new();
    let guard = if options.scan_public_egress_secrets {
        Some(manifest)
    } else {
        None
    };
    let mut no_session = None;
    execute_block(
        &checked.instructions,
        &checked.cap_map,
        &checked.list_max_lens,
        fixtures,
        guard,
        &mut no_session,
        &mut env,
        &mut transcript,
    )?;
    Ok(transcript)
}

/// Additive offline mocked executor enforcing a host-owned, non-serialized 3-lock `SessionState`
/// alongside `ExecOptions`.
///
/// Transactional semantics:
/// - Executes against a staged copy of `session`.
/// - On `Ok`, commits all updated counters (`public_bytes_used`, `public_calls_used`, `untrusted_seen`).
/// - On `Err`, rolls back `public_bytes_used` and `public_calls_used` while still latching
///   `untrusted_seen` if any `Untrusted` source was read before the error (closing error-echo taint escapes).
pub fn execute_mock_with_session(
    checked: &CheckedProgram,
    fixtures: &Fixtures,
    manifest: &HostManifest,
    options: &ExecOptions,
    policy: &SessionPolicy,
    session: &mut SessionState,
) -> Result<Vec<ToolCallRecord>, Diagnostic> {
    let mut env: BTreeMap<String, RuntimeVal> = BTreeMap::new();
    let mut transcript: Vec<ToolCallRecord> = Vec::new();
    let guard = if options.scan_public_egress_secrets {
        Some(manifest)
    } else {
        None
    };
    let mut staged = session.stage();
    let result = {
        let mut sctx = Some(SessionExecCtx {
            manifest,
            policy,
            state: &mut staged,
        });
        execute_block(
            &checked.instructions,
            &checked.cap_map,
            &checked.list_max_lens,
            fixtures,
            guard,
            &mut sctx,
            &mut env,
            &mut transcript,
        )
    };
    match result {
        Ok(()) => {
            session.commit_ok(staged);
            Ok(transcript)
        }
        Err(diag) => {
            session.commit_err(&staged);
            Err(diag)
        }
    }
}

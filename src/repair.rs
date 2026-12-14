use crate::types::{json_escape, parse_keep_fields_policy};
use crate::verify_source;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRepairPayload {
    pub action: String,
    pub op: String,
    pub target_reg: String,
    pub target_arg: Option<String>,
    pub allowed_policies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDiagnosticJson {
    pub code: String,
    pub line: usize,
    pub repair: Option<ParsedRepairPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairStep {
    pub step: usize,
    pub error_code: String,
    pub action: String,
    pub inserted_line: String,
}

#[derive(Debug, Clone)]
pub struct RepairReport {
    pub repaired: bool,
    pub already_valid: bool,
    pub steps: Vec<RepairStep>,
    pub final_ir: String,
    pub final_error_code: Option<String>,
    pub final_error_message: Option<String>,
}

impl RepairReport {
    pub fn to_json(&self) -> String {
        let mut out = format!(
            "{{\"ok\":{},\"repaired\":{},\"already_valid\":{},\"steps_applied\":{},\"steps\":[",
            self.repaired,
            self.repaired,
            self.already_valid,
            self.steps.len()
        );
        for (i, s) in self.steps.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"step\":{},\"error_code\":\"{}\",\"action\":\"{}\",\"inserted_line\":\"{}\"}}",
                s.step,
                json_escape(&s.error_code),
                json_escape(&s.action),
                json_escape(&s.inserted_line)
            ));
        }
        out.push_str("],\"final_error_code\":");
        match &self.final_error_code {
            Some(c) => out.push_str(&format!("\"{}\"", json_escape(c))),
            None => out.push_str("null"),
        }
        out.push_str(",\"final_error_message\":");
        match &self.final_error_message {
            Some(m) => out.push_str(&format!("\"{}\"", json_escape(m))),
            None => out.push_str("null"),
        }
        out.push_str(",\"final_ir\":\"");
        out.push_str(&json_escape(&self.final_ir));
        out.push_str("\"}");
        out
    }
}

fn find_json_field_value<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{}\":", key);
    let pos = json.find(&needle)?;
    Some(json[pos + needle.len()..].trim_start())
}

fn parse_json_string_at(s: &str) -> Option<(String, &str)> {
    let bytes = s.as_bytes();
    if bytes.first().copied() != Some(b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                other => out.push(other as char),
            }
            i += 1;
        } else if b == b'"' {
            return Some((out, &s[i + 1..]));
        } else {
            let ch = s[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

fn parse_json_usize_at(s: &str) -> Option<usize> {
    let end = s
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    s[..end].parse().ok()
}

fn parse_json_string_array_at(s: &str) -> Option<Vec<String>> {
    let mut rest = s.strip_prefix('[')?.trim_start();
    let mut items = Vec::new();
    if rest.starts_with(']') {
        return Some(items);
    }
    loop {
        let (val, after) = parse_json_string_at(rest)?;
        items.push(val);
        rest = after.trim_start();
        if rest.starts_with(',') {
            rest = rest[1..].trim_start();
        } else if rest.starts_with(']') {
            return Some(items);
        } else {
            return None;
        }
    }
}

/// Parses ONLY the serialized `--format json` diagnostic string produced by `Diagnostic::to_json()`.
pub fn parse_diagnostic_json(json: &str) -> Option<ParsedDiagnosticJson> {
    let code_raw = find_json_field_value(json, "code")?;
    let (code, _) = parse_json_string_at(code_raw)?;
    let line_raw = find_json_field_value(json, "line")?;
    let line = parse_json_usize_at(line_raw)?;

    let repair_raw = find_json_field_value(json, "repair")?;
    let repair = if repair_raw.starts_with("null") {
        None
    } else if repair_raw.starts_with('{') {
        let (action, _) = parse_json_string_at(find_json_field_value(repair_raw, "action")?)?;
        let (op, _) = parse_json_string_at(find_json_field_value(repair_raw, "op")?)?;
        let (target_reg, _) =
            parse_json_string_at(find_json_field_value(repair_raw, "target_reg")?)?;
        let target_arg = match find_json_field_value(repair_raw, "target_arg") {
            Some(v) if v.starts_with('"') => Some(parse_json_string_at(v)?.0),
            _ => None,
        };
        let allowed_policies =
            parse_json_string_array_at(find_json_field_value(repair_raw, "allowed_policies")?)?;
        Some(ParsedRepairPayload {
            action,
            op,
            target_reg,
            target_arg,
            allowed_policies,
        })
    } else {
        None
    };

    Some(ParsedDiagnosticJson { code, line, repair })
}

fn collect_existing_regs(ir: &str) -> BTreeSet<String> {
    let mut regs = BTreeSet::new();
    for line in ir.lines() {
        for tok in line.split_whitespace() {
            if let Some(after_eq) = tok.split_once('=').map(|(_, v)| v) {
                if after_eq.starts_with('%') {
                    regs.insert(after_eq.to_string());
                }
            } else if tok.starts_with('%') {
                regs.insert(tok.to_string());
            }
        }
    }
    regs
}

fn allocate_fresh_reg(ir: &str, step_idx: usize) -> String {
    let existing = collect_existing_regs(ir);
    let mut n = step_idx;
    loop {
        let candidate = format!("%fix_{}", n);
        if !existing.contains(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

fn rewrite_call_arg_token(line: &str, target_arg: Option<&str>, old_reg: &str, new_reg: &str) -> Option<String> {
    let mut changed = false;
    let tokens: Vec<String> = line
        .split_whitespace()
        .map(|tok| {
            if let Some((k, v)) = tok.split_once('=') {
                let arg_matches = target_arg.map(|a| a == k).unwrap_or(true);
                if arg_matches && v == old_reg && !changed {
                    changed = true;
                    return format!("{}={}", k, new_reg);
                }
            }
            tok.to_string()
        })
        .collect();
    if changed {
        Some(tokens.join(" "))
    } else {
        None
    }
}

fn apply_json_repair(
    ir: &str,
    parsed: &ParsedDiagnosticJson,
    step_idx: usize,
) -> Option<(String, RepairStep)> {
    let payload = parsed.repair.as_ref()?;
    let policy = payload.allowed_policies.first()?;
    let fresh_reg = allocate_fresh_reg(ir, step_idx);
    let mut lines: Vec<String> = ir.lines().map(|l| l.to_string()).collect();

    if payload.action == "insert_before_call" {
        if parsed.line == 0 || parsed.line > lines.len() {
            return None;
        }
        let call_idx = parsed.line - 1;
        let leading_ws: String = lines[call_idx]
            .chars()
            .take_while(|c| c.is_ascii_whitespace())
            .collect();
        let updated_call = rewrite_call_arg_token(
            &lines[call_idx],
            payload.target_arg.as_deref(),
            &payload.target_reg,
            &fresh_reg,
        )?;
        let inserted = format!("{} = {} {} {}", fresh_reg, payload.op, payload.target_reg, policy);
        lines[call_idx] = format!("{}{}", leading_ws, updated_call);
        lines.insert(call_idx, format!("{}{}", leading_ws, inserted));
        let mut next_ir = lines.join("\n");
        if ir.ends_with('\n') {
            next_ir.push('\n');
        }
        return Some((
            next_ir,
            RepairStep {
                step: step_idx + 1,
                error_code: parsed.code.clone(),
                action: payload.action.clone(),
                inserted_line: inserted,
            },
        ));
    }

    if payload.action == "redact_source_record" {
        let kept_fields = parse_keep_fields_policy(policy)?;
        let def_idx = lines.iter().position(|l| {
            let trimmed = l.trim_start();
            trimmed
                .strip_prefix(&payload.target_reg)
                .map(|rest| rest.trim_start().starts_with('='))
                .unwrap_or(false)
        })?;

        let inserted = format!("{} = {} {} {}", fresh_reg, payload.op, payload.target_reg, policy);
        let mut rewrote_any = false;
        for line in lines.iter_mut().skip(def_idx + 1) {
            let trimmed = line.trim();
            if let Some((lhs, rhs)) = trimmed.split_once('=') {
                let rhs_parts: Vec<&str> = rhs.split_whitespace().collect();
                if rhs_parts.len() == 3
                    && rhs_parts[0] == "@get"
                    && rhs_parts[1] == payload.target_reg
                    && kept_fields.iter().any(|f| f == rhs_parts[2])
                {
                    *line = format!("{} = @get {} {}", lhs.trim(), fresh_reg, rhs_parts[2]);
                    rewrote_any = true;
                }
            }
        }
        if !rewrote_any {
            return None;
        }
        lines.insert(def_idx + 1, inserted.clone());
        let mut next_ir = lines.join("\n");
        if ir.ends_with('\n') {
            next_ir.push('\n');
        }
        return Some((
            next_ir,
            RepairStep {
                step: step_idx + 1,
                error_code: parsed.code.clone(),
                action: payload.action.clone(),
                inserted_line: inserted,
            },
        ));
    }

    None
}

/// Deterministic, offline self-repair loop driven strictly by serialized JSON diagnostic payloads.
/// Re-verifies after every patch and refuses to alter unfixable programs (`repair: null`).
pub fn repair_source(ir_src: &str, manifest_src: &str, max_steps: usize) -> RepairReport {
    let mut current_ir = ir_src.to_string();
    let mut steps = Vec::new();
    let limit = max_steps.max(1);

    for step_idx in 0..=limit {
        match verify_source(&current_ir, manifest_src) {
            Ok(_) => {
                return RepairReport {
                    repaired: true,
                    already_valid: step_idx == 0,
                    steps,
                    final_ir: current_ir,
                    final_error_code: None,
                    final_error_message: None,
                };
            }
            Err(diag) => {
                if step_idx == limit {
                    return RepairReport {
                        repaired: false,
                        already_valid: false,
                        steps,
                        final_ir: current_ir,
                        final_error_code: Some(diag.code.to_string()),
                        final_error_message: Some(diag.message),
                    };
                }
                let diag_json = diag.to_json();
                let parsed = match parse_diagnostic_json(&diag_json) {
                    Some(p) => p,
                    None => {
                        return RepairReport {
                            repaired: false,
                            already_valid: false,
                            steps,
                            final_ir: current_ir,
                            final_error_code: Some(diag.code.to_string()),
                            final_error_message: Some(diag.message),
                        };
                    }
                };
                match apply_json_repair(&current_ir, &parsed, step_idx) {
                    Some((next_ir, step)) => {
                        current_ir = next_ir;
                        steps.push(step);
                    }
                    None => {
                        return RepairReport {
                            repaired: false,
                            already_valid: false,
                            steps,
                            final_ir: current_ir,
                            final_error_code: Some(diag.code.to_string()),
                            final_error_message: Some(diag.message),
                        };
                    }
                }
            }
        }
    }

    unreachable!()
}

use crate::json::parse_json;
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

/// Strictly parses the serialized `--format json` diagnostic emitted by `Diagnostic::to_json()`
/// using the RFC 8259 / I-JSON recursive-descent parser (`crate::json::parse_json`).
/// Immune to substring spoofing inside `message` or `help` fields and rejects duplicate keys.
pub fn parse_diagnostic_json(json: &str) -> Option<ParsedDiagnosticJson> {
    let root = parse_json(json).ok()?;
    let obj = root.as_object()?;
    let code = obj.get("code")?.as_str()?.to_string();
    let line = obj.get("line")?.as_usize()?;

    let repair_val = obj.get("repair")?;
    let repair = if repair_val.is_null() {
        None
    } else {
        let robj = repair_val.as_object()?;
        let action = robj.get("action")?.as_str()?.to_string();
        let op = robj.get("op")?.as_str()?.to_string();
        let target_reg = robj.get("target_reg")?.as_str()?.to_string();
        let target_arg = match robj.get("target_arg") {
            Some(v) if !v.is_null() => Some(v.as_str()?.to_string()),
            _ => None,
        };
        let pol_arr = robj.get("allowed_policies")?.as_array()?;
        let mut allowed_policies = Vec::with_capacity(pol_arr.len());
        for item in pol_arr {
            allowed_policies.push(item.as_str()?.to_string());
        }
        Some(ParsedRepairPayload {
            action,
            op,
            target_reg,
            target_arg,
            allowed_policies,
        })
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

fn rewrite_call_arg_token(
    line: &str,
    target_arg: Option<&str>,
    old_reg: &str,
    new_reg: &str,
) -> Option<String> {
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
            let is_assign = trimmed
                .strip_prefix(&payload.target_reg)
                .map(|rest| rest.trim_start().starts_with('='))
                .unwrap_or(false);
            let is_loop_item = trimmed
                .strip_prefix("@for_each ")
                .and_then(|rest| rest.split_whitespace().next())
                .map(|tok| tok == payload.target_reg)
                .unwrap_or(false);
            is_assign || is_loop_item
        })?;

        let is_loop_header = lines[def_idx].trim_start().starts_with("@for_each ");
        let base_ws: String = lines[def_idx]
            .chars()
            .take_while(|c| c.is_ascii_whitespace())
            .collect();
        let insert_ws = if is_loop_header {
            format!("{}  ", base_ws)
        } else {
            base_ws
        };
        let inserted = format!("{} = {} {} {}", fresh_reg, payload.op, payload.target_reg, policy);
        let mut rewrote_any = false;
        for line in lines.iter_mut().skip(def_idx + 1) {
            let line_ws: String = line
                .chars()
                .take_while(|c| c.is_ascii_whitespace())
                .collect();
            let trimmed = line.trim();
            if let Some((lhs, rhs)) = trimmed.split_once('=') {
                let rhs_parts: Vec<&str> = rhs.split_whitespace().collect();
                if rhs_parts.len() == 3
                    && rhs_parts[0] == "@get"
                    && rhs_parts[1] == payload.target_reg
                    && kept_fields.iter().any(|f| f == rhs_parts[2])
                {
                    *line = format!(
                        "{}{} = @get {} {}",
                        line_ws,
                        lhs.trim(),
                        fresh_reg,
                        rhs_parts[2]
                    );
                    rewrote_any = true;
                }
            }
        }
        if !rewrote_any {
            return None;
        }
        lines.insert(def_idx + 1, format!("{}{}", insert_ws, inserted));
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

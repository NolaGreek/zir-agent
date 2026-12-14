use crate::checker::{check_program, CheckedProgram};
use crate::ir::{CapUse, Instruction, Op, Program, MAX_CONTROL_DEPTH, MAX_LOOP_DEPTH};
use crate::json::{parse_json, JsonValue};
use crate::manifest::{parse_manifest, Fixtures};
use crate::types::{json_escape, Diagnostic};
use std::collections::BTreeMap;

pub const PLAN_SCHEMA_VERSION: &str = "zir-plan/v1";

/// Pure nesting bound gate shared by the JSON plan compiler and verified exhaustively by Kani.
pub fn check_plan_nesting(control_depth: usize, loop_depth: usize) -> Result<(), &'static str> {
    if loop_depth > MAX_LOOP_DEPTH || control_depth > MAX_CONTROL_DEPTH {
        Err("E_NESTING_LIMIT")
    } else {
        Ok(())
    }
}

fn valid_ident_tail(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn validate_cap_id(s: &str, step: usize) -> Result<String, Diagnostic> {
    match s.strip_prefix('$') {
        Some(tail) if valid_ident_tail(tail) => Ok(s.to_string()),
        _ => Err(Diagnostic::new(
            "E_PLAN_SCHEMA",
            step,
            format!("invalid capability identifier '{}'; expected '$name'", s),
        )),
    }
}

fn validate_reg_id(s: &str, step: usize) -> Result<String, Diagnostic> {
    match s.strip_prefix('%') {
        Some(tail) if valid_ident_tail(tail) => Ok(s.to_string()),
        _ => Err(Diagnostic::new(
            "E_PLAN_SCHEMA",
            step,
            format!("invalid SSA register '{}'; expected '%id'", s),
        )),
    }
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
    step: usize,
) -> Result<(), Diagnostic> {
    for key in obj.keys() {
        if !allowed.iter().any(|a| a == key) {
            return Err(Diagnostic::new(
                "E_PLAN_SCHEMA",
                step,
                format!(
                    "unexpected field '{}' in {} (additionalProperties: false)",
                    key, context
                ),
            ));
        }
    }
    Ok(())
}

fn require_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
    step: usize,
) -> Result<&'a str, Diagnostic> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            Diagnostic::new(
                "E_PLAN_SCHEMA",
                step,
                format!("missing or non-string required field '{}' in {}", key, context),
            )
        })
}

fn compile_steps(
    items: &[JsonValue],
    control_depth: usize,
    loop_depth: usize,
    step_counter: &mut usize,
) -> Result<Vec<Instruction>, Diagnostic> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        *step_counter += 1;
        let step_no = *step_counter;
        let obj = item.as_object().ok_or_else(|| {
            Diagnostic::new(
                "E_PLAN_SCHEMA",
                step_no,
                "each plan step must be a JSON object",
            )
        })?;
        let op_name = require_str(obj, "op", "step", step_no)?;

        match op_name {
            "read" => {
                reject_unknown_keys(obj, &["op", "dst", "cap"], "read step", step_no)?;
                let dst = validate_reg_id(require_str(obj, "dst", "read step", step_no)?, step_no)?;
                let cap_id =
                    validate_cap_id(require_str(obj, "cap", "read step", step_no)?, step_no)?;
                out.push(Instruction {
                    dst: Some(dst),
                    op: Op::Read { cap_id },
                    line: step_no,
                });
            }
            "const" => {
                reject_unknown_keys(obj, &["op", "dst", "value"], "const step", step_no)?;
                let dst =
                    validate_reg_id(require_str(obj, "dst", "const step", step_no)?, step_no)?;
                let value = require_str(obj, "value", "const step", step_no)?.to_string();
                out.push(Instruction {
                    dst: Some(dst),
                    op: Op::Const { value },
                    line: step_no,
                });
            }
            "get" => {
                reject_unknown_keys(obj, &["op", "dst", "src", "field"], "get step", step_no)?;
                let dst = validate_reg_id(require_str(obj, "dst", "get step", step_no)?, step_no)?;
                let src = validate_reg_id(require_str(obj, "src", "get step", step_no)?, step_no)?;
                let field = require_str(obj, "field", "get step", step_no)?;
                if !valid_ident_tail(field) {
                    return Err(Diagnostic::new(
                        "E_PLAN_SCHEMA",
                        step_no,
                        format!("invalid record field identifier '{}'", field),
                    ));
                }
                out.push(Instruction {
                    dst: Some(dst),
                    op: Op::Get {
                        src,
                        field: field.to_string(),
                    },
                    line: step_no,
                });
            }
            "fmt" => {
                reject_unknown_keys(obj, &["op", "dst", "template", "args"], "fmt step", step_no)?;
                let dst = validate_reg_id(require_str(obj, "dst", "fmt step", step_no)?, step_no)?;
                let template = require_str(obj, "template", "fmt step", step_no)?.to_string();
                let mut reg_args = Vec::new();
                if let Some(args_val) = obj.get("args") {
                    let arr = args_val.as_array().ok_or_else(|| {
                        Diagnostic::new(
                            "E_PLAN_SCHEMA",
                            step_no,
                            "'args' in fmt step must be an array of '%reg' strings",
                        )
                    })?;
                    for el in arr {
                        let s = el.as_str().ok_or_else(|| {
                            Diagnostic::new(
                                "E_PLAN_SCHEMA",
                                step_no,
                                "every item in fmt 'args' must be a '%reg' string",
                            )
                        })?;
                        reg_args.push(validate_reg_id(s, step_no)?);
                    }
                }
                out.push(Instruction {
                    dst: Some(dst),
                    op: Op::Fmt {
                        template,
                        args: reg_args,
                    },
                    line: step_no,
                });
            }
            "select_eq" => {
                reject_unknown_keys(
                    obj,
                    &["op", "dst", "lhs", "rhs", "on_true", "on_false"],
                    "select_eq step",
                    step_no,
                )?;
                let dst =
                    validate_reg_id(require_str(obj, "dst", "select_eq step", step_no)?, step_no)?;
                let lhs =
                    validate_reg_id(require_str(obj, "lhs", "select_eq step", step_no)?, step_no)?;
                let rhs =
                    validate_reg_id(require_str(obj, "rhs", "select_eq step", step_no)?, step_no)?;
                let on_true = validate_reg_id(
                    require_str(obj, "on_true", "select_eq step", step_no)?,
                    step_no,
                )?;
                let on_false = validate_reg_id(
                    require_str(obj, "on_false", "select_eq step", step_no)?,
                    step_no,
                )?;
                out.push(Instruction {
                    dst: Some(dst),
                    op: Op::SelectEq {
                        lhs,
                        rhs,
                        on_true,
                        on_false,
                    },
                    line: step_no,
                });
            }
            "redact" => {
                reject_unknown_keys(obj, &["op", "dst", "src", "policy"], "redact step", step_no)?;
                let dst =
                    validate_reg_id(require_str(obj, "dst", "redact step", step_no)?, step_no)?;
                let src =
                    validate_reg_id(require_str(obj, "src", "redact step", step_no)?, step_no)?;
                let policy_id = require_str(obj, "policy", "redact step", step_no)?.to_string();
                out.push(Instruction {
                    dst: Some(dst),
                    op: Op::Redact { src, policy_id },
                    line: step_no,
                });
            }
            "validate" => {
                reject_unknown_keys(
                    obj,
                    &["op", "dst", "src", "policy"],
                    "validate step",
                    step_no,
                )?;
                let dst =
                    validate_reg_id(require_str(obj, "dst", "validate step", step_no)?, step_no)?;
                let src =
                    validate_reg_id(require_str(obj, "src", "validate step", step_no)?, step_no)?;
                let policy_id = require_str(obj, "policy", "validate step", step_no)?.to_string();
                out.push(Instruction {
                    dst: Some(dst),
                    op: Op::Validate { src, policy_id },
                    line: step_no,
                });
            }
            "call" => {
                reject_unknown_keys(obj, &["op", "cap", "args"], "call step", step_no)?;
                let cap_id =
                    validate_cap_id(require_str(obj, "cap", "call step", step_no)?, step_no)?;
                let args_obj = obj
                    .get("args")
                    .and_then(|v| v.as_object())
                    .ok_or_else(|| {
                        Diagnostic::new(
                            "E_PLAN_SCHEMA",
                            step_no,
                            "missing or non-object required field 'args' in call step",
                        )
                    })?;
                let mut kv_args = Vec::with_capacity(args_obj.len());
                for (k, v) in args_obj {
                    if !valid_ident_tail(k) {
                        return Err(Diagnostic::new(
                            "E_PLAN_SCHEMA",
                            step_no,
                            format!("invalid call argument name '{}'", k),
                        ));
                    }
                    let reg_str = v.as_str().ok_or_else(|| {
                        Diagnostic::new(
                            "E_PLAN_SCHEMA",
                            step_no,
                            format!("call argument '{}' must be a '%reg' string", k),
                        )
                    })?;
                    kv_args.push((k.clone(), validate_reg_id(reg_str, step_no)?));
                }
                out.push(Instruction {
                    dst: None,
                    op: Op::Call {
                        cap_id,
                        args: kv_args,
                    },
                    line: step_no,
                });
            }
            "if_eq" => {
                reject_unknown_keys(
                    obj,
                    &["op", "lhs", "rhs", "then", "else"],
                    "if_eq step",
                    step_no,
                )?;
                let next_depth = control_depth + 1;
                if let Err(code) = check_plan_nesting(next_depth, loop_depth) {
                    return Err(Diagnostic::new(
                        code,
                        step_no,
                        format!(
                            "control-flow nesting depth exceeds maximum allowed depth of {}",
                            MAX_CONTROL_DEPTH
                        ),
                    ));
                }
                let lhs =
                    validate_reg_id(require_str(obj, "lhs", "if_eq step", step_no)?, step_no)?;
                let rhs =
                    validate_reg_id(require_str(obj, "rhs", "if_eq step", step_no)?, step_no)?;
                let then_arr = obj
                    .get("then")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| {
                        Diagnostic::new(
                            "E_PLAN_SCHEMA",
                            step_no,
                            "missing or non-array required field 'then' in if_eq step",
                        )
                    })?;
                let then_body = compile_steps(then_arr, next_depth, loop_depth, step_counter)?;
                let (else_body, else_line) = if let Some(else_val) = obj.get("else") {
                    let else_arr = else_val.as_array().ok_or_else(|| {
                        Diagnostic::new(
                            "E_PLAN_SCHEMA",
                            step_no,
                            "optional field 'else' in if_eq step must be an array",
                        )
                    })?;
                    let body = compile_steps(else_arr, next_depth, loop_depth, step_counter)?;
                    (body, Some(step_no))
                } else {
                    (Vec::new(), None)
                };
                out.push(Instruction {
                    dst: None,
                    op: Op::IfEq {
                        lhs,
                        rhs,
                        then_body,
                        else_body,
                        else_line,
                    },
                    line: step_no,
                });
            }
            "for_each" => {
                reject_unknown_keys(
                    obj,
                    &["op", "item", "list", "body"],
                    "for_each step",
                    step_no,
                )?;
                let next_depth = control_depth + 1;
                let next_loop = loop_depth + 1;
                if let Err(code) = check_plan_nesting(next_depth, next_loop) {
                    return Err(Diagnostic::new(
                        code,
                        step_no,
                        format!(
                            "for_each nesting exceeds limits (MAX_LOOP_DEPTH = {}, MAX_CONTROL_DEPTH = {})",
                            MAX_LOOP_DEPTH, MAX_CONTROL_DEPTH
                        ),
                    ));
                }
                let item_reg =
                    validate_reg_id(require_str(obj, "item", "for_each step", step_no)?, step_no)?;
                let list_reg =
                    validate_reg_id(require_str(obj, "list", "for_each step", step_no)?, step_no)?;
                let body_arr = obj
                    .get("body")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| {
                        Diagnostic::new(
                            "E_PLAN_SCHEMA",
                            step_no,
                            "missing or non-array required field 'body' in for_each step",
                        )
                    })?;
                let body = compile_steps(body_arr, next_depth, next_loop, step_counter)?;
                out.push(Instruction {
                    dst: None,
                    op: Op::ForEach {
                        item_reg,
                        list_reg,
                        body,
                    },
                    line: step_no,
                });
            }
            other => {
                return Err(Diagnostic::new(
                    "E_UNKNOWN_OP",
                    step_no,
                    format!("unknown JSON plan opcode '{}'", other),
                )
                .with_help(
                    "allowed plan opcodes: read, const, get, fmt, select_eq, redact, validate, call, if_eq, for_each",
                ));
            }
        }
    }
    Ok(out)
}

/// Strictly compiles a parsed `JsonValue` tool plan (`schema_version = "zir-plan/v1"`)
/// directly into an `ir::Program` AST so `checker::check_program` remains the single IFC core.
/// Rejects unknown keys (`additionalProperties: false`) so plans cannot smuggle security labels.
pub fn compile_json_plan_value(root: &JsonValue) -> Result<Program, Diagnostic> {
    let obj = root.as_object().ok_or_else(|| {
        Diagnostic::new("E_PLAN_SCHEMA", 0, "JSON tool plan root must be an object")
    })?;
    reject_unknown_keys(obj, &["schema_version", "uses", "steps"], "plan root", 0)?;

    let version = require_str(obj, "schema_version", "plan root", 0)?;
    if version != PLAN_SCHEMA_VERSION {
        return Err(Diagnostic::new(
            "E_PLAN_SCHEMA",
            0,
            format!(
                "unsupported plan schema_version '{}'; expected '{}'",
                version, PLAN_SCHEMA_VERSION
            ),
        ));
    }

    let uses_obj = obj
        .get("uses")
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            Diagnostic::new(
                "E_PLAN_SCHEMA",
                0,
                "missing or non-object required field 'uses' in plan root",
            )
        })?;

    let mut uses = Vec::with_capacity(uses_obj.len());
    for (raw_cap_id, val) in uses_obj {
        let cap_id = validate_cap_id(raw_cap_id, 0)?;
        let manifest_name = val.as_str().ok_or_else(|| {
            Diagnostic::new(
                "E_PLAN_SCHEMA",
                0,
                format!("capability binding '{}' must map to a string capability name", raw_cap_id),
            )
        })?;
        if manifest_name.is_empty() || manifest_name.contains(char::is_whitespace) {
            return Err(Diagnostic::new(
                "E_PLAN_SCHEMA",
                0,
                format!("invalid manifest capability name '{}'", manifest_name),
            ));
        }
        uses.push(CapUse {
            cap_id,
            manifest_name: manifest_name.to_string(),
            line: 0,
        });
    }

    let steps_arr = obj
        .get("steps")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            Diagnostic::new(
                "E_PLAN_SCHEMA",
                0,
                "missing or non-array required field 'steps' in plan root",
            )
        })?;

    let mut step_counter = 0usize;
    let instructions = compile_steps(steps_arr, 0, 0, &mut step_counter)?;

    Ok(Program { uses, instructions })
}

/// Parses a raw RFC 8259 / I-JSON tool plan string and compiles it into `ir::Program`.
pub fn parse_json_plan(plan_json: &str) -> Result<Program, Diagnostic> {
    let val = parse_json(plan_json)
        .map_err(|e| Diagnostic::new("E_PLAN_JSON", 0, e.to_string()))?;
    compile_json_plan_value(&val)
}

/// Parses a host capability manifest TOML and a JSON tool plan, running full 2-axis IFC + `pc`-taint verification.
pub fn verify_json_plan(plan_json: &str, manifest_src: &str) -> Result<CheckedProgram, Diagnostic> {
    let manifest = parse_manifest(manifest_src)?;
    let prog = parse_json_plan(plan_json)?;
    check_program(&prog, &manifest)
}

fn parse_flat_record_object(
    obj: &BTreeMap<String, JsonValue>,
    cap_name: &str,
) -> Result<BTreeMap<String, String>, Diagnostic> {
    let mut rec = BTreeMap::new();
    for (k, v) in obj {
        let s = v.as_str().ok_or_else(|| {
            Diagnostic::new(
                "E_FIXTURE",
                0,
                format!(
                    "fixture '{}' field '{}' must be a JSON string (silent type coercion is forbidden)",
                    cap_name, k
                ),
            )
        })?;
        rec.insert(k.clone(), s.to_string());
    }
    Ok(rec)
}

/// Strictly converts a parsed `JsonValue` into offline `Fixtures`:
/// - `{ "cap.src.x": { "field": "str" } }` -> `Fixtures.records`
/// - `{ "cap.src.batch": [ { "field": "str" }, ... ] }` -> `Fixtures.lists`
/// Rejects any non-string field value (numbers, booleans, nulls, nested objects/arrays) with `E_FIXTURE`.
pub fn parse_json_fixtures_value(root: &JsonValue) -> Result<Fixtures, Diagnostic> {
    let obj = root.as_object().ok_or_else(|| {
        Diagnostic::new("E_FIXTURE", 0, "JSON fixtures root must be an object")
    })?;
    let mut records = BTreeMap::new();
    let mut lists = BTreeMap::new();

    for (cap_name, val) in obj {
        match val {
            JsonValue::Object(map) => {
                records.insert(cap_name.clone(), parse_flat_record_object(map, cap_name)?);
            }
            JsonValue::Array(items) => {
                let mut vec = Vec::with_capacity(items.len());
                for (idx, item) in items.iter().enumerate() {
                    let map = item.as_object().ok_or_else(|| {
                        Diagnostic::new(
                            "E_FIXTURE",
                            0,
                            format!(
                                "list fixture '{}' element [{}] must be a flat JSON object",
                                cap_name, idx
                            ),
                        )
                    })?;
                    vec.push(parse_flat_record_object(map, cap_name)?);
                }
                lists.insert(cap_name.clone(), vec);
            }
            _ => {
                return Err(Diagnostic::new(
                    "E_FIXTURE",
                    0,
                    format!(
                        "fixture '{}' must be a JSON object (Record) or array of objects (List<Record>)",
                        cap_name
                    ),
                ));
            }
        }
    }

    Ok(Fixtures { records, lists })
}

/// Parses a raw RFC 8259 / I-JSON fixtures document into `Fixtures` with zero silent type coercion.
pub fn parse_json_fixtures(src: &str) -> Result<Fixtures, Diagnostic> {
    let val = parse_json(src).map_err(|e| Diagnostic::new("E_FIXTURE", 0, e.to_string()))?;
    parse_json_fixtures_value(&val)
}


fn serialize_steps_json(steps: &[Instruction], out: &mut String) {
    out.push('[');
    for (idx, inst) in steps.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        match &inst.op {
            Op::Read { cap_id } => {
                let dst = inst.dst.as_deref().unwrap_or("");
                out.push_str(&format!(
                    "{{\"op\":\"read\",\"dst\":\"{}\",\"cap\":\"{}\"}}",
                    json_escape(dst),
                    json_escape(cap_id)
                ));
            }
            Op::Const { value } => {
                let dst = inst.dst.as_deref().unwrap_or("");
                out.push_str(&format!(
                    "{{\"op\":\"const\",\"dst\":\"{}\",\"value\":\"{}\"}}",
                    json_escape(dst),
                    json_escape(value)
                ));
            }
            Op::Get { src, field } => {
                let dst = inst.dst.as_deref().unwrap_or("");
                out.push_str(&format!(
                    "{{\"op\":\"get\",\"dst\":\"{}\",\"src\":\"{}\",\"field\":\"{}\"}}",
                    json_escape(dst),
                    json_escape(src),
                    json_escape(field)
                ));
            }
            Op::Fmt { template, args } => {
                let dst = inst.dst.as_deref().unwrap_or("");
                out.push_str(&format!(
                    "{{\"op\":\"fmt\",\"dst\":\"{}\",\"template\":\"{}\",\"args\":[",
                    json_escape(dst),
                    json_escape(template)
                ));
                for (i, a) in args.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push('"');
                    out.push_str(&json_escape(a));
                    out.push('"');
                }
                out.push_str("]}");
            }
            Op::SelectEq {
                lhs,
                rhs,
                on_true,
                on_false,
            } => {
                let dst = inst.dst.as_deref().unwrap_or("");
                out.push_str(&format!(
                    "{{\"op\":\"select_eq\",\"dst\":\"{}\",\"lhs\":\"{}\",\"rhs\":\"{}\",\"on_true\":\"{}\",\"on_false\":\"{}\"}}",
                    json_escape(dst),
                    json_escape(lhs),
                    json_escape(rhs),
                    json_escape(on_true),
                    json_escape(on_false)
                ));
            }
            Op::Redact { src, policy_id } => {
                let dst = inst.dst.as_deref().unwrap_or("");
                out.push_str(&format!(
                    "{{\"op\":\"redact\",\"dst\":\"{}\",\"src\":\"{}\",\"policy\":\"{}\"}}",
                    json_escape(dst),
                    json_escape(src),
                    json_escape(policy_id)
                ));
            }
            Op::Validate { src, policy_id } => {
                let dst = inst.dst.as_deref().unwrap_or("");
                out.push_str(&format!(
                    "{{\"op\":\"validate\",\"dst\":\"{}\",\"src\":\"{}\",\"policy\":\"{}\"}}",
                    json_escape(dst),
                    json_escape(src),
                    json_escape(policy_id)
                ));
            }
            Op::Call { cap_id, args } => {
                out.push_str(&format!(
                    "{{\"op\":\"call\",\"cap\":\"{}\",\"args\":{{",
                    json_escape(cap_id)
                ));
                for (i, (k, v)) in args.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&format!("\"{}\":\"{}\"", json_escape(k), json_escape(v)));
                }
                out.push_str("}}");
            }
            Op::IfEq {
                lhs,
                rhs,
                then_body,
                else_body,
                else_line,
            } => {
                out.push_str(&format!(
                    "{{\"op\":\"if_eq\",\"lhs\":\"{}\",\"rhs\":\"{}\",\"then\":",
                    json_escape(lhs),
                    json_escape(rhs)
                ));
                serialize_steps_json(then_body, out);
                if !else_body.is_empty() || else_line.is_some() {
                    out.push_str(",\"else\":");
                    serialize_steps_json(else_body, out);
                }
                out.push('}');
            }
            Op::ForEach {
                item_reg,
                list_reg,
                body,
            } => {
                out.push_str(&format!(
                    "{{\"op\":\"for_each\",\"item\":\"{}\",\"list\":\"{}\",\"body\":",
                    json_escape(item_reg),
                    json_escape(list_reg)
                ));
                serialize_steps_json(body, out);
                out.push('}');
            }
        }
    }
    out.push(']');
}

/// Deterministically serializes an `ir::Program` AST into a strict `zir-plan/v1` JSON string.
/// Used by callers wanting to round-trip `.zir` programs and by the `.zir` <-> `zir-plan/v1`
/// differential parity suite.
pub fn ir_to_json_plan(prog: &Program) -> String {
    let mut out = String::new();
    out.push_str("{\"schema_version\":\"");
    out.push_str(PLAN_SCHEMA_VERSION);
    out.push_str("\",\"uses\":{");
    for (idx, u) in prog.uses.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "\"{}\":\"{}\"",
            json_escape(&u.cap_id),
            json_escape(&u.manifest_name)
        ));
    }
    out.push_str("},\"steps\":");
    serialize_steps_json(&prog.instructions, &mut out);
    out.push('}');
    out
}

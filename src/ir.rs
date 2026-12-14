use crate::types::Diagnostic;

pub const MAX_IF_DEPTH: usize = 4;
pub const MAX_CONTROL_DEPTH: usize = 4;
pub const MAX_LOOP_DEPTH: usize = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapUse {
    pub cap_id: String,
    pub manifest_name: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Read {
        cap_id: String,
    },
    Const {
        value: String,
    },
    Get {
        src: String,
        field: String,
    },
    Fmt {
        template: String,
        args: Vec<String>,
    },
    SelectEq {
        lhs: String,
        rhs: String,
        on_true: String,
        on_false: String,
    },
    Redact {
        src: String,
        policy_id: String,
    },
    Validate {
        src: String,
        policy_id: String,
    },
    Call {
        cap_id: String,
        args: Vec<(String, String)>,
    },
    IfEq {
        lhs: String,
        rhs: String,
        then_body: Vec<Instruction>,
        else_body: Vec<Instruction>,
        else_line: Option<usize>,
    },
    ForEach {
        item_reg: String,
        list_reg: String,
        body: Vec<Instruction>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub dst: Option<String>,
    pub op: Op,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub uses: Vec<CapUse>,
    pub instructions: Vec<Instruction>,
}

struct OpenIfFrame {
    lhs: String,
    rhs: String,
    if_line: usize,
    else_line: Option<usize>,
    in_else: bool,
    then_body: Vec<Instruction>,
    else_body: Vec<Instruction>,
}

struct OpenForEachFrame {
    item_reg: String,
    list_reg: String,
    loop_line: usize,
    body: Vec<Instruction>,
}

enum OpenBlockFrame {
    If(OpenIfFrame),
    ForEach(OpenForEachFrame),
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes {
            return &line[..idx];
        }
    }
    line
}

fn valid_ident_tail(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn validate_cap_id(s: &str, line: usize) -> Result<String, Diagnostic> {
    match s.strip_prefix('$') {
        Some(tail) if valid_ident_tail(tail) => Ok(s.to_string()),
        _ => Err(Diagnostic::new(
            "E_SYNTAX",
            line,
            format!("invalid capability identifier '{}'; expected '$name'", s),
        )),
    }
}

fn validate_reg_id(s: &str, line: usize) -> Result<String, Diagnostic> {
    match s.strip_prefix('%') {
        Some(tail) if valid_ident_tail(tail) => Ok(s.to_string()),
        _ => Err(Diagnostic::new(
            "E_SYNTAX",
            line,
            format!("invalid SSA register '{}'; expected '%id'", s),
        )),
    }
}

fn tokenize_args(s: &str, line: usize) -> Result<Vec<String>, Diagnostic> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut depth: usize = 0;

    for ch in s.chars() {
        if in_quotes {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_quotes = true;
                cur.push(ch);
            }
            '(' => {
                depth += 1;
                cur.push(ch);
            }
            ')' => {
                if depth == 0 {
                    return Err(Diagnostic::new(
                        "E_SYNTAX",
                        line,
                        "unmatched ')' in instruction arguments",
                    ));
                }
                depth -= 1;
                cur.push(ch);
            }
            c if c.is_ascii_whitespace() && depth == 0 => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if in_quotes {
        return Err(Diagnostic::new(
            "E_SYNTAX",
            line,
            "unterminated string literal",
        ));
    }
    if depth != 0 {
        return Err(Diagnostic::new(
            "E_SYNTAX",
            line,
            "unclosed '(' in instruction arguments",
        ));
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn unquote_string(raw: &str, line: usize) -> Result<String, Diagnostic> {
    let inner = raw
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .ok_or_else(|| {
            Diagnostic::new(
                "E_SYNTAX",
                line,
                format!("expected quoted string literal, got '{}'", raw),
            )
        })?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    return Err(Diagnostic::new(
                        "E_SYNTAX",
                        line,
                        format!("unsupported escape sequence '\\{}'", other),
                    ))
                }
                None => {
                    return Err(Diagnostic::new(
                        "E_SYNTAX",
                        line,
                        "trailing backslash in string literal",
                    ))
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn expect_arity(
    op_name: &str,
    args: &[String],
    expected: usize,
    line: usize,
) -> Result<(), Diagnostic> {
    if args.len() != expected {
        return Err(Diagnostic::new(
            "E_SYNTAX",
            line,
            format!(
                "{} expects {} argument(s), got {}",
                op_name,
                expected,
                args.len()
            ),
        ));
    }
    Ok(())
}

fn parse_op(op_name: &str, args: &[String], line: usize) -> Result<Op, Diagnostic> {
    match op_name {
        "@read" => {
            expect_arity(op_name, args, 1, line)?;
            Ok(Op::Read {
                cap_id: validate_cap_id(&args[0], line)?,
            })
        }
        "@const" => {
            expect_arity(op_name, args, 1, line)?;
            Ok(Op::Const {
                value: unquote_string(&args[0], line)?,
            })
        }
        "@get" => {
            expect_arity(op_name, args, 2, line)?;
            let src = validate_reg_id(&args[0], line)?;
            let field = &args[1];
            if !valid_ident_tail(field) {
                return Err(Diagnostic::new(
                    "E_SYNTAX",
                    line,
                    format!("invalid record field identifier '{}'", field),
                ));
            }
            Ok(Op::Get {
                src,
                field: field.clone(),
            })
        }
        "@fmt" => {
            if args.is_empty() {
                return Err(Diagnostic::new(
                    "E_SYNTAX",
                    line,
                    "@fmt expects a template string followed by zero or more registers",
                ));
            }
            let template = unquote_string(&args[0], line)?;
            let mut reg_args = Vec::new();
            for raw_reg in &args[1..] {
                reg_args.push(validate_reg_id(raw_reg, line)?);
            }
            Ok(Op::Fmt {
                template,
                args: reg_args,
            })
        }
        "@select_eq" => {
            expect_arity(op_name, args, 4, line)?;
            Ok(Op::SelectEq {
                lhs: validate_reg_id(&args[0], line)?,
                rhs: validate_reg_id(&args[1], line)?,
                on_true: validate_reg_id(&args[2], line)?,
                on_false: validate_reg_id(&args[3], line)?,
            })
        }
        "@redact" => {
            expect_arity(op_name, args, 2, line)?;
            Ok(Op::Redact {
                src: validate_reg_id(&args[0], line)?,
                policy_id: args[1].clone(),
            })
        }
        "@validate" => {
            expect_arity(op_name, args, 2, line)?;
            Ok(Op::Validate {
                src: validate_reg_id(&args[0], line)?,
                policy_id: args[1].clone(),
            })
        }
        "@call" => {
            if args.is_empty() {
                return Err(Diagnostic::new(
                    "E_SYNTAX",
                    line,
                    "@call expects '$tool key=%reg ...'",
                ));
            }
            let cap_id = validate_cap_id(&args[0], line)?;
            let mut kv_args = Vec::new();
            for pair in &args[1..] {
                let (k, v) = pair.split_once('=').ok_or_else(|| {
                    Diagnostic::new(
                        "E_SYNTAX",
                        line,
                        format!("malformed @call argument '{}'; expected 'key=%reg'", pair),
                    )
                })?;
                if !valid_ident_tail(k) {
                    return Err(Diagnostic::new(
                        "E_SYNTAX",
                        line,
                        format!("invalid @call argument name '{}'", k),
                    ));
                }
                let reg = validate_reg_id(v, line)?;
                kv_args.push((k.to_string(), reg));
            }
            Ok(Op::Call {
                cap_id,
                args: kv_args,
            })
        }
        "@if_eq" | "@else" | "@for_each" | "@end" => Err(Diagnostic::new(
            "E_SYNTAX",
            line,
            format!(
                "control-flow directive '{}' cannot assign to a destination register",
                op_name
            ),
        )),
        other => Err(Diagnostic::new(
            "E_UNKNOWN_OP",
            line,
            format!("unknown opcode '{}'", other),
        )
        .with_help(
            "allowed v0.8.0 opcodes: @read, @const, @get, @fmt, @select_eq, @redact, @validate, @call, @if_eq/@else/@end, @for_each/@end",
        )),
    }
}

fn push_instruction(
    top: &mut Vec<Instruction>,
    stack: &mut [OpenBlockFrame],
    inst: Instruction,
) {
    match stack.last_mut() {
        Some(OpenBlockFrame::If(frame)) => {
            if frame.in_else {
                frame.else_body.push(inst);
            } else {
                frame.then_body.push(inst);
            }
        }
        Some(OpenBlockFrame::ForEach(frame)) => {
            frame.body.push(inst);
        }
        None => top.push(inst),
    }
}

pub fn parse_ir(src: &str) -> Result<Program, Diagnostic> {
    let mut uses = Vec::new();
    let mut instructions = Vec::new();
    let mut stack: Vec<OpenBlockFrame> = Vec::new();

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let clean = strip_comment(raw_line).trim();
        if clean.is_empty() {
            continue;
        }

        if let Some(rest) = clean.strip_prefix("use ") {
            if !instructions.is_empty() || !stack.is_empty() {
                return Err(Diagnostic::new(
                    "E_SYNTAX",
                    line_no,
                    "capability 'use' declarations must appear at top level before instructions",
                ));
            }
            let (lhs, rhs) = rest.split_once(':').ok_or_else(|| {
                Diagnostic::new(
                    "E_SYNTAX",
                    line_no,
                    "malformed capability binding; expected 'use $id: capability.name'",
                )
            })?;
            let cap_id = validate_cap_id(lhs.trim(), line_no)?;
            let manifest_name = rhs.trim();
            if manifest_name.is_empty() || manifest_name.contains(char::is_whitespace) {
                return Err(Diagnostic::new(
                    "E_SYNTAX",
                    line_no,
                    format!("invalid capability name '{}'", manifest_name),
                ));
            }
            uses.push(CapUse {
                cap_id,
                manifest_name: manifest_name.to_string(),
                line: line_no,
            });
            continue;
        }

        if clean.starts_with('@') {
            let parts = tokenize_args(clean, line_no)?;
            let op_name = parts[0].as_str();
            if op_name == "@if_eq" {
                if stack.len() >= MAX_CONTROL_DEPTH {
                    return Err(Diagnostic::new(
                        "E_NESTING_LIMIT",
                        line_no,
                        format!(
                            "control-flow nesting depth exceeds maximum allowed depth of {}",
                            MAX_CONTROL_DEPTH
                        ),
                    ));
                }
                expect_arity(op_name, &parts[1..], 2, line_no)?;
                let lhs = validate_reg_id(&parts[1], line_no)?;
                let rhs = validate_reg_id(&parts[2], line_no)?;
                stack.push(OpenBlockFrame::If(OpenIfFrame {
                    lhs,
                    rhs,
                    if_line: line_no,
                    else_line: None,
                    in_else: false,
                    then_body: Vec::new(),
                    else_body: Vec::new(),
                }));
                continue;
            }
            if op_name == "@for_each" {
                let open_loops = stack
                    .iter()
                    .filter(|f| matches!(f, OpenBlockFrame::ForEach(_)))
                    .count();
                if open_loops >= MAX_LOOP_DEPTH {
                    return Err(Diagnostic::new(
                        "E_NESTING_LIMIT",
                        line_no,
                        format!(
                            "@for_each nesting depth exceeds maximum allowed loop depth of {}",
                            MAX_LOOP_DEPTH
                        ),
                    ));
                }
                if stack.len() >= MAX_CONTROL_DEPTH {
                    return Err(Diagnostic::new(
                        "E_NESTING_LIMIT",
                        line_no,
                        format!(
                            "control-flow nesting depth exceeds maximum allowed depth of {}",
                            MAX_CONTROL_DEPTH
                        ),
                    ));
                }
                expect_arity(op_name, &parts[1..], 3, line_no)?;
                let item_reg = validate_reg_id(&parts[1], line_no)?;
                if parts[2] != "in" {
                    return Err(Diagnostic::new(
                        "E_SYNTAX",
                        line_no,
                        format!(
                            "expected '@for_each %item in %list', found '{}' instead of 'in'",
                            parts[2]
                        ),
                    ));
                }
                let list_reg = validate_reg_id(&parts[3], line_no)?;
                stack.push(OpenBlockFrame::ForEach(OpenForEachFrame {
                    item_reg,
                    list_reg,
                    loop_line: line_no,
                    body: Vec::new(),
                }));
                continue;
            }
            if op_name == "@else" {
                expect_arity(op_name, &parts[1..], 0, line_no)?;
                match stack.last_mut() {
                    Some(OpenBlockFrame::If(frame)) => {
                        if frame.in_else {
                            return Err(Diagnostic::new(
                                "E_SYNTAX",
                                line_no,
                                "duplicate '@else' in the same '@if_eq' block",
                            ));
                        }
                        frame.in_else = true;
                        frame.else_line = Some(line_no);
                    }
                    Some(OpenBlockFrame::ForEach(_)) => {
                        return Err(Diagnostic::new(
                            "E_SYNTAX",
                            line_no,
                            "'@else' cannot be used inside a '@for_each' block",
                        ));
                    }
                    None => {
                        return Err(Diagnostic::new(
                            "E_SYNTAX",
                            line_no,
                            "'@else' without matching '@if_eq'",
                        ));
                    }
                }
                continue;
            }
            if op_name == "@end" {
                expect_arity(op_name, &parts[1..], 0, line_no)?;
                let popped = stack.pop().ok_or_else(|| {
                    Diagnostic::new(
                        "E_SYNTAX",
                        line_no,
                        "'@end' without matching '@if_eq' or '@for_each'",
                    )
                })?;
                let inst = match popped {
                    OpenBlockFrame::If(frame) => Instruction {
                        dst: None,
                        op: Op::IfEq {
                            lhs: frame.lhs,
                            rhs: frame.rhs,
                            then_body: frame.then_body,
                            else_body: frame.else_body,
                            else_line: frame.else_line,
                        },
                        line: frame.if_line,
                    },
                    OpenBlockFrame::ForEach(frame) => Instruction {
                        dst: None,
                        op: Op::ForEach {
                            item_reg: frame.item_reg,
                            list_reg: frame.list_reg,
                            body: frame.body,
                        },
                        line: frame.loop_line,
                    },
                };
                push_instruction(&mut instructions, &mut stack, inst);
                continue;
            }

            let op = parse_op(op_name, &parts[1..], line_no)?;
            if !matches!(op, Op::Call { .. }) {
                return Err(Diagnostic::new(
                    "E_SYNTAX",
                    line_no,
                    format!(
                        "opcode '{}' produces a value and must assign to a '%reg'",
                        op_name
                    ),
                ));
            }
            push_instruction(
                &mut instructions,
                &mut stack,
                Instruction {
                    dst: None,
                    op,
                    line: line_no,
                },
            );
            continue;
        }

        if clean.starts_with('%') {
            let (lhs, rhs) = clean.split_once('=').ok_or_else(|| {
                Diagnostic::new(
                    "E_SYNTAX",
                    line_no,
                    "malformed SSA instruction; expected '%dst = @op args...'",
                )
            })?;
            let dst = validate_reg_id(lhs.trim(), line_no)?;
            let parts = tokenize_args(rhs.trim(), line_no)?;
            if parts.is_empty() || !parts[0].starts_with('@') {
                return Err(Diagnostic::new(
                    "E_SYNTAX",
                    line_no,
                    "expected '@opcode' on right-hand side of SSA assignment",
                ));
            }
            let op = parse_op(&parts[0], &parts[1..], line_no)?;
            if matches!(op, Op::Call { .. }) {
                return Err(Diagnostic::new(
                    "E_SYNTAX",
                    line_no,
                    "@call is a tool sink effect and cannot assign to a destination register",
                ));
            }
            push_instruction(
                &mut instructions,
                &mut stack,
                Instruction {
                    dst: Some(dst),
                    op,
                    line: line_no,
                },
            );
            continue;
        }

        return Err(Diagnostic::new(
            "E_SYNTAX",
            line_no,
            format!("unexpected statement '{}'", clean),
        )
        .with_help(
            "expected 'use $cap: name', '%dst = @op ...', '@call $tool k=%reg ...', '@if_eq/@else/@end', or '@for_each/@end'",
        ));
    }

    if let Some(unclosed) = stack.last() {
        let (kind_name, open_line) = match unclosed {
            OpenBlockFrame::If(f) => ("@if_eq", f.if_line),
            OpenBlockFrame::ForEach(f) => ("@for_each", f.loop_line),
        };
        return Err(Diagnostic::new(
            "E_SYNTAX",
            open_line,
            format!(
                "unclosed '{}' block opened on line {}; missing '@end'",
                kind_name, open_line
            ),
        ));
    }

    Ok(Program { uses, instructions })
}

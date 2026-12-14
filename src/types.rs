use std::collections::BTreeSet;
use std::fmt;

pub const MAX_LIST_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactorKind {
    StructuralKeepFields,
    PatternMaskSecrets,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidentiality {
    Public = 0,
    Private = 1,
}

impl Confidentiality {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "Public" => Ok(Confidentiality::Public),
            "Private" => Ok(Confidentiality::Private),
            other => Err(format!(
                "invalid confidentiality '{}'; expected 'Public' or 'Private'",
                other
            )),
        }
    }

    pub fn join(self, other: Self) -> Self {
        if self >= other {
            self
        } else {
            other
        }
    }

    pub fn join4(a: Self, b: Self, c: Self, d: Self) -> Self {
        a.join(b).join(c).join(d)
    }

    pub fn exceeds(self, max_allowed: Self) -> bool {
        self > max_allowed
    }

    /// Strict delimited-release declassification rule:
    /// - Structural `keep_fields(...)` performs intentional host-approved field projection (`Private -> Public`).
    /// - Pattern-based `mask_secrets` is defense-in-depth scrubbing ONLY and can never declassify `Private` data.
    pub fn apply_redactor(self, kind: RedactorKind) -> Result<Self, &'static str> {
        match kind {
            RedactorKind::StructuralKeepFields => Ok(Confidentiality::Public),
            RedactorKind::PatternMaskSecrets => match self {
                Confidentiality::Public => Ok(Confidentiality::Public),
                Confidentiality::Private => {
                    Err("pattern-based redactor 'mask_secrets' cannot declassify Private data")
                }
            },
        }
    }
}

impl fmt::Display for Confidentiality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Confidentiality::Public => write!(f, "Public"),
            Confidentiality::Private => write!(f, "Private"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Integrity {
    Trusted = 0,
    Untrusted = 1,
}

impl Integrity {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "Trusted" => Ok(Integrity::Trusted),
            "Untrusted" => Ok(Integrity::Untrusted),
            other => Err(format!(
                "invalid integrity '{}'; expected 'Trusted' or 'Untrusted'",
                other
            )),
        }
    }

    pub fn join(self, other: Self) -> Self {
        if self >= other {
            self
        } else {
            other
        }
    }

    pub fn join4(a: Self, b: Self, c: Self, d: Self) -> Self {
        a.join(b).join(c).join(d)
    }

    pub fn exceeds(self, max_allowed: Self) -> bool {
        self > max_allowed
    }
}

impl fmt::Display for Integrity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Integrity::Trusted => write!(f, "Trusted"),
            Integrity::Untrusted => write!(f, "Untrusted"),
        }
    }
}

/// Program-counter (`pc`) 2-axis security label for structured `@if_eq / @else / @end`
/// and statically bounded `@for_each` control flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcLabels {
    pub conf: Confidentiality,
    pub integ: Integrity,
}

impl PcLabels {
    pub const PUBLIC_TRUSTED: Self = Self {
        conf: Confidentiality::Public,
        integ: Integrity::Trusted,
    };

    /// Monotonically joins both condition operands into the active `pc` label.
    pub fn enter_branch(
        self,
        lhs_conf: Confidentiality,
        rhs_conf: Confidentiality,
        lhs_integ: Integrity,
        rhs_integ: Integrity,
    ) -> Self {
        Self {
            conf: self.conf.join(lhs_conf).join(rhs_conf),
            integ: self.integ.join(lhs_integ).join(rhs_integ),
        }
    }

    /// Monotonically joins a `List<Record>` container's length labels into the active `pc` label.
    pub fn enter_loop(self, len_conf: Confidentiality, len_integ: Integrity) -> Self {
        Self {
            conf: self.conf.join(len_conf),
            integ: self.integ.join(len_integ),
        }
    }

    /// True if the active control-flow context depends on `Private` or `Untrusted` data.
    pub fn is_tainted(self) -> bool {
        self.conf == Confidentiality::Private || self.integ == Integrity::Untrusted
    }

    /// True iff a side-effect tool with bounds `(effect_conf, effect_integ)` may execute under `self`.
    pub fn allows_effect(self, effect_conf: Confidentiality, effect_integ: Integrity) -> bool {
        !self.conf.exceeds(effect_conf) && !self.integ.exceeds(effect_integ)
    }
}

/// Mutually exclusive branch capability usage merge: `max(then_used, else_used)`.
pub fn merge_branch_cap_uses(then_used: usize, else_used: usize) -> usize {
    if then_used >= else_used {
        then_used
    } else {
        else_used
    }
}

/// Overflow-safe static capability usage across a statically bounded `@for_each` loop:
/// `before + max_len * (body_end - before)`.
/// Returns `None` on arithmetic overflow or if `body_end < before`.
pub fn compute_loop_cap_uses(before: usize, body_end: usize, max_len: usize) -> Option<usize> {
    let body_delta = body_end.checked_sub(before)?;
    let scaled = body_delta.checked_mul(max_len)?;
    before.checked_add(scaled)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueType {
    Str,
    Record {
        allowed_fields: Option<BTreeSet<String>>,
    },
    ListRecord {
        max_len: usize,
        elem_conf: Confidentiality,
        elem_integ: Integrity,
    },
}

impl ValueType {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim() {
            "Str" => Ok(ValueType::Str),
            "Record" => Ok(ValueType::Record {
                allowed_fields: None,
            }),
            "List<Record>" => Ok(ValueType::ListRecord {
                max_len: 1,
                elem_conf: Confidentiality::Public,
                elem_integ: Integrity::Trusted,
            }),
            other => Err(format!(
                "unsupported type '{}'; expected 'Str', 'Record', or 'List<Record>'",
                other
            )),
        }
    }

    pub fn matches_arg_type(&self, expected: &ValueType) -> bool {
        matches!(
            (self, expected),
            (ValueType::Str, ValueType::Str)
                | (ValueType::Record { .. }, ValueType::Record { .. })
                | (ValueType::ListRecord { .. }, ValueType::ListRecord { .. })
        )
    }
}

impl fmt::Display for ValueType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValueType::Str => write!(f, "Str"),
            ValueType::Record {
                allowed_fields: None,
            } => write!(f, "Record"),
            ValueType::Record {
                allowed_fields: Some(fields),
            } => {
                let list: Vec<&str> = fields.iter().map(|s| s.as_str()).collect();
                write!(f, "Record[{}]", list.join(","))
            }
            ValueType::ListRecord {
                max_len,
                elem_conf,
                elem_integ,
            } => write!(f, "List<Record>[max={},{}/{}]", max_len, elem_conf, elem_integ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairHint {
    pub action: String,
    pub op: String,
    pub target_reg: String,
    pub target_cap: Option<String>,
    pub target_arg: Option<String>,
    pub allowed_policies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub line: usize,
    pub message: String,
    pub help: Option<String>,
    pub repair: Option<RepairHint>,
}

impl Diagnostic {
    pub fn new(code: &'static str, line: usize, message: impl Into<String>) -> Self {
        Self {
            code,
            line,
            message: message.into(),
            help: None,
            repair: None,
        }
    }

    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    pub fn with_repair(mut self, repair: RepairHint) -> Self {
        self.repair = Some(repair);
        self
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\"ok\":false,\"code\":\"");
        out.push_str(&json_escape(self.code));
        out.push_str("\",\"line\":");
        out.push_str(&self.line.to_string());
        out.push_str(",\"message\":\"");
        out.push_str(&json_escape(&self.message));
        out.push('"');

        if let Some(help) = &self.help {
            out.push_str(",\"help\":\"");
            out.push_str(&json_escape(help));
            out.push('"');
        } else {
            out.push_str(",\"help\":null");
        }

        if let Some(r) = &self.repair {
            out.push_str(",\"repair\":{\"action\":\"");
            out.push_str(&json_escape(&r.action));
            out.push_str("\",\"op\":\"");
            out.push_str(&json_escape(&r.op));
            out.push_str("\",\"target_reg\":\"");
            out.push_str(&json_escape(&r.target_reg));
            out.push('"');
            match &r.target_cap {
                Some(cap) => {
                    out.push_str(",\"target_cap\":\"");
                    out.push_str(&json_escape(cap));
                    out.push('"');
                }
                None => out.push_str(",\"target_cap\":null"),
            }
            match &r.target_arg {
                Some(arg) => {
                    out.push_str(",\"target_arg\":\"");
                    out.push_str(&json_escape(arg));
                    out.push('"');
                }
                None => out.push_str(",\"target_arg\":null"),
            }
            out.push_str(",\"allowed_policies\":[");
            for (i, pol) in r.allowed_policies.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(&json_escape(pol));
                out.push('"');
            }
            out.push_str("]}");
        } else {
            out.push_str(",\"repair\":null");
        }

        out.push('}');
        out
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(f, "error[{}] (line {}): {}", self.code, self.line, self.message)?;
        } else {
            write!(f, "error[{}]: {}", self.code, self.message)?;
        }
        if let Some(help) = &self.help {
            write!(f, "\n  help: {}", help)?;
        }
        Ok(())
    }
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn parse_keep_fields_policy(policy: &str) -> Option<Vec<String>> {
    let inner = policy
        .strip_prefix("keep_fields(")
        .and_then(|s| s.strip_suffix(')'))?;
    let mut fields = Vec::new();
    for part in inner.split(',') {
        let f = part.trim();
        if f.is_empty() || !f.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        fields.push(f.to_string());
    }
    if fields.is_empty() {
        None
    } else {
        Some(fields)
    }
}

pub fn parse_enum_policy(policy: &str) -> Option<Vec<String>> {
    let inner = policy
        .strip_prefix("enum(")
        .and_then(|s| s.strip_suffix(')'))?;
    let mut vals = Vec::new();
    for part in inner.split(',') {
        let v = part.trim();
        if v.is_empty() {
            return None;
        }
        vals.push(v.to_string());
    }
    if vals.is_empty() {
        None
    } else {
        Some(vals)
    }
}

pub fn parse_domain_allowlist_policy(policy: &str) -> Option<String> {
    let inner = policy
        .strip_prefix("domain_allowlist(")
        .and_then(|s| s.strip_suffix(')'))?
        .trim();
    if inner.is_empty()
        || !inner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return None;
    }
    Some(inner.to_string())
}

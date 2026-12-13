use crate::types::{Confidentiality, Diagnostic, Integrity, ValueType};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapKind {
    Source,
    Tool,
}

impl CapKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CapKind::Source => "source",
            CapKind::Tool => "tool",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgPolicy {
    pub name: String,
    pub ty: ValueType,
    pub max_conf: Confidentiality,
    pub max_integ: Integrity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapSpec {
    Source {
        out_ty: ValueType,
        conf: Confidentiality,
        integ: Integrity,
        max_uses: usize,
    },
    Tool {
        args: BTreeMap<String, ArgPolicy>,
        arg_order: Vec<String>,
        allowed_redactors: Vec<String>,
        allowed_validators: Vec<String>,
        max_uses: usize,
    },
}

impl CapSpec {
    pub fn kind(&self) -> CapKind {
        match self {
            CapSpec::Source { .. } => CapKind::Source,
            CapSpec::Tool { .. } => CapKind::Tool,
        }
    }

    pub fn max_uses(&self) -> usize {
        match self {
            CapSpec::Source { max_uses, .. } | CapSpec::Tool { max_uses, .. } => *max_uses,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HostManifest {
    pub caps: BTreeMap<String, CapSpec>,
}

impl HostManifest {
    pub fn is_redactor_approved_anywhere(&self, policy: &str) -> bool {
        self.caps.values().any(|spec| match spec {
            CapSpec::Tool {
                allowed_redactors, ..
            } => allowed_redactors.iter().any(|p| p == policy),
            _ => false,
        })
    }

    pub fn is_validator_approved_anywhere(&self, policy: &str) -> bool {
        self.caps.values().any(|spec| match spec {
            CapSpec::Tool {
                allowed_validators, ..
            } => allowed_validators.iter().any(|p| p == policy),
            _ => false,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Fixtures {
    pub records: BTreeMap<String, BTreeMap<String, String>>,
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

fn parse_quoted_string(raw: &str, line: usize, code: &'static str) -> Result<String, Diagnostic> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .ok_or_else(|| Diagnostic::new(code, line, format!("expected quoted string, got '{}'", s)))?;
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
                        code,
                        line,
                        format!("unsupported escape sequence '\\{}'", other),
                    ))
                }
                None => {
                    return Err(Diagnostic::new(
                        code,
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

fn parse_string_array(raw: &str, line: usize) -> Result<Vec<String>, Diagnostic> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .ok_or_else(|| {
            Diagnostic::new(
                "E_MANIFEST_PARSE",
                line,
                format!("expected string array '[...]', got '{}'", s),
            )
        })?;
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in trimmed.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
        } else if ch == ',' && !in_quotes {
            out.push(parse_quoted_string(&cur, line, "E_MANIFEST_PARSE")?);
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        out.push(parse_quoted_string(&cur, line, "E_MANIFEST_PARSE")?);
    }
    Ok(out)
}

fn parse_section_header(
    line: &str,
    prefix: &str,
    line_no: usize,
    code: &'static str,
) -> Result<String, Diagnostic> {
    let inner = line
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .ok_or_else(|| Diagnostic::new(code, line_no, "malformed TOML section"))?
        .trim();
    let rest = inner.strip_prefix(prefix).ok_or_else(|| {
        Diagnostic::new(
            code,
            line_no,
            format!("expected [{}\"<name>\"] section, got '[{}]'", prefix, inner),
        )
    })?;
    let name = if rest.starts_with('"') {
        parse_quoted_string(rest, line_no, code)?
    } else {
        rest.trim().to_string()
    };
    if name.is_empty() {
        return Err(Diagnostic::new(code, line_no, "section name cannot be empty"));
    }
    Ok(name)
}

fn parse_arg_policy(raw: &str, line_no: usize) -> Result<ArgPolicy, Diagnostic> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 4 {
        return Err(Diagnostic::new(
            "E_MANIFEST_PARSE",
            line_no,
            format!(
                "malformed tool argument spec '{}'; expected 'name:Type:MaxConf:MaxInteg'",
                raw
            ),
        ));
    }
    let name = parts[0].trim();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(Diagnostic::new(
            "E_MANIFEST_PARSE",
            line_no,
            format!("invalid tool argument name '{}'", name),
        ));
    }
    let ty = ValueType::parse(parts[1])
        .map_err(|e| Diagnostic::new("E_MANIFEST_PARSE", line_no, e))?;
    let max_conf = Confidentiality::parse(parts[2].trim())
        .map_err(|e| Diagnostic::new("E_MANIFEST_PARSE", line_no, e))?;
    let max_integ = Integrity::parse(parts[3].trim())
        .map_err(|e| Diagnostic::new("E_MANIFEST_PARSE", line_no, e))?;
    Ok(ArgPolicy {
        name: name.to_string(),
        ty,
        max_conf,
        max_integ,
    })
}

fn build_cap_spec(
    name: &str,
    fields: &BTreeMap<String, (String, usize)>,
    section_line: usize,
) -> Result<CapSpec, Diagnostic> {
    let get_req = |key: &str| -> Result<(&str, usize), Diagnostic> {
        fields.get(key).map(|(v, l)| (v.as_str(), *l)).ok_or_else(|| {
            Diagnostic::new(
                "E_MANIFEST_PARSE",
                section_line,
                format!("capability '{}' is missing required field '{}'", name, key),
            )
        })
    };

    let (kind_raw, kind_line) = get_req("kind")?;
    let kind_str = parse_quoted_string(kind_raw, kind_line, "E_MANIFEST_PARSE")?;

    let (uses_raw, uses_line) = get_req("max_uses")?;
    let max_uses: usize = uses_raw.trim().parse().map_err(|_| {
        Diagnostic::new(
            "E_MANIFEST_PARSE",
            uses_line,
            format!("invalid max_uses integer '{}'", uses_raw.trim()),
        )
    })?;

    match kind_str.as_str() {
        "source" => {
            let (ty_raw, ty_line) = get_req("type")?;
            let ty_str = parse_quoted_string(ty_raw, ty_line, "E_MANIFEST_PARSE")?;
            let out_ty = ValueType::parse(&ty_str)
                .map_err(|e| Diagnostic::new("E_MANIFEST_PARSE", ty_line, e))?;

            let (conf_raw, conf_line) = get_req("confidentiality")?;
            let conf_str = parse_quoted_string(conf_raw, conf_line, "E_MANIFEST_PARSE")?;
            let conf = Confidentiality::parse(&conf_str)
                .map_err(|e| Diagnostic::new("E_MANIFEST_PARSE", conf_line, e))?;

            let (integ_raw, integ_line) = get_req("integrity")?;
            let integ_str = parse_quoted_string(integ_raw, integ_line, "E_MANIFEST_PARSE")?;
            let integ = Integrity::parse(&integ_str)
                .map_err(|e| Diagnostic::new("E_MANIFEST_PARSE", integ_line, e))?;

            Ok(CapSpec::Source {
                out_ty,
                conf,
                integ,
                max_uses,
            })
        }
        "tool" => {
            let (args_raw, args_line) = get_req("args")?;
            let arg_specs = parse_string_array(args_raw, args_line)?;
            let mut args = BTreeMap::new();
            let mut arg_order = Vec::new();
            for spec_s in arg_specs {
                let pol = parse_arg_policy(&spec_s, args_line)?;
                if args.contains_key(&pol.name) {
                    return Err(Diagnostic::new(
                        "E_MANIFEST_PARSE",
                        args_line,
                        format!("duplicate argument '{}' on tool '{}'", pol.name, name),
                    ));
                }
                arg_order.push(pol.name.clone());
                args.insert(pol.name.clone(), pol);
            }

            let allowed_redactors = match fields.get("allowed_redactors") {
                Some((raw, line)) => parse_string_array(raw, *line)?,
                None => Vec::new(),
            };
            let allowed_validators = match fields.get("allowed_validators") {
                Some((raw, line)) => parse_string_array(raw, *line)?,
                None => Vec::new(),
            };

            Ok(CapSpec::Tool {
                args,
                arg_order,
                allowed_redactors,
                allowed_validators,
                max_uses,
            })
        }
        other => Err(Diagnostic::new(
            "E_MANIFEST_PARSE",
            kind_line,
            format!("unsupported capability kind '{}'", other),
        )),
    }
}

pub fn parse_manifest(src: &str) -> Result<HostManifest, Diagnostic> {
    let mut caps = BTreeMap::new();
    let mut current: Option<(String, usize, BTreeMap<String, (String, usize)>)> = None;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let clean = strip_comment(raw_line).trim();
        if clean.is_empty() {
            continue;
        }
        if clean.starts_with('[') && clean.ends_with(']') {
            if let Some((name, sec_line, fields)) = current.take() {
                if caps.contains_key(&name) {
                    return Err(Diagnostic::new(
                        "E_MANIFEST_DUP",
                        sec_line,
                        format!("duplicate capability '{}' in manifest", name),
                    ));
                }
                let spec = build_cap_spec(&name, &fields, sec_line)?;
                caps.insert(name, spec);
            }
            let name = parse_section_header(clean, "caps.", line_no, "E_MANIFEST_PARSE")?;
            current = Some((name, line_no, BTreeMap::new()));
            continue;
        }

        let (k, v) = clean.split_once('=').ok_or_else(|| {
            Diagnostic::new(
                "E_MANIFEST_PARSE",
                line_no,
                format!("expected 'key = value' assignment, got '{}'", clean),
            )
        })?;
        let key = k.trim().to_string();
        let val = v.trim().to_string();
        match &mut current {
            Some((_, _, fields)) => {
                fields.insert(key, (val, line_no));
            }
            None => {
                return Err(Diagnostic::new(
                    "E_MANIFEST_PARSE",
                    line_no,
                    "field appears outside any [caps.\"<name>\"] section",
                ));
            }
        }
    }

    if let Some((name, sec_line, fields)) = current.take() {
        if caps.contains_key(&name) {
            return Err(Diagnostic::new(
                "E_MANIFEST_DUP",
                sec_line,
                format!("duplicate capability '{}' in manifest", name),
            ));
        }
        let spec = build_cap_spec(&name, &fields, sec_line)?;
        caps.insert(name, spec);
    }

    Ok(HostManifest { caps })
}

pub fn parse_fixtures(src: &str) -> Result<Fixtures, Diagnostic> {
    let mut records: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current: Option<(String, BTreeMap<String, String>)> = None;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let clean = strip_comment(raw_line).trim();
        if clean.is_empty() {
            continue;
        }
        if clean.starts_with('[') && clean.ends_with(']') {
            if let Some((name, map)) = current.take() {
                records.insert(name, map);
            }
            let name = parse_section_header(clean, "fixtures.", line_no, "E_FIXTURE_PARSE")?;
            current = Some((name, BTreeMap::new()));
            continue;
        }

        let (k, v) = clean.split_once('=').ok_or_else(|| {
            Diagnostic::new(
                "E_FIXTURE_PARSE",
                line_no,
                format!("expected 'field = \"value\"', got '{}'", clean),
            )
        })?;
        let key = k.trim().to_string();
        let val = parse_quoted_string(v, line_no, "E_FIXTURE_PARSE")?;
        match &mut current {
            Some((_, map)) => {
                map.insert(key, val);
            }
            None => {
                return Err(Diagnostic::new(
                    "E_FIXTURE_PARSE",
                    line_no,
                    "fixture field appears outside any [fixtures.\"<cap>\"] section",
                ));
            }
        }
    }

    if let Some((name, map)) = current.take() {
        records.insert(name, map);
    }

    Ok(Fixtures { records })
}

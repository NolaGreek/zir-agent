use crate::types::{Confidentiality, Diagnostic, Integrity, ValueType, MAX_LIST_LEN};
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
            CapSpec::Source { .. } => false,
        })
    }

    pub fn is_validator_approved_anywhere(&self, policy: &str) -> bool {
        self.caps.values().any(|spec| match spec {
            CapSpec::Tool {
                allowed_validators, ..
            } => allowed_validators.iter().any(|p| p == policy),
            CapSpec::Source { .. } => false,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct Fixtures {
    pub records: BTreeMap<String, BTreeMap<String, String>>,
    pub lists: BTreeMap<String, Vec<BTreeMap<String, String>>>,
}

fn strip_toml_comment(line: &str) -> &str {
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

fn unquote_toml_str(raw: &str, line: usize) -> Result<String, Diagnostic> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| {
            Diagnostic::new(
                "E_MANIFEST",
                line,
                format!("expected quoted string, got '{}'", trimmed),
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
                        "E_MANIFEST",
                        line,
                        format!("unsupported escape '\\{}'", other),
                    ))
                }
                None => {
                    return Err(Diagnostic::new(
                        "E_MANIFEST",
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

fn parse_toml_str_array(raw: &str, line: usize) -> Result<Vec<String>, Diagnostic> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| {
            Diagnostic::new(
                "E_MANIFEST",
                line,
                format!("expected TOML string array [...], got '{}'", trimmed),
            )
        })?
        .trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if in_quotes {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
            cur.push(ch);
        } else if ch == ',' {
            let token = cur.trim();
            if !token.is_empty() {
                out.push(unquote_toml_str(token, line)?);
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if in_quotes {
        return Err(Diagnostic::new(
            "E_MANIFEST",
            line,
            "unterminated string inside TOML array",
        ));
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        out.push(unquote_toml_str(tail, line)?);
    }
    Ok(out)
}

fn parse_table_cap_name(inner: &str, prefix: &str, line: usize) -> Result<String, Diagnostic> {
    let rest = inner.strip_prefix(prefix).ok_or_else(|| {
        Diagnostic::new(
            "E_MANIFEST",
            line,
            format!("expected table header starting with '{}'", prefix),
        )
    })?;
    let name = if rest.starts_with('"') {
        unquote_toml_str(rest, line)?
    } else {
        rest.trim().to_string()
    };
    if name.is_empty() {
        return Err(Diagnostic::new(
            "E_MANIFEST",
            line,
            "empty capability name in table header",
        ));
    }
    Ok(name)
}

fn parse_arg_spec(raw: &str, line: usize) -> Result<(String, ArgPolicy), Diagnostic> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 4 {
        return Err(Diagnostic::new(
            "E_MANIFEST",
            line,
            format!(
                "malformed tool arg policy '{}'; expected 'name:Type:Confidentiality:Integrity'",
                raw
            ),
        ));
    }
    let name = parts[0].trim();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(Diagnostic::new(
            "E_MANIFEST",
            line,
            format!("invalid tool argument name '{}'", name),
        ));
    }
    let ty = ValueType::parse(parts[1]).map_err(|e| Diagnostic::new("E_MANIFEST", line, e))?;
    if matches!(ty, ValueType::ListRecord { .. }) {
        return Err(Diagnostic::new(
            "E_MANIFEST",
            line,
            "tool arguments must be 'Str' or 'Record' (not 'List<Record>')",
        ));
    }
    let max_conf =
        Confidentiality::parse(parts[2].trim()).map_err(|e| Diagnostic::new("E_MANIFEST", line, e))?;
    let max_integ =
        Integrity::parse(parts[3].trim()).map_err(|e| Diagnostic::new("E_MANIFEST", line, e))?;
    Ok((
        name.to_string(),
        ArgPolicy {
            ty,
            max_conf,
            max_integ,
        },
    ))
}

fn finalize_cap_section(
    name: &str,
    fields: &BTreeMap<String, (String, usize)>,
    header_line: usize,
) -> Result<CapSpec, Diagnostic> {
    let (kind_raw, kind_line) = fields.get("kind").ok_or_else(|| {
        Diagnostic::new(
            "E_MANIFEST",
            header_line,
            format!("capability '{}' is missing required 'kind' field", name),
        )
    })?;
    let kind = unquote_toml_str(kind_raw, *kind_line)?;

    let (max_uses_raw, mu_line) = fields.get("max_uses").ok_or_else(|| {
        Diagnostic::new(
            "E_MANIFEST",
            header_line,
            format!("capability '{}' is missing required 'max_uses' field", name),
        )
    })?;
    let max_uses: usize = max_uses_raw.trim().parse().map_err(|_| {
        Diagnostic::new(
            "E_MANIFEST",
            *mu_line,
            format!("invalid max_uses '{}' for '{}'", max_uses_raw.trim(), name),
        )
    })?;
    if max_uses == 0 {
        return Err(Diagnostic::new(
            "E_MANIFEST",
            *mu_line,
            format!("max_uses for '{}' must be >= 1", name),
        ));
    }

    match kind.as_str() {
        "source" => {
            let (ty_raw, ty_line) = fields.get("type").ok_or_else(|| {
                Diagnostic::new(
                    "E_MANIFEST",
                    header_line,
                    format!("source '{}' is missing required 'type' field", name),
                )
            })?;
            let ty_str = unquote_toml_str(ty_raw, *ty_line)?;
            let mut out_ty =
                ValueType::parse(&ty_str).map_err(|e| Diagnostic::new("E_MANIFEST", *ty_line, e))?;

            let (conf_raw, c_line) = fields.get("confidentiality").ok_or_else(|| {
                Diagnostic::new(
                    "E_MANIFEST",
                    header_line,
                    format!("source '{}' is missing 'confidentiality'", name),
                )
            })?;
            let conf = Confidentiality::parse(&unquote_toml_str(conf_raw, *c_line)?)
                .map_err(|e| Diagnostic::new("E_MANIFEST", *c_line, e))?;

            let (integ_raw, i_line) = fields.get("integrity").ok_or_else(|| {
                Diagnostic::new(
                    "E_MANIFEST",
                    header_line,
                    format!("source '{}' is missing 'integrity'", name),
                )
            })?;
            let integ = Integrity::parse(&unquote_toml_str(integ_raw, *i_line)?)
                .map_err(|e| Diagnostic::new("E_MANIFEST", *i_line, e))?;

            if let ValueType::ListRecord {
                ref mut max_len,
                ref mut elem_conf,
                ref mut elem_integ,
            } = out_ty
            {
                let (ml_raw, ml_line) = fields.get("max_len").ok_or_else(|| {
                    Diagnostic::new(
                        "E_MANIFEST",
                        header_line,
                        format!(
                            "List<Record> source '{}' requires 'max_len' in 1..={}",
                            name, MAX_LIST_LEN
                        ),
                    )
                })?;
                let parsed_ml: usize = ml_raw.trim().parse().map_err(|_| {
                    Diagnostic::new(
                        "E_MANIFEST",
                        *ml_line,
                        format!("invalid max_len '{}' for '{}'", ml_raw.trim(), name),
                    )
                })?;
                if parsed_ml == 0 || parsed_ml > MAX_LIST_LEN {
                    return Err(Diagnostic::new(
                        "E_MANIFEST",
                        *ml_line,
                        format!(
                            "max_len={} for '{}' is out of bounds (allowed: 1..={})",
                            parsed_ml, name, MAX_LIST_LEN
                        ),
                    ));
                }
                *max_len = parsed_ml;

                *elem_conf = match fields.get("elem_confidentiality") {
                    Some((raw, el_line)) => {
                        Confidentiality::parse(&unquote_toml_str(raw, *el_line)?)
                            .map_err(|e| Diagnostic::new("E_MANIFEST", *el_line, e))?
                    }
                    None => conf,
                };
                *elem_integ = match fields.get("elem_integrity") {
                    Some((raw, el_line)) => {
                        Integrity::parse(&unquote_toml_str(raw, *el_line)?)
                            .map_err(|e| Diagnostic::new("E_MANIFEST", *el_line, e))?
                    }
                    None => integ,
                };
            } else {
                for forbidden in ["max_len", "elem_confidentiality", "elem_integrity"] {
                    if let Some((_, fline)) = fields.get(forbidden) {
                        return Err(Diagnostic::new(
                            "E_MANIFEST",
                            *fline,
                            format!(
                                "field '{}' is only valid for 'List<Record>' sources (not '{}')",
                                forbidden, name
                            ),
                        ));
                    }
                }
            }

            Ok(CapSpec::Source {
                out_ty,
                conf,
                integ,
                max_uses,
            })
        }
        "tool" => {
            let (args_raw, args_line) = fields.get("args").ok_or_else(|| {
                Diagnostic::new(
                    "E_MANIFEST",
                    header_line,
                    format!("tool '{}' is missing required 'args' array", name),
                )
            })?;
            let arg_strings = parse_toml_str_array(args_raw, *args_line)?;
            let mut args = BTreeMap::new();
            let mut arg_order = Vec::with_capacity(arg_strings.len());
            for item in arg_strings {
                let (aname, pol) = parse_arg_spec(&item, *args_line)?;
                if args.contains_key(&aname) {
                    return Err(Diagnostic::new(
                        "E_MANIFEST",
                        *args_line,
                        format!("duplicate argument '{}' in tool '{}'", aname, name),
                    ));
                }
                args.insert(aname.clone(), pol);
                arg_order.push(aname);
            }

            let allowed_redactors = match fields.get("allowed_redactors") {
                Some((raw, l)) => parse_toml_str_array(raw, *l)?,
                None => Vec::new(),
            };
            let allowed_validators = match fields.get("allowed_validators") {
                Some((raw, l)) => parse_toml_str_array(raw, *l)?,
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
            "E_MANIFEST",
            *kind_line,
            format!("invalid capability kind '{}'; expected 'source' or 'tool'", other),
        )),
    }
}

pub fn parse_manifest(src: &str) -> Result<HostManifest, Diagnostic> {
    let mut caps: BTreeMap<String, CapSpec> = BTreeMap::new();
    let mut cur_name: Option<String> = None;
    let mut cur_header_line: usize = 0;
    let mut cur_fields: BTreeMap<String, (String, usize)> = BTreeMap::new();

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let clean = strip_toml_comment(raw_line).trim();
        if clean.is_empty() {
            continue;
        }
        if let Some(inner) = clean.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if let Some(prev_name) = cur_name.take() {
                let spec = finalize_cap_section(&prev_name, &cur_fields, cur_header_line)?;
                if caps.contains_key(&prev_name) {
                    return Err(Diagnostic::new(
                        "E_MANIFEST",
                        cur_header_line,
                        format!("duplicate capability '{}'", prev_name),
                    ));
                }
                caps.insert(prev_name, spec);
                cur_fields.clear();
            }
            let cap_name = parse_table_cap_name(inner.trim(), "caps.", line_no)?;
            cur_name = Some(cap_name);
            cur_header_line = line_no;
            continue;
        }

        if cur_name.is_none() {
            return Err(Diagnostic::new(
                "E_MANIFEST",
                line_no,
                "key-value pair outside [caps.\"...\"] section",
            ));
        }
        let (k, v) = clean.split_once('=').ok_or_else(|| {
            Diagnostic::new(
                "E_MANIFEST",
                line_no,
                "malformed manifest assignment; expected 'key = value'",
            )
        })?;
        let key = k.trim().to_string();
        if cur_fields.contains_key(&key) {
            return Err(Diagnostic::new(
                "E_MANIFEST",
                line_no,
                format!("duplicate key '{}' in capability section", key),
            ));
        }
        cur_fields.insert(key, (v.trim().to_string(), line_no));
    }

    if let Some(last_name) = cur_name.take() {
        let spec = finalize_cap_section(&last_name, &cur_fields, cur_header_line)?;
        if caps.contains_key(&last_name) {
            return Err(Diagnostic::new(
                "E_MANIFEST",
                cur_header_line,
                format!("duplicate capability '{}'", last_name),
            ));
        }
        caps.insert(last_name, spec);
    }

    Ok(HostManifest { caps })
}

enum FixtureSection {
    Record(String),
    ListItem(String),
    RootFixtures,
}

/// Parses offline mocked fixtures TOML:
/// - `[fixtures."cap.src.name"]` -> single `Record`
/// - `[[fixtures."cap.src.name"]]` -> appends one `Record` element to a `List<Record>`
/// - `[fixtures]` with `"cap.src.name" = []` -> explicit empty `List<Record>` (len == 0)
pub fn parse_fixtures(src: &str) -> Result<Fixtures, Diagnostic> {
    let mut records: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut lists: BTreeMap<String, Vec<BTreeMap<String, String>>> = BTreeMap::new();
    let mut section: Option<FixtureSection> = None;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let clean = strip_toml_comment(raw_line).trim();
        if clean.is_empty() {
            continue;
        }

        if let Some(inner) = clean.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
            let cap_name = parse_table_cap_name(inner.trim(), "fixtures.", line_no)?;
            lists.entry(cap_name.clone()).or_default().push(BTreeMap::new());
            section = Some(FixtureSection::ListItem(cap_name));
            continue;
        }

        if let Some(inner) = clean.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let trimmed = inner.trim();
            if trimmed == "fixtures" {
                section = Some(FixtureSection::RootFixtures);
            } else {
                let cap_name = parse_table_cap_name(trimmed, "fixtures.", line_no)?;
                records.entry(cap_name.clone()).or_default();
                section = Some(FixtureSection::Record(cap_name));
            }
            continue;
        }

        let (k, v) = clean.split_once('=').ok_or_else(|| {
            Diagnostic::new(
                "E_FIXTURE",
                line_no,
                "malformed fixture assignment; expected 'key = \"value\"'",
            )
        })?;
        let key_raw = k.trim();
        let val_raw = v.trim();

        match &section {
            Some(FixtureSection::Record(cap_name)) => {
                let val = unquote_toml_str(val_raw, line_no)?;
                records
                    .entry(cap_name.clone())
                    .or_default()
                    .insert(key_raw.to_string(), val);
            }
            Some(FixtureSection::ListItem(cap_name)) => {
                let val = unquote_toml_str(val_raw, line_no)?;
                let item_map = lists
                    .get_mut(cap_name)
                    .and_then(|vec| vec.last_mut())
                    .expect("list item section initialized");
                item_map.insert(key_raw.to_string(), val);
            }
            Some(FixtureSection::RootFixtures) => {
                let cap_name = if key_raw.starts_with('"') {
                    unquote_toml_str(key_raw, line_no)?
                } else {
                    key_raw.to_string()
                };
                if val_raw != "[]" {
                    return Err(Diagnostic::new(
                        "E_FIXTURE",
                        line_no,
                        format!(
                            "under [fixtures], only empty list declarations '\"cap\" = []' are supported (got '{}')",
                            val_raw
                        ),
                    ));
                }
                if lists.contains_key(&cap_name) {
                    return Err(Diagnostic::new(
                        "E_FIXTURE",
                        line_no,
                        format!("duplicate list fixture declaration for '{}'", cap_name),
                    ));
                }
                lists.insert(cap_name, Vec::new());
            }
            None => {
                return Err(Diagnostic::new(
                    "E_FIXTURE",
                    line_no,
                    "fixture key-value pair outside [fixtures.\"...\"] or [[fixtures.\"...\"]] section",
                ));
            }
        }
    }

    Ok(Fixtures { records, lists })
}


/// Classification of an unconfigured capability discovered from an outer host or MCP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveredCapKind {
    /// Read-only `Record` source; safe default is `Private` + `Untrusted` (`max_uses = 1`).
    SourceRecord,
    /// Read-only fixed-capacity `List<Record>` source; safe default is `Private` + `Untrusted`
    /// for both container length and elements (`max_uses = 1`, `1 <= max_len <= MAX_LIST_LEN`).
    SourceList { max_len: usize },
    /// Side-effecting outbound tool/sink; safe default is OMITTED from the manifest so
    /// default-deny `E_CAP_DENIED` fires until the host explicitly grants an allow-policy.
    OutboundTool,
}

/// Descriptor for a discovered capability passed to `synthesize_safe_manifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredCap {
    pub name: String,
    pub kind: DiscoveredCapKind,
}

/// Result of synthesizing a safe-by-default `HostManifest` from explicit host rules plus
/// newly discovered unconfigured capabilities.
#[derive(Debug, Clone)]
pub struct SafeManifestSynthesis {
    pub manifest: HostManifest,
    pub defaulted_sources: Vec<String>,
    pub denied_unconfigured_tools: Vec<String>,
}

/// Synthesizes a safe-by-default `HostManifest` respecting 2-axis lattice polarity:
/// - Explicitly configured capabilities in `base` are preserved verbatim.
/// - Unconfigured discovered sources (`SourceRecord`, `SourceList`) receive the most
///   restrictive source labels (`Confidentiality::Private`, `Integrity::Untrusted`, `max_uses = 1`).
/// - Unconfigured discovered outbound tools (`OutboundTool`) are **never** inserted into the
///   manifest (labeling an unknown sink `Private + Untrusted` would make it *more* permissive),
///   so any attempt to bind them fails closed with `E_CAP_DENIED`.
pub fn synthesize_safe_manifest(
    base: &HostManifest,
    discovered: &[DiscoveredCap],
) -> Result<SafeManifestSynthesis, Diagnostic> {
    let mut caps = base.caps.clone();
    let mut defaulted_sources = Vec::new();
    let mut denied_unconfigured_tools = Vec::new();

    for cap in discovered {
        if cap.name.is_empty() || cap.name.contains(char::is_whitespace) {
            return Err(Diagnostic::new(
                "E_MANIFEST",
                0,
                format!("invalid discovered capability name '{}'", cap.name),
            ));
        }
        if caps.contains_key(&cap.name) {
            continue;
        }
        match cap.kind {
            DiscoveredCapKind::SourceRecord => {
                caps.insert(
                    cap.name.clone(),
                    CapSpec::Source {
                        out_ty: ValueType::Record {
                            allowed_fields: None,
                        },
                        conf: Confidentiality::Private,
                        integ: Integrity::Untrusted,
                        max_uses: 1,
                    },
                );
                defaulted_sources.push(cap.name.clone());
            }
            DiscoveredCapKind::SourceList { max_len } => {
                if max_len == 0 || max_len > MAX_LIST_LEN {
                    return Err(Diagnostic::new(
                        "E_MANIFEST",
                        0,
                        format!(
                            "discovered SourceList '{}' has invalid max_len={} (allowed: 1..={})",
                            cap.name, max_len, MAX_LIST_LEN
                        ),
                    ));
                }
                caps.insert(
                    cap.name.clone(),
                    CapSpec::Source {
                        out_ty: ValueType::ListRecord {
                            max_len,
                            elem_conf: Confidentiality::Private,
                            elem_integ: Integrity::Untrusted,
                        },
                        conf: Confidentiality::Private,
                        integ: Integrity::Untrusted,
                        max_uses: 1,
                    },
                );
                defaulted_sources.push(cap.name.clone());
            }
            DiscoveredCapKind::OutboundTool => {
                if !denied_unconfigured_tools.iter().any(|n| n == &cap.name) {
                    denied_unconfigured_tools.push(cap.name.clone());
                }
            }
        }
    }

    Ok(SafeManifestSynthesis {
        manifest: HostManifest { caps },
        defaulted_sources,
        denied_unconfigured_tools,
    })
}

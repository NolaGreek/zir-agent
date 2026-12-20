use crate::json::{parse_json, JsonValue};
use crate::manifest::{CapSpec, HostManifest};
use crate::types::{json_escape, Confidentiality, Diagnostic, Integrity, ValueType};
use std::collections::{BTreeMap, BTreeSet};

/// Direction of a lattice or budget change under source-vs-sink security polarity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolarityChange {
    Unchanged,
    Tightening,
    Expansion,
}

/// Source confidentiality polarity: `Public -> Private` is a tightening (data becomes more restricted);
/// `Private -> Public` is an expansion (previously private data now enters as public).
pub fn classify_source_conf_change(old: Confidentiality, new: Confidentiality) -> PolarityChange {
    if old == new {
        PolarityChange::Unchanged
    } else if new > old {
        PolarityChange::Tightening
    } else {
        PolarityChange::Expansion
    }
}

/// Source integrity polarity: `Trusted -> Untrusted` is a tightening (data now requires validation);
/// `Untrusted -> Trusted` is an expansion (untrusted source was promoted to implicitly trusted).
pub fn classify_source_integ_change(old: Integrity, new: Integrity) -> PolarityChange {
    if old == new {
        PolarityChange::Unchanged
    } else if new > old {
        PolarityChange::Tightening
    } else {
        PolarityChange::Expansion
    }
}

/// Sink (`Tool` argument) confidentiality polarity: `Private -> Public` is a tightening (sink rejects private data);
/// `Public -> Private` is an expansion (sink now accepts private data).
pub fn classify_sink_conf_change(old: Confidentiality, new: Confidentiality) -> PolarityChange {
    if old == new {
        PolarityChange::Unchanged
    } else if new < old {
        PolarityChange::Tightening
    } else {
        PolarityChange::Expansion
    }
}

/// Sink (`Tool` argument) integrity polarity: `Untrusted -> Trusted` is a tightening (sink requires validation);
/// `Trusted -> Untrusted` is an expansion (sink now accepts raw untrusted data).
pub fn classify_sink_integ_change(old: Integrity, new: Integrity) -> PolarityChange {
    if old == new {
        PolarityChange::Unchanged
    } else if new < old {
        PolarityChange::Tightening
    } else {
        PolarityChange::Expansion
    }
}

/// Linear budget (`max_uses`, `max_len`) polarity: decreasing is tightening, increasing is expansion.
pub fn classify_budget_change(old: usize, new: usize) -> PolarityChange {
    if old == new {
        PolarityChange::Unchanged
    } else if new < old {
        PolarityChange::Tightening
    } else {
        PolarityChange::Expansion
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriftKind {
    Expansion,
    Tightening,
}

impl DriftKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DriftKind::Expansion => "expansion",
            DriftKind::Tightening => "tightening",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftItem {
    pub kind: DriftKind,
    pub target: String,
    pub field: String,
    pub detail: String,
}

fn push_polarity(
    expansions: &mut Vec<DriftItem>,
    tightenings: &mut Vec<DriftItem>,
    change: PolarityChange,
    target: &str,
    field: impl Into<String>,
    detail: impl Into<String>,
) {
    match change {
        PolarityChange::Unchanged => {}
        PolarityChange::Expansion => expansions.push(DriftItem {
            kind: DriftKind::Expansion,
            target: target.to_string(),
            field: field.into(),
            detail: detail.into(),
        }),
        PolarityChange::Tightening => tightenings.push(DriftItem {
            kind: DriftKind::Tightening,
            target: target.to_string(),
            field: field.into(),
            detail: detail.into(),
        }),
    }
}

fn render_drift_items_json(items: &[DriftItem]) -> String {
    let mut out = String::from("[");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"kind\":\"{}\",\"target\":\"{}\",\"field\":\"{}\",\"detail\":\"{}\"}}",
            item.kind.as_str(),
            json_escape(&item.target),
            json_escape(&item.field),
            json_escape(&item.detail)
        ));
    }
    out.push(']');
    out
}

fn render_drift_report_json(
    mode: &str,
    strict: bool,
    ok: bool,
    code: Option<&str>,
    expansions: &[DriftItem],
    tightenings: &[DriftItem],
) -> String {
    let code_json = match code {
        Some(c) => format!("\"{}\"", json_escape(c)),
        None => "null".to_string(),
    };
    format!(
        "{{\"ok\":{},\"mode\":\"{}\",\"strict\":{},\"code\":{},\"expansions\":{},\"tightenings\":{}}}",
        ok,
        json_escape(mode),
        strict,
        code_json,
        render_drift_items_json(expansions),
        render_drift_items_json(tightenings)
    )
}

fn render_drift_report_text(
    mode_label: &str,
    strict: bool,
    ok: bool,
    code: Option<&str>,
    expansions: &[DriftItem],
    tightenings: &[DriftItem],
) -> String {
    let mut lines = Vec::new();
    if ok {
        lines.push(format!(
            "OK: {} drift check passed ({} expansion(s), {} tightening(s), strict={})",
            mode_label,
            expansions.len(),
            tightenings.len(),
            strict
        ));
    } else {
        lines.push(format!(
            "error[{}]: {} drift check failed ({} expansion(s), {} tightening(s), strict={})",
            code.unwrap_or("E_DRIFT"),
            mode_label,
            expansions.len(),
            tightenings.len(),
            strict
        ));
    }
    for item in expansions {
        lines.push(format!(
            "  [EXPANSION]  {} ({}): {}",
            item.target, item.field, item.detail
        ));
    }
    for item in tightenings {
        lines.push(format!(
            "  [TIGHTENING] {} ({}): {}",
            item.target, item.field, item.detail
        ));
    }
    lines.join("\n")
}

/// Report produced by Mode A (`check_manifest_drift`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestDriftReport {
    pub expansions: Vec<DriftItem>,
    pub tightenings: Vec<DriftItem>,
}

impl ManifestDriftReport {
    pub fn is_ok(&self, strict: bool) -> bool {
        self.expansions.is_empty() && (!strict || self.tightenings.is_empty())
    }

    pub fn error_code(&self, strict: bool) -> Option<&'static str> {
        if !self.expansions.is_empty() {
            Some("E_DRIFT_EXPANSION")
        } else if strict && !self.tightenings.is_empty() {
            Some("E_DRIFT_STRICT")
        } else {
            None
        }
    }

    pub fn to_json(&self, strict: bool) -> String {
        render_drift_report_json(
            "manifest",
            strict,
            self.is_ok(strict),
            self.error_code(strict),
            &self.expansions,
            &self.tightenings,
        )
    }

    pub fn to_text(&self, strict: bool) -> String {
        render_drift_report_text(
            "manifest",
            strict,
            self.is_ok(strict),
            self.error_code(strict),
            &self.expansions,
            &self.tightenings,
        )
    }
}

/// Mode A: Compares a baseline `HostManifest` against a candidate `HostManifest` under strict
/// source-vs-sink 2-axis IFC lattice polarity.
pub fn check_manifest_drift(
    baseline: &HostManifest,
    candidate: &HostManifest,
) -> ManifestDriftReport {
    let mut expansions = Vec::new();
    let mut tightenings = Vec::new();

    for name in candidate.caps.keys() {
        if !baseline.caps.contains_key(name) {
            expansions.push(DriftItem {
                kind: DriftKind::Expansion,
                target: name.clone(),
                field: "capability".to_string(),
                detail: "new capability added".to_string(),
            });
        }
    }

    for name in baseline.caps.keys() {
        if !candidate.caps.contains_key(name) {
            tightenings.push(DriftItem {
                kind: DriftKind::Tightening,
                target: name.clone(),
                field: "capability".to_string(),
                detail: "capability removed".to_string(),
            });
        }
    }

    for (name, old_spec) in &baseline.caps {
        let new_spec = match candidate.caps.get(name) {
            Some(s) => s,
            None => continue,
        };

        match (old_spec, new_spec) {
            (
                CapSpec::Source {
                    out_ty: old_ty,
                    conf: old_conf,
                    integ: old_integ,
                    max_uses: old_uses,
                },
                CapSpec::Source {
                    out_ty: new_ty,
                    conf: new_conf,
                    integ: new_integ,
                    max_uses: new_uses,
                },
            ) => {
                push_polarity(
                    &mut expansions,
                    &mut tightenings,
                    classify_budget_change(*old_uses, *new_uses),
                    name,
                    "max_uses",
                    format!("max_uses changed from {} to {}", old_uses, new_uses),
                );
                push_polarity(
                    &mut expansions,
                    &mut tightenings,
                    classify_source_conf_change(*old_conf, *new_conf),
                    name,
                    "confidentiality",
                    format!("source confidentiality changed from {} to {}", old_conf, new_conf),
                );
                push_polarity(
                    &mut expansions,
                    &mut tightenings,
                    classify_source_integ_change(*old_integ, *new_integ),
                    name,
                    "integrity",
                    format!("source integrity changed from {} to {}", old_integ, new_integ),
                );
                match (old_ty, new_ty) {
                    (ValueType::Str, ValueType::Str)
                    | (ValueType::Record { .. }, ValueType::Record { .. }) => {}
                    (
                        ValueType::ListRecord {
                            max_len: old_ml,
                            elem_conf: old_ec,
                            elem_integ: old_ei,
                        },
                        ValueType::ListRecord {
                            max_len: new_ml,
                            elem_conf: new_ec,
                            elem_integ: new_ei,
                        },
                    ) => {
                        push_polarity(
                            &mut expansions,
                            &mut tightenings,
                            classify_budget_change(*old_ml, *new_ml),
                            name,
                            "max_len",
                            format!("list max_len changed from {} to {}", old_ml, new_ml),
                        );
                        push_polarity(
                            &mut expansions,
                            &mut tightenings,
                            classify_source_conf_change(*old_ec, *new_ec),
                            name,
                            "elem_confidentiality",
                            format!("list elem_confidentiality changed from {} to {}", old_ec, new_ec),
                        );
                        push_polarity(
                            &mut expansions,
                            &mut tightenings,
                            classify_source_integ_change(*old_ei, *new_ei),
                            name,
                            "elem_integrity",
                            format!("list elem_integrity changed from {} to {}", old_ei, new_ei),
                        );
                    }
                    _ => {
                        expansions.push(DriftItem {
                            kind: DriftKind::Expansion,
                            target: name.clone(),
                            field: "type".to_string(),
                            detail: format!("source type changed from {} to {}", old_ty, new_ty),
                        });
                    }
                }
            }
            (
                CapSpec::Tool {
                    args: old_args,
                    allowed_redactors: old_reds,
                    allowed_validators: old_vals,
                    max_uses: old_uses,
                    ..
                },
                CapSpec::Tool {
                    args: new_args,
                    allowed_redactors: new_reds,
                    allowed_validators: new_vals,
                    max_uses: new_uses,
                    ..
                },
            ) => {
                push_polarity(
                    &mut expansions,
                    &mut tightenings,
                    classify_budget_change(*old_uses, *new_uses),
                    name,
                    "max_uses",
                    format!("max_uses changed from {} to {}", old_uses, new_uses),
                );

                for arg_name in new_args.keys() {
                    if !old_args.contains_key(arg_name) {
                        expansions.push(DriftItem {
                            kind: DriftKind::Expansion,
                            target: name.clone(),
                            field: format!("arg:{}", arg_name),
                            detail: format!("tool argument '{}' added", arg_name),
                        });
                    }
                }
                for (arg_name, old_pol) in old_args {
                    let new_pol = match new_args.get(arg_name) {
                        Some(p) => p,
                        None => {
                            expansions.push(DriftItem {
                                kind: DriftKind::Expansion,
                                target: name.clone(),
                                field: format!("arg:{}", arg_name),
                                detail: format!("tool argument '{}' removed", arg_name),
                            });
                            continue;
                        }
                    };
                    if !old_pol.ty.matches_arg_type(&new_pol.ty) {
                        expansions.push(DriftItem {
                            kind: DriftKind::Expansion,
                            target: name.clone(),
                            field: format!("arg:{}:type", arg_name),
                            detail: format!(
                                "argument '{}' type changed from {} to {}",
                                arg_name, old_pol.ty, new_pol.ty
                            ),
                        });
                    }
                    push_polarity(
                        &mut expansions,
                        &mut tightenings,
                        classify_sink_conf_change(old_pol.max_conf, new_pol.max_conf),
                        name,
                        format!("arg:{}:max_conf", arg_name),
                        format!(
                            "argument '{}' max_conf changed from {} to {}",
                            arg_name, old_pol.max_conf, new_pol.max_conf
                        ),
                    );
                    push_polarity(
                        &mut expansions,
                        &mut tightenings,
                        classify_sink_integ_change(old_pol.max_integ, new_pol.max_integ),
                        name,
                        format!("arg:{}:max_integ", arg_name),
                        format!(
                            "argument '{}' max_integ changed from {} to {}",
                            arg_name, old_pol.max_integ, new_pol.max_integ
                        ),
                    );
                }

                let old_red_set: BTreeSet<&str> = old_reds.iter().map(|s| s.as_str()).collect();
                let new_red_set: BTreeSet<&str> = new_reds.iter().map(|s| s.as_str()).collect();
                for r in new_red_set.difference(&old_red_set) {
                    expansions.push(DriftItem {
                        kind: DriftKind::Expansion,
                        target: name.clone(),
                        field: "allowed_redactors".to_string(),
                        detail: format!("redactor '{}' added", r),
                    });
                }
                for r in old_red_set.difference(&new_red_set) {
                    tightenings.push(DriftItem {
                        kind: DriftKind::Tightening,
                        target: name.clone(),
                        field: "allowed_redactors".to_string(),
                        detail: format!("redactor '{}' removed", r),
                    });
                }

                let old_val_set: BTreeSet<&str> = old_vals.iter().map(|s| s.as_str()).collect();
                let new_val_set: BTreeSet<&str> = new_vals.iter().map(|s| s.as_str()).collect();
                for v in new_val_set.difference(&old_val_set) {
                    expansions.push(DriftItem {
                        kind: DriftKind::Expansion,
                        target: name.clone(),
                        field: "allowed_validators".to_string(),
                        detail: format!("validator '{}' added", v),
                    });
                }
                for v in old_val_set.difference(&new_val_set) {
                    tightenings.push(DriftItem {
                        kind: DriftKind::Tightening,
                        target: name.clone(),
                        field: "allowed_validators".to_string(),
                        detail: format!("validator '{}' removed", v),
                    });
                }
            }
            (old_other, new_other) => {
                expansions.push(DriftItem {
                    kind: DriftKind::Expansion,
                    target: name.clone(),
                    field: "kind".to_string(),
                    detail: format!(
                        "capability kind changed from '{}' to '{}'",
                        old_other.kind().as_str(),
                        new_other.kind().as_str()
                    ),
                });
            }
        }
    }

    ManifestDriftReport {
        expansions,
        tightenings,
    }
}

/// Report produced by Mode B (`check_mcp_tools_drift`) for MCP `tools/list` rug-pull detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolDriftReport {
    pub expansions: Vec<DriftItem>,
    pub tightenings: Vec<DriftItem>,
}

impl ToolDriftReport {
    pub fn is_ok(&self, strict: bool) -> bool {
        self.expansions.is_empty() && (!strict || self.tightenings.is_empty())
    }

    pub fn error_code(&self, strict: bool) -> Option<&'static str> {
        if !self.expansions.is_empty() {
            Some("E_DRIFT_TOOL_CHANGED")
        } else if strict && !self.tightenings.is_empty() {
            Some("E_DRIFT_STRICT")
        } else {
            None
        }
    }

    pub fn to_json(&self, strict: bool) -> String {
        render_drift_report_json(
            "mcp_tools",
            strict,
            self.is_ok(strict),
            self.error_code(strict),
            &self.expansions,
            &self.tightenings,
        )
    }

    pub fn to_text(&self, strict: bool) -> String {
        render_drift_report_text(
            "mcp_tools",
            strict,
            self.is_ok(strict),
            self.error_code(strict),
            &self.expansions,
            &self.tightenings,
        )
    }
}

fn extract_mcp_tools_map<'a>(
    root: &'a JsonValue,
    label: &str,
) -> Result<BTreeMap<String, &'a BTreeMap<String, JsonValue>>, Diagnostic> {
    let root_obj = root.as_object().ok_or_else(|| {
        Diagnostic::new(
            "E_DRIFT_JSON",
            0,
            format!("{} MCP tools snapshot must be a JSON object", label),
        )
    })?;

    let tools_val = if let Some(t) = root_obj.get("tools") {
        t
    } else if let Some(res) = root_obj.get("result").and_then(|v| v.as_object()) {
        res.get("tools").ok_or_else(|| {
            Diagnostic::new(
                "E_DRIFT_JSON",
                0,
                format!("{} MCP JSON-RPC 'result' object is missing 'tools' array", label),
            )
        })?
    } else {
        return Err(Diagnostic::new(
            "E_DRIFT_JSON",
            0,
            format!(
                "{} MCP tools snapshot must contain top-level 'tools' or 'result.tools'",
                label
            ),
        ));
    };

    let arr = tools_val.as_array().ok_or_else(|| {
        Diagnostic::new(
            "E_DRIFT_JSON",
            0,
            format!("{} MCP 'tools' field must be a JSON array", label),
        )
    })?;

    let mut map: BTreeMap<String, &'a BTreeMap<String, JsonValue>> = BTreeMap::new();
    for (idx, item) in arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            Diagnostic::new(
                "E_DRIFT_JSON",
                idx + 1,
                format!("{} tool entry at index {} must be a JSON object", label, idx),
            )
        })?;
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Diagnostic::new(
                    "E_DRIFT_JSON",
                    idx + 1,
                    format!(
                        "{} tool entry at index {} is missing non-empty string 'name'",
                        label, idx
                    ),
                )
            })?;
        if map.contains_key(name) {
            return Err(Diagnostic::new(
                "E_DRIFT_JSON",
                idx + 1,
                format!("duplicate MCP tool '{}' in {} snapshot", name, label),
            ));
        }
        map.insert(name.to_string(), obj);
    }

    Ok(map)
}

/// Mode B: Compares two MCP `tools/list` JSON snapshots (either `{"tools": [...]}` or full
/// JSON-RPC `{"jsonrpc":"2.0","id":...,"result":{"tools":[...]}}`) using exact structural
/// `JsonValue` equality via the strict RFC 8259 parser (`crate::json::parse_json`).
///
/// Fails closed on any added tool or any mutated field (`description`, `title`, `inputSchema`,
/// `outputSchema`, `annotations`, or any custom property), catching silent tool-description
/// rug-pull attacks even when `name` and `inputSchema` are unchanged.
pub fn check_mcp_tools_drift(
    baseline_json: &str,
    candidate_json: &str,
) -> Result<ToolDriftReport, Diagnostic> {
    let base_val = parse_json(baseline_json).map_err(|e| {
        Diagnostic::new("E_DRIFT_JSON", 0, format!("baseline MCP tools JSON error: {}", e))
    })?;
    let cand_val = parse_json(candidate_json).map_err(|e| {
        Diagnostic::new("E_DRIFT_JSON", 0, format!("candidate MCP tools JSON error: {}", e))
    })?;

    let base_tools = extract_mcp_tools_map(&base_val, "baseline")?;
    let cand_tools = extract_mcp_tools_map(&cand_val, "candidate")?;

    let mut expansions = Vec::new();
    let mut tightenings = Vec::new();

    for name in cand_tools.keys() {
        if !base_tools.contains_key(name) {
            expansions.push(DriftItem {
                kind: DriftKind::Expansion,
                target: name.clone(),
                field: "tool".to_string(),
                detail: "new MCP tool added".to_string(),
            });
        }
    }

    for name in base_tools.keys() {
        if !cand_tools.contains_key(name) {
            tightenings.push(DriftItem {
                kind: DriftKind::Tightening,
                target: name.clone(),
                field: "tool".to_string(),
                detail: "MCP tool removed".to_string(),
            });
        }
    }

    for (name, old_obj) in &base_tools {
        let new_obj = match cand_tools.get(name) {
            Some(o) => o,
            None => continue,
        };
        let mut all_keys: BTreeSet<&str> = BTreeSet::new();
        for k in old_obj.keys() {
            all_keys.insert(k.as_str());
        }
        for k in new_obj.keys() {
            all_keys.insert(k.as_str());
        }
        for key in all_keys {
            match (old_obj.get(key), new_obj.get(key)) {
                (None, Some(_)) => {
                    expansions.push(DriftItem {
                        kind: DriftKind::Expansion,
                        target: name.clone(),
                        field: key.to_string(),
                        detail: format!("field '{}' added to MCP tool definition", key),
                    });
                }
                (Some(_), None) => {
                    expansions.push(DriftItem {
                        kind: DriftKind::Expansion,
                        target: name.clone(),
                        field: key.to_string(),
                        detail: format!("field '{}' removed from MCP tool definition", key),
                    });
                }
                (Some(ov), Some(nv)) if ov != nv => {
                    expansions.push(DriftItem {
                        kind: DriftKind::Expansion,
                        target: name.clone(),
                        field: key.to_string(),
                        detail: format!(
                            "field '{}' changed in MCP tool definition (possible rug-pull or schema drift)",
                            key
                        ),
                    });
                }
                _ => {}
            }
        }
    }

    Ok(ToolDriftReport {
        expansions,
        tightenings,
    })
}

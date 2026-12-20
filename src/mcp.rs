use crate::checker::{check_program, CheckedProgram};
use crate::exec::{execute_mock_with_options, execute_mock_with_session, ExecOptions, ToolCallRecord};
use crate::session::{SessionPolicy, SessionState};
use crate::json::{parse_json, JsonNumber, JsonValue};
use crate::manifest::{Fixtures, HostManifest};
use crate::plan::{compile_json_plan_value, parse_json_fixtures_value};
use crate::types::{json_escape, Diagnostic};
use std::collections::BTreeMap;

pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";
pub const JSONRPC_PARSE_ERROR: i64 = -32700;
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct McpConfig {
    /// Default-deny (`false`): inline `"fixtures"` in `zir.run_plan` requests are rejected
    /// with `-32602` unless explicitly enabled by the host (`--allow-request-fixtures`).
    pub allow_request_fixtures: bool,
}

/// SemVer-safe extensible configuration for `handle_mcp_request_with_options`.
/// Leaves `McpConfig` and `handle_mcp_request` frozen for `1.x` backwards compatibility.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct McpOptions {
    /// Default-deny (`false`): inline `"fixtures"` in `zir.run_plan` requests are rejected
    /// with `-32602` unless explicitly enabled by the host (`--allow-request-fixtures`).
    pub allow_request_fixtures: bool,
    /// Opt-in defense-in-depth egress scanner on `Public` tool arguments only during `zir.run_plan`.
    pub scan_public_egress_secrets: bool,
}

impl McpOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_allow_request_fixtures(mut self, enabled: bool) -> Self {
        self.allow_request_fixtures = enabled;
        self
    }

    pub fn with_scan_public_egress_secrets(mut self, enabled: bool) -> Self {
        self.scan_public_egress_secrets = enabled;
        self
    }
}

impl From<McpConfig> for McpOptions {
    fn from(cfg: McpConfig) -> Self {
        Self {
            allow_request_fixtures: cfg.allow_request_fixtures,
            scan_public_egress_secrets: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpIdKind {
    Missing,
    Null,
    ValidString,
    ValidInt,
    InvalidOther,
}

/// Pure request-ID validator shared with Kani proofs:
/// MCP `2026-07-28` forbids `null` IDs, and this request-response gate rejects notifications (missing ID).
pub fn validate_mcp_id_kind(kind: McpIdKind) -> Result<(), i64> {
    match kind {
        McpIdKind::ValidString | McpIdKind::ValidInt => Ok(()),
        McpIdKind::Missing | McpIdKind::Null | McpIdKind::InvalidOther => {
            Err(JSONRPC_INVALID_REQUEST)
        }
    }
}

/// Pure inline-fixture gate shared with Kani proofs:
/// - Returns `Err(-32602)` if caller supplies inline `"fixtures"` when `allow_request_fixtures == false`.
/// - Returns `Ok(true)` to use validated request fixtures when explicitly allowed and provided.
/// - Returns `Ok(false)` to use host default fixtures when no request fixtures are provided.
/// - Returns `Err(-32602)` if neither request nor host fixtures are available.
pub fn validate_run_plan_fixtures_gate(
    has_request_fixtures: bool,
    allow_request_fixtures: bool,
    has_host_fixtures: bool,
) -> Result<bool, i64> {
    if has_request_fixtures {
        if allow_request_fixtures {
            Ok(true)
        } else {
            Err(JSONRPC_INVALID_PARAMS)
        }
    } else if has_host_fixtures {
        Ok(false)
    } else {
        Err(JSONRPC_INVALID_PARAMS)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpDispatchOutcome {
    ProtocolError(i64),
    PolicyDenied,
    ToolSuccess,
}

pub fn outcome_emits_result_field(outcome: McpDispatchOutcome) -> bool {
    !matches!(outcome, McpDispatchOutcome::ProtocolError(_))
}

pub fn outcome_sets_is_error(outcome: McpDispatchOutcome) -> bool {
    matches!(outcome, McpDispatchOutcome::PolicyDenied)
}

fn format_id_json(id_val: &JsonValue) -> Result<String, i64> {
    let kind = match id_val {
        JsonValue::Null => McpIdKind::Null,
        JsonValue::String(_) => McpIdKind::ValidString,
        JsonValue::Number(JsonNumber::Int(_)) => McpIdKind::ValidInt,
        _ => McpIdKind::InvalidOther,
    };
    validate_mcp_id_kind(kind)?;
    match id_val {
        JsonValue::String(s) => Ok(format!("\"{}\"", json_escape(s))),
        JsonValue::Number(JsonNumber::Int(n)) => Ok(n.to_string()),
        _ => unreachable!(),
    }
}

fn jsonrpc_error(id_json: &str, code: i64, message: &str) -> String {
    assert!(!outcome_emits_result_field(McpDispatchOutcome::ProtocolError(code)));
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":{},\"message\":\"{}\"}}}}",
        id_json,
        code,
        json_escape(message)
    )
}

fn mcp_tool_result(id_json: &str, structured_json: &str, is_error: bool) -> String {
    let outcome = if is_error {
        McpDispatchOutcome::PolicyDenied
    } else {
        McpDispatchOutcome::ToolSuccess
    };
    assert!(outcome_emits_result_field(outcome));
    assert_eq!(outcome_sets_is_error(outcome), is_error);
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"resultType\":\"complete\",\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}],\"structuredContent\":{},\"isError\":{}}}}}",
        id_json,
        json_escape(structured_json),
        structured_json,
        is_error
    )
}

fn render_tools_list_result(id_json: &str) -> String {
    // Deterministic JSON Schema 2020-12 tool declarations (stable key order, no timestamps).
    const TOOLS_JSON: &str = concat!(
        "{\"protocolVersion\":\"2026-07-28\",\"tools\":[",
        "{\"name\":\"zir.check_plan\",\"description\":\"Statically verify a zir-plan/v1 JSON tool plan against the host-owned capability manifest using 2-axis IFC and pc-taint.\",\"inputSchema\":{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\",\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"plan\"],\"properties\":{\"plan\":{\"type\":\"object\"}}}},",
        "{\"name\":\"zir.inspect_plan\",\"description\":\"Statically verify a zir-plan/v1 JSON tool plan and return capability usage and step-by-step 2-axis IFC trace.\",\"inputSchema\":{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\",\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"plan\"],\"properties\":{\"plan\":{\"type\":\"object\"}}}},",
        "{\"name\":\"zir.run_plan\",\"description\":\"Statically verify a zir-plan/v1 JSON tool plan and execute it offline against host-provided fixtures (inline request fixtures are rejected unless explicitly enabled by the host).\",\"inputSchema\":{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\",\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"plan\"],\"properties\":{\"plan\":{\"type\":\"object\"},\"fixtures\":{\"type\":\"object\"}}}}",
        "]}"
    );
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}", id_json, TOOLS_JSON)
}

fn render_checked_summary_json(checked: &CheckedProgram) -> String {
    let total_uses: usize = checked.cap_usage.iter().map(|c| c.used).sum();
    format!(
        "{{\"ok\":true,\"instructions\":{},\"capability_uses\":{}}}",
        checked.steps.len(),
        total_uses
    )
}

fn render_inspect_json(checked: &CheckedProgram) -> String {
    let mut out = String::from("{\"ok\":true,\"capabilities\":[");
    for (i, c) in checked.cap_usage.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"cap_id\":\"{}\",\"manifest_name\":\"{}\",\"kind\":\"{}\",\"used\":{},\"max_uses\":{}}}",
            json_escape(&c.cap_id),
            json_escape(&c.manifest_name),
            json_escape(c.kind.as_str()),
            c.used,
            c.max_uses
        ));
    }
    out.push_str("],\"steps\":[");
    for (i, s) in checked.steps.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"line\":{},\"label\":\"{}\",\"confidentiality\":\"{}\",\"integrity\":\"{}\",\"type\":\"{}\"}}",
            s.line,
            json_escape(&s.label),
            s.conf,
            s.integ,
            json_escape(&s.ty.to_string())
        ));
    }
    out.push_str("]}");
    out
}

fn render_transcript_json(calls: &[ToolCallRecord]) -> String {
    let mut out = String::from("{\"ok\":true,\"calls\":[");
    for (i, call) in calls.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"cap_id\":\"{}\",\"tool\":\"{}\",\"args\":{{",
            json_escape(&call.cap_id),
            json_escape(&call.tool_name)
        ));
        for (j, (k, v)) in call.args.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            out.push_str(&format!("\"{}\":\"{}\"", json_escape(k), json_escape(v)));
        }
        out.push_str("}}");
    }
    out.push_str("]}");
    out
}

fn check_allowed_keys(obj: &BTreeMap<String, JsonValue>, allowed: &[&str]) -> Option<String> {
    for k in obj.keys() {
        if !allowed.iter().any(|a| a == k) {
            return Some(k.clone());
        }
    }
    None
}

fn verify_plan_value(
    plan_val: &JsonValue,
    manifest: &HostManifest,
) -> Result<CheckedProgram, Diagnostic> {
    let prog = compile_json_plan_value(plan_val)?;
    check_program(&prog, manifest)
}

/// Stateless MCP `2026-07-28` JSON-RPC 2.0 policy gate entrypoint.
/// - Parses input strictly with `crate::json::parse_json` (duplicate keys -> `-32700`).
/// - Rejects batch arrays, notifications (missing `id`), and `null`/invalid IDs (`-32600`).
/// - Ignores `_meta` and any client-supplied metadata for all security decisions.
/// - Enforces default-deny inline request fixtures (`config.allow_request_fixtures == false` -> `-32602`).
pub fn handle_mcp_request(
    raw_json: &str,
    manifest: &HostManifest,
    default_fixtures: Option<&Fixtures>,
    config: McpConfig,
) -> String {
    let options = McpOptions::from(config);
    handle_mcp_request_with_options(raw_json, manifest, default_fixtures, &options)
}

/// Additive stateless MCP `2026-07-28` JSON-RPC 2.0 policy gate accepting extensible `McpOptions`.
/// Preserves all `handle_mcp_request` protocol and security invariants while supporting opt-in
/// `Public`-argument egress secret scanning during `zir.run_plan`.
pub fn handle_mcp_request_with_options(
    raw_json: &str,
    manifest: &HostManifest,
    default_fixtures: Option<&Fixtures>,
    options: &McpOptions,
) -> String {
    handle_mcp_request_internal(raw_json, manifest, default_fixtures, options, None)
}

/// Additive MCP `2026-07-28` JSON-RPC 2.0 policy gate enforcing a host-owned, non-serialized
/// 3-lock `SessionState` across `zir.run_plan` calls.
///
/// The session state is strictly host-owned and never exposed, accepted, or reset via JSON-RPC
/// parameters or `_meta`.
pub fn handle_mcp_request_with_session(
    raw_json: &str,
    manifest: &HostManifest,
    default_fixtures: Option<&Fixtures>,
    options: &McpOptions,
    policy: &SessionPolicy,
    session: &mut SessionState,
) -> String {
    handle_mcp_request_internal(
        raw_json,
        manifest,
        default_fixtures,
        options,
        Some((policy, session)),
    )
}

fn handle_mcp_request_internal(
    raw_json: &str,
    manifest: &HostManifest,
    default_fixtures: Option<&Fixtures>,
    options: &McpOptions,
    session_ctx: Option<(&SessionPolicy, &mut SessionState)>,
) -> String {
    let root = match parse_json(raw_json) {
        Ok(v) => v,
        Err(e) => {
            return jsonrpc_error("null", JSONRPC_PARSE_ERROR, &format!("Parse error: {}", e));
        }
    };

    // Reject JSON-RPC batch arrays and non-object roots with -32600.
    let obj = match root.as_object() {
        Some(m) => m,
        None => {
            return jsonrpc_error(
                "null",
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: top-level JSON-RPC message must be a single object (batch arrays are not supported)",
            );
        }
    };

    // Extract and validate request `id` strictly (reject notifications and `null` IDs).
    let id_json = match obj.get("id") {
        None => {
            let _ = validate_mcp_id_kind(McpIdKind::Missing);
            return jsonrpc_error(
                "null",
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: missing 'id' (notifications are not supported; request-response only)",
            );
        }
        Some(v) => match format_id_json(v) {
            Ok(s) => s,
            Err(code) => {
                return jsonrpc_error(
                    "null",
                    code,
                    "Invalid Request: 'id' must be a non-null string or integer",
                );
            }
        },
    };

    if let Some(extra) = check_allowed_keys(obj, &["jsonrpc", "id", "method", "params"]) {
        return jsonrpc_error(
            &id_json,
            JSONRPC_INVALID_REQUEST,
            &format!("Invalid Request: unexpected envelope key '{}'", extra),
        );
    }

    match obj.get("jsonrpc").and_then(|v| v.as_str()) {
        Some("2.0") => {}
        _ => {
            return jsonrpc_error(
                &id_json,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: 'jsonrpc' must be \"2.0\"",
            );
        }
    }

    let method = match obj.get("method").and_then(|v| v.as_str()) {
        Some(m) => m,
        None => {
            return jsonrpc_error(
                &id_json,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: missing or non-string 'method'",
            );
        }
    };

    match method {
        "tools/list" => {
            if let Some(params_val) = obj.get("params") {
                match params_val.as_object() {
                    Some(pmap) => {
                        if let Some(extra) = check_allowed_keys(pmap, &["cursor", "_meta"]) {
                            return jsonrpc_error(
                                &id_json,
                                JSONRPC_INVALID_PARAMS,
                                &format!("Invalid params for tools/list: unexpected key '{}'", extra),
                            );
                        }
                    }
                    None => {
                        return jsonrpc_error(
                            &id_json,
                            JSONRPC_INVALID_PARAMS,
                            "Invalid params for tools/list: 'params' must be an object",
                        );
                    }
                }
            }
            render_tools_list_result(&id_json)
        }
        "tools/call" => {
            let params_map = match obj.get("params").and_then(|v| v.as_object()) {
                Some(m) => m,
                None => {
                    return jsonrpc_error(
                        &id_json,
                        JSONRPC_INVALID_PARAMS,
                        "Invalid params for tools/call: missing or non-object 'params'",
                    );
                }
            };
            // `_meta` is accepted per MCP 2026-07-28 and strictly ignored for all security decisions.
            if let Some(extra) = check_allowed_keys(params_map, &["name", "arguments", "_meta"]) {
                return jsonrpc_error(
                    &id_json,
                    JSONRPC_INVALID_PARAMS,
                    &format!("Invalid params for tools/call: unexpected key '{}'", extra),
                );
            }
            let tool_name = match params_map.get("name").and_then(|v| v.as_str()) {
                Some(n) => n,
                None => {
                    return jsonrpc_error(
                        &id_json,
                        JSONRPC_INVALID_PARAMS,
                        "Invalid params for tools/call: missing or non-string 'name'",
                    );
                }
            };
            let args_map = match params_map.get("arguments").and_then(|v| v.as_object()) {
                Some(m) => m,
                None => {
                    return jsonrpc_error(
                        &id_json,
                        JSONRPC_INVALID_PARAMS,
                        "Invalid params for tools/call: missing or non-object 'arguments'",
                    );
                }
            };

            match tool_name {
                "zir.check_plan" => {
                    if let Some(extra) = check_allowed_keys(args_map, &["plan"]) {
                        return jsonrpc_error(
                            &id_json,
                            JSONRPC_INVALID_PARAMS,
                            &format!("Invalid arguments for zir.check_plan: unexpected key '{}'", extra),
                        );
                    }
                    let plan_val = match args_map.get("plan") {
                        Some(v) if v.as_object().is_some() => v,
                        _ => {
                            return jsonrpc_error(
                                &id_json,
                                JSONRPC_INVALID_PARAMS,
                                "Invalid arguments for zir.check_plan: 'plan' must be an object",
                            );
                        }
                    };
                    match verify_plan_value(plan_val, manifest) {
                        Ok(checked) => {
                            let summary = render_checked_summary_json(&checked);
                            mcp_tool_result(&id_json, &summary, false)
                        }
                        Err(diag) => mcp_tool_result(&id_json, &diag.to_json(), true),
                    }
                }
                "zir.inspect_plan" => {
                    if let Some(extra) = check_allowed_keys(args_map, &["plan"]) {
                        return jsonrpc_error(
                            &id_json,
                            JSONRPC_INVALID_PARAMS,
                            &format!(
                                "Invalid arguments for zir.inspect_plan: unexpected key '{}'",
                                extra
                            ),
                        );
                    }
                    let plan_val = match args_map.get("plan") {
                        Some(v) if v.as_object().is_some() => v,
                        _ => {
                            return jsonrpc_error(
                                &id_json,
                                JSONRPC_INVALID_PARAMS,
                                "Invalid arguments for zir.inspect_plan: 'plan' must be an object",
                            );
                        }
                    };
                    match verify_plan_value(plan_val, manifest) {
                        Ok(checked) => {
                            let body = render_inspect_json(&checked);
                            mcp_tool_result(&id_json, &body, false)
                        }
                        Err(diag) => mcp_tool_result(&id_json, &diag.to_json(), true),
                    }
                }
                "zir.run_plan" => {
                    if let Some(extra) = check_allowed_keys(args_map, &["plan", "fixtures"]) {
                        return jsonrpc_error(
                            &id_json,
                            JSONRPC_INVALID_PARAMS,
                            &format!("Invalid arguments for zir.run_plan: unexpected key '{}'", extra),
                        );
                    }
                    let plan_val = match args_map.get("plan") {
                        Some(v) if v.as_object().is_some() => v,
                        _ => {
                            return jsonrpc_error(
                                &id_json,
                                JSONRPC_INVALID_PARAMS,
                                "Invalid arguments for zir.run_plan: 'plan' must be an object",
                            );
                        }
                    };

                    let req_fixtures_val = args_map.get("fixtures");
                    let use_req_fixtures = match validate_run_plan_fixtures_gate(
                        req_fixtures_val.is_some(),
                        options.allow_request_fixtures,
                        default_fixtures.is_some(),
                    ) {
                        Ok(flag) => flag,
                        Err(code) => {
                            let msg = if req_fixtures_val.is_some() {
                                "Invalid arguments for zir.run_plan: inline 'fixtures' are disallowed by host policy (enable --allow-request-fixtures to permit)"
                            } else {
                                "Invalid arguments for zir.run_plan: no host fixtures configured"
                            };
                            return jsonrpc_error(&id_json, code, msg);
                        }
                    };

                    let parsed_req_fixtures = if use_req_fixtures {
                        match parse_json_fixtures_value(req_fixtures_val.unwrap()) {
                            Ok(f) => Some(f),
                            Err(diag) => {
                                return jsonrpc_error(
                                    &id_json,
                                    JSONRPC_INVALID_PARAMS,
                                    &format!("Invalid inline fixtures: {}", diag.message),
                                );
                            }
                        }
                    } else {
                        None
                    };

                    // Default-deny: verify statically BEFORE any mocked execution.
                    let checked = match verify_plan_value(plan_val, manifest) {
                        Ok(c) => c,
                        Err(diag) => return mcp_tool_result(&id_json, &diag.to_json(), true),
                    };

                    let active_fixtures = parsed_req_fixtures
                        .as_ref()
                        .or(default_fixtures)
                        .expect("fixture gate guarantees active fixtures");

                    let exec_opts = ExecOptions::new()
                        .with_scan_public_egress_secrets(options.scan_public_egress_secrets);
                    let exec_res = match session_ctx {
                        Some((policy, session)) => execute_mock_with_session(
                            &checked,
                            active_fixtures,
                            manifest,
                            &exec_opts,
                            policy,
                            session,
                        ),
                        None => execute_mock_with_options(
                            &checked,
                            active_fixtures,
                            manifest,
                            &exec_opts,
                        ),
                    };
                    match exec_res {
                        Ok(calls) => {
                            let body = render_transcript_json(&calls);
                            mcp_tool_result(&id_json, &body, false)
                        }
                        Err(diag) => mcp_tool_result(&id_json, &diag.to_json(), true),
                    }
                }
                other => jsonrpc_error(
                    &id_json,
                    JSONRPC_INVALID_PARAMS,
                    &format!("Unknown tool: {}", other),
                ),
            }
        }
        other => jsonrpc_error(
            &id_json,
            JSONRPC_METHOD_NOT_FOUND,
            &format!("Method not found: {}", other),
        ),
    }
}

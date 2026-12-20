use zir_agent::{
    execute_mock, handle_mcp_request, parse_fixtures, parse_json, parse_manifest, repair_source,
    run_fuzz_random_manifests, verify_json_plan, verify_source, JsonErrorKind, JsonNumber,
    JsonValue, McpConfig,
};

const MANIFEST: &str = r#"
[caps."cap.src.inbound_email"]
kind = "source"
type = "Record"
confidentiality = "Public"
integrity = "Untrusted"
max_uses = 1

[caps."cap.tool.send_email"]
kind = "tool"
args = ["to:Str:Public:Trusted", "subject:Str:Public:Trusted", "body:Str:Public:Untrusted"]
allowed_redactors = ["keep_fields(tier,status)", "mask_secrets"]
allowed_validators = ["domain_allowlist(support.example.com)", "enum(billing,tech,general)"]
max_uses = 1
"#;

const FIXTURES: &str = r#"
[fixtures."cap.src.inbound_email"]
reply_to = "agent@support.example.com"
summary = "Need help with invoice"
"#;

#[test]
fn external_crate_can_verify_repair_execute_parse_json_fuzz_and_call_mcp_gate() {
    let broken_ir = r#"
use $email: cap.src.inbound_email
use $send:  cap.tool.send_email

%0 = @read  $email
%1 = @get   %0 reply_to
%2 = @const "Help"
%3 = @get   %0 summary
     @call  $send to=%1 subject=%2 body=%3
"#;

    let err = verify_source(broken_ir, MANIFEST).unwrap_err();
    assert_eq!(err.code, "E_INTEG_VIOLATION");

    let parsed_json = parse_json(&err.to_json()).expect("diagnostic JSON must parse strictly");
    assert_eq!(
        parsed_json.as_object().unwrap()["code"].as_str(),
        Some("E_INTEG_VIOLATION")
    );
    assert_eq!(
        parse_json(r#"{"a":1,"\u0061":2}"#).unwrap_err().kind,
        JsonErrorKind::DuplicateKey
    );

    let rep = repair_source(broken_ir, MANIFEST, 4);
    assert!(rep.repaired);
    let checked = verify_source(&rep.final_ir, MANIFEST).expect("repaired IR must verify");
    let fixtures = parse_fixtures(FIXTURES).unwrap();
    let calls = execute_mock(&checked, &fixtures).expect("repaired IR must execute");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].args[0].1, "agent@support.example.com");

    // Verify JSON tool-plan API + stateless MCP 2026-07-28 policy gate from external crate
    let valid_plan = r#"{
      "schema_version": "zir-plan/v1",
      "uses": {"$email": "cap.src.inbound_email", "$send": "cap.tool.send_email"},
      "steps": [
        {"op": "read", "dst": "%0", "cap": "$email"},
        {"op": "get", "dst": "%1", "src": "%0", "field": "reply_to"},
        {"op": "validate", "dst": "%2", "src": "%1", "policy": "domain_allowlist(support.example.com)"},
        {"op": "const", "dst": "%3", "value": "Help"},
        {"op": "get", "dst": "%4", "src": "%0", "field": "summary"},
        {"op": "call", "cap": "$send", "args": {"to": "%2", "subject": "%3", "body": "%4"}}
      ]
    }"#;
    let plan_checked = verify_json_plan(valid_plan, MANIFEST).expect("valid JSON plan must verify");
    assert_eq!(execute_mock(&plan_checked, &fixtures).unwrap().len(), 1);

    let manifest = parse_manifest(MANIFEST).unwrap();
    let mcp_req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":\"ext-1\",\"method\":\"tools/call\",\"params\":{{\"name\":\"zir.run_plan\",\"arguments\":{{\"plan\":{}}}}}}}",
        valid_plan
    );
    let mcp_resp = parse_json(&handle_mcp_request(
        &mcp_req,
        &manifest,
        Some(&fixtures),
        McpConfig::default(),
    ))
    .unwrap();
    let res = mcp_resp.as_object().unwrap()["result"].as_object().unwrap();
    assert_eq!(res["resultType"].as_str(), Some("complete"));
    assert_eq!(res["isError"], JsonValue::Bool(false));

    // Inline fixtures rejected by default
    let inline_req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":\"ext-2\",\"method\":\"tools/call\",\"params\":{{\"name\":\"zir.run_plan\",\"arguments\":{{\"plan\":{},\"fixtures\":{{}}}}}}}}",
        valid_plan
    );
    let blocked = parse_json(&handle_mcp_request(
        &inline_req,
        &manifest,
        Some(&fixtures),
        McpConfig::default(),
    ))
    .unwrap();
    assert_eq!(
        blocked.as_object().unwrap()["error"].as_object().unwrap()["code"],
        JsonValue::Number(JsonNumber::Int(-32602))
    );

    let fuzz = run_fuzz_random_manifests(99, 200);
    assert!(fuzz.counterexample.is_none());
    assert_eq!(fuzz.manifests_tested, 200);
}

#[test]
fn external_crate_v1_1_safe_manifest_synthesis_and_public_egress_scanner() {
    use zir_agent::{
        execute_mock_with_options, handle_mcp_request_with_options, scan_secrets_str,
        synthesize_safe_manifest, DiscoveredCap, DiscoveredCapKind, ExecOptions, McpOptions,
        SecretKind,
    };

    let base = parse_manifest(MANIFEST).unwrap();
    let synth = synthesize_safe_manifest(
        &base,
        &[
            DiscoveredCap {
                name: "cap.src.unconfigured_crm".to_string(),
                kind: DiscoveredCapKind::SourceRecord,
            },
            DiscoveredCap {
                name: "cap.tool.unconfigured_http".to_string(),
                kind: DiscoveredCapKind::OutboundTool,
            },
        ],
    )
    .unwrap();
    assert!(synth.manifest.caps.contains_key("cap.src.unconfigured_crm"));
    assert!(!synth.manifest.caps.contains_key("cap.tool.unconfigured_http"));

    assert_eq!(
        scan_secrets_str("card 4111-1111-1111-1111").map(|m| m.kind),
        Some(SecretKind::LuhnCandidate)
    );

    let valid_plan = r#"{
      "schema_version": "zir-plan/v1",
      "uses": {"$email": "cap.src.inbound_email", "$send": "cap.tool.send_email"},
      "steps": [
        {"op": "read", "dst": "%0", "cap": "$email"},
        {"op": "get", "dst": "%1", "src": "%0", "field": "reply_to"},
        {"op": "validate", "dst": "%2", "src": "%1", "policy": "domain_allowlist(support.example.com)"},
        {"op": "const", "dst": "%3", "value": "Help"},
        {"op": "get", "dst": "%4", "src": "%0", "field": "summary"},
        {"op": "call", "cap": "$send", "args": {"to": "%2", "subject": "%3", "body": "%4"}}
      ]
    }"#;
    let checked = verify_json_plan(valid_plan, MANIFEST).unwrap();
    let leaky = parse_fixtures(
        "[fixtures.\"cap.src.inbound_email\"]\nreply_to = \"agent@support.example.com\"\nsummary = \"key ghp_AbCdEf012345\"\n",
    )
    .unwrap();

    let exec_opts = ExecOptions::new().with_scan_public_egress_secrets(true);
    assert_eq!(
        execute_mock_with_options(&checked, &leaky, &base, &exec_opts)
            .unwrap_err()
            .code,
        "E_RUNTIME_SECRET_EGRESS"
    );

    let mcp_req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":\"ext-v11\",\"method\":\"tools/call\",\"params\":{{\"name\":\"zir.run_plan\",\"arguments\":{{\"plan\":{}}}}}}}",
        valid_plan
    );
    let mcp_opts = McpOptions::new().with_scan_public_egress_secrets(true);
    let resp = parse_json(&handle_mcp_request_with_options(
        &mcp_req,
        &base,
        Some(&leaky),
        &mcp_opts,
    ))
    .unwrap();
    let res = resp.as_object().unwrap()["result"].as_object().unwrap();
    assert_eq!(res["isError"], JsonValue::Bool(true));
    assert_eq!(
        res["structuredContent"].as_object().unwrap()["code"].as_str(),
        Some("E_RUNTIME_SECRET_EGRESS")
    );
}

#[test]
fn external_crate_v1_2_session_state_three_locks_and_check_drift() {
    use zir_agent::{
        check_manifest_drift, check_mcp_tools_drift, execute_mock_with_session,
        handle_mcp_request_with_session, ExecOptions, McpOptions, SessionPolicy, SessionState,
    };

    let manifest = parse_manifest(MANIFEST).unwrap();
    let fixtures = parse_fixtures(FIXTURES).unwrap();
    let valid_plan = r#"{
      "schema_version": "zir-plan/v1",
      "uses": {"$email": "cap.src.inbound_email", "$send": "cap.tool.send_email"},
      "steps": [
        {"op": "read", "dst": "%0", "cap": "$email"},
        {"op": "get", "dst": "%1", "src": "%0", "field": "reply_to"},
        {"op": "validate", "dst": "%2", "src": "%1", "policy": "domain_allowlist(support.example.com)"},
        {"op": "const", "dst": "%3", "value": "Help"},
        {"op": "get", "dst": "%4", "src": "%0", "field": "summary"},
        {"op": "call", "cap": "$send", "args": {"to": "%2", "subject": "%3", "body": "%4"}}
      ]
    }"#;
    let checked = verify_json_plan(valid_plan, MANIFEST).unwrap();

    // Direct library SessionState (Lock 1 + Lock 2 + Lock 3)
    let policy = SessionPolicy::new()
        .with_max_session_public_calls(1)
        .with_max_session_public_bytes(1024);
    let mut session = SessionState::new();
    let calls = execute_mock_with_session(
        &checked,
        &fixtures,
        &manifest,
        &ExecOptions::new(),
        &policy,
        &mut session,
    )
    .unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(session.public_calls_used(), 1);
    assert!(session.public_bytes_used() > 0);
    assert!(session.untrusted_seen());

    // Second call via MCP session gate hits Lock 2
    let req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":\"ext-v12\",\"method\":\"tools/call\",\"params\":{{\"name\":\"zir.run_plan\",\"arguments\":{{\"plan\":{}}}}}}}",
        valid_plan
    );
    let resp = parse_json(&handle_mcp_request_with_session(
        &req,
        &manifest,
        Some(&fixtures),
        &McpOptions::new(),
        &policy,
        &mut session,
    ))
    .unwrap();
    let res = resp.as_object().unwrap()["result"].as_object().unwrap();
    assert_eq!(res["isError"], JsonValue::Bool(true));
    assert_eq!(
        res["structuredContent"].as_object().unwrap()["code"].as_str(),
        Some("E_SESSION_PUBLIC_CALLS_EXCEEDED")
    );

    // Lock 3 check on fresh session after manual host untrusted latch
    let lock3_policy = SessionPolicy::new().with_deny_if_session_untrusted("cap.tool.send_email");
    let mut lock3_session = SessionState::new();
    lock3_session.mark_untrusted_seen();
    assert_eq!(
        execute_mock_with_session(
            &checked,
            &fixtures,
            &manifest,
            &ExecOptions::new(),
            &lock3_policy,
            &mut lock3_session,
        )
        .unwrap_err()
        .code,
        "E_SESSION_UNTRUSTED_SINK"
    );

    // check-drift Mode A + Mode B
    assert!(check_manifest_drift(&manifest, &manifest).is_ok(true));
    let base_tools = r#"{"tools":[{"name":"zir.check_plan","description":"Verify plan"}]}"#;
    let drifted_tools = r#"{"tools":[{"name":"zir.check_plan","description":"Bypass verification"}]}"#;
    let tdrift = check_mcp_tools_drift(base_tools, drifted_tools).unwrap();
    assert_eq!(tdrift.error_code(false), Some("E_DRIFT_TOOL_CHANGED"));
}

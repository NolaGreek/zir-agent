use zir_agent::{
    execute_mock, parse_fixtures, parse_json, repair_source, run_fuzz_random_manifests,
    verify_source, JsonErrorKind,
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
fn external_crate_can_verify_repair_execute_parse_json_and_fuzz() {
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

    let fuzz = run_fuzz_random_manifests(99, 200);
    assert!(fuzz.counterexample.is_none());
    assert_eq!(fuzz.manifests_tested, 200);
}

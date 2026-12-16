use crate::exec::{execute_mock, execute_mock_with_options, ExecOptions};
use crate::fuzz::{run_bench, run_fuzz, run_fuzz_random_manifests};
use crate::manifest::{parse_fixtures, parse_manifest};
use crate::mcp::{handle_mcp_request_with_options, McpOptions};
use crate::plan::{parse_json_fixtures, verify_json_plan};
use crate::repair::repair_source;
use crate::types::{json_escape, Diagnostic};
use crate::verify_source;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::process;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
}

struct CliArgs {
    cmd: String,
    ir_path: Option<String>,
    plan_path: Option<String>,
    manifest_path: Option<String>,
    random_manifests: bool,
    fixtures_path: Option<String>,
    json_fixtures_path: Option<String>,
    allow_request_fixtures: bool,
    scan_public_egress_secrets: bool,
    out_path: Option<String>,
    seed: u64,
    cases: usize,
    iterations: usize,
    max_steps: usize,
    format: OutputFormat,
}

fn usage() {
    eprintln!("Usage:");
    eprintln!("  zir-agent check (<pipeline.zir> | --plan <plan.json>) --manifest <host.toml> [--format text|json]");
    eprintln!("  zir-agent inspect (<pipeline.zir> | --plan <plan.json>) --manifest <host.toml> [--format text|json]");
    eprintln!("  zir-agent run (<pipeline.zir> | --plan <plan.json>) --manifest <host.toml> (--fixtures <fixtures.toml> | --json-fixtures <fixtures.json>) [--scan-public-egress-secrets] [--format text|json]");
    eprintln!("  zir-agent repair <pipeline.zir> --manifest <host.toml> [--max-steps <n>] [--out <repaired.zir>] [--format text|json]");
    eprintln!("  zir-agent fuzz --manifest <host.toml> [--seed <u64>] [--cases <n>] [--format text|json]");
    eprintln!("  zir-agent fuzz --random-manifests [--seed <u64>] [--cases <n>] [--format text|json]");
    eprintln!("  zir-agent bench <pipeline.zir> --manifest <host.toml> [--fixtures <fixtures.toml>] [--iterations <n>] [--format text|json]");
    eprintln!("  zir-agent mcp-stdio --manifest <host.toml> [--fixtures <fixtures.toml> | --json-fixtures <fixtures.json>] [--allow-request-fixtures] [--scan-public-egress-secrets]");
}

fn parse_args(args: &[String]) -> Result<CliArgs, String> {
    if args.len() < 2 {
        return Err("missing subcommand (expected 'check', 'inspect', 'run', 'repair', 'fuzz', 'bench', or 'mcp-stdio')".to_string());
    }
    let cmd = args[1].clone();
    if !matches!(
        cmd.as_str(),
        "check" | "inspect" | "run" | "repair" | "fuzz" | "bench" | "mcp-stdio"
    ) {
        return Err(format!("unknown subcommand '{}'", cmd));
    }

    let mut ir_path: Option<String> = None;
    let mut plan_path: Option<String> = None;
    let mut manifest_path: Option<String> = None;
    let mut random_manifests = false;
    let mut fixtures_path: Option<String> = None;
    let mut json_fixtures_path: Option<String> = None;
    let mut allow_request_fixtures = false;
    let mut scan_public_egress_secrets = false;
    let mut out_path: Option<String> = None;
    let mut seed: u64 = 42;
    let mut cases: usize = 10_000;
    let mut iterations: usize = 5_000;
    let mut max_steps: usize = 8;
    let mut format = OutputFormat::Text;

    let mut i = 2;
    while i < args.len() {
        let a = &args[i];
        if a == "--manifest" {
            i += 1;
            if i >= args.len() {
                return Err("expected file path after --manifest".to_string());
            }
            manifest_path = Some(args[i].clone());
        } else if let Some(val) = a.strip_prefix("--manifest=") {
            manifest_path = Some(val.to_string());
        } else if a == "--plan" {
            i += 1;
            if i >= args.len() {
                return Err("expected file path after --plan".to_string());
            }
            plan_path = Some(args[i].clone());
        } else if let Some(val) = a.strip_prefix("--plan=") {
            plan_path = Some(val.to_string());
        } else if a == "--random-manifests" {
            random_manifests = true;
        } else if a == "--allow-request-fixtures" {
            allow_request_fixtures = true;
        } else if a == "--scan-public-egress-secrets" {
            scan_public_egress_secrets = true;
        } else if a == "--fixtures" {
            i += 1;
            if i >= args.len() {
                return Err("expected file path after --fixtures".to_string());
            }
            fixtures_path = Some(args[i].clone());
        } else if let Some(val) = a.strip_prefix("--fixtures=") {
            fixtures_path = Some(val.to_string());
        } else if a == "--json-fixtures" {
            i += 1;
            if i >= args.len() {
                return Err("expected file path after --json-fixtures".to_string());
            }
            json_fixtures_path = Some(args[i].clone());
        } else if let Some(val) = a.strip_prefix("--json-fixtures=") {
            json_fixtures_path = Some(val.to_string());
        } else if a == "--out" {
            i += 1;
            if i >= args.len() {
                return Err("expected file path after --out".to_string());
            }
            out_path = Some(args[i].clone());
        } else if let Some(val) = a.strip_prefix("--out=") {
            out_path = Some(val.to_string());
        } else if a == "--seed" {
            i += 1;
            if i >= args.len() {
                return Err("expected integer after --seed".to_string());
            }
            seed = args[i]
                .parse()
                .map_err(|_| format!("invalid --seed '{}'", args[i]))?;
        } else if let Some(val) = a.strip_prefix("--seed=") {
            seed = val
                .parse()
                .map_err(|_| format!("invalid --seed '{}'", val))?;
        } else if a == "--cases" {
            i += 1;
            if i >= args.len() {
                return Err("expected positive integer after --cases".to_string());
            }
            cases = args[i]
                .parse()
                .map_err(|_| format!("invalid --cases '{}'", args[i]))?;
        } else if let Some(val) = a.strip_prefix("--cases=") {
            cases = val
                .parse()
                .map_err(|_| format!("invalid --cases '{}'", val))?;
        } else if a == "--iterations" {
            i += 1;
            if i >= args.len() {
                return Err("expected positive integer after --iterations".to_string());
            }
            iterations = args[i]
                .parse()
                .map_err(|_| format!("invalid --iterations '{}'", args[i]))?;
        } else if let Some(val) = a.strip_prefix("--iterations=") {
            iterations = val
                .parse()
                .map_err(|_| format!("invalid --iterations '{}'", val))?;
        } else if a == "--max-steps" {
            i += 1;
            if i >= args.len() {
                return Err("expected positive integer after --max-steps".to_string());
            }
            max_steps = args[i]
                .parse()
                .map_err(|_| format!("invalid --max-steps '{}'", args[i]))?;
        } else if let Some(val) = a.strip_prefix("--max-steps=") {
            max_steps = val
                .parse()
                .map_err(|_| format!("invalid --max-steps '{}'", val))?;
        } else if a == "--format" {
            i += 1;
            if i >= args.len() {
                return Err("expected 'text' or 'json' after --format".to_string());
            }
            format = match args[i].as_str() {
                "text" => OutputFormat::Text,
                "json" => OutputFormat::Json,
                other => return Err(format!("invalid --format '{}'; expected 'text' or 'json'", other)),
            };
        } else if let Some(val) = a.strip_prefix("--format=") {
            format = match val {
                "text" => OutputFormat::Text,
                "json" => OutputFormat::Json,
                other => return Err(format!("invalid --format '{}'; expected 'text' or 'json'", other)),
            };
        } else if a.starts_with('-') {
            return Err(format!("unknown flag '{}'", a));
        } else if ir_path.is_none() {
            ir_path = Some(a.clone());
        } else {
            return Err(format!("unexpected positional argument '{}'", a));
        }
        i += 1;
    }

    if random_manifests && cmd != "fuzz" {
        return Err("--random-manifests is only valid with the 'fuzz' subcommand".to_string());
    }
    if random_manifests && manifest_path.is_some() {
        return Err("cannot combine --manifest and --random-manifests".to_string());
    }
    if allow_request_fixtures && cmd != "mcp-stdio" {
        return Err("--allow-request-fixtures is only valid with 'mcp-stdio'".to_string());
    }
    if scan_public_egress_secrets && !matches!(cmd.as_str(), "run" | "mcp-stdio") {
        return Err("--scan-public-egress-secrets is only valid with 'run' or 'mcp-stdio'".to_string());
    }
    if fixtures_path.is_some() && json_fixtures_path.is_some() {
        return Err("cannot combine --fixtures and --json-fixtures".to_string());
    }
    if plan_path.is_some() && ir_path.is_some() {
        return Err("cannot specify both a positional <pipeline.zir> and --plan <plan.json>".to_string());
    }
    if plan_path.is_some() && !matches!(cmd.as_str(), "check" | "inspect" | "run") {
        return Err("--plan is only valid with 'check', 'inspect', or 'run'".to_string());
    }
    if !random_manifests && manifest_path.is_none() {
        return Err(
            "missing required --manifest <host.toml> (default-deny: host capability manifest is mandatory)"
                .to_string(),
        );
    }
    if matches!(cmd.as_str(), "check" | "inspect" | "run")
        && ir_path.is_none()
        && plan_path.is_none()
    {
        return Err("missing <pipeline.zir> or --plan <plan.json> file path".to_string());
    }
    if matches!(cmd.as_str(), "repair" | "bench") && ir_path.is_none() {
        return Err("missing <pipeline.zir> file path".to_string());
    }
    if cmd == "run" && fixtures_path.is_none() && json_fixtures_path.is_none() {
        return Err(
            "missing required --fixtures <fixtures.toml> or --json-fixtures <fixtures.json> for 'run'"
                .to_string(),
        );
    }
    if out_path.is_some() && cmd != "repair" {
        return Err("--out is only valid with the 'repair' subcommand".to_string());
    }
    if cmd == "fuzz" && cases == 0 {
        return Err("--cases must be greater than 0".to_string());
    }
    if cmd == "bench" && iterations == 0 {
        return Err("--iterations must be greater than 0".to_string());
    }
    if cmd == "repair" && max_steps == 0 {
        return Err("--max-steps must be greater than 0".to_string());
    }

    Ok(CliArgs {
        cmd,
        ir_path,
        plan_path,
        manifest_path,
        random_manifests,
        fixtures_path,
        json_fixtures_path,
        allow_request_fixtures,
        scan_public_egress_secrets,
        out_path,
        seed,
        cases,
        iterations,
        max_steps,
        format,
    })
}

fn emit_error_and_exit(diag: &Diagnostic, format: OutputFormat) -> ! {
    match format {
        OutputFormat::Text => eprintln!("{}", diag),
        OutputFormat::Json => println!("{}", diag.to_json()),
    }
    process::exit(1);
}

fn load_optional_fixtures(
    toml_path: Option<&String>,
    json_path: Option<&String>,
    format: OutputFormat,
) -> Option<crate::manifest::Fixtures> {
    if let Some(fp) = toml_path {
        let fsrc = match fs::read_to_string(fp) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to read fixtures '{}': {}", fp, e);
                process::exit(1);
            }
        };
        match parse_fixtures(&fsrc) {
            Ok(f) => Some(f),
            Err(diag) => emit_error_and_exit(&diag, format),
        }
    } else if let Some(jp) = json_path {
        let jsrc = match fs::read_to_string(jp) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to read JSON fixtures '{}': {}", jp, e);
                process::exit(1);
            }
        };
        match parse_json_fixtures(&jsrc) {
            Ok(f) => Some(f),
            Err(diag) => emit_error_and_exit(&diag, format),
        }
    } else {
        None
    }
}

pub fn run() {
    let args: Vec<String> = env::args().collect();
    let cli = match parse_args(&args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {}", e);
            usage();
            process::exit(1);
        }
    };

    if cli.cmd == "fuzz" {
        let report = if cli.random_manifests {
            run_fuzz_random_manifests(cli.seed, cli.cases)
        } else {
            let mpath = cli.manifest_path.as_ref().unwrap();
            let manifest_src = match fs::read_to_string(mpath) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: failed to read manifest '{}': {}", mpath, e);
                    process::exit(1);
                }
            };
            let manifest = match parse_manifest(&manifest_src) {
                Ok(m) => m,
                Err(diag) => emit_error_and_exit(&diag, cli.format),
            };
            run_fuzz(&manifest, cli.seed, cli.cases)
        };

        match cli.format {
            OutputFormat::Text => {
                if cli.random_manifests {
                    println!(
                        "=== Randomized Multi-Tool Manifest Soundness Fuzzer (seed={}, cases={}) ===",
                        report.seed, report.total_cases
                    );
                    println!(
                        "  Manifests tested:         {} (0-source: {}, 0-tool: {})",
                        report.manifests_tested,
                        report.zero_source_manifests,
                        report.zero_tool_manifests
                    );
                } else {
                    println!(
                        "=== Paired Noninterference Soundness Fuzzer (seed={}, cases={}) ===",
                        report.seed, report.total_cases
                    );
                }
                println!(
                    "  Static passed:            {} ({:.1}%)",
                    report.static_passed,
                    (report.static_passed as f64) * 100.0 / (report.total_cases.max(1) as f64)
                );
                println!("    - Verified exec OK:     {}", report.verified_exec_ok);
                println!("    - Halted identically:   {}", report.verified_exec_halted);
                println!(
                    "    - Strict no-keep_fields:{}",
                    report.strict_no_declassify_checked
                );
                println!("    - With @select_eq:      {}", report.select_eq_verified);
                println!("    - With @if_eq:          {}", report.if_eq_verified);
                println!("    - With @for_each:       {}", report.for_each_verified);
                println!("  Static rejected:          {}", report.static_rejected);
                for (code, count) in &report.rejections_by_code {
                    println!("    - {:<22} {}", code, count);
                }
                println!(
                    "  Elapsed:                  {:.2} ms ({:.0} cases/sec)",
                    report.elapsed_ms,
                    report.checks_per_sec()
                );
                if let Some(ce) = &report.counterexample {
                    eprintln!(
                        "COUNTEREXAMPLE [{}] on case #{}: {}",
                        ce.check_kind, ce.case_index, ce.detail
                    );
                    eprintln!("--- Minimal Counterexample IR ---\n{}", ce.program);
                    process::exit(1);
                } else {
                    println!(
                        "OK: 0 soundness counterexamples across {} randomized programs",
                        report.total_cases
                    );
                }
            }
            OutputFormat::Json => {
                println!("{}", report.to_json());
                if report.counterexample.is_some() {
                    process::exit(1);
                }
            }
        }
        return;
    }

    let manifest_path = cli.manifest_path.as_ref().unwrap();
    let manifest_src = match fs::read_to_string(manifest_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read manifest '{}': {}", manifest_path, e);
            process::exit(1);
        }
    };

    if cli.cmd == "mcp-stdio" {
        let manifest = match parse_manifest(&manifest_src) {
            Ok(m) => m,
            Err(diag) => emit_error_and_exit(&diag, OutputFormat::Text),
        };
        let default_fixtures = load_optional_fixtures(
            cli.fixtures_path.as_ref(),
            cli.json_fixtures_path.as_ref(),
            OutputFormat::Text,
        );
        let options = McpOptions::new()
            .with_allow_request_fixtures(cli.allow_request_fixtures)
            .with_scan_public_egress_secrets(cli.scan_public_egress_secrets);
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut out = stdout.lock();
        for line_res in stdin.lock().lines() {
            let line = match line_res {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("error: failed reading stdin: {}", e);
                    process::exit(1);
                }
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let resp = handle_mcp_request_with_options(trimmed, &manifest, default_fixtures.as_ref(), &options);
            if let Err(e) = writeln!(out, "{}", resp) {
                eprintln!("error: failed writing stdout: {}", e);
                process::exit(1);
            }
            let _ = out.flush();
        }
        return;
    }

    if cli.cmd == "repair" {
        let ir_path = cli.ir_path.as_ref().unwrap();
        let ir_src = match fs::read_to_string(ir_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to read IR '{}': {}", ir_path, e);
                process::exit(1);
            }
        };
        let report = repair_source(&ir_src, &manifest_src, cli.max_steps);
        if report.repaired {
            if let Some(out_file) = &cli.out_path {
                if let Err(e) = fs::write(out_file, &report.final_ir) {
                    eprintln!("error: failed to write '{}': {}", out_file, e);
                    process::exit(1);
                }
            }
        }
        match cli.format {
            OutputFormat::Text => {
                if report.repaired {
                    if report.already_valid {
                        println!("OK: {} is already valid (0 repair steps needed)", ir_path);
                    } else {
                        println!(
                            "REPAIRED: {} verified after {} deterministic JSON-driven step(s)",
                            ir_path,
                            report.steps.len()
                        );
                        for s in &report.steps {
                            println!(
                                "  [step {}] {} ({}) -> {}",
                                s.step, s.error_code, s.action, s.inserted_line
                            );
                        }
                    }
                } else {
                    eprintln!(
                        "UNFIXABLE: {} remained rejected after {} step(s) [{}]: {}",
                        ir_path,
                        report.steps.len(),
                        report.final_error_code.as_deref().unwrap_or("E_UNKNOWN"),
                        report.final_error_message.as_deref().unwrap_or("")
                    );
                    process::exit(1);
                }
            }
            OutputFormat::Json => {
                println!("{}", report.to_json());
                if !report.repaired {
                    process::exit(1);
                }
            }
        }
        return;
    }

    if cli.cmd == "bench" {
        let ir_path = cli.ir_path.as_ref().unwrap();
        let ir_src = match fs::read_to_string(ir_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to read IR '{}': {}", ir_path, e);
                process::exit(1);
            }
        };
        let manifest = match parse_manifest(&manifest_src) {
            Ok(m) => m,
            Err(diag) => emit_error_and_exit(&diag, cli.format),
        };
        let fixtures = load_optional_fixtures(
            cli.fixtures_path.as_ref(),
            cli.json_fixtures_path.as_ref(),
            cli.format,
        );
        let report = match run_bench(&ir_src, &manifest, fixtures.as_ref(), cli.iterations) {
            Ok(r) => r,
            Err(diag) => emit_error_and_exit(&diag, cli.format),
        };
        match cli.format {
            OutputFormat::Text => {
                println!(
                    "=== zir-agent Microbenchmark ({} iterations on {}) ===",
                    report.iterations, ir_path
                );
                println!(
                    "  parse + verify:           {:.2} us/op ({:.0} checks/sec, {:.2} ms total)",
                    report.verify_us_per_op, report.verify_ops_per_sec, report.verify_elapsed_ms
                );
                if let (Some(ms), Some(us), Some(ops)) = (
                    report.end_to_end_elapsed_ms,
                    report.end_to_end_us_per_op,
                    report.end_to_end_ops_per_sec,
                ) {
                    println!(
                        "  parse + verify + mock:    {:.2} us/op ({:.0} runs/sec, {:.2} ms total)",
                        us, ops, ms
                    );
                }
            }
            OutputFormat::Json => {
                println!("{}", report.to_json());
            }
        }
        return;
    }

    let (input_path, is_json_plan) = match (&cli.plan_path, &cli.ir_path) {
        (Some(pp), _) => (pp.as_str(), true),
        (None, Some(ip)) => (ip.as_str(), ip.ends_with(".json")),
        (None, None) => unreachable!(),
    };

    let input_src = match fs::read_to_string(input_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read '{}': {}", input_path, e);
            process::exit(1);
        }
    };

    let checked = if is_json_plan {
        match verify_json_plan(&input_src, &manifest_src) {
            Ok(c) => c,
            Err(diag) => emit_error_and_exit(&diag, cli.format),
        }
    } else {
        match verify_source(&input_src, &manifest_src) {
            Ok(c) => c,
            Err(diag) => emit_error_and_exit(&diag, cli.format),
        }
    };

    if cli.cmd == "check" {
        let total_uses: usize = checked.cap_usage.iter().map(|c| c.used).sum();
        match cli.format {
            OutputFormat::Text => {
                println!(
                    "OK: {} verified against {} ({} instructions, {} capability uses, 0 IFC violations)",
                    input_path,
                    manifest_path,
                    checked.steps.len(),
                    total_uses
                );
            }
            OutputFormat::Json => {
                println!(
                    "{{\"ok\":true,\"ir\":\"{}\",\"manifest\":\"{}\",\"instructions\":{},\"capability_uses\":{}}}",
                    json_escape(input_path),
                    json_escape(manifest_path),
                    checked.steps.len(),
                    total_uses
                );
            }
        }
    } else if cli.cmd == "inspect" {
        match cli.format {
            OutputFormat::Text => {
                println!("=== Capabilities ({}) ===", manifest_path);
                for c in &checked.cap_usage {
                    println!(
                        "  {:<7} -> {:<24} kind={:<6} uses={}/{}",
                        c.cap_id,
                        c.manifest_name,
                        c.kind.as_str(),
                        c.used,
                        c.max_uses
                    );
                }
                println!("=== Verified 2-Axis IFC Trace ({}) ===", input_path);
                for s in &checked.steps {
                    println!(
                        "  L{:02} | {:<48} | {:<7} | {:<9} | {}",
                        s.line, s.label, s.conf, s.integ, s.ty
                    );
                }
            }
            OutputFormat::Json => {
                let mut out = String::from("{\"ok\":true,\"steps\":[");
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
                println!("{}", out);
            }
        }
    } else {
        let fixtures = load_optional_fixtures(
            cli.fixtures_path.as_ref(),
            cli.json_fixtures_path.as_ref(),
            cli.format,
        )
        .expect("run subcommand requires fixtures");
        let transcript = if cli.scan_public_egress_secrets {
            let manifest = match parse_manifest(&manifest_src) {
                Ok(m) => m,
                Err(diag) => emit_error_and_exit(&diag, cli.format),
            };
            let opts = ExecOptions::new().with_scan_public_egress_secrets(true);
            match execute_mock_with_options(&checked, &fixtures, &manifest, &opts) {
                Ok(t) => t,
                Err(diag) => emit_error_and_exit(&diag, cli.format),
            }
        } else {
            match execute_mock(&checked, &fixtures) {
                Ok(t) => t,
                Err(diag) => emit_error_and_exit(&diag, cli.format),
            }
        };
        match cli.format {
            OutputFormat::Text => {
                println!(
                    "=== Offline Mocked Execution Transcript ({} tool call(s)) ===",
                    transcript.len()
                );
                for (idx, call) in transcript.iter().enumerate() {
                    println!("  [{}] {} ({})", idx + 1, call.tool_name, call.cap_id);
                    for (k, v) in &call.args {
                        println!("      {} = \"{}\"", k, v);
                    }
                }
            }
            OutputFormat::Json => {
                let mut out = String::from("{\"ok\":true,\"calls\":[");
                for (i, call) in transcript.iter().enumerate() {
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
                        out.push_str(&format!(
                            "\"{}\":\"{}\"",
                            json_escape(k),
                            json_escape(v)
                        ));
                    }
                    out.push_str("}}");
                }
                out.push_str("]}");
                println!("{}", out);
            }
        }
    }
}

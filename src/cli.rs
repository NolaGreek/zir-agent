use crate::exec::execute_mock;
use crate::manifest::parse_fixtures;
use crate::types::{json_escape, Diagnostic};
use crate::verify_source;
use std::env;
use std::fs;
use std::process;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
}

struct CliArgs {
    cmd: String,
    ir_path: String,
    manifest_path: String,
    fixtures_path: Option<String>,
    format: OutputFormat,
}

fn usage() {
    eprintln!("Usage:");
    eprintln!("  zir-agent check <pipeline.zir> --manifest <host.toml> [--format text|json]");
    eprintln!("  zir-agent inspect <pipeline.zir> --manifest <host.toml> [--format text|json]");
    eprintln!("  zir-agent run <pipeline.zir> --manifest <host.toml> --fixtures <fixtures.toml> [--format text|json]");
}

fn parse_args(args: &[String]) -> Result<CliArgs, String> {
    if args.len() < 2 {
        return Err("missing subcommand (expected 'check', 'inspect', or 'run')".to_string());
    }
    let cmd = args[1].clone();
    if cmd != "check" && cmd != "inspect" && cmd != "run" {
        return Err(format!("unknown subcommand '{}'", cmd));
    }

    let mut ir_path: Option<String> = None;
    let mut manifest_path: Option<String> = None;
    let mut fixtures_path: Option<String> = None;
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
        } else if a == "--fixtures" {
            i += 1;
            if i >= args.len() {
                return Err("expected file path after --fixtures".to_string());
            }
            fixtures_path = Some(args[i].clone());
        } else if let Some(val) = a.strip_prefix("--fixtures=") {
            fixtures_path = Some(val.to_string());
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

    let ir = ir_path.ok_or_else(|| "missing <pipeline.zir> file path".to_string())?;
    let manifest = manifest_path.ok_or_else(|| {
        "missing required --manifest <host.toml> (default-deny: host capability manifest is mandatory)"
            .to_string()
    })?;
    if cmd == "run" && fixtures_path.is_none() {
        return Err("missing required --fixtures <fixtures.toml> for 'run' subcommand".to_string());
    }

    Ok(CliArgs {
        cmd,
        ir_path: ir,
        manifest_path: manifest,
        fixtures_path,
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

    let manifest_src = match fs::read_to_string(&cli.manifest_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read manifest '{}': {}", cli.manifest_path, e);
            process::exit(1);
        }
    };
    let ir_src = match fs::read_to_string(&cli.ir_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read IR '{}': {}", cli.ir_path, e);
            process::exit(1);
        }
    };

    let checked = match verify_source(&ir_src, &manifest_src) {
        Ok(c) => c,
        Err(diag) => emit_error_and_exit(&diag, cli.format),
    };

    if cli.cmd == "check" {
        let total_uses: usize = checked.cap_usage.iter().map(|c| c.used).sum();
        match cli.format {
            OutputFormat::Text => {
                println!(
                    "OK: {} verified against {} ({} instructions, {} capability uses, 0 IFC violations)",
                    cli.ir_path,
                    cli.manifest_path,
                    checked.steps.len(),
                    total_uses
                );
            }
            OutputFormat::Json => {
                println!(
                    "{{\"ok\":true,\"ir\":\"{}\",\"manifest\":\"{}\",\"instructions\":{},\"capability_uses\":{}}}",
                    json_escape(&cli.ir_path),
                    json_escape(&cli.manifest_path),
                    checked.steps.len(),
                    total_uses
                );
            }
        }
    } else if cli.cmd == "inspect" {
        match cli.format {
            OutputFormat::Text => {
                println!("=== Capabilities ({}) ===", cli.manifest_path);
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
                println!("=== Verified 2-Axis IFC Trace ({}) ===", cli.ir_path);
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
        let fix_path = cli.fixtures_path.as_ref().unwrap();
        let fix_src = match fs::read_to_string(fix_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to read fixtures '{}': {}", fix_path, e);
                process::exit(1);
            }
        };
        let fixtures = match parse_fixtures(&fix_src) {
            Ok(f) => f,
            Err(diag) => emit_error_and_exit(&diag, cli.format),
        };
        let transcript = match execute_mock(&checked, &fixtures) {
            Ok(t) => t,
            Err(diag) => emit_error_and_exit(&diag, cli.format),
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

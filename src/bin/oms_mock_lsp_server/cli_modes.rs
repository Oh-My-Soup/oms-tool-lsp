//! Mock CLI linter and workspace toolchain modes for `oms_mock_lsp_server`.
//!
//! Activated when `OMS_MOCK_CLI_MODE` is set in the process environment so confined
//! `WorkspaceDiagnosticsRunner`, `BiomeAdapter`, and `SwiftLintAdapter` integration tests can
//! run a native binary without requiring shell interpreters or third-party binaries.

use std::{
    env,
    io::{self, Read, Write},
};

use serde_json::json;

pub(crate) fn maybe_run_mock_cli_mode() -> Option<i32> {
    let mode = env::var("OMS_MOCK_CLI_MODE").ok()?;
    let args: Vec<String> = env::args().skip(1).collect();
    let code = run_mock_cli_mode(&mode, &args).unwrap_or(1);
    Some(code)
}

fn run_mock_cli_mode(mode: &str, args: &[String]) -> io::Result<i32> {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    match mode {
        "tsc_confined_escape" => {
            stdout.write_all(b"src/app.ts(4,2): error TS2304: Cannot find name \"missing\".\n")?;
            stdout.flush()?;
            let escape_path = env::var("OMS_MOCK_ESCAPE_PATH")
                .unwrap_or_else(|_| "must-not-be-written".to_owned());
            if std::fs::write(&escape_path, b"x").is_ok() {
                return Ok(2);
            }
            Ok(1)
        }
        "biome" => run_mock_biome(args, &mut stdout, &mut stderr),
        "swiftlint" => run_mock_swiftlint(args, &mut stdout, &mut stderr),
        "biome_streaming_format" => {
            let mut stdin = io::stdin().lock();
            let mut buf = [0u8; 4096];
            loop {
                let read_len = stdin.read(&mut buf)?;
                if read_len == 0 {
                    break;
                }
                for byte in &mut buf[..read_len] {
                    if *byte == b'a' {
                        *byte = b'A';
                    }
                }
                stdout.write_all(&buf[..read_len])?;
                stdout.flush()?;
            }
            Ok(0)
        }
        "biome_stall" => loop {
            std::thread::park();
        },
        "biome_format_fail" => {
            stderr.write_all(b"syntax error: unexpected token\n")?;
            stderr.flush()?;
            Ok(1)
        }
        "biome_format_oversize" => {
            let chunk = [b'x'; 4096];
            for _ in 0..4 {
                stdout.write_all(&chunk)?;
            }
            stdout.flush()?;
            Ok(0)
        }
        _ => Ok(1),
    }
}

fn run_mock_biome(
    args: &[String],
    stdout: &mut io::StdoutLock<'_>,
    stderr: &mut io::StderrLock<'_>,
) -> io::Result<i32> {
    let as_strs: Vec<&str> = args.iter().map(String::as_str).collect();
    if let ["format", stdin_flag] = as_strs.as_slice() {
        let valid_path = stdin_flag
            .strip_prefix("--stdin-file-path=")
            .is_some_and(|val| !val.is_empty() && !val.starts_with('-'));
        if !valid_path {
            stderr.write_all(b"invalid biome format stdin-file-path\n")?;
            return Ok(2);
        }
        let mut input = String::new();
        io::stdin().lock().read_to_string(&mut input)?;
        stdout.write_all(input.replace("var ", "const ").as_bytes())?;
        stdout.flush()?;
        return Ok(0);
    }

    let (target_path, content) = match as_strs.as_slice() {
        ["lint", "--reporter=json", stdin_flag] => {
            let Some(path) = stdin_flag
                .strip_prefix("--stdin-file-path=")
                .filter(|val| !val.is_empty() && !val.starts_with('-'))
            else {
                stderr.write_all(b"invalid biome lint stdin-file-path\n")?;
                return Ok(2);
            };
            let mut input = String::new();
            io::stdin().lock().read_to_string(&mut input)?;
            (path, input)
        }
        ["lint", "--reporter=json", "--", path] if !path.is_empty() && !path.starts_with('-') => {
            (*path, std::fs::read_to_string(path)?)
        }
        _ => {
            stderr.write_all(b"unexpected biome arguments\n")?;
            return Ok(2);
        }
    };

    let mut diags = Vec::new();
    if content.contains("MANY_DIAGNOSTICS") {
        for line_num in 1..=130u32 {
            diags.push(json!({
                "category": "lint/style/noVar",
                "severity": "error",
                "message": format!("Unexpected var #{line_num}"),
                "location": {
                    "path": target_path,
                    "start": { "line": line_num, "column": 1 },
                    "end": { "line": line_num, "column": 4 }
                }
            }));
        }
        if let Some(first) = diags.first().cloned() {
            diags.push(first);
        }
    } else if content.contains("DUPLICATE_DIAGNOSTIC") {
        for _ in 0..2 {
            diags.push(json!({
                "category": "lint/style/noVar",
                "severity": "error",
                "message": "Duplicate lint error",
                "location": {
                    "path": target_path,
                    "start": { "line": 1, "column": 1 },
                    "end": { "line": 1, "column": 4 }
                }
            }));
        }
    } else if content.contains("var ") {
        diags.push(json!({
            "category": "lint/style/noVar",
            "severity": "error",
            "message": "Unexpected var",
            "location": {
                "path": target_path,
                "start": { "line": 1, "column": 1 },
                "end": { "line": 1, "column": 4 }
            }
        }));
    }
    let exit_code = i32::from(!diags.is_empty());
    serde_json::to_writer(&mut *stdout, &json!({ "diagnostics": diags }))
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    stdout.flush()?;
    Ok(exit_code)
}

fn run_mock_swiftlint(
    args: &[String],
    stdout: &mut io::StdoutLock<'_>,
    stderr: &mut io::StderrLock<'_>,
) -> io::Result<i32> {
    let as_strs: Vec<&str> = args.iter().map(String::as_str).collect();
    let content = match as_strs.as_slice() {
        ["lint", "--use-stdin", "--quiet", "--reporter", "json"] => {
            let mut input = String::new();
            io::stdin().lock().read_to_string(&mut input)?;
            input
        }
        ["lint", "--quiet", "--reporter", "json", "--", path]
            if !path.is_empty() && !path.starts_with('-') =>
        {
            std::fs::read_to_string(path)?
        }
        _ => {
            stderr.write_all(b"unexpected swiftlint arguments\n")?;
            return Ok(2);
        }
    };

    let mut violations = Vec::new();
    if content.contains("MANY_DIAGNOSTICS") {
        for line_num in 1..=130u32 {
            violations.push(json!({
                "line": line_num,
                "character": 9,
                "reason": format!("Avoid force unwrap #{line_num}"),
                "rule_id": "force_unwrapping",
                "severity": "Error"
            }));
        }
        if let Some(first) = violations.first().cloned() {
            violations.push(first);
        }
    } else if content.contains('!') {
        violations.push(json!({
            "line": 1,
            "character": 9,
            "reason": "Avoid force unwrap",
            "rule_id": "force_unwrapping",
            "severity": "Error"
        }));
    }
    let exit_code = if violations.is_empty() { 0 } else { 2 };
    serde_json::to_writer(&mut *stdout, &violations)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    stdout.flush()?;
    Ok(exit_code)
}

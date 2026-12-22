//! `oms-tool-lsp` — Standalone confined Protobuf stdio RPC server binary
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, Phase 3).
//!
//! Performs zero filesystem I/O prior to tool invocation so `oms-store` zero-capability
//! Landlock/seccomp handshake smoke-tests and `oms-runtime` `ConfinedRpc` work out of the box.

#![forbid(unsafe_code)]
#![expect(clippy::print_stderr, reason = "command line output")]

use std::{env, path::PathBuf, process::ExitCode, time::Duration};

use oms_contracts::ConnectionEpoch;
use oms_tool_lsp::{LspExecutionMode, LspToolConfig, serve_tool_stdio};

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    workspace_dir: PathBuf,
    server_bin: Option<PathBuf>,
    server_args: Vec<String>,
    timeout_ms: Option<u64>,
    max_frame_bytes: Option<usize>,
    confined: bool,
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut connection_epoch = ConnectionEpoch::initial();
    let mut workspace_dir: Option<PathBuf> = None;
    let mut server_bin: Option<PathBuf> = None;
    let mut server_args: Vec<String> = Vec::new();
    let mut timeout_ms: Option<u64> = None;
    let mut max_frame_bytes: Option<usize> = None;
    let mut confined = false;

    while let Some(arg) = iter.next() {
        if arg == "--handshake" {
            // Accepted explicitly for confined RPC handshake startup compatibility.
        } else if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_epoch(val)?;
        } else if arg == "--workspace-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --workspace-dir".to_owned())?;
            workspace_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--workspace-dir=") {
            workspace_dir = Some(PathBuf::from(val));
        } else if arg == "--server-bin" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --server-bin".to_owned())?;
            server_bin = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--server-bin=") {
            server_bin = Some(PathBuf::from(val));
        } else if arg == "--server-arg" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --server-arg".to_owned())?;
            server_args.push(val);
        } else if let Some(val) = arg.strip_prefix("--server-arg=") {
            server_args.push(val.to_owned());
        } else if arg == "--timeout-ms" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --timeout-ms".to_owned())?;
            timeout_ms = Some(
                val.parse::<u64>()
                    .map_err(|error| format!("invalid --timeout-ms `{val}`: {error}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--timeout-ms=") {
            timeout_ms = Some(
                val.parse::<u64>()
                    .map_err(|error| format!("invalid --timeout-ms `{val}`: {error}"))?,
            );
        } else if arg == "--max-frame-bytes" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --max-frame-bytes".to_owned())?;
            max_frame_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-frame-bytes `{val}`: {error}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--max-frame-bytes=") {
            max_frame_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-frame-bytes `{val}`: {error}"))?,
            );
        } else if arg == "--confined" {
            confined = true;
        } else {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    // Fallback gracefully to `/workspace` if current_dir is inaccessible under zero-FS Landlock.
    let workspace_dir = workspace_dir
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from("/workspace")));

    Ok(CliOptions {
        connection_epoch,
        workspace_dir,
        server_bin,
        server_args,
        timeout_ms,
        max_frame_bytes,
        confined,
    })
}

fn parse_epoch(raw: &str) -> Result<ConnectionEpoch, String> {
    let val: u64 = raw
        .parse()
        .map_err(|error| format!("invalid --connection-epoch `{raw}`: {error}"))?;
    if val == 0 {
        return Err("--connection-epoch must be >= 1".to_owned());
    }
    Ok(ConnectionEpoch::new(val))
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(options) => options,
        Err(msg) => {
            eprintln!("oms-tool-lsp: {msg}");
            return ExitCode::from(2);
        }
    };

    let mut config = LspToolConfig::new(opts.workspace_dir);
    if let Some(bin) = opts.server_bin {
        config = config.with_server_command(bin, opts.server_args);
    }
    if let Some(ms) = opts.timeout_ms {
        config = config.with_request_timeout(Duration::from_millis(ms.max(1)));
    }
    if let Some(max_bytes) = opts.max_frame_bytes {
        config = config.with_max_frame_bytes(max_bytes);
    }
    if opts.confined {
        config = config.with_execution_mode(LspExecutionMode::OsConfined);
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("oms-tool-lsp: failed to build Tokio current_thread runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = rt.block_on(serve_tool_stdio(config, opts.connection_epoch));
    rt.shutdown_timeout(Duration::from_millis(250));

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oms-tool-lsp: RPC server exited with error: {err}");
            ExitCode::FAILURE
        }
    }
}

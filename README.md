# oms-tool-lsp

Language Server Protocol tool for [OMS](https://github.com/Oh-My-Soup/oms-next). It queries a language server for diagnostics, navigation, symbols, code actions and renames, and returns edits as proposals without writing files. It works on Linux, macOS and Windows. On Windows, servers run only without a sandbox.

## Use

```bash
oms-next module enable lsp --apply
```

The tool is named `lsp`. Its `op` argument takes `initialize`, `did_open`, `did_change`, `diagnostics`, `hover`, `definition`, `references`, `document_symbols`, `workspace_symbols`, `code_action`, `rename` or `shutdown`.

You need to install a language server. None is bundled. The standalone `oms-tool-lsp` binary takes its path in `--server-bin`, with one `--server-arg` per argument.

In `oms-next`, list your servers in the [config](https://github.com/Oh-My-Soup/oms-next/blob/main/docs/cli.md#language-servers-and-debug-adapters). The file extension or `language_id` chooses the server. Only a call that starts a server needs approval to run a program. If a server ends on its own, the next call asks again and starts a new one, which has no open files. Each call names its file, relative to the workspace.

## Sandbox

The language server runs in the sandbox of Linux or macOS by default. There it can read the workspace and the system libraries. It has no network and cannot write files or start other processes. On Linux it is limited to 512 MiB of address space. If the system cannot set up the sandbox, the server is not started and the call returns an error.

The sandbox on Windows cannot give a server access to the workspace. Sandboxed servers are refused there, and the error names the setting that turns the sandbox off.

Many servers need more than that. `rust-analyzer`, for example, starts `cargo`. To run such a server without the sandbox, pass `--unconfined` to the standalone binary, or set `confined = false` for the server in the config of `oms-next`. In Rust, use `LspExecutionMode::CleanEnvProcess`. The server then has your full access to files and network. The tool description says so.

In both cases the server belongs to one session. `LspTool::revoke_session` kills it with its child processes and refuses later calls of that session.

## Permissions

- Process: run the language server (`lsp-server`), without network access
- Files: read and list the workspace, including subdirectories
- Delegation: pass workspace read access on, one level deep

## Development

Requires Rust 1.100.1. Clone `oms-contracts`, `oms-engine` and `oms-platform` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)

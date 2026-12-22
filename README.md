# oms-tool-lsp

Language Server Protocol tool for [OMS](https://github.com/Oh-My-Soup/oms-next). It queries a language server for diagnostics, navigation, symbols, code actions and renames, and returns edits as proposals without writing files.

## Use

```bash
oms-next module enable lsp --apply
```

The tool is named `lsp`. Its `op` argument takes `initialize`, `did_open`, `did_change`, `diagnostics`, `hover`, `definition`, `references`, `document_symbols`, `workspace_symbols`, `code_action`, `rename` or `shutdown`.

You need to install a language server. None is bundled. The standalone `oms-tool-lsp` binary takes its path in `--server-bin`, with one `--server-arg` per argument. `oms-next` cannot use it yet: it has no setting for the server path, and it denies every `lsp` call when the module is enabled with the command above.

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

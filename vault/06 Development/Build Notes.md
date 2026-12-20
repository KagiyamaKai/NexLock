---
title: Build Notes
tags:
  - nexlock
  - development
---

# Build Notes

Part of [[00 Home]].

## GNU toolchain and paths with spaces

The GNU `windres` from MinGW fails when the project path contains spaces. The
repo ships a small shim:

- Source: `tools/windres_shim.rs`
- Compiled binary: `tools/bin/windres.exe` (gitignored)

Prepend `tools\bin` **before** `mingw64\bin` for every Tauri build:

```powershell
$env:Path = "$PWD\tools\bin;$env:LOCALAPPDATA\Programs\mingw64\bin;$env:USERPROFILE\.cargo\bin;$env:Path"
cargo build -p nexlock -p nexlock-agent --features nexlock/custom-protocol
```

The MSVC toolchain (or a path without spaces) does not need the shim.

## Workspace notes

- `src-tauri/Cargo.toml` `[lib]` crate-type is `["rlib"]` only.
- `cloud/` is a separate Cargo workspace (its own `Cargo.toml` has
  `[workspace]`), so desktop builds do not pull axum/sqlx.
- The Tauri frontend build output is `dist/` (`npm run build`).
- `npm.cmd` should be used in PowerShell; Node may be a portable install.

## Commands

| Task | Command |
| --- | --- |
| Frontend typecheck + build | `npm run build` |
| Core + agent check | `cargo check -p nexlock-core -p nexlock-agent` |
| Shell check | `cargo check -p nexlock` |
| Desktop debug build (embedded UI) | `cargo build -p nexlock -p nexlock-agent --features nexlock/custom-protocol` |
| Desktop release build (embedded UI) | `cargo build --release -p nexlock -p nexlock-agent --features nexlock/custom-protocol` |
| Cloud backend tests | `cd cloud; cargo test` |
| Cloud release build | `cd cloud; cargo build --release` |
| SMTP helper | `cargo run -p nexlock-core --example nexlock_setup -- <cmd>` |

> [!tip] PowerShell noise
> Cargo writes progress/warnings to stderr; redirect full output to a file
> (`*> file`) and filter for `error`, `test result`, `Finished` when scripting.

Related: [[Getting Started]] · [[Testing]] · [[Development Progress]]

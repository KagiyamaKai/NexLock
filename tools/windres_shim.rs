//! Windres shim for paths containing spaces (e.g. "Default Project").
//!
//! GNU windres on Windows breaks when `--include-dir` contains spaces because
//! its internal preprocessing step does not quote the path. This shim rewrites
//! the input/output/include-dir to a short temp directory without spaces,
//! invokes the real MinGW windres, and copies the output back.
//!
//! Build: rustc tools/windres_shim.rs -O -o tools/bin/windres.exe
//! Put `tools/bin` before the MinGW `bin` directory in PATH when building the
//! Tauri app on the GNU toolchain.

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn real_windres() -> PathBuf {
    if let Some(p) = std::env::var_os("NEXLOCK_REAL_WINDRES") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return pb;
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let p = PathBuf::from(local)
            .join("Programs")
            .join("mingw64")
            .join("bin")
            .join("windres.exe");
        if p.is_file() {
            return p;
        }
    }
    let self_exe = std::env::current_exe()
        .ok()
        .and_then(|p| fs::canonicalize(p).ok());
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("windres.exe");
            if !candidate.is_file() {
                continue;
            }
            let cand_canon = fs::canonicalize(&candidate).ok();
            let is_self = match (&self_exe, &cand_canon) {
                (Some(a), Some(b)) => a
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&b.to_string_lossy()),
                _ => false,
            };
            if !is_self {
                return candidate;
            }
        }
    }
    eprintln!(
        "windres shim: could not locate the real windres.exe. Set NEXLOCK_REAL_WINDRES to its full path."
    );
    std::process::exit(1);
}

fn main() {
    let real = real_windres();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut include: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].to_string_lossy();
        if (a == "--input" || a == "-i") && i + 1 < args.len() {
            input = Some(PathBuf::from(&args[i + 1]));
            i += 2;
            continue;
        }
        if (a == "--output" || a == "-o") && i + 1 < args.len() {
            output = Some(PathBuf::from(&args[i + 1]));
            i += 2;
            continue;
        }
        if (a == "--include-dir" || a == "-I") && i + 1 < args.len() {
            include = Some(PathBuf::from(&args[i + 1]));
            i += 2;
            continue;
        }
        i += 1;
    }

    let has_spaces = |p: &Option<PathBuf>| {
        p.as_ref()
            .map(|p| p.to_string_lossy().contains(' '))
            .unwrap_or(false)
    };

    if !(has_spaces(&input) || has_spaces(&output) || has_spaces(&include)) {
        match Command::new(&real).args(&args).status() {
            Ok(s) => std::process::exit(s.code().unwrap_or(1)),
            Err(e) => {
                eprintln!("windres shim: could not run {}: {e}", real.display());
                std::process::exit(1);
            }
        }
    }

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!("nxwr-{}-{}", std::process::id(), stamp));
    if let Err(e) = fs::create_dir_all(&tmp) {
        eprintln!("windres shim: cannot create temp dir: {e}");
        std::process::exit(1);
    }
    let rc_path = tmp.join("resource.rc");
    let out_path = tmp.join("out.res");

    if let Some(inp) = &input {
        match fs::read(inp) {
            Ok(bytes) => {
                if let Err(e) = fs::write(&rc_path, bytes) {
                    eprintln!("windres shim: cannot copy rc: {e}");
                    std::process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("windres shim: cannot read {}: {e}", inp.display());
                std::process::exit(1);
            }
        }
    }

    let mut new_args: Vec<OsString> = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        let a = args[i].to_string_lossy();
        if (a == "--input" || a == "-i") && i + 1 < args.len() {
            new_args.push(args[i].clone());
            new_args.push(rc_path.clone().into_os_string());
            i += 2;
            continue;
        }
        if (a == "--output" || a == "-o") && i + 1 < args.len() {
            new_args.push(args[i].clone());
            new_args.push(out_path.clone().into_os_string());
            i += 2;
            continue;
        }
        if (a == "--include-dir" || a == "-I") && i + 1 < args.len() {
            new_args.push(args[i].clone());
            new_args.push(tmp.clone().into_os_string());
            i += 2;
            continue;
        }
        new_args.push(args[i].clone());
        i += 1;
    }

    let code = match Command::new(&real).args(&new_args).status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("windres shim: could not run {}: {e}", real.display());
            1
        }
    };

    if code == 0 {
        if let Some(out) = &output {
            if let Some(parent) = out.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Err(e) = fs::copy(&out_path, out) {
                eprintln!("windres shim: cannot copy output: {e}");
                let _ = fs::remove_dir_all(&tmp);
                std::process::exit(1);
            }
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    std::process::exit(code);
}

//! F-0445 (CL-BUG-284): this tier never leaked the absolute path of the source,
//! but it wrote the bare file name where the other tiers write a relative path.
//!
//! Proves: the source's directory appears nowhere in the artifact or the
//! `--emit-ir` output, and the source is named relative to the nearest
//! pnpm-workspace.yaml, else the nearest package.json or .git, else as typed
//! when that stays below the working directory, else by its file name.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn output_carries_no_absolute_source_path() {
    let rel = "examples/ts/stateful-counter/Counter.runar.ts";
    let in_dir = "contracts/Counter.runar.ts";
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let in_repo = root.parent().unwrap().parent().unwrap().join(rel);
    let tmp = std::env::temp_dir().join(format!("runar-rust-f0445-{}", std::process::id()));
    for project in ["npm", "git", "bare"] {
        fs::create_dir_all(tmp.join(project).join("contracts")).unwrap();
        fs::copy(&in_repo, tmp.join(project).join(in_dir)).unwrap();
    }
    fs::write(tmp.join("npm/package.json"), "").unwrap();
    fs::create_dir_all(tmp.join("git/.git")).unwrap();
    fs::create_dir_all(tmp.join("bare/artifacts")).unwrap();
    let absolute = |p: &str| tmp.join(p).join(in_dir).to_str().unwrap().to_string();
    let in_repo_str = in_repo.to_str().unwrap().to_string();

    for (cwd, source, want) in [
        ("npm", in_repo_str, rel),
        ("npm", absolute("npm"), in_dir),
        ("npm", in_dir.to_string(), in_dir),
        ("npm/contracts", "Counter.runar.ts".to_string(), in_dir),
        ("npm", absolute("git"), in_dir),
        ("bare", absolute("bare"), "Counter.runar.ts"),
        ("bare", format!("./{in_dir}"), in_dir),
        ("bare/artifacts", format!("../{in_dir}"), "Counter.runar.ts"),
    ] {
        for mode in [&[][..], &["--emit-ir"][..]] {
            let out = Command::new(env!("CARGO_BIN_EXE_runar-compiler-rust"))
                .args(["--source", &source])
                .args(mode)
                .current_dir(tmp.join(cwd))
                .output()
                .expect("spawn binary");
            let text = String::from_utf8(out.stdout).unwrap();
            let label = format!("{source} in {cwd} {mode:?}");
            assert!(out.status.success(), "{label}: {}", String::from_utf8_lossy(&out.stderr));
            assert!(!text.contains(tmp.to_str().unwrap()), "{label}: names the directory");
            assert!(!text.contains(in_repo.parent().unwrap().to_str().unwrap()), "{label}: names the directory");
            assert!(text.contains(&format!("\"file\": \"{want}\"")), "{label}: no file {want}");
            if mode.is_empty() {
                assert!(text.contains(&format!("\"sourceFile\": \"{want}\"")), "{label}: no sourceFile {want}");
            }
        }
    }
    let _ = fs::remove_dir_all(&tmp);
}

//! F-0445 (CL-BUG-284): `sourceMap.sourceFile` in the artifact must be the same
//! repo-relative path the `--emit-source-map` file carries. This tier never
//! leaked the absolute path, but it wrote the bare file name.
//!
//! Proves: for a source inside the repository the artifact names the
//! repo-relative path, for one outside it the file name, and the directory
//! appears nowhere in either.

use std::path::{Path, PathBuf};
use std::process::Command;

fn artifact_for(source: &Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_runar-compiler-rust"))
        .args(["--source", source.to_str().unwrap()])
        .output()
        .expect("spawn binary");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn source_files(artifact: &str) -> Vec<String> {
    let json: serde_json::Value = serde_json::from_str(artifact).unwrap();
    let mut files: Vec<String> = json["sourceMap"]["mappings"]
        .as_array()
        .expect("the artifact has a source map")
        .iter()
        .map(|m| m["sourceFile"].as_str().unwrap().to_string())
        .collect();
    files.dedup();
    files
}

#[test]
fn artifact_source_map_is_repo_relative() {
    let rel = "examples/ts/stateful-counter/Counter.runar.ts";
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let in_repo = root.parent().unwrap().parent().unwrap().join(rel);
    let dir = std::env::temp_dir().join(format!("runar-rust-f0445-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let outside = dir.join("Counter.runar.ts");
    std::fs::copy(&in_repo, &outside).unwrap();

    for (path, want) in [(&outside, "Counter.runar.ts"), (&in_repo, rel)] {
        let artifact = artifact_for(path);
        assert_eq!(source_files(&artifact), [want]);
        assert!(!artifact.contains(path.parent().unwrap().to_str().unwrap()));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

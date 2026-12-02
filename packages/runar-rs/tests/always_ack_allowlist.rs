//! Testing-gap remediation Phase A5 (Rust tier): machine-checked gate on the
//! always-ack `MockProvider` escape hatches (`MockProvider::always_ack`,
//! `disable_broadcast_validation()`, `enable_broadcast_validation(false)`).
//!
//! A file may only use one of those escape hatches if it has a matching entry
//! in `always_ack_allowlist.json`. Enforced in BOTH directions: it fails on
//! unlisted always-ack usage (someone quietly re-disabling the fund-safety
//! net) AND on stale entries (a file that no longer needs always-ack, or that
//! was deleted) — so the list can only shrink.
//!
//! Mirrors `packages/runar-sdk/src/__tests__/always-ack-allowlist.test.ts` and
//! `packages/runar-go/always_ack_allowlist_test.go`.
//!
//! Known gaps (F-0082). Helper tracking covers ONLY named `fn` items and
//! brace-delimited `macro_rules!` macros, called by name, in the same file or
//! in a file this one reaches by `mod stem;`, `#[path = ".."]`, a `stem::`
//! path or `use path::stem as alias;`. These are NOT tracked, so a file that
//! opts out through them is not flagged:
//!   - `static` / `const` items holding a provider or a function pointer
//!     (`pub static MK: fn(&str) -> MockProvider = MockProvider::always_ack;`)
//!     used from another file;
//!   - `pub use` re-exports and glob re-exports, and `macro` (macros 2.0);
//!   - a `macro_rules!` macro with no `{` before its terminating `;` (e.g.
//!     `macro_rules! mk ( () => ( MockProvider::always_ack("t") ) );`). The
//!     helper span is the first `{ .. }` group after the name, so a `( )` or
//!     `[ ]`-delimited macro whose arm uses `{ }` IS tracked, through that
//!     first brace-delimited arm only (a later arm is not);
//!   - `['\'','"']`: the lexer reads the closing quote of `'\''` as the start
//!     of a `','` char literal and ends up one quote off, so a bypass before
//!     the next `"` is swallowed
//!     (`let a = ['\'','"']; p.enable_broadcast_validation(off); let z = '"';`);
//!   - names built at compile time (`concat!`) and hand-rolled `impl Provider`
//!     types that ack everything.
//! The lexer is hand-written. A string or block comment still open at the end
//! of the file means it lost sync, and the file is flagged (fail closed).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const VALID_CATEGORIES: [&str; 4] =
    ["structure-only", "negative-api", "fixture-shape", "pending-a3"];

/// Call-site patterns only — the DEFINITIONS in `src/sdk/provider.rs`
/// (`pub fn always_ack`, `pub fn disable_broadcast_validation`) deliberately do
/// not match, so the provider itself is not self-referentially allowlisted.
const PATTERNS: [&str; 3] = [
    "MockProvider::always_ack(",
    ".disable_broadcast_validation()",
    ".enable_broadcast_validation(false)",
];

fn package_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Minimal object-array reader for the allowlist. The SDK crate deliberately
/// avoids pulling `serde_json` into a test-only dependency graph it does not
/// otherwise need; the file shape is fixed and checked below.
fn read_allowlist() -> Vec<(String, String, String)> {
    let raw = fs::read_to_string(package_root().join("always_ack_allowlist.json"))
        .expect("always_ack_allowlist.json must exist");
    let json: serde_json::Value =
        serde_json::from_str(&raw).expect("always_ack_allowlist.json must be valid JSON");
    json["entries"]
        .as_array()
        .expect("always_ack_allowlist.json must have an `entries` array")
        .iter()
        .map(|e| {
            (
                e["file"].as_str().unwrap_or_default().to_string(),
                e["reason"].as_str().unwrap_or_default().to_string(),
                e["category"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// Package-relative paths of every `.rs` file under `src/` or `tests/` that
/// calls an always-ack escape hatch. This audit file is excluded: it names the
/// hatches in string literals, not at a call site.
fn files_using_always_ack() -> BTreeSet<String> {
    files_using_always_ack_in(&package_root())
}

fn files_using_always_ack_in(root: &Path) -> BTreeSet<String> {
    let root = root.to_path_buf();
    let mut files = Vec::new();
    collect_rs_files(&root.join("src"), &mut files);
    collect_rs_files(&root.join("tests"), &mut files);

    let mut found = BTreeSet::new();
    let mut scanned = Vec::new();
    for path in files {
        let rel = path.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        if rel == "tests/always_ack_allowlist.rs" || rel == PROVIDER_REL {
            continue;
        }
        let Ok(body) = fs::read_to_string(&path) else { continue };
        if PATTERNS.iter().any(|p| body.contains(p)) {
            found.insert(rel.clone());
        }
        let toks = lex(&body);
        if direct_hit(&toks) {
            found.insert(rel.clone());
        }
        let funcs = functions(&toks);
        scanned.push(Scanned { rel, toks, funcs, ack: BTreeSet::new() });
    }

    for f in &mut scanned {
        let ack: BTreeSet<String> = f
            .funcs
            .iter()
            .filter(|(_, lo, hi)| direct_hit(&f.toks[*lo..*hi]))
            .map(|(n, _, _)| n.clone())
            .collect();
        f.ack = ack;
    }
    // Close over helpers that call another always-ack helper, in this file or
    // in a file this one pulls in with `mod`, `#[path]` or a `stem::` path.
    loop {
        let mut changed = false;
        for i in 0..scanned.len() {
            let visible: BTreeSet<String> = scanned
                .iter()
                .enumerate()
                .filter(|(j, other)| *j == i || connects(&scanned[i].toks, &other.rel))
                .flat_map(|(_, other)| other.ack.iter().cloned())
                .collect();
            let f = &scanned[i];
            let new: Vec<String> = f
                .funcs
                .iter()
                .filter(|(n, lo, hi)| !f.ack.contains(n) && mentions(&f.toks[*lo..*hi], &visible))
                .map(|(n, _, _)| n.clone())
                .collect();
            let file_hit = !found.contains(&f.rel) && mentions(&f.toks, &visible);
            if file_hit {
                found.insert(f.rel.clone());
                changed = true;
            }
            if !new.is_empty() {
                scanned[i].ack.extend(new);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    found
}

// F-0082: the substring scan above missed whitespace, aliases (`use .. as M`,
// `let make = MockProvider::always_ack`), UFCS calls, non-literal arguments
// to `enable_broadcast_validation`, and helpers defined in one file and called
// from another. The token checks below catch those; `PATTERNS` stays so the
// scan is a superset of what it was.
const PROVIDER_REL: &str = "src/sdk/provider.rs";
const HATCH_IDENTS: [&str; 3] =
    ["always_ack", "disable_broadcast_validation", "validate_broadcasts"];
const ENABLE_IDENT: &str = "enable_broadcast_validation";

/// MAX_ALLOWLIST_ENTRIES ratchet, as in the TS tier: lower it when an entry
/// is removed, never raise it to admit a new one.
const MAX_ALLOWLIST_ENTRIES: usize = 6;

#[derive(Debug, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Punct(char),
    /// The lexer lost sync (a string or block comment still open at the end
    /// of the file). The file is treated as opting out (fail closed).
    Desync,
}

struct Scanned {
    rel: String,
    toks: Vec<Tok>,
    /// (name, first token of the body, one past its last token)
    funcs: Vec<(String, usize, usize)>,
    ack: BTreeSet<String>,
}

/// Identifiers, string literals and punctuation, with comments dropped.
fn lex(src: &str) -> Vec<Tok> {
    let c: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let mut ch = c[i];
        // `b"..."`, `br"..."`, `c"..."`, `cr#"..."#`: drop the prefix letter
        if (ch == 'b' || ch == 'c')
            && matches!(c.get(i + 1), Some('"') | Some('r'))
            && !matches!(i.checked_sub(1).and_then(|p| c.get(p)), Some(x) if x.is_alphanumeric() || *x == '_')
            && (c.get(i + 1) == Some(&'"') || matches!(c.get(i + 2), Some('"') | Some('#')))
        {
            i += 1;
            ch = c[i];
        }
        // `r#ident` is a raw identifier, not a raw string
        let raw_ident = ch == 'r'
            && c.get(i + 1) == Some(&'#')
            && matches!(c.get(i + 2), Some(x) if x.is_alphabetic() || *x == '_');
        if raw_ident {
            let start = i + 2;
            i = start;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            out.push(Tok::Ident(c[start..i].iter().collect()));
        } else if ch == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && c.get(i + 1) == Some(&'*') {
            let mut depth = 0;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                out.push(Tok::Desync);
            }
        } else if ch == '"' || (ch == 'r' && matches!(c.get(i + 1), Some('"') | Some('#'))) {
            // plain or raw string literal
            let raw = ch == 'r';
            if raw {
                i += 1;
            }
            let mut hashes = 0;
            while raw && c.get(i) == Some(&'#') {
                hashes += 1;
                i += 1;
            }
            i += 1; // opening quote
            let mut s = String::new();
            let mut closed = false;
            while i < c.len() {
                if !raw && c[i] == '\\' {
                    s.push(c[i]);
                    if let Some(n) = c.get(i + 1) {
                        s.push(*n);
                    }
                    i += 2;
                    continue;
                }
                if c[i] == '"' && (0..hashes).all(|k| c.get(i + 1 + k) == Some(&'#')) {
                    i += 1 + hashes;
                    closed = true;
                    break;
                }
                s.push(c[i]);
                i += 1;
            }
            out.push(if closed { Tok::Str(s) } else { Tok::Desync });
        } else if ch == '\'' {
            // char literal ('x', '\n') or a lifetime ('a)
            if c.get(i + 1) == Some(&'\\') {
                i += 2;
                while i < c.len() && c[i] != '\'' {
                    i += 1;
                }
                i += 1;
            } else if c.get(i + 2) == Some(&'\'') {
                i += 3;
            } else {
                i += 1;
            }
        } else if ch.is_alphanumeric() || ch == '_' {
            let start = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            out.push(Tok::Ident(c[start..i].iter().collect()));
        } else {
            if !ch.is_whitespace() {
                out.push(Tok::Punct(ch));
            }
            i += 1;
        }
    }
    out
}

fn is_ident(t: Option<&Tok>, name: &str) -> bool {
    matches!(t, Some(Tok::Ident(s)) if s == name)
}

/// True when the tokens opt out of broadcast validation by themselves.
fn direct_hit(toks: &[Tok]) -> bool {
    toks.iter().enumerate().any(|(i, t)| match t {
        Tok::Ident(s) if HATCH_IDENTS.contains(&s.as_str()) => true,
        Tok::Ident(s) if s == ENABLE_IDENT => !(toks.get(i + 1) == Some(&Tok::Punct('('))
            && is_ident(toks.get(i + 2), "true")
            && toks.get(i + 3) == Some(&Tok::Punct(')'))),
        Tok::Str(s) => HATCH_IDENTS.contains(&s.as_str()) || s == ENABLE_IDENT,
        Tok::Desync => true,
        _ => false,
    })
}

/// `fn name ... { body }` and `macro_rules! name { body }` spans.
fn functions(toks: &[Tok]) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    for i in 0..toks.len() {
        let name = match (toks.get(i), toks.get(i + 1), toks.get(i + 2)) {
            (Some(Tok::Ident(k)), Some(Tok::Ident(n)), _) if k == "fn" => n,
            (Some(Tok::Ident(k)), Some(Tok::Punct('!')), Some(Tok::Ident(n))) if k == "macro_rules" => n,
            _ => continue,
        };
        let Some(open) = (i + 2..toks.len())
            .take_while(|&j| toks[j] != Tok::Punct(';'))
            .find(|&j| toks[j] == Tok::Punct('{'))
        else {
            continue;
        };
        let mut depth = 0usize;
        let mut end = toks.len();
        for (j, t) in toks.iter().enumerate().skip(open) {
            match t {
                Tok::Punct('{') => depth += 1,
                Tok::Punct('}') => {
                    depth -= 1;
                    if depth == 0 {
                        end = j + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push((name.clone(), open, end));
    }
    out
}

/// The module name a file is reached by: its stem, or its directory for mod.rs.
fn module_stem(rel: &str) -> &str {
    let mut parts = rel.trim_end_matches(".rs").rsplit('/');
    match parts.next() {
        Some("mod") => parts.next().unwrap_or(""),
        Some(stem) => stem,
        None => "",
    }
}

/// Whether a file with these tokens can reach items of `rel`: `mod stem;`,
/// a `stem::` path, or a `#[path = ".."]` naming the file.
fn connects(toks: &[Tok], rel: &str) -> bool {
    let stem = module_stem(rel);
    let tail: String = rel.split('/').skip(1).collect::<Vec<_>>().join("/");
    toks.iter().enumerate().any(|(i, t)| match t {
        Tok::Ident(s) if s == stem => {
            is_ident(i.checked_sub(1).and_then(|p| toks.get(p)), "mod")
                || (toks.get(i + 1) == Some(&Tok::Punct(':'))
                    && toks.get(i + 2) == Some(&Tok::Punct(':')))
                // `use path::stem as alias;`
                || is_ident(toks.get(i + 1), "as")
        }
        Tok::Str(s) => !tail.is_empty() && (tail == *s || tail.ends_with(&format!("/{s}"))),
        _ => false,
    })
}

fn mentions(toks: &[Tok], names: &BTreeSet<String>) -> bool {
    toks.iter().enumerate().any(|(i, t)| {
        matches!(t, Tok::Ident(s) if names.contains(s))
            && !is_ident(i.checked_sub(1).and_then(|p| toks.get(p)), "fn")
    })
}

#[test]
fn allowlist_entries_are_well_formed() {
    for (file, reason, category) in read_allowlist() {
        assert!(!file.trim().is_empty(), "allowlist entry with an empty file");
        assert!(!reason.trim().is_empty(), "allowlist entry {} has no reason", file);
        assert!(
            VALID_CATEGORIES.contains(&category.as_str()),
            "allowlist entry {} has invalid category {:?} (want one of {:?})",
            file,
            category,
            VALID_CATEGORIES
        );
    }
}

#[test]
fn allowlist_is_under_the_ratchet_ceiling() {
    let n = read_allowlist().len();
    assert!(
        n <= MAX_ALLOWLIST_ENTRIES,
        "always_ack_allowlist.json grew to {} entries, above the ceiling of {}. Lower the \
         ceiling only when removing an entry; never raise it to admit a new one.",
        n,
        MAX_ALLOWLIST_ENTRIES
    );
}

#[test]
fn every_allowlist_entry_names_an_existing_file() {
    let root = package_root();
    for (file, _, _) in read_allowlist() {
        assert!(
            root.join(&file).exists(),
            "always_ack_allowlist.json names {:?}, which does not exist; remove the entry",
            file
        );
    }
}

#[test]
fn no_stale_allowlist_entries() {
    let usage = files_using_always_ack();
    let root = package_root();
    for (file, _, _) in read_allowlist() {
        if !root.join(&file).exists() {
            continue; // covered by the existence test
        }
        assert!(
            usage.contains(&file),
            "always_ack_allowlist.json has a STALE entry for {:?} — the file no longer uses \
             MockProvider::always_ack / disable_broadcast_validation / \
             enable_broadcast_validation(false). Remove it: the allowlist must only shrink.",
            file
        );
    }
}

#[test]
fn no_ungoverned_always_ack_usage() {
    let listed: BTreeSet<String> = read_allowlist().into_iter().map(|(f, _, _)| f).collect();
    let unlisted: Vec<String> =
        files_using_always_ack().into_iter().filter(|f| !listed.contains(f)).collect();
    assert!(
        unlisted.is_empty(),
        "Unlisted always-ack MockProvider usage:\n  - {}\nAdd an entry to \
         always_ack_allowlist.json with a file, reason and category ({:?}), or fix the test to \
         run under the default validating provider instead.",
        unlisted.join("\n  - "),
        VALID_CATEGORIES
    );
}

// F-0082: the scan used to be a substring match. Each fixture below opts out
// of broadcast validation without matching it. They are written to a temp
// dir, never into src/ or tests/, so they cannot trip the real gate. The
// fixtures are only scanned, never compiled.
const BYPASS_FIXTURES: &[(&str, &str)] = &[
    // whitespace inside the path / the call
    ("tests/spaced.rs", "fn t() { let p = MockProvider :: always_ack (\"testnet\"); }\n"),
    ("tests/enable_spaced.rs", "fn t() { p.enable_broadcast_validation( false ); }\n"),
    // aliasing the type, or taking the constructor as a value
    ("tests/alias_type.rs", "use runar::sdk::MockProvider as M;\nfn t() { let p = M::always_ack(\"testnet\"); }\n"),
    ("tests/alias_fn.rs", "fn t() { let make = MockProvider::always_ack; let p = make(\"testnet\"); }\n"),
    ("tests/disable_ufcs.rs", "fn t() { MockProvider::disable_broadcast_validation(&mut p); }\n"),
    // enable_broadcast_validation with anything but a literal true
    ("tests/enable_var.rs", "fn t() { let off = false; p.enable_broadcast_validation(off); }\n"),
    // a helper defined in one file and called from another
    // (CL-GAP-263's setupContractAndDeploy shape) ...
    ("tests/common/mod.rs", "pub const ANSWER: u32 = 42;\npub fn make_provider() -> MockProvider {\n    MockProvider::always_ack(\"testnet\")\n}\n"),
    ("tests/uses_helper.rs", "mod common;\nfn t() { let p = common::make_provider(); }\n"),
    ("tests/uses_helper_path.rs", "#[path = \"common/mod.rs\"]\nmod shared;\nuse shared::make_provider;\nfn t() { let p = make_provider(); }\n"),
    // ... and through a second hop
    ("tests/relay.rs", "mod common;\npub fn relay() -> MockProvider { common::make_provider() }\n"),
    ("tests/uses_relay.rs", "mod relay;\nfn t() { let p = relay::relay(); }\n"),
    // F-0082 r2: lexer desync. `r#type` (a raw identifier) used to open a raw
    // string that swallowed the rest of the file, so a bypass placed AFTER it
    // was never seen. Same for a byte raw string holding a backslash.
    ("tests/raw_ident.rs", "fn t() { let r#type = 1; let off = false; p.enable_broadcast_validation(off); }\n"),
    ("tests/byte_raw_str.rs", "fn t() { let b = br\"\\\"; let off = false; p.enable_broadcast_validation(off); }\n"),
    // ... and a string still open at the end of the file is a desync too:
    // the file is flagged as unscannable, not passed.
    ("tests/unterminated.rs", "fn t() { let s = \"never closed; }\n"),
    // F-0082 r2: a `macro_rules!` helper in another file
    ("tests/macros/mod.rs", "macro_rules! mk_ack {\n    () => { MockProvider::always_ack(\"t\") };\n}\n"),
    ("tests/uses_macro.rs", "#[macro_use]\nmod macros;\nfn t() { let p = mk_ack!(); }\n"),
    // F-0082 r2: `use path::stem as alias`
    ("tests/uses_helper_alias.rs", "use super::common as h;\nfn t() { let p = h::make_provider(); }\n"),
];

// Negative controls: none of these opt out, so none may be flagged.
const CLEAN_FIXTURES: &[(&str, &str)] = &[
    (
        "tests/clean.rs",
        "// always_ack and disable_broadcast_validation named only in a comment\n\
         /* validate_broadcasts in a block comment */\n\
         fn t() { let mut p = MockProvider::new(\"testnet\"); p.enable_broadcast_validation(true); }\n",
    ),
    ("tests/uses_clean_name.rs", "mod common;\nfn t() { let x = common::ANSWER; }\n"),
    (
        "tests/clean_raw.rs",
        "fn t() { let r#type = 1; let s = r#\"a \"quoted\" \\ word\"#; let b = br\"\\\"; \
         let c = b'x'; let mut p = MockProvider::new(\"testnet\"); p.enable_broadcast_validation(true); }\n",
    ),
];

#[test]
fn scan_flags_every_bypass_shape_and_no_clean_file() {
    let root = std::env::temp_dir().join(format!("runar-f0082-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    for (rel, body) in BYPASS_FIXTURES.iter().chain(CLEAN_FIXTURES) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, body).unwrap();
    }
    let found = files_using_always_ack_in(&root);
    let _ = fs::remove_dir_all(&root);

    let missed: Vec<&str> =
        BYPASS_FIXTURES.iter().map(|(r, _)| *r).filter(|r| !found.contains(*r)).collect();
    assert!(missed.is_empty(), "always-ack bypass shapes the gate does not flag: {:?}", missed);
    let false_hits: Vec<&str> =
        CLEAN_FIXTURES.iter().map(|(r, _)| *r).filter(|r| found.contains(*r)).collect();
    assert!(false_hits.is_empty(), "clean files the gate wrongly flags: {:?}", false_hits);
}

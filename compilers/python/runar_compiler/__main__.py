"""CLI entry point for the Runar Python compiler.

Usage:
    python -m runar_compiler --source Contract.runar.py --output artifact.json
    python -m runar_compiler --ir program.json --output artifact.json
    python -m runar_compiler --source Contract.runar.py --hex
    python -m runar_compiler --source Contract.runar.py --asm
    python -m runar_compiler --source Contract.runar.py --emit-ir

Direct port of ``compilers/go/main.go``.
"""

from __future__ import annotations

import argparse
import dataclasses
import functools
import json
import os
import sys

from runar_compiler.compiler import (
    source_loc_to_wire,
    CompilationError,
    artifact_to_json,
    compile_from_ir,
    compile_from_source_collecting_warnings,
    compile_source_to_ir,
    compile_source_to_ir_collecting_warnings,
)
from runar_compiler.frontend.sighash_directive import SIGHASH_DEFAULT
from runar_compiler.ir.types import SourceLocation, initial_value_to_json


def _source_file_name(typed: str) -> str:
    """The name an artifact or IR gives its source file: POSIX, never absolute, and
    never climbing out of the project, so it is the same on every machine
    (GAP-011, F-0445). Relative to the nearest directory above the source with a
    pnpm-workspace.yaml, else the nearest with a package.json or .git. Without
    either: the path as typed when it is relative and stays below the working
    directory, else the file name."""
    abs_path = os.path.abspath(typed)
    project = None
    d = os.path.dirname(abs_path)
    while True:
        if os.path.exists(os.path.join(d, "pnpm-workspace.yaml")):
            project = d
            break
        if project is None and any(os.path.exists(os.path.join(d, m)) for m in ("package.json", ".git")):
            project = d
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    normal = os.path.normpath(typed)
    if project is not None:
        name = os.path.relpath(abs_path, project)
    elif not os.path.isabs(typed) and normal.split(os.sep)[0] != "..":
        name = normal
    else:
        name = os.path.basename(abs_path)
    return name.replace(os.sep, "/")


def _source_renamer(source: str | None):
    """Map a source path the compiler recorded to its ``_source_file_name``.
    ``source`` is the --source argument, or None for --ir: a relative path from
    an IR already is a name."""

    @functools.lru_cache(maxsize=None)
    def rename(p: str) -> str:
        return _source_file_name(p) if p == source or os.path.isabs(p) else p

    return rename


def _rename_ir_sources(program, rename) -> None:
    """Give every source location in the ANF its ``_source_file_name``."""

    def walk(bindings) -> None:
        for b in bindings or []:
            if b.source_loc is not None:
                b.source_loc = dataclasses.replace(b.source_loc, file=rename(b.source_loc.file))
            walk(b.value.then)
            walk(b.value.else_)
            walk(b.value.body)

    for method in program.methods if program is not None else []:
        walk(method.body)


def _rename_artifact_sources(artifact, rename) -> None:
    """Do the same for the whole artifact, source map included."""
    for m in artifact.source_map or []:
        m.source_file = rename(m.source_file)
    _rename_ir_sources(artifact.anf, rename)


def main() -> None:
    # Subcommand dispatch: a non-flag first arg is treated as a subcommand,
    # matching the Go and Rust compilers. Keeps the legacy flag surface
    # untouched while letting us add modes like `debug` (G-6) cleanly.
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        if sys.argv[1] == "debug":
            _run_debug_subcommand(sys.argv[2:])
            return
        # Unknown positional: fall through to argparse, which will emit a
        # standard usage error.

    parser = argparse.ArgumentParser(
        prog="runar-compiler-python",
        description="Runar smart contract compiler (Python implementation).",
    )
    parser.add_argument(
        "--ir",
        metavar="PATH",
        help="Path to ANF IR JSON file; trusted input only: the checks on it do not catch every unsafe program",
    )
    parser.add_argument(
        "--source",
        metavar="PATH",
        help="Path to .runar.* source file",
    )
    parser.add_argument(
        "--output",
        metavar="PATH",
        help="Output artifact path (default: stdout)",
    )
    parser.add_argument(
        "--hex",
        action="store_true",
        help="Output only the script hex (no artifact JSON)",
    )
    parser.add_argument(
        "--asm",
        action="store_true",
        help="Output only the script ASM (no artifact JSON)",
    )
    parser.add_argument(
        "--emit-ir",
        action="store_true",
        help="Output only the ANF IR JSON (requires --source)",
    )
    parser.add_argument(
        "--emit-ir-to",
        dest="emit_ir_to",
        metavar="PATH",
        help=(
            "Write the ANF IR JSON (same bytes as --emit-ir) to PATH and CONTINUE "
            "compiling, so one process can hand back both the IR and the script hex "
            "(requires --source). Used by the conformance runner's single-spawn mode."
        ),
    )
    parser.add_argument(
        "--parse-only",
        dest="parse_only",
        action="store_true",
        help=(
            "Stop after parse + validate; print 'parser ok' on success "
            "(requires --source). Used by the conformance runner's "
            "--parser-only universal-frontend coverage check."
        ),
    )
    parser.add_argument(
        "--disable-constant-folding",
        action="store_true",
        help="Disable the ANF constant folding pass",
    )
    parser.add_argument(
        "--emit-source-map",
        dest="emit_source_map",
        metavar="PATH",
        help="After a successful compile, write artifact.sourceMap JSON to this path",
    )
    parser.add_argument(
        "--no-source-map",
        dest="no_source_map",
        action="store_true",
        help="Omit the sourceMap key from the artifact (mutually exclusive with --emit-source-map)",
    )
    parser.add_argument(
        "--verify-lean",
        dest="verify_lean",
        action="store_true",
        help="Verify compiled script byte-for-byte with Lean 4 `runarVerify` and attach leanCertificate",
    )
    parser.add_argument(
        "--verify-lean-direct",
        dest="verify_lean_direct",
        action="store_true",
        help="Like --verify-lean, but fail closed if canonical-ctor template fallback is needed",
    )

    args = parser.parse_args()

    # N-445: refuse the contradictory pair rather than silently dropping one.
    if args.no_source_map and args.emit_source_map:
        print(
            "Error: --no-source-map and --emit-source-map are mutually exclusive",
            file=sys.stderr,
        )
        sys.exit(1)

    if not args.ir and not args.source:
        print(
            "Usage: runar-compiler-python [--ir <path> | --source <path>] "
            "[--output <path>] [--hex] [--asm] [--emit-ir] [--no-source-map]",
            file=sys.stderr,
        )
        print("", file=sys.stderr)
        print(
            "Phase 1: Compile from ANF IR JSON to Bitcoin Script (--ir, trusted input only).",
            file=sys.stderr,
        )
        print(
            "Phase 2: Compile from source to Bitcoin Script (--source).",
            file=sys.stderr,
        )
        sys.exit(1)

    # N-220: --source and --ir are mutually exclusive input modes (Go F-183,
    # Ruby F-335). Previously --source was run and --ir silently ignored.
    if args.source and args.ir:
        print(
            "Error: --source and --ir are mutually exclusive; pass exactly one",
            file=sys.stderr,
        )
        sys.exit(1)

    # Handle --parse-only: read source, run parse + validate; print
    # "parser ok" on success or diagnostics on failure. Universal
    # parser-coverage entry point used by the conformance runner.
    if args.parse_only:
        if not args.source:
            print("--parse-only requires --source", file=sys.stderr)
            sys.exit(1)
        try:
            from runar_compiler.compiler import _parse_source, _validate, _read_file
        except ImportError as e:
            print(f"Compilation error: {e}", file=sys.stderr)
            sys.exit(1)
        try:
            src = _read_file(args.source)
            # F-213: parse + validate with the same recursion headroom as a
            # full compile (see input_limits.COMPILE_RECURSION_LIMIT).
            from runar_compiler.frontend.input_limits import recursion_headroom
            with recursion_headroom():
                parse_result = _parse_source(src, args.source)
            if parse_result.errors:
                print(
                    "parse errors:\n  " + "\n  ".join(parse_result.error_strings()),
                    file=sys.stderr,
                )
                sys.exit(1)
            if parse_result.contract is None:
                print(f"parse error: no contract found in {args.source}", file=sys.stderr)
                sys.exit(1)
            with recursion_headroom():
                valid = _validate(parse_result.contract)
            if valid.errors:
                print(
                    "validation errors:\n  " + "\n  ".join(valid.error_strings()),
                    file=sys.stderr,
                )
                sys.exit(1)
            # CL-BUG-104: warnings ride stderr here too, so both CLI paths
            # agree about whether the compiler talks. Matches the Rust tier's
            # --parse-only handler (compilers/rust/src/main.rs).
            for w in valid.warning_strings():
                print(f"warning: {w}", file=sys.stderr)
        except Exception as e:
            print(f"parse error: {e}", file=sys.stderr)
            sys.exit(1)
        print("parser ok")
        return

    # Handle --emit-ir: dump ANF IR JSON, then exit — UNLESS --emit-source-map
    # was also requested. The source map is only populated by the full
    # compile (stack-lowering + emit), which this IR-only snapshot never
    # runs, so an unconditional return here used to silently drop the
    # --emit-source-map file with no diagnostic (F-255, same bug as Go's
    # F-183). When --emit-source-map is also set we fall through — the same
    # way --emit-ir-to already does — into the normal compile below so the
    # source map gets populated and written; emit_ir_handled then stops us
    # before the final hex/asm/artifact output, since --emit-ir's contract
    # is "stdout carries only the IR".
    emit_ir_handled = False
    if args.emit_ir:
        if not args.source:
            print("--emit-ir requires --source", file=sys.stderr)
            sys.exit(1)
        try:
            program, ir_warnings = compile_source_to_ir_collecting_warnings(
                args.source,
                disable_constant_folding=args.disable_constant_folding,
            )
        except CompilationError as e:
            print(f"Compilation error: {e}", file=sys.stderr)
            sys.exit(1)
        except Exception as e:
            # Frontend guards (e.g. SourceSizeExceededError from the 4 MiB
            # MAX_SOURCE_BYTES bound) are not CompilationError. Report them the
            # way the --source compile path below does instead of dumping a
            # traceback for what is an ordinary input rejection.
            print(f"Compilation error: {e}", file=sys.stderr)
            sys.exit(1)
        # Serialize the ANFProgram to camelCase JSON (matching Go/TS output)
        _rename_ir_sources(program, _source_renamer(args.source))
        ir_json = json.dumps(_anf_to_camel_dict(program), indent=2, default=str)
        print(ir_json)
        if not args.emit_source_map:
            # F-220: this early return skips the full compile, which is where
            # warnings are otherwise printed, so print them here. When
            # --emit-source-map is set we fall through and the full compile
            # prints them; printing here too would print each one twice.
            for w in ir_warnings:
                print(f"warning: {w}", file=sys.stderr)
            return
        emit_ir_handled = True

    # Handle --emit-ir-to: write the SAME bytes --emit-ir would print to a
    # file, then fall through to the normal compile below. The conformance
    # runner uses this to collect IR + hex from a single spawn.
    if args.emit_ir_to:
        if not args.source:
            print("--emit-ir-to requires --source", file=sys.stderr)
            sys.exit(1)
        try:
            program = compile_source_to_ir(
                args.source,
                disable_constant_folding=args.disable_constant_folding,
            )
        except CompilationError as e:
            print(f"Compilation error: {e}", file=sys.stderr)
            sys.exit(1)
        except Exception as e:
            # Frontend guards (e.g. SourceSizeExceededError from the 4 MiB
            # MAX_SOURCE_BYTES bound) are not CompilationError. Report them the
            # way the --source compile path below does instead of dumping a
            # traceback for what is an ordinary input rejection.
            print(f"Compilation error: {e}", file=sys.stderr)
            sys.exit(1)
        _rename_ir_sources(program, _source_renamer(args.source))
        ir_json = json.dumps(_anf_to_camel_dict(program), indent=2, default=str)
        os.makedirs(os.path.dirname(os.path.abspath(args.emit_ir_to)) or ".", exist_ok=True)
        with open(args.emit_ir_to, "w") as f:
            f.write(ir_json)
            f.write("\n")

    warnings: list[str] = []
    try:
        if args.source:
            artifact, warnings = compile_from_source_collecting_warnings(
                args.source,
                disable_constant_folding=args.disable_constant_folding,
            )
        else:
            artifact = compile_from_ir(
                args.ir,
                disable_constant_folding=args.disable_constant_folding,
            )
    except CompilationError as e:
        print(f"Compilation error: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Compilation error: {e}", file=sys.stderr)
        sys.exit(1)

    # CL-BUG-104: advisory validator diagnostics go to stderr, one per line,
    # matching the Rust (`warning: {}`) and Zig (`printDiagnostics`) tiers.
    # They are advisory only: the exit code stays 0 and stdout still carries
    # nothing but the artifact bytes.
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)

    # N-445: --no-source-map drops the sourceMap key from the artifact.
    if args.no_source_map:
        artifact.source_map = None
    _rename_artifact_sources(artifact, _source_renamer(args.source))

    if args.verify_lean or args.verify_lean_direct:
        import hashlib
        import subprocess
        import tempfile
        from runar_compiler.compiler import _serialize_anf_program

        verify_bin = os.environ.get("RUNAR_VERIFY_BIN", "")
        if verify_bin:
            if not os.path.exists(verify_bin):
                verify_bin = ""
        else:
            cur = os.path.abspath(os.getcwd())
            while True:
                cand = os.path.join(cur, "runar-verification", ".lake", "build", "bin", "runarVerify")
                if os.path.exists(cand):
                    verify_bin = cand
                    break
                parent = os.path.dirname(cur)
                if parent == cur:
                    break
                cur = parent
        if not verify_bin:
            print(
                "Lean verification error: `runarVerify` binary not found. "
                "Build it with `cd runar-verification && lake build runarVerify` or set RUNAR_VERIFY_BIN.",
                file=sys.stderr,
            )
            sys.exit(1)

        if args.ir:
            with open(args.ir, "r", encoding="utf-8") as f:
                anf_json_str = f.read()
        elif args.source:
            # Wave 92: Always extract the pre-fold ANF IR directly from source so
            # `--verify-lean` works for both stateless contracts (where `artifact.anf`
            # is None) and Fold-ON builds (`runarVerify --fold` folds pre-fold IR).
            program, _ = compile_source_to_ir_collecting_warnings(
                args.source,
                disable_constant_folding=True,
            )
            anf_json_str = json.dumps(_anf_to_camel_dict(program), default=str)
        elif artifact.anf is not None:
            anf_json_str = json.dumps(_serialize_anf_program(artifact.anf))
        else:
            print("Lean verification error: ANF IR not available", file=sys.stderr)
            sys.exit(1)

        with tempfile.TemporaryDirectory(prefix="runar-py-lean-verify-") as tmpdir:
            ir_path = os.path.join(tmpdir, "contract.ir.json")
            hex_path = os.path.join(tmpdir, "script.hex")
            with open(ir_path, "w", encoding="utf-8") as f:
                f.write(anf_json_str)
            with open(hex_path, "w", encoding="utf-8") as f:
                f.write(artifact.script)
            cmd = [verify_bin]
            if args.source and not args.disable_constant_folding:
                cmd.append("--fold")
            if args.verify_lean_direct:
                cmd.append("--require-direct")
            cmd.extend(["--json", ir_path, hex_path])
            proc = subprocess.run(cmd, capture_output=True, text=True)
            out_lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
            if not out_lines:
                print(f"Lean verification error: {proc.stderr.strip() or 'runarVerify failed'}", file=sys.stderr)
                sys.exit(1)
            parsed = json.loads(out_lines[-1])
            if proc.returncode != 0 or parsed.get("ok") is not True:
                print(f"Lean verification failed: {parsed.get('error') or 'runarVerify rejected'}", file=sys.stderr)
                sys.exit(1)
            for gate in ("byteMatch", "certified", "cleanStack", "minimalData", "fullWrapper", "activePinAligned"):
                if parsed.get(gate) is not True:
                    print(f"Lean verification hardening gate failed: {gate} != true", file=sys.stderr)
                    sys.exit(1)
            cert = parsed.get("certificate")
            if not isinstance(cert, dict) or not cert.get("theorem"):
                print("Lean verification returned missing certificate", file=sys.stderr)
                sys.exit(1)
            if cert.get("compilerAxioms") != 0 or cert.get("nativeDecideInTCB") is not False:
                print("Lean verification trust-base failure", file=sys.stderr)
                sys.exit(1)
            script_sha = hashlib.sha256(bytes.fromhex(artifact.script)).hexdigest()
            artifact.lean_certificate = {
                "theorem": cert["theorem"],
                "deployment": cert["deployment"],
                "fold": cert["fold"],
                "compilerAxioms": cert["compilerAxioms"],
                "nativeDecideInTCB": cert["nativeDecideInTCB"],
                "scriptSha256": script_sha,
            }
            print(
                f"Lean 4 verified: {cert['theorem']} ({cert['deployment']}, {cert['fold']}, compilerAxioms=0)",
                file=sys.stderr,
            )

    # Determine output
    if args.hex:
        output = artifact.script
    elif args.asm:
        output = artifact.asm
    else:
        output = artifact_to_json(artifact)

    # --emit-source-map: write the artifact's sourceMap field as canonical
    # JSON ({"mappings":[...]}) to the requested path. Always emit the
    # wrapper object so downstream tooling sees a uniform shape even when
    # the underlying mapping table is empty.
    if args.emit_source_map:
        sm = artifact.source_map  # list of SourceMapping or None
        if sm:
            mappings = [
                {
                    "opcodeIndex": m.opcode_index,
                    "sourceFile": m.source_file,
                    "line": m.line,
                    "column": m.column,
                }
                for m in sm
            ]
        else:
            mappings = []
        os.makedirs(os.path.dirname(os.path.abspath(args.emit_source_map)) or ".", exist_ok=True)
        with open(args.emit_source_map, "w") as f:
            json.dump({"mappings": mappings}, f, indent=2)
            f.write("\n")
        print(f"Source map written to {args.emit_source_map}", file=sys.stderr)

    # --emit-ir already printed the IR above; having fallen through only to
    # populate and write the source map, stop here rather than also print
    # the full hex/asm/artifact output.
    if emit_ir_handled:
        return

    # Write output
    if args.output:
        with open(args.output, "w") as f:
            f.write(output)
        print(f"Output written to {args.output}", file=sys.stderr)
    else:
        print(output)


# Wire names that are NOT the mechanical camelCase of the Python field name.
# Historical Go/TS IR-JSON spellings, frozen by the cross-tier goldens and by
# the `$defs` in packages/runar-ir-schema/src/schemas/anf-ir.schema.json.
_SNAKE_WIRE_FIELDS = frozenset({"result_type", "in_arity", "out_arity"})

# Fields whose wire name is a rename rather than a spelling transform.
# `raw_value` and `value_ref` both land on "value" (they never coexist).
_FIELD_ALIASES = {
    "else_": "else",
    "value_ref": "value",
    "raw_value": "value",
    # F-065 / F-088: the schema spells it `sigHashType` (the ABI's spelling),
    # not the mechanical camelCase `sighashType`.
    "sighash_type": "sigHashType",
}

# Fields that should be excluded from IR output (internal decoded fields)
_IR_EXCLUDED_FIELDS = frozenset({
    "const_string", "const_big_int", "const_bool", "const_int",
    # Issue #109 (@embedAlways): compiler-internal DCE opt-out flag on
    # load_prop. The Zig reference keeps it out of the emitted IR too, so
    # excluding it here keeps the cross-tier ANF bytes identical.
    "preserve",
    # F-038: `parent_class` and `sighash_type` are NOT excluded. They are wire
    # data (anf-ir.schema.json `parentClass` / `ANFMethod.sigHashType`): an
    # --emit-ir -> --ir round trip that dropped them produced an artifact with
    # no parentClass and no abi sigHashType, both of which the SDK signs by.
})


def _snake_key(k: str) -> str:
    """Wire name for an ANF IR field.

    Derived from the field name instead of looked up in a hand-maintained
    table: camelCase is the wire default, so a field added to
    ``runar_compiler.ir.types`` reaches the emitted ANF under the name the
    other six tiers already read. Only the irregulars above are enumerated.

    N-094: the old table was an allowlist in disguise — ``sighash_flag`` had no
    entry, so it passed through as snake_case, the Go loader ignored the
    unknown key, and a ``@sighash SINGLE|FORKID`` covenant round-tripped
    through ``--emit-ir`` as ALL|FORKID: one byte, same script length, wrong
    sighash mode. ``tests/test_n094_sighash_ir_wire_format.py`` fails if any
    declared field serializes to a name the cross-tier JSON Schema rejects.
    """
    if k in _FIELD_ALIASES:
        return _FIELD_ALIASES[k]
    if k in _SNAKE_WIRE_FIELDS:
        return k
    head, *rest = k.split("_")
    return head + "".join(word[:1].upper() + word[1:] for word in rest)


def _anf_to_camel_dict(obj: object) -> object:
    """Convert an ANF dataclass tree to a dict matching Go/TS IR JSON format."""
    import json as _json
    from dataclasses import fields, is_dataclass
    if is_dataclass(obj) and not isinstance(obj, type):
        if isinstance(obj, SourceLocation):
            return source_loc_to_wire(obj)
        d: dict = {}
        has_raw_value = False
        kind_val = getattr(obj, "kind", None)
        for f in fields(obj):
            if f.name in _IR_EXCLUDED_FIELDS:
                continue
            v = getattr(obj, f.name)
            if v is None:
                continue
            # `raw_value` is the canonical Go JSON "value" field, held DECODED
            # (see ir/types.py and frontend/anf_lower.py — one representation on
            # both build paths). Emit it as-is: a `json.loads` here turned the
            # all-digit hex ByteString "3030" into the number 3030.
            if f.name == "raw_value":
                d["value"] = v
                has_raw_value = True
                continue
            # Skip value_ref if raw_value was already emitted as "value"
            if f.name == "value_ref" and has_raw_value:
                continue
            # Auto-injected stateful-continuation marker: emit only on
            # `assert` nodes and only when True so checked-in fold-OFF
            # goldens stay stable for developer asserts.
            if f.name == "is_auto_injected_state_check":
                if not v or kind_val != "assert":
                    continue
            # N-095: the synthetic-array chain rides on every ANFProperty but
            # is non-empty only on a leaf minted by expand-fixed-arrays. Skip
            # the empty case, as Go (`omitempty`) and Rust
            # (`skip_serializing_if`) do, so the ANF of a FixedArray-free
            # contract keeps the bytes the goldens were stamped with.
            if f.name == "synthetic_array_chain" and not v:
                continue
            # F-038: parentClass is always set by the source path; an IR
            # loaded without it (pre-F-038) re-emits without it.
            if f.name == "parent_class" and not v:
                continue
            # F-065 / F-088: omit the default ALL|FORKID (0x41) so explicit
            # `@sighash ALL|FORKID` and no directive emit identical ANF.
            if f.name == "sighash_type" and v == SIGHASH_DEFAULT:
                continue
            if f.name == "initial_value":
                d["initialValue"] = initial_value_to_json(v)
                continue
            # F-0207: a loop start past 2**53 - 1 is an "Nn" string.
            if f.name == "start":
                d["start"] = initial_value_to_json(v)
                continue
            key = _snake_key(f.name)
            d[key] = _anf_to_camel_dict(v)
        return d
    if isinstance(obj, list):
        return [_anf_to_camel_dict(item) for item in obj]
    return obj


def _run_debug_subcommand(argv: list[str]) -> None:
    """`debug` subcommand: step-trace a Bitcoin Script via the runar-py
    ScriptVM (which wraps the bsv-sdk Spend interpreter).

    Wraps ``runar.sdk.script_vm.ScriptVM`` from the ``packages/runar-py``
    package — runar-py must be importable (typically: ``pip install runar``
    in the same env, or set ``PYTHONPATH=packages/runar-py``). The ScriptVM
    itself needs the optional ``bsv-sdk`` dependency
    (``pip install runar[script-vm]``).

    G-6 (audits/cross-language-completeness-20260514.md §5.1).
    """
    parser = argparse.ArgumentParser(
        prog="runar-compiler-python debug",
        description=(
            "Step-trace a Bitcoin Script via the bsv-sdk Spend interpreter, "
            "printing the main stack after each opcode."
        ),
    )
    parser.add_argument("--script", metavar="HEX",
                        help="locking-script hex (required unless --artifact is used)")
    parser.add_argument("--unlock", metavar="HEX", default="",
                        help="unlocking-script hex (default: empty)")
    parser.add_argument("--artifact", metavar="PATH",
                        help="compiled artifact JSON path (uses its 'script' field)")
    parser.add_argument("--max-stack-bytes", type=int, default=32,
                        help="max bytes of each stack element to print (0 = full)")
    args = parser.parse_args(argv)

    locking_hex = args.script
    if not locking_hex and args.artifact:
        try:
            with open(args.artifact, "r", encoding="utf-8") as f:
                art = json.load(f)
        except (OSError, ValueError) as e:
            print(f"read artifact: {e}", file=sys.stderr)
            sys.exit(1)
        locking_hex = art.get("script")
        if not isinstance(locking_hex, str):
            print("artifact has no 'script' field", file=sys.stderr)
            sys.exit(1)
    if not locking_hex:
        parser.print_usage(sys.stderr)
        print("debug: --script or --artifact is required", file=sys.stderr)
        sys.exit(1)

    # Lazy import so the rest of the CLI keeps working without bsv-sdk /
    # runar-py installed. The runar-py ScriptVM does its own bsv-sdk
    # detection and raises ImportError on first use with a helpful hint.
    try:
        from runar.sdk.script_vm import ScriptVM  # type: ignore
    except ImportError as e:
        print(
            "debug: cannot import runar.sdk.script_vm — install runar-py "
            "(e.g. `pip install runar[script-vm]`) or set PYTHONPATH to "
            "packages/runar-py.",
            file=sys.stderr,
        )
        print(f"  detail: {e}", file=sys.stderr)
        sys.exit(1)

    vm = ScriptVM()
    try:
        vm.load_hex(args.unlock, locking_hex)
    except ImportError as e:
        # Raised lazily by runar.sdk.script_vm when bsv-sdk is missing.
        print(f"debug: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:  # noqa: BLE001 — surface upstream errors verbatim
        print(f"debug: {e}", file=sys.stderr)
        sys.exit(1)

    step_n = 0
    while (step := vm.step()) is not None:
        step_n += 1
        stack_repr = _format_stack(step.main_stack, args.max_stack_bytes)
        print(
            f"step={step_n}  ctx={step.context}  offset={step.offset}  "
            f"op={step.opcode}  stack={stack_repr}"
        )
        if step.error:
            print(f"  error: {step.error}")
    if step_n == 0:
        print("(no opcodes executed)")

    status = "pass" if vm.is_success else "fail"
    final_stack = _format_stack(vm.current_stack, args.max_stack_bytes)
    print(f"final: {status}  ops={step_n}  stack={final_stack}")
    if not vm.is_success:
        sys.exit(1)  # F-221: a failing script must not exit 0


def _format_stack(stack: list, max_bytes: int) -> str:
    """Render a stack as ``[hex1, hex2, ...]``. Top of stack is last."""
    if not stack:
        return "[]"
    parts = []
    for e in stack:
        b = bytes(e)
        if max_bytes > 0 and len(b) > max_bytes:
            parts.append(b[:max_bytes].hex() + f"…(+{len(b) - max_bytes})")
        else:
            parts.append(b.hex() if b else "<empty>")
    return "[" + ", ".join(parts) + "]"


if __name__ == "__main__":
    main()

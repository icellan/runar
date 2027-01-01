"""Runar compile_check — validates contracts through the Python Rúnar frontend.

Mirrors the Go / Rust / Zig pattern: parse → validate → typecheck → expand fixed
arrays → ANF lowering.
"""

import os


def compile_check(source_or_path: str, file_name: str | None = None) -> None:
    """Run the Rúnar compiler up to ANF lowering on a contract source.

    Stack lowering does not run; its few refusals (a stack deeper than the limit,
    for example) only a full compile sees.

    Args:
        source_or_path: Either a file path to a .runar.{py,ts,sol,move,go,rs,rb,zig}
            file, or the source code string.
        file_name: Optional file name for error messages when passing source code
            directly. Must carry the `.runar.*` extension so the parser dispatcher
            picks the right frontend.

    Raises:
        RuntimeError: If any of these passes reports errors.
    """
    if "\n" not in source_or_path and os.path.isfile(source_or_path):
        with open(source_or_path) as f:
            source = f.read()
        file_name = file_name or source_or_path
    else:
        source = source_or_path
        file_name = file_name or "contract.runar.py"

    try:
        from runar_compiler.frontend.parser_dispatch import parse_source
        from runar_compiler.frontend.validator import validate
        from runar_compiler.frontend.typecheck import type_check
        from runar_compiler.frontend.input_limits import recursion_headroom
        from runar_compiler.compiler import _expand_fixed_arrays, _lower_to_anf
    except ImportError as exc:
        raise RuntimeError(
            f"runar_compiler package not available — install the Python compiler "
            f"(cd compilers/python && pip install -e .): {exc}"
        ) from exc

    parse_result = parse_source(source, file_name)
    if parse_result.errors:
        raise RuntimeError(
            f"Parse errors in {file_name}:\n  "
            + "\n  ".join(parse_result.error_strings())
        )
    if parse_result.contract is None:
        raise RuntimeError(f"Parse returned no contract for {file_name}")

    validation = validate(parse_result.contract)
    if validation.errors:
        raise RuntimeError(
            f"Validation errors in {file_name}:\n  "
            + "\n  ".join(validation.error_strings())
        )

    typecheck = type_check(parse_result.contract)
    if typecheck.errors:
        raise RuntimeError(
            f"Type-check errors in {file_name}:\n  "
            + "\n  ".join(typecheck.error_strings())
        )

    # F-1191: these two passes refuse contracts that the ones above accept.
    try:
        with recursion_headroom():
            expanded, expand_errors = _expand_fixed_arrays(parse_result.contract)
            if not expand_errors:
                _lower_to_anf(expanded)
    except Exception as exc:
        raise RuntimeError(f"ANF lowering error in {file_name}:\n  {exc}") from exc
    if expand_errors:
        raise RuntimeError(
            f"Fixed-array errors in {file_name}:\n  "
            + "\n  ".join(d.format_message() for d in expand_errors)
        )

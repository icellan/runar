"""Parser dispatch — routes source files to the appropriate format parser."""

from __future__ import annotations
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from runar_compiler.frontend.ast_nodes import ContractNode

from runar_compiler.frontend.diagnostic import METHOD_NAMED_CONSTRUCTOR, Diagnostic, Severity
from runar_compiler.frontend.binding_variant_directive import (
    BINDING_VARIANT_MARKER,
    binding_variant_unsupported_message,
)


# Author-facing comment directives ``@sighash <FLAGS>`` (#123, per-method
# sighash type) and ``@embedAlways`` (#109, readonly-field DCE opt-out) are read
# from COMMENTS only on the TypeScript (.runar.ts) surface (parser_ts reads
# leading trivia). The eight non-TS surfaces spell both directives natively
# instead (N-093, user decision R38: a modifier mirroring each surface's
# readonly idiom -- see _NON_TS_SURFACES), and their parsers drop comments, so
# a COMMENT directive in one of those sources would be silently ignored and
# change signing / DCE semantics. Fail closed on those formats rather than
# miscompile, and name the native spelling to use. None of the native
# spellings contains either marker, so this guard never trips on them.
# ``@embedAlways`` is word-boundary anchored so an identifier like
# ``sighashType`` does not trip the guard; ``@sighash`` is not (N-244): N-039
# made every occurrence of the marker a directive, so a glued
# ``@sighashSINGLE|FORKID`` is refused here too. The message is identical in
# all seven tiers.
_SIGHASH_DIRECTIVE_RE = re.compile(r"@sighash")
_EMBED_ALWAYS_DIRECTIVE_RE = re.compile(r"@embedAlways\b")

# Non-TS extension -> (human-readable surface name, format doc, native
# @sighash spelling, native @embedAlways spelling) (N-093). ``.runar.ts`` is
# intentionally absent: parser_ts honours the comment directives.
_NON_TS_SURFACES: dict[str, tuple[str, str, str, str]] = {
    ".runar.sol": ("Solidity", "solidity", "the function modifier sighash(<FLAGS>)", "the property modifier embedAlways"),
    ".runar.move": ("Move", "move", "the attribute #[sighash(<FLAGS>)]", "the attribute #[embed_always]"),
    ".runar.py": ("Python", "python", '@public(sighash="<FLAGS>")', "the wrapper type EmbedAlways[T]"),
    ".runar.go": ("Go DSL", "go", "the directive //runar:sighash <FLAGS>", 'the struct tag option runar:"readonly,embedAlways"'),
    ".runar.rs": ("Rust", "rust", "the attribute #[sighash(<FLAGS>)]", "the attribute #[embed_always]"),
    ".runar.rb": ("Ruby", "ruby", "runar_sighash '<FLAGS>'", "the prop option embed_always: true"),
    ".runar.zig": ("Zig", "zig", 'the return type runar.Sighash("<FLAGS>")', "the type function runar.EmbedAlways(T)"),
    ".runar.java": ("Java", "java", 'the annotation @Sighash("<FLAGS>")', "the annotation @EmbedAlways"),
}


def _unsupported_directive_error(
    source: str,
    surface_name: str,
    doc: str,
    sighash_spelling: str,
    embed_spelling: str,
) -> str | None:
    """Return a fail-closed diagnostic message when ``source`` carries a
    ``@sighash`` (#123) or ``@embedAlways`` (#109) COMMENT directive on a non-TS
    surface whose parser ignores comments (so the directive would be silently
    dropped), else ``None``. The message names the surface's native spelling
    (N-093).
    """
    if _SIGHASH_DIRECTIVE_RE.search(source):
        return (
            f"@sighash directive (issue #123) is not supported as a comment by the {surface_name} "
            f"surface parser; write it as {sighash_spelling} (see docs/formats/{doc}.md)"
        )
    if _EMBED_ALWAYS_DIRECTIVE_RE.search(source):
        return (
            f"@embedAlways directive (issue #109) is not supported as a comment by the {surface_name} "
            f"surface parser; write it as {embed_spelling} (see docs/formats/{doc}.md)"
        )
    # `@bindingVariant` (ports #170) has no native spelling on any non-TS
    # surface: every occurrence of the marker is refused.
    if BINDING_VARIANT_MARKER in source:
        return binding_variant_unsupported_message(surface_name)
    return None


# X-0007: the surfaces on which a lone carriage return (\r not followed by \n)
# is refused. Most of their tokenizers ended a ``//`` / ``#`` comment at \n
# only, so a lone CR after a comment hid the next statement (a checkSig assert
# vanished from the script) while an editor showed it on its own line; the
# seven tiers disagreed per format. On ``.runar.go`` three tiers compiled the
# text behind the comment, a public method included; a lone CR inside a backtick
# raw literal, which Go discards, is refused there too (F-0263, user decision).
# ``.runar.py`` is absent (X-0006: a line break there). Same list and message in
# all seven tiers (TS reference: 01-parse.ts LONE_CR_SURFACES).
_LONE_CR_SURFACES = (".runar.ts", ".runar.sol", ".runar.move", ".runar.rs", ".runar.zig", ".runar.rb", ".runar.java", ".runar.go")


# X-0008: the surfaces on which a lone CR is allowed but the separators are not.
_LONE_CR_EXEMPT_SURFACES = (".runar.py",)

# X-0008: VT, FF, NEL, U+2028 and U+2029 may be rendered as line breaks by an
# editor (U+2028/U+2029 are ECMAScript line terminators) while the surface
# tokenizers do not break there, so a statement after a comment was hidden.
# Refused anywhere in a source of every format.
_SEPARATOR_OR_LONE_CR = re.compile("[\x0b\x0c\x85\u2028\u2029]|\r(?!\n)")
_SEPARATOR = re.compile("[\x0b\x0c\x85\u2028\u2029]")


def line_break_guard_message(source: str, lone_cr_allowed: bool = False) -> str | None:
    """The shared diagnostic for the first refused character in ``source``, or
    ``None``: a lone CR (X-0007; not when ``lone_cr_allowed``, i.e. on
    .runar.py) or one of the X-0008 separators. Line is 1 + the
    number of ``\\n`` before it; column is 1 + the UTF-8 bytes between the last
    ``\\n`` and it. One regex scan, no copy on a clean source."""
    m = (_SEPARATOR if lone_cr_allowed else _SEPARATOR_OR_LONE_CR).search(source)
    if m is None:
        return None
    i = m.start()
    line = 1 + source.count("\n", 0, i)
    col = len(source[source.rfind("\n", 0, i) + 1:i].encode("utf-8", "surrogatepass")) + 1
    if source[i] == "\r":
        return (
            f"lone carriage return (\\r not followed by \\n) at line {line}, column {col} "
            "is not allowed in a source file; use \\n or \\r\\n line endings"
        )
    return f"line separator U+{ord(source[i]):04X} at line {line}, column {col} is not allowed in a source file"


def lone_carriage_return_message(source: str) -> str | None:
    """The shared diagnostic for the first lone CR (X-0007) or line separator
    (X-0008) in ``source``, or ``None`` (see ``line_break_guard_message``)."""
    return line_break_guard_message(source)


def lone_cr_guard_result(source: str) -> "ParseResult | None":
    """X-0007 / X-0008 refusal for the per-format entries of the
    ``_LONE_CR_SURFACES`` (``parse_ts``, ``parse_sol``, ``parse_move``,
    ``parse_rust``, ``parse_ruby``, ``parse_zig``, ``parse_java``, ``parse_go``), which
    ``parse_source`` also guards: like the size guard (N-136), a direct call
    must not get around it. ``None`` when there is nothing to refuse."""
    lone = lone_carriage_return_message(source)
    if lone is None:
        return None
    return ParseResult(errors=[Diagnostic(message=lone, severity=Severity.ERROR)])


def separator_guard_result(source: str) -> "ParseResult | None":
    """X-0008 refusal for ``parse_python``: the separators only, a lone CR
    stays allowed there."""
    msg = line_break_guard_message(source, lone_cr_allowed=True)
    if msg is None:
        return None
    return ParseResult(errors=[Diagnostic(message=msg, severity=Severity.ERROR)])


def unsupported_extension_message(file_name: str) -> str:
    """GK-GAP-005: the diagnostic every tier gives an unrecognised suffix."""
    return (
        f"unsupported file extension: {file_name} (expected .runar.ts, .runar.sol, "
        ".runar.move, .runar.go, .runar.rs, .runar.py, .runar.rb, .runar.zig, or .runar.java)"
    )


class ParseResult:
    __slots__ = ("contract", "errors")

    def __init__(self, contract: ContractNode | None = None, errors: list[Diagnostic] | None = None):
        self.contract = contract
        self.errors = errors or []

    def error_strings(self) -> list[str]:
        """Return formatted error messages as plain strings."""
        return [d.format_message() for d in self.errors]


def parse_source(source: str, file_name: str | None) -> ParseResult:
    """Dispatch to the appropriate parser based on file extension.

    GK-GAP-005: the nine ``.runar.*`` suffixes match ignoring ASCII case, any
    other suffix is refused with the shared unsupported-extension diagnostic,
    and no file name (``None`` or ``""``) means the TypeScript surface.
    """
    result = _parse_source_dispatch(source, file_name)
    # N-115: `10 > i` is `i < 10`; every later pass sees the canonical form.
    if result.contract is not None:
        from runar_compiler.frontend.loop_condition import normalize_loop_conditions
        normalize_loop_conditions(result.contract)
        # F-0284: later passes drop a method named ``constructor`` by name.
        if not result.errors:
            result.errors.extend(
                Diagnostic(message=METHOD_NAMED_CONSTRUCTOR, severity=Severity.ERROR, loc=m.source_location)
                for m in result.contract.methods
                if m.name == "constructor"
            )
    return result


def _parse_source_dispatch(source: str, file_name: str) -> ParseResult:
    # DoS-bound size guard. Reject oversized source BEFORE any
    # format-specific parser touches the input. Raises
    # :class:`SourceSizeExceededError` on rejection. BUG-008 follow-up.
    from runar_compiler.frontend.input_limits import assert_source_bytes_under_limit
    assert_source_bytes_under_limit(source)

    if not file_name:
        file_name = "contract.runar.ts"
    lower = file_name.lower()

    # X-0007: a lone CR is refused before any tokenizer sees it (see
    # lone_carriage_return_message). Not on .runar.py (X-0006 reads it as a
    # line break).
    # X-0008: the separators VT, FF, NEL, U+2028 and U+2029 are refused on
    # every surface, .runar.py included (same scan, same position rule; the
    # lone-CR part stays off there).
    lone_cr_allowed = lower.endswith(_LONE_CR_EXEMPT_SURFACES)
    if lone_cr_allowed or lower.endswith(_LONE_CR_SURFACES):
        lone = line_break_guard_message(source, lone_cr_allowed)
        if lone is not None:
            return ParseResult(errors=[Diagnostic(message=lone, severity=Severity.ERROR)])

    # Fail-closed directive guard: reject ``@sighash`` / ``@embedAlways`` on any
    # non-TS surface (whose parser ignores comments) before dispatching. The
    # ``.runar.ts`` branch is exempt because parser_ts honours the directives.
    for ext, (surface_name, doc, sighash_spelling, embed_spelling) in _NON_TS_SURFACES.items():
        if lower.endswith(ext):
            directive_error = _unsupported_directive_error(
                source, surface_name, doc, sighash_spelling, embed_spelling,
            )
            if directive_error is not None:
                return ParseResult(errors=[Diagnostic(
                    message=directive_error,
                    severity=Severity.ERROR,
                )])
            break

    if lower.endswith(".runar.py"):
        from runar_compiler.frontend.parser_python import parse_python
        return parse_python(source, file_name)
    elif lower.endswith(".runar.ts"):
        from runar_compiler.frontend.parser_ts import parse_ts
        result = parse_ts(source, file_name)
        # N-342: ``const`` locals cannot be reassigned (``.runar.ts`` only).
        if result.contract is not None:
            from runar_compiler.frontend.const_reassign import check_const_reassignment
            result.errors.extend(check_const_reassignment(result.contract))
        return result
    elif lower.endswith(".runar.sol"):
        from runar_compiler.frontend.parser_sol import parse_sol
        return parse_sol(source, file_name)
    elif lower.endswith(".runar.move"):
        from runar_compiler.frontend.parser_move import parse_move
        return parse_move(source, file_name)
    elif lower.endswith(".runar.go"):
        from runar_compiler.frontend.parser_go import parse_go
        result = parse_go(source, file_name)
        # F-0793: a ``const`` local cannot be reassigned.
        if result.contract is not None:
            from runar_compiler.frontend.const_reassign import check_const_reassignment
            result.errors.extend(check_const_reassignment(result.contract))
        return result
    elif lower.endswith(".runar.rs"):
        from runar_compiler.frontend.parser_rust import parse_rust
        result = parse_rust(source, file_name)
        # N-344: an immutable ``let`` (no ``mut``) cannot be reassigned.
        if result.contract is not None:
            from runar_compiler.frontend.const_reassign import check_const_reassignment
            result.errors.extend(check_const_reassignment(result.contract))
        return result
    elif lower.endswith(".runar.rb"):
        from runar_compiler.frontend.parser_ruby import parse_ruby
        return parse_ruby(source, file_name)
    elif lower.endswith(".runar.zig"):
        from runar_compiler.frontend.parser_zig import parse_zig
        result = parse_zig(source, file_name)
        # N-344: a ``const`` local cannot be reassigned.
        if result.contract is not None:
            from runar_compiler.frontend.const_reassign import check_const_reassignment
            result.errors.extend(check_const_reassignment(result.contract))
        return result
    elif lower.endswith(".runar.java"):
        from runar_compiler.frontend.parser_java import parse_java
        return parse_java(source, file_name)
    else:
        return ParseResult(errors=[Diagnostic(
            message=unsupported_extension_message(file_name),
            severity=Severity.ERROR,
        )])

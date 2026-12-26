"""F-0445 (CL-BUG-284): the artifact carried the absolute path of the source, in
sourceMap and in the ANF's sourceLoc. Only the --emit-source-map file was made
repo-relative.

Proves: the directory of a source outside the repository appears nowhere in the
artifact, and a source inside it is named by its repo-relative path.
"""

import subprocess
import sys
from pathlib import Path

import pytest

COMPILER_DIR = Path(__file__).resolve().parent.parent
REL = "examples/ts/stateful-counter/Counter.runar.ts"
IN_REPO = COMPILER_DIR.parent.parent / REL


@pytest.mark.parametrize("inside", [False, True])
def test_artifact_carries_no_absolute_source_path(tmp_path: Path, inside: bool) -> None:
    source, want = IN_REPO, REL
    if not inside:
        source, want = tmp_path / "Counter.runar.ts", "Counter.runar.ts"
        source.write_text(IN_REPO.read_text(encoding="utf-8"), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "runar_compiler", "--source", str(source)],
        cwd=COMPILER_DIR, capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert str(source.parent) not in proc.stdout
    assert f'"sourceFile": "{want}"' in proc.stdout
    assert f'"file": "{want}"' in proc.stdout

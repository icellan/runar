"""F-0445 (CL-BUG-284): the artifact carried the absolute path of the source, in
sourceMap and in the ANF's sourceLoc. Only the --emit-source-map file was made
repo-relative.

Proves: the source's directory appears nowhere in the artifact or the --emit-ir
output, and the source is named relative to the nearest pnpm-workspace.yaml, else
the nearest package.json or .git, else as typed when that stays below the working
directory, else by its file name.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

COMPILER_DIR = Path(__file__).resolve().parent.parent
REL = "examples/ts/stateful-counter/Counter.runar.ts"
IN_REPO = COMPILER_DIR.parent.parent / REL


IN_DIR = "contracts/Counter.runar.ts"


@pytest.mark.parametrize("mode", [[], ["--emit-ir"]])
@pytest.mark.parametrize(
    "cwd, path, want",
    [
        ("npm", str(IN_REPO), REL),
        ("npm", f"{{tmp}}/npm/{IN_DIR}", IN_DIR),
        ("npm", IN_DIR, IN_DIR),
        ("npm/contracts", "Counter.runar.ts", IN_DIR),
        ("npm", f"{{tmp}}/git/{IN_DIR}", IN_DIR),
        ("bare", f"{{tmp}}/bare/{IN_DIR}", "Counter.runar.ts"),
        ("bare", f"./{IN_DIR}", IN_DIR),
        ("bare/artifacts", f"../{IN_DIR}", "Counter.runar.ts"),
    ],
)
def test_output_carries_no_absolute_source_path(tmp_path: Path, cwd: str, path: str, want: str, mode: list) -> None:
    for project in ("npm", "git", "bare"):
        (tmp_path / project / "contracts").mkdir(parents=True)
        (tmp_path / project / IN_DIR).write_text(IN_REPO.read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "npm/package.json").touch()
    (tmp_path / "git/.git").mkdir()
    (tmp_path / "bare/artifacts").mkdir()
    proc = subprocess.run(
        [sys.executable, "-m", "runar_compiler", "--source", path.replace("{tmp}", str(tmp_path)), *mode],
        cwd=tmp_path / cwd, env={**os.environ, "PYTHONPATH": str(COMPILER_DIR)},
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert str(tmp_path) not in proc.stdout
    assert str(IN_REPO.parent) not in proc.stdout
    assert f'"file": "{want}"' in proc.stdout
    if not mode:
        assert f'"sourceFile": "{want}"' in proc.stdout

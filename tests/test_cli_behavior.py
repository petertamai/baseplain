"""CLI-level behavior tests: error handling, flag combos, output file writing.

Conventions observed from the real CLI:
- Progress/diagnostic lines (scanning, symbol table, errors) go to STDERR.
- Analysis report sections go to STDOUT.
- Exit code 1 on bad directory or missing required companion flags.
"""
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI = REPO_ROOT / "baseplain"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "miniapp"


def test_nonexistent_directory_exits_nonzero():
    """Scanning a directory that does not exist must fail with a clear error."""
    proc = subprocess.run(
        [sys.executable, str(CLI), "./does-not-exist"],
        cwd=FIXTURE,
        capture_output=True,
        text=True,
        timeout=120,
    )
    # Pre-scan validation: exit 2 (usage error), friendly message, no traceback
    assert proc.returncode == 2
    combined = proc.stdout + proc.stderr
    assert "directory not found" in combined.lower()
    assert "does-not-exist" in combined
    assert "Traceback" not in combined


def test_call_graph_without_file_errors(baseplain):
    """--call-graph requires --file; without it the CLI must exit nonzero."""
    code, out, err = baseplain("--light", "--call-graph", "POST")
    assert code != 0
    combined = out + err
    assert "--file" in combined
    assert "--call-graph" in combined


def test_seven_flag_combo_regression(baseplain):
    """Original user-reported crash: all analysis flags combined in one run.

    Must exit 0 and emit every requested report section.
    """
    code, out, err = baseplain(
        "--light",
        "--trace", "saveUser",
        "--dead-exports",
        "--security-audit",
        "--critical-only",
        "--call-graph", "POST",
        "--file", "app/api/users/route.ts",
        "--mutations", "POST",
        "--data-flow", "body",
        "--from-function", "POST",
    )
    assert code == 0, f"combo run crashed: {err[-2000:]}"
    for header in (
        "TRACE: saveUser",
        "DEAD EXPORTS",
        "SECURITY AUDIT",
        "CALL GRAPH: POST",
        "MUTATIONS: POST",
        "DATA FLOW",
    ):
        assert header in out, f"missing section header: {header!r}"


def test_seven_flag_combo_section_contents(baseplain):
    """Spot-check key invariants inside each combined section."""
    code, out, err = baseplain(
        "--light",
        "--trace", "saveUser",
        "--dead-exports",
        "--security-audit",
        "--critical-only",
        "--call-graph", "POST",
        "--file", "app/api/users/route.ts",
        "--mutations", "POST",
        "--data-flow", "body",
        "--from-function", "POST",
    )
    assert code == 0
    # Dead exports must flag the intentionally dead helper.
    assert "deadHelper" in out
    # Trace must find the export site and the call site in registerUser.
    assert "lib/users.ts" in out
    assert "registerUser" in out
    # Security audit must flag the unvalidated route as CRITICAL with its sink.
    assert "app/api/unsafe/route.ts" in out
    assert "CRITICAL" in out
    assert "prisma.audit_log.create" in out
    # Data flow must capture the zod parse transform of `body`.
    assert "userSchema.parse(body)" in out


def test_output_file_written(baseplain, tmp_path):
    """-o writes the baseplain to the given file and confirms it."""
    out_file = tmp_path / "miniapp_baseplain.txt"
    code, out, err = baseplain("--light", "-o", str(out_file))
    assert code == 0
    assert out_file.exists()
    content = out_file.read_text()
    assert "BASEPLAIN v2" in content
    assert "app/" in content  # fixture files made it into the map
    # Confirmation message (emitted on stderr by the CLI).
    combined = out + err
    assert "Saved to" in combined
    assert str(out_file) in combined

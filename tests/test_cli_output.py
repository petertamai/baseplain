"""Output-system tests: --json, report-to-disk, stdout budget, --fail-on, flag validation.

Conventions observed from the real CLI:
- --json replaces formatted text on STDOUT with a schema_version 1 payload.
- Every analysis run mirrors its full report to .baseplain/reports/<slug>.txt.
- --stdout-budget trims STDOUT with an explicit omission marker; the on-disk
  report is never trimmed. --full and --json disable trimming.
- --fail-on gates the exit code on finding counts (exit 1).
- Flag dependency/conflict errors are pre-scan usage errors (exit 2).
"""
import json

import pytest


# ── --json structured output ────────────────────────────────────────────


def test_json_security_audit_payload(baseplain):
    """--json + --security-audit emits parseable JSON with the audit findings."""
    code, out, err = baseplain("--light", "--json", "--security-audit")
    assert code == 0, f"json run crashed: {err[-2000:]}"
    payload = json.loads(out)
    assert payload["schema_version"] == 1
    # Fixture has exactly one unvalidated route -> one critical finding.
    assert len(payload["features"]["security_audit"]["critical"]) == 1
    assert payload["findings"]["critical"] == 1


def test_json_multi_feature_has_all_keys(baseplain):
    """--json with --trace and --mutations in one run: features dict has both keys."""
    code, out, err = baseplain(
        "--light", "--json",
        "--trace", "saveUser",
        "--mutations", "POST",
        "--file", "app/api/users/route.ts",
    )
    assert code == 0, f"json combo run crashed: {err[-2000:]}"
    payload = json.loads(out)
    assert "trace" in payload["features"]
    assert "mutations" in payload["features"]


# ── Report-to-disk mirror ───────────────────────────────────────────────


def test_trace_report_written_to_disk(baseplain, fixture_root):
    """A --trace run mirrors the full TRACE section to .baseplain/reports/."""
    report = fixture_root / ".baseplain" / "reports" / "trace-saveUser.txt"
    if report.exists():
        report.unlink()
    code, out, err = baseplain("--light", "--trace", "saveUser")
    assert code == 0
    assert report.exists(), "report file not written to .baseplain/reports/"
    content = report.read_text()
    assert "TRACE: saveUser" in content
    # The on-disk report carries the full section, not a stub.
    assert "lib/users.ts" in content
    assert "registerUser" in content
    # The CLI announces the report path on stderr.
    assert str(report) in err


# ── stdout budget trimming ──────────────────────────────────────────────


def test_stdout_budget_trims_with_marker(baseplain, fixture_root):
    """--stdout-budget 10 cuts stdout explicitly and points at the full report."""
    code, out, err = baseplain("--light", "--security-audit", "--stdout-budget", "10")
    assert code == 0
    lines = out.rstrip("\n").split("\n")
    # 10 budget lines + blank + omission marker.
    assert len(lines) <= 13, f"stdout not trimmed: {len(lines)} lines"
    assert "more lines omitted" in out
    report = fixture_root / ".baseplain" / "reports" / "security_audit.txt"
    assert str(report) in out  # marker points at the full report
    # The on-disk report is NOT trimmed.
    content = report.read_text()
    assert "more lines omitted" not in content
    assert len(content.rstrip("\n").split("\n")) > len(lines)


def test_full_disables_trimming(baseplain):
    """--full overrides the budget and prints the complete report."""
    code, out, err = baseplain(
        "--light", "--security-audit", "--stdout-budget", "10", "--full",
    )
    assert code == 0
    assert "more lines omitted" not in out
    assert len(out.rstrip("\n").split("\n")) > 12


# ── --fail-on exit-code gate ────────────────────────────────────────────


def test_fail_on_critical_exits_1(baseplain):
    """Fixture has 1 security critical -> --fail-on critical exits 1."""
    code, out, err = baseplain("--light", "--security-audit", "--fail-on", "critical")
    assert code == 1
    assert "FAIL" in err
    assert "1 critical" in err


def test_fail_on_never_exits_0(baseplain):
    """Same findings with --fail-on never: exit 0."""
    code, out, err = baseplain("--light", "--security-audit", "--fail-on", "never")
    assert code == 0


def test_fail_on_warning_counts_dead_exports(baseplain):
    """Dead exports count as warnings: fixture's deadHelper trips --fail-on warning."""
    code, out, err = baseplain("--light", "--dead-exports", "--fail-on", "warning")
    assert code == 1
    assert "deadHelper" in out


# ── Pre-scan flag validation (usage errors, exit 2) ─────────────────────


@pytest.mark.parametrize(
    "flags,expected_msg",
    [
        (("--critical-only",), "--critical-only requires --security-audit"),
        (("--regex",), "--regex requires --filter"),
        (("--filter", '{"filename":["users"]}', "--filter-filename", '["users"]'),
         "--filter conflicts with --filter-filename"),
        (("-w", "0"), "--workers must be >= 1"),
        (("--call-depth", "0", "--call-graph", "POST",
          "--file", "app/api/users/route.ts"), "--call-depth must be >= 1"),
        (("--security-audit", "--file", "app/api/users/route.ts"),
         "--file is only used with"),
    ],
    ids=["critical-only", "regex", "filter-conflict", "workers-zero",
         "call-depth-zero", "file-without-consumer"],
)
def test_flag_conflicts_exit_2(baseplain, flags, expected_msg):
    """Dependency/conflict violations fail fast with exit 2 and a clear message."""
    code, out, err = baseplain("--light", *flags)
    assert code == 2
    assert expected_msg in err
    assert "Traceback" not in err

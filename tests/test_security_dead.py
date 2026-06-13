"""Regression tests: --security-audit and --dead-exports on the miniapp fixture.

Fixture facts:
  - app/api/unsafe/route.ts POST writes request.json() body straight to
    prisma.audit_log.create  -> must be the single CRITICAL finding.
  - app/api/users/route.ts POST validates via userSchema.parse  -> PASSED.
  - lib/utils.ts exports deadHelper (never imported)  -> dead export.
  - formatName is consumed via the barrel lib/index.ts (Card.tsx) and via
    require('../lib/utils') in legacy/service.js  -> NOT dead.
  - saveUser is imported by lib/helpers.ts via the '@/lib/users' tsconfig
    alias and called inside registerUser  -> NOT dead.
"""
import pytest


@pytest.fixture(scope="module")
def security(baseplain):
    """One --security-audit run shared by all security tests."""
    return baseplain("--light", "--security-audit")


@pytest.fixture(scope="module")
def dead(baseplain):
    """One --dead-exports run shared by all dead-export tests."""
    return baseplain("--light", "--dead-exports")


# ---------------------------------------------------------------- security


def test_security_audit_exactly_one_critical(security):
    code, out, err = security
    assert code == 0
    assert "SECURITY AUDIT" in out
    assert "Entry points scanned: 2" in out
    assert "Critical: 1" in out
    assert "CRITICAL (1)" in out
    # The one critical is the unsafe route writing raw body to the DB
    assert "app/api/unsafe/route.ts:5 POST" in out
    assert "prisma.audit_log.create" in out
    assert "WITHOUT any schema validation" in out


def test_security_audit_users_route_passed(security):
    code, out, err = security
    assert code == 0
    assert "Passed: 1" in out
    assert "PASSED (1 entry points)" in out
    assert "Warnings: 0" in out
    # The validated route must never appear as a finding
    assert "app/api/users/route.ts" not in out.split("CRITICAL (1)")[1].split("PASSED")[0]


def test_security_audit_critical_only_still_shows_critical(baseplain):
    code, out, err = baseplain("--light", "--security-audit", "--critical-only")
    assert code == 0
    assert "[C1]" in out
    assert "app/api/unsafe/route.ts" in out
    assert "prisma.audit_log.create" in out
    assert "Critical: 1" in out


def test_security_audit_exit_code_is_zero_even_with_critical(security):
    # CURRENT behavior: the CLI exits 0 even when CRITICAL findings exist,
    # so CI pipelines cannot gate on the exit code. This is finding BUG-4
    # in docs/AUDIT-2026-06.md (planned --fail-on flag). When --fail-on
    # lands, this test should be updated to cover the non-zero path.
    code, out, err = security
    assert "Critical: 1" in out
    assert code == 0


# ------------------------------------------------------------ dead exports


def test_dead_exports_reports_dead_helper(dead):
    code, out, err = dead
    assert code == 0
    assert "DEAD EXPORTS" in out
    assert "deadHelper" in out
    assert "lib/utils.ts" in out


def test_dead_exports_formatName_not_reported(dead):
    # formatName is re-exported by the barrel lib/index.ts (used by Card.tsx)
    # and require()d by legacy/service.js — it must not be flagged dead.
    code, out, err = dead
    assert code == 0
    assert "formatName" not in out


def test_dead_exports_saveUser_not_reported(dead):
    # saveUser is imported via the '@/lib/users' alias in lib/helpers.ts and
    # called by registerUser, so it must NOT be reported dead.
    code, out, err = dead
    assert code == 0
    assert "saveUser" not in out

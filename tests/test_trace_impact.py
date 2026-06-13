"""Regression tests for --trace and --impact against the miniapp fixture."""
import re

import pytest


# ---------------------------------------------------------------------------
# --trace
# ---------------------------------------------------------------------------

def test_trace_save_user_finds_export_import_and_call(baseplain):
    code, out, err = baseplain("--light", "--trace", "saveUser")
    assert code == 0
    assert "TRACE: saveUser" in out

    # EXPORT in lib/users.ts at line 3
    assert "lib/users.ts:" in out
    assert re.search(r":3\s+\[EXPORT", out), "export of saveUser should be at lib/users.ts:3"
    assert "export function saveUser" in out

    # IMPORT + CALL in lib/helpers.ts
    assert "lib/helpers.ts:" in out
    assert "[IMPORT" in out
    assert "import { saveUser } from '@/lib/users'" in out
    assert "[CALL" in out
    assert "in registerUser()" in out
    assert "saveUser({ name, email })" in out


def test_trace_create_account_commonjs_export(baseplain):
    code, out, err = baseplain("--light", "--trace", "createAccount")
    assert code == 0
    assert "TRACE: createAccount" in out
    assert "legacy/service.js:" in out
    assert re.search(r":7\s+\[EXPORT", out), "CommonJS export createAccount should be at legacy/service.js:7"
    assert "export function createAccount" in out


def test_trace_build_cache_key_local_function(baseplain):
    code, out, err = baseplain("--light", "--trace", "buildCacheKey")
    assert code == 0
    assert "TRACE: buildCacheKey" in out
    assert "lib/helpers.ts:" in out

    # Local (non-exported) definition discovered
    assert "[LOCAL_DEF" in out
    assert "not exported" in out
    assert "function buildCacheKey(email: string)" in out

    # And the call site inside registerUser
    assert "[CALL" in out
    assert "buildCacheKey(email)" in out
    assert "in registerUser()" in out


# ---------------------------------------------------------------------------
# --impact
# ---------------------------------------------------------------------------

def test_impact_save_user_shows_helpers_call_site(baseplain):
    code, out, err = baseplain("--light", "--impact", "saveUser", "--from", "lib/users.ts")
    assert code == 0
    assert "IMPACT ANALYSIS: saveUser" in out
    assert "users.ts:3" in out

    # The real consumer: lib/helpers.ts calls saveUser({ name, email })
    assert "lib/helpers.ts" in out
    assert "saveUser({ name, email })" in out
    assert "Consumers: 0 files" not in out


def test_impact_format_name_finds_legacy_require_call(baseplain):
    code, out, err = baseplain("--light", "--impact", "formatName", "--from", "lib/utils.ts")
    assert code == 0
    assert "IMPACT ANALYSIS: formatName" in out
    assert "utils.ts:1" in out
    assert "Signature: formatName(name)" in out

    # CommonJS consumer found via require('../lib/utils'), with actual arguments
    assert "legacy/service.js:" in out
    assert re.search(r":8\s+\[call\] in createAccount\(\)", out)
    assert "const clean = formatName(name)" in out


def test_impact_format_name_finds_card_tsx_usage(baseplain):
    """Card.tsx imports formatName through the barrel '@/lib/index'
    (alias + re-export); analyze_impact follows the re-export chain."""
    code, out, err = baseplain("--light", "--impact", "formatName", "--from", "lib/utils.ts")
    assert code == 0
    assert "IMPACT ANALYSIS: formatName" in out
    assert "components/Card.tsx" in out
    assert "formatName(name)" in out.split("components/Card.tsx", 1)[-1]

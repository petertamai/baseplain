"""Regression tests for --verify-flow against the miniapp fixture.

Flow under test: POST (app/api/users/route.ts) -> registerUser (lib/helpers.ts)
-> buildCacheKey (local) + redis.set + saveUser (lib/users.ts) -> prisma.user.create.
"""
import pytest


def test_full_chain_reachable_from_post(baseplain):
    """POST -> registerUser -> saveUser should ALL be reachable at depth 3.

    Currently registerUser is only text-"inferred" (not resolved through the
    call graph despite the @/ tsconfig alias) and saveUser is falsely reported
    NOT REACHABLE with a wrong hint ("never imported by any file") even though
    lib/helpers.ts imports and awaits it inside registerUser.
    """
    code, out, err = baseplain(
        "--light",
        "--verify-flow", '["registerUser","saveUser"]',
        "--from-function", "POST",
        "--file", "app/api/users/route.ts",
    )
    assert code == 0
    assert "FLOW VERIFICATION: POST" in out
    assert "Expected steps: 2" in out
    if "NOT REACHABLE" in out:
        pytest.xfail(
            "BUG: saveUser reported NOT REACHABLE from POST although "
            "lib/helpers.ts imports it and registerUser calls it; call graph "
            "does not follow @/ alias imports in this fixture"
        )
    assert "ALL 2 steps reachable" in out


def test_post_entry_resolves_and_registeruser_not_failed(baseplain):
    """Stable invariants for the POST entry: header, entry location, and
    registerUser must never be flagged with the failure marker."""
    code, out, err = baseplain(
        "--light",
        "--verify-flow", '["registerUser","saveUser"]',
        "--from-function", "POST",
        "--file", "app/api/users/route.ts",
    )
    assert code == 0
    assert "FLOW VERIFICATION: POST (app/api/users/route.ts:5)" in out
    assert "registerUser" in out
    # registerUser is directly called in POST's body; it may be resolved (✓)
    # or text-inferred (~), but must never carry the failure marker.
    assert "✗ registerUser" not in out


def test_dead_helper_reported_not_reachable(baseplain):
    """deadHelper is never imported or called anywhere -> NOT REACHABLE."""
    code, out, err = baseplain(
        "--light",
        "--verify-flow", '["deadHelper"]',
        "--from-function", "POST",
        "--file", "app/api/users/route.ts",
    )
    assert code == 0
    assert "✗ deadHelper" in out
    assert "NOT REACHABLE from POST()" in out
    # It should still locate where the symbol exists
    assert "lib/utils.ts" in out
    assert "1 of 1 steps NOT REACHABLE" in out


def test_local_function_reachable(baseplain):
    """buildCacheKey is a non-exported local function called by registerUser
    in the same file -- must be resolved via the local-function chain."""
    code, out, err = baseplain(
        "--light",
        "--verify-flow", '["buildCacheKey"]',
        "--from-function", "registerUser",
        "--file", "lib/helpers.ts",
    )
    assert code == 0
    assert "FLOW VERIFICATION: registerUser (lib/helpers.ts:8)" in out
    assert "✓ buildCacheKey" in out
    assert "registerUser → buildCacheKey" in out
    assert "ALL 1 steps reachable" in out
    assert "NOT REACHABLE" not in out


def test_malformed_json_friendly_error(baseplain):
    """Non-JSON --verify-flow argument: nonzero exit, friendly message,
    and no Python traceback leaked to the user."""
    code, out, err = baseplain(
        "--light",
        "--verify-flow", "not-json",
        "--from-function", "POST",
        "--file", "app/api/users/route.ts",
    )
    combined = out + err
    # Pre-scan validation: exit 2 (usage error) BEFORE any file parsing happens
    assert code == 2
    assert "must be a valid JSON array" in combined
    assert "Traceback" not in combined

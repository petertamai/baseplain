"""Regression tests for --mutations and --data-flow.

This file is the regression suite for the 2026-06 mutations crash:
``_follow_call_mutations`` used to unpack call tuples as 3-tuples while
``_extract_calls_in_function`` returns 5-tuples, killing every
``--mutations-depth`` run with "too many values to unpack". The
depth-following tests below exercise exactly that code path.
"""
import pytest


# ── Mutations ────────────────────────────────────────────────────────────────

def test_mutations_unsafe_post_reports_db_write(baseplain):
    """POST in unsafe route writes request body straight to audit_log.create."""
    code, out, err = baseplain(
        "--light", "--mutations", "POST", "--file", "app/api/unsafe/route.ts"
    )
    assert code == 0
    assert "MUTATIONS: POST (app/api/unsafe/route.ts)" in out
    assert "DATABASE WRITES:" in out
    assert "audit_log.create()" in out
    assert ":6" in out  # prisma.audit_log.create is on line 6
    assert "Side effects: 1 DB write" in out


def test_mutations_depth_following_does_not_crash(baseplain):
    """REGRESSION (5-tuple crash): --mutations-depth used to die with
    'too many values to unpack' inside _follow_call_mutations. It must
    exit 0 and still report the direct redis.set cache mutation."""
    code, out, err = baseplain(
        "--light", "--mutations", "registerUser",
        "--file", "lib/helpers.ts", "--mutations-depth", "3"
    )
    assert code == 0
    assert "too many values to unpack" not in err
    assert "Traceback" not in err
    assert "MUTATIONS: registerUser (lib/helpers.ts)" in out
    assert "CACHE MUTATIONS:" in out
    assert "redis.set()" in out
    assert ":10" in out  # await redis.set(key, name) is on line 10


def test_mutations_depth_follows_into_save_user(baseplain):
    """registerUser -> saveUser -> prisma.user.create: depth 3 must report
    both the redis.set cache write AND the followed DB write."""
    code, out, err = baseplain(
        "--light", "--mutations", "registerUser",
        "--file", "lib/helpers.ts", "--mutations-depth", "3"
    )
    assert code == 0
    assert "redis.set()" in out
    assert "DATABASE WRITES:" in out
    assert "user.create" in out


def test_mutations_state_push(baseplain):
    """addItem mutates module state via items.push."""
    code, out, err = baseplain(
        "--light", "--mutations", "addItem", "--file", "store/cardStore.ts"
    )
    assert code == 0
    assert "MUTATIONS: addItem (store/cardStore.ts)" in out
    assert "STATE MUTATIONS:" in out
    assert "push" in out
    assert ":8" in out  # state.items.push(item) is on line 8
    assert "Side effects: 1 state" in out


# ── Data flow ────────────────────────────────────────────────────────────────

def test_data_flow_validated_route_shows_parse_transform(baseplain):
    """In the validated route, body flows through userSchema.parse (PARSE)
    before reaching anything — and no missing-validation warning fires."""
    code, out, err = baseplain(
        "--light", "--data-flow", "body",
        "--from-function", "POST", "--file", "app/api/users/route.ts"
    )
    assert code == 0
    assert "DATA FLOW: body (in POST)" in out
    assert "TRANSFORMS:" in out
    assert "[PARSE]" in out
    assert "userSchema.parse(body)" in out
    assert ":7" in out  # const parsed = userSchema.parse(body)
    assert "WITHOUT any validation" not in out


def test_data_flow_unsafe_route_body_reaches_db_sink(baseplain):
    """In the unsafe route, raw body reaches the audit_log.create DB WRITE
    sink with no validation — the tool must flag it."""
    code, out, err = baseplain(
        "--light", "--data-flow", "body",
        "--from-function", "POST", "--file", "app/api/unsafe/route.ts"
    )
    assert code == 0
    assert "DATA FLOW: body (in POST)" in out
    assert "SINKS:" in out
    assert "audit_log.create()" in out
    assert "[DB WRITE]" in out
    assert "Input reaches sink WITHOUT any validation" in out
    assert "Server → Database" in out

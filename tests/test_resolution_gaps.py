"""Regression tests for four resolution gaps closed in June 2026:

1. this.method() calls inside a class resolve to the enclosing class's method
   (services/billing.ts: chargeCustomer -> this.recordCharge -> prisma write).
2. Promise-chain callbacks: .then(cb)/.catch(cb)/.finally(cb) with inline
   arrows AND identifier callbacks are walked (services/sync.ts).
3. export * as ns from './x' registers the namespace so ns.foo() resolves
   to ./x's export foo (lib/ns.ts + services/profile.ts).
4. Barrel re-export chains in --impact are covered by
   test_impact_format_name_finds_card_tsx_usage in test_trace_impact.py.
"""
import re


# ── Gap 1: this.method() inside a class ─────────────────────────────────────

def test_call_graph_resolves_this_method_calls(baseplain):
    """chargeCustomer calls this.normalizeAmount and this.recordCharge —
    both must appear as call edges resolved to the class's own methods."""
    code, out, err = baseplain(
        "--light", "--call-graph", "chargeCustomer",
        "--file", "services/billing.ts",
    )
    assert code == 0
    assert "CALL GRAPH: chargeCustomer (services/billing.ts)" in out
    assert "recordCharge()" in out
    assert "normalizeAmount()" in out


def test_mutations_follow_this_method_into_prisma_write(baseplain):
    """recordCharge (reached via this.recordCharge) writes prisma.invoice —
    --mutations-depth must surface the DB write."""
    code, out, err = baseplain(
        "--light", "--mutations", "chargeCustomer",
        "--file", "services/billing.ts", "--mutations-depth", "2",
    )
    assert code == 0
    assert "MUTATIONS: chargeCustomer (services/billing.ts)" in out
    assert "DATABASE WRITES:" in out
    assert "invoice.create()" in out


# ── Gap 2: promise-chain callbacks ───────────────────────────────────────────

def test_call_graph_promise_then_inline_arrow_callback(baseplain):
    """fetchProfile(email).then(user => saveUser(...)) — saveUser must appear
    in syncProfile's call graph."""
    code, out, err = baseplain(
        "--light", "--call-graph", "syncProfile", "--file", "services/sync.ts",
    )
    assert code == 0
    assert "CALL GRAPH: syncProfile (services/sync.ts)" in out
    assert "saveUser()" in out
    assert "lib/users.ts:3" in out


def test_call_graph_promise_catch_identifier_callback(baseplain):
    """.catch(logSyncError) — the local identifier callback must appear
    as a call edge from syncProfile."""
    code, out, err = baseplain(
        "--light", "--call-graph", "syncProfile", "--file", "services/sync.ts",
    )
    assert code == 0
    assert "logSyncError()" in out


def test_call_graph_promise_then_imported_identifier_callback(baseplain):
    """.then(findUser) — the imported identifier callback must appear as a
    DIRECT child of reloadProfile (not only nested under fetchProfile)."""
    code, out, err = baseplain(
        "--light", "--call-graph", "reloadProfile", "--file", "services/sync.ts",
    )
    assert code == 0
    # Direct children of the root render with a 6-space prefix
    assert re.search(r"\n {6}[├└]── findUser\(\)", out), (
        f"findUser missing as direct child of reloadProfile:\n{out}"
    )
    assert "lib/users.ts:7" in out


# ── Gap 3: export * as ns from './x' ─────────────────────────────────────────

def test_namespace_reexport_resolves_in_call_graph(baseplain):
    """loadProfile calls userApi.findUser via 'export * as userApi from
    ./users' — the call graph must resolve it to lib/users.ts findUser."""
    code, out, err = baseplain(
        "--light", "--call-graph", "loadProfile", "--file", "services/profile.ts",
    )
    assert code == 0
    assert "CALL GRAPH: loadProfile (services/profile.ts)" in out
    assert "findUser()" in out
    assert "lib/users.ts:7" in out


def test_namespace_reexport_registered_in_trace(baseplain):
    """--trace userApi finds the namespace export in lib/ns.ts and the
    member call site in services/profile.ts."""
    code, out, err = baseplain("--light", "--trace", "userApi")
    assert code == 0
    assert "TRACE: userApi" in out
    assert "lib/ns.ts:" in out
    assert "export namespace userApi" in out
    assert "services/profile.ts" in out
    assert "userApi.findUser(email)" in out

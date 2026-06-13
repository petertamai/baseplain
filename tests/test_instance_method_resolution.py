"""Regression tests: instanceVar.method() resolution for --trace and --impact.

Closes the gap where a class method only ever called via an instance
(`gateway.capturePayment()`, `redisClient.setCrawlSession()`) returned
0 references from --trace and "export not found" from --impact.

Fixture: services/payments.ts (PaymentGateway, LedgerGateway + singletons
`gateway`/`ledger`) and services/checkout.ts (the call sites).

Confidence tiers:
  • confirmed  — receiver resolves to a class that DEFINES the method
  • likely     — exactly one class defines the method, receiver unresolved
  • unverified — 2+ classes define it, receiver unresolved
A receiver resolving to a class that LACKS the method is excluded entirely.
"""


# ── --trace ──────────────────────────────────────────────────────────────────

def test_trace_resolves_singleton_method(baseplain):
    """capturePayment is only called via gateway.capturePayment() and a local
    `new PaymentGateway()`. Both must resolve as confirmed, with the class-method
    banner and the definition site."""
    code, out, err = baseplain("--light", "--trace", "capturePayment")
    assert code == 0
    assert "TRACE: capturePayment" in out
    assert "is a class method" in out
    assert "PaymentGateway" in out
    # definition site + both confirmed call sites
    assert "services/payments.ts" in out
    assert "services/checkout.ts" in out
    assert "gateway.capturePayment() — confirmed" in out
    assert "local.capturePayment() — confirmed" in out


def test_trace_excludes_wrong_class_receiver(baseplain):
    """onlyLedger is defined on LedgerGateway. `ledger.onlyLedger()` must
    resolve (confirmed); `gateway.onlyLedger()` must be EXCLUDED because gateway
    is a PaymentGateway, which does not define onlyLedger."""
    code, out, err = baseplain("--light", "--trace", "onlyLedger")
    assert code == 0
    assert "ledger.onlyLedger() — confirmed" in out
    assert "gateway.onlyLedger()" not in out


def test_trace_multi_owner_shared_method(baseplain):
    """settle is defined on BOTH PaymentGateway and LedgerGateway. Both
    receivers resolve, so both call sites are confirmed and both owner classes
    are named."""
    code, out, err = baseplain("--light", "--trace", "settle")
    assert code == 0
    assert "is a class method" in out
    assert "LedgerGateway" in out and "PaymentGateway" in out
    assert "gateway.settle() — confirmed" in out
    assert "ledger.settle() — confirmed" in out


# ── --impact ─────────────────────────────────────────────────────────────────

def test_impact_resolves_class_method(baseplain):
    """--impact capturePayment --from services/payments.ts finds the checkout.ts
    call sites as method-call consumers (was: 'export not found')."""
    code, out, err = baseplain(
        "--light", "--impact", "capturePayment", "--from", "services/payments.ts",
    )
    assert code == 0
    assert "IMPACT ANALYSIS: capturePayment" in out
    assert "method of PaymentGateway" in out
    assert "services/checkout.ts" in out
    assert "method-call:confirmed" in out
    assert "export not found" not in out.lower()


def test_impact_method_from_wrong_file_still_errors(baseplain):
    """--impact restricted to the owning class's file: asking from a file that
    does NOT define the method falls through to the normal not-found error."""
    code, out, err = baseplain(
        "--light", "--impact", "capturePayment", "--from", "services/checkout.ts",
    )
    assert code == 0
    assert "not found" in out.lower()

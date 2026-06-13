// Fixture for instanceVar.method() resolution (trace + impact).
// Two classes share the method name `settle` (multi-owner); `capturePayment`
// is unique to PaymentGateway; `onlyLedger` is unique to LedgerGateway and is
// deliberately also (wrongly) called on a PaymentGateway instance to exercise
// the false-positive guard (receiver resolves to a class lacking the method).

export class PaymentGateway {
  async capturePayment(id: string): Promise<string> {
    return id
  }
  async settle(id: string): Promise<string> {
    return id
  }
}

export const gateway = new PaymentGateway()

export class LedgerGateway {
  async settle(id: string): Promise<string> {
    return id
  }
  async onlyLedger(id: string): Promise<string> {
    return id
  }
}

export const ledger = new LedgerGateway()

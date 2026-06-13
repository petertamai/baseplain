import { gateway, ledger, PaymentGateway } from './payments'

export async function checkout(id: string): Promise<void> {
  await gateway.capturePayment(id)   // confirmed -> PaymentGateway (imported singleton)
  await gateway.settle(id)           // confirmed -> PaymentGateway (shared method name)
  await ledger.settle(id)            // confirmed -> LedgerGateway (shared method name)
  await gateway.onlyLedger(id)       // EXCLUDED: gateway is PaymentGateway, which lacks onlyLedger
  await ledger.onlyLedger(id)        // confirmed -> LedgerGateway

  const local = new PaymentGateway()
  await local.capturePayment(id)     // confirmed -> PaymentGateway (local `new`)
}

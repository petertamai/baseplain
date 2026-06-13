/**
 * @CRITICAL ledger totals must never round before the final step
 */
export function computeLedgerTotal(amounts: number[]) {
  return amounts.reduce((sum, n) => sum + n, 0)
}

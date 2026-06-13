import { prisma } from '@/lib/db'

export class BillingService {
  async chargeCustomer(customerId: string, amount: number) {
    const normalized = this.normalizeAmount(amount)
    return this.recordCharge(customerId, normalized)
  }

  normalizeAmount(amount: number): number {
    return Math.round(amount * 100)
  }

  async recordCharge(customerId: string, amount: number) {
    return prisma.invoice.create({ data: { customerId, amount } })
  }
}

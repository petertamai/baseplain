import { PrismaClient } from '@prisma/client'

export const prisma = new PrismaClient()

export const redis = {
  set: async (key: string, value: string) => value,
  incr: async (key: string) => 1,
  expire: async (key: string, ttl: number) => true,
}

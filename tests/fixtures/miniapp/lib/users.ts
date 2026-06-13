import { prisma } from '@/lib/db'

export async function saveUser(data: { name: string; email: string }) {
  return prisma.user.create({ data })
}

export async function findUser(email: string) {
  return prisma.user.findUnique({ where: { email } })
}

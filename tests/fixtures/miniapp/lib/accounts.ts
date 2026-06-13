import { UserDto } from '@/lib/types'
import { prisma } from '@/lib/db'

export async function upsertAccount(user: UserDto) {
  return prisma.user.create({ data: user })
}

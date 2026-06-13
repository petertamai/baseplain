import { redis } from '@/lib/db'
import { saveUser } from '@/lib/users'

function buildCacheKey(email: string): string {
  return `user:${email}`
}

export async function registerUser(name: string, email: string) {
  const key = buildCacheKey(email)
  await redis.set(key, name)
  const user = await saveUser({ name, email })
  return user
}

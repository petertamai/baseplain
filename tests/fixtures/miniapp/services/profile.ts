import { userApi } from '@/lib/ns'

export async function loadProfile(email: string) {
  return userApi.findUser(email)
}

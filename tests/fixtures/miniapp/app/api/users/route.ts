import { NextResponse } from 'next/server'
import { userSchema } from '@/lib/validators'
import { registerUser } from '@/lib/helpers'

export async function POST(request: Request) {
  const body = await request.json()
  const parsed = userSchema.parse(body)
  const user = await registerUser(parsed.name, parsed.email)
  return NextResponse.json({ user })
}

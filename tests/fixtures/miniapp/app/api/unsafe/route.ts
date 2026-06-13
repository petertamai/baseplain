import { NextResponse } from 'next/server'
import { prisma } from '@/lib/db'

export async function POST(request: Request) {
  const body = await request.json()
  const row = await prisma.audit_log.create({ data: body })
  return NextResponse.json({ row })
}

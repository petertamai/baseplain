import { z } from 'zod'

export const userSchema = z.object({
  name: z.string().min(1).max(100),
  email: z.string().email(),
})

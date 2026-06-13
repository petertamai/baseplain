import { Button } from './Button'
import { formatName } from '@/lib/index'

export function Card({ name }: { name: string }) {
  const display = formatName(name)
  return (
    <div>
      <h2>{display}</h2>
      <Button label="Save" />
    </div>
  )
}

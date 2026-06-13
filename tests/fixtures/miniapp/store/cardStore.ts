interface CardState {
  items: string[]
}

const state: CardState = { items: [] }

export function addItem(item: string) {
  state.items.push(item)
}

export function resetItems() {
  state.items = []
}

async function getA() {
  return 'a'
}

async function getB() {
  return 'b'
}

async function getC() {
  return 'c'
}

export async function loadDashboard() {
  const [a, b] = await Promise.all([getA(), getB()])
  const c = await getC()
  return { a, b, c }
}

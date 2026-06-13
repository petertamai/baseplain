const { formatName } = require('../lib/utils')

function normalizeEmail(email) {
  return email.trim().toLowerCase()
}

function createAccount(name, email) {
  const clean = formatName(name)
  return { name: clean, email: normalizeEmail(email) }
}

module.exports = { createAccount }
module.exports.normalizeEmail = normalizeEmail

import { saveUser, findUser } from '@/lib/users'

function logSyncError(err: unknown) {
  return err
}

async function fetchProfile(email: string) {
  return findUser(email)
}

export function syncProfile(name: string, email: string) {
  return fetchProfile(email)
    .then(user => saveUser({ name, email }))
    .catch(logSyncError)
}

export function reloadProfile(email: string) {
  return fetchProfile(email).then(findUser)
}

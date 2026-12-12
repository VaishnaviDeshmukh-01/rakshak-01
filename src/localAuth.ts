import type { StoredUser } from './api'

const LOCAL_ACCOUNTS_KEY = 'rakshak-local-accounts-v1'
const PBKDF2_ITERATIONS = 150_000

// Device-only fallback, not a security boundary: browser storage can be cleared
// or modified by the device owner. Never use this session to access API data.

type LocalAccount = StoredUser & { salt: string; passwordHash: string }

function readAccounts(): LocalAccount[] {
  try {
    const value: unknown = JSON.parse(window.localStorage.getItem(LOCAL_ACCOUNTS_KEY) || '[]')
    return Array.isArray(value) ? value.filter((item): item is LocalAccount =>
      item && typeof item.email === 'string' && typeof item.salt === 'string' && typeof item.passwordHash === 'string',
    ) : []
  } catch {
    return []
  }
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(hex.length / 2))
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16)
  }
  return bytes
}

async function passwordDigest(password: string, salt: Uint8Array<ArrayBuffer>): Promise<string> {
  if (!globalThis.crypto?.subtle) throw new Error('This browser cannot create a local account. Use a current browser over HTTPS.')
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    material,
    256,
  )
  return bytesToHex(new Uint8Array(bits))
}

export function hasLocalAccount(email: string): boolean {
  return readAccounts().some(account => account.email === email.trim().toLowerCase())
}

export async function createLocalAccount(input: {
  email: string
  name: string
  password: string
  role: 'Parent' | 'Guardian'
}): Promise<StoredUser> {
  const email = input.email.trim().toLowerCase()
  const accounts = readAccounts()
  if (accounts.some(account => account.email === email)) {
    throw new Error('A local account with this email already exists on this device. Sign in instead.')
  }
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const user: StoredUser = {
    id: `local-user-${crypto.randomUUID()}`,
    email,
    name: input.name.trim(),
    role: input.role,
  }
  accounts.push({ ...user, salt: bytesToHex(salt), passwordHash: await passwordDigest(input.password, salt) })
  try {
    window.localStorage.setItem(LOCAL_ACCOUNTS_KEY, JSON.stringify(accounts))
  } catch {
    throw new Error('This browser could not save your local account. Check available device storage and try again.')
  }
  return user
}

export async function authenticateLocalAccount(email: string, password: string): Promise<StoredUser | null> {
  const account = readAccounts().find(item => item.email === email.trim().toLowerCase())
  if (!account) return null
  const candidate = await passwordDigest(password, hexToBytes(account.salt))
  if (!crypto.subtle) return null
  const actualBytes = hexToBytes(account.passwordHash)
  const candidateBytes = hexToBytes(candidate)
  if (actualBytes.length !== candidateBytes.length) return null
  let difference = 0
  for (let index = 0; index < actualBytes.length; index += 1) difference |= actualBytes[index] ^ candidateBytes[index]
  return difference === 0
    ? { id: account.id, email: account.email, name: account.name, role: account.role }
    : null
}

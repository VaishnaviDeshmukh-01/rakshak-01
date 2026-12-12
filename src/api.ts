// Vercel deployments use the repository's Render service unless explicitly
// overridden. Local development continues to require its local API URL.
import { authenticateLocalAccount, createLocalAccount, hasLocalAccount } from './localAuth'

export const API_ORIGIN = import.meta.env.VITE_API_URL?.replace(/\/$/, '')
  || (import.meta.env.PROD ? 'https://rakshak-api.onrender.com' : null)
export const API_BASE = API_ORIGIN ? `${API_ORIGIN}/api` : null

export type StoredUser = {
  id: string
  email: string
  name: string
  role: 'Parent' | 'Guardian'
}

const AUTH_TOKEN_KEY = 'rakshak-auth-token'
const AUTH_USER_KEY = 'rakshak-user'
const AUTH_CHANGE_EVENT = 'rakshak:auth-change'
const ACTIVITY_CHANGE_EVENT = 'rakshak:activity-change'

export function getAuthToken(): string | null {
  return window.localStorage.getItem(AUTH_TOKEN_KEY)
}

export function isLocalAuthSession(token = getAuthToken()): boolean {
  if (!token?.startsWith('local-session:')) return false
  const expiresAt = Number(token.split(':')[1])
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
    clearStoredAuth()
    return false
  }
  return true
}

export function getStoredUser(): StoredUser | null {
  try {
    const raw = window.localStorage.getItem(AUTH_USER_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as Partial<StoredUser>
    if (!parsed.id || !parsed.email) return null
    return {
      id: parsed.id,
      email: parsed.email,
      name: parsed.name || parsed.email.split('@')[0],
      role: parsed.role === 'Guardian' ? 'Guardian' : 'Parent',
    }
  } catch {
    return null
  }
}

export function setStoredAuth(token: string, user: StoredUser): void {
  window.localStorage.setItem(AUTH_TOKEN_KEY, token)
  window.localStorage.setItem(AUTH_USER_KEY, JSON.stringify(user))
  notifyAuthChange()
}

export function updateStoredUser(user: StoredUser): void {
  window.localStorage.setItem(AUTH_USER_KEY, JSON.stringify(user))
  notifyAuthChange()
}

export function clearStoredAuth(): void {
  window.localStorage.removeItem(AUTH_TOKEN_KEY)
  window.localStorage.removeItem(AUTH_USER_KEY)
  notifyAuthChange()
}

export function notifyAuthChange(): void {
  window.dispatchEvent(new Event(AUTH_CHANGE_EVENT))
}

export function notifyActivityChange(): void {
  window.dispatchEvent(new Event(ACTIVITY_CHANGE_EVENT))
}

export function subscribeAuthChange(callback: () => void): () => void {
  window.addEventListener(AUTH_CHANGE_EVENT, callback)
  window.addEventListener('storage', callback)
  return () => {
    window.removeEventListener(AUTH_CHANGE_EVENT, callback)
    window.removeEventListener('storage', callback)
  }
}

export function isAccountApiActive(): boolean {
  const token = getAuthToken()
  return Boolean(API_BASE && token && !isLocalAuthSession(token))
}

function startLocalSession(user: StoredUser): void {
  const expiresAt = Date.now() + 7 * 24 * 60 * 60 * 1000
  setStoredAuth(`local-session:${expiresAt}:${crypto.randomUUID()}`, user)
}

export async function authenticateWithApi(
  endpoint: 'register' | 'login',
  payload: { name?: string; email: string; password: string; role?: 'Parent' | 'Guardian' },
): Promise<{ user: StoredUser; localOnly: boolean }> {
  const email = payload.email.trim().toLowerCase()
  if (endpoint === 'login' && hasLocalAccount(email)) {
    const user = await authenticateLocalAccount(email, payload.password)
    if (!user) throw new Error('Email or password is incorrect for the local account on this device.')
    startLocalSession(user)
    return { user, localOnly: true }
  }
  if (endpoint === 'register' && hasLocalAccount(email)) {
    throw new Error('A local account with this email already exists on this device. Sign in instead.')
  }
  const fallbackToLocal = async (): Promise<{ user: StoredUser; localOnly: true }> => {
    if (endpoint === 'login') {
      const user = await authenticateLocalAccount(email, payload.password)
      if (!user) throw new Error('Account service is unavailable, and no matching local account exists on this device.')
      startLocalSession(user)
      return { user, localOnly: true }
    }
    if (!payload.name || !payload.role) throw new Error('Full name and family role are required to create an account.')
    const user = await createLocalAccount({ email, name: payload.name, password: payload.password, role: payload.role })
    startLocalSession(user)
    return { user, localOnly: true }
  }
  if (!API_BASE) return fallbackToLocal()
  let response: Response
  try {
    response = await fetch(`${API_BASE}/auth/${endpoint}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(4000),
    })
  } catch {
    return fallbackToLocal()
  }
  if ([404, 500, 501, 502, 503, 504].includes(response.status)) return fallbackToLocal()
  const data = await response.json().catch(() => null)
  if (!response.ok || typeof data?.token !== 'string' || !data?.user) {
    throw new Error(typeof data?.detail === 'string' ? data.detail : 'Could not authenticate with Rakshak.')
  }
  const user: StoredUser = {
    id: String(data.user.id),
    email: String(data.user.email),
    name: String(data.user.name),
    role: data.user.role === 'Guardian' ? 'Guardian' : 'Parent',
  }
  setStoredAuth(data.token, user)
  return { user, localOnly: false }
}

export async function apiFetch<T = unknown>(
  path: string,
  method: 'GET' | 'POST' | 'PATCH' | 'DELETE' = 'GET',
  body?: object,
): Promise<T> {
  if (!API_BASE) {
    throw new Error('Rakshak backend API is not configured.')
  }
  const token = getAuthToken()
  if (isLocalAuthSession(token)) {
    throw new Error('This profile is stored on this device. Cloud account services are unavailable while using local access.')
  }
  const headers: Record<string, string> = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (token) headers.Authorization = `Bearer ${token}`

  const response = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  const data = await response.json().catch(() => null)
  if (response.status === 401 && token) {
    clearStoredAuth()
  }
  if (!response.ok) {
    const detail = typeof data?.detail === 'string'
      ? data.detail
      : Array.isArray(data?.detail) && data.detail[0]?.msg
        ? String(data.detail[0].msg)
        : 'The Rakshak safety service returned an error.'
    throw new Error(detail)
  }
  return data as T
}

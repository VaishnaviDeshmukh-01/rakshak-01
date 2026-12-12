// Vercel deployments use the repository's Render service unless explicitly
// overridden. Local development continues to require its local API URL.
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
  return Boolean(API_BASE && getAuthToken())
}

export async function authenticateWithApi(
  endpoint: 'register' | 'login',
  payload: { name?: string; email: string; password: string; role?: 'Parent' | 'Guardian' },
): Promise<StoredUser> {
  if (!API_BASE) throw new Error('Rakshak account service is not configured for this deployment.')
  let response: Response
  try {
    response = await fetch(`${API_BASE}/auth/${endpoint}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(12000),
    })
  } catch {
    throw new Error('Could not reach the Rakshak account service. Check your connection and try again.')
  }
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
  return user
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

import { createClient, type AuthResponse, type User } from '@supabase/supabase-js'
import { API_BASE, clearStoredAuth, getAuthToken, getStoredUser, setStoredAuth, type StoredUser } from './api'

const supabaseUrl = import.meta.env.VITE_SUPABASE_URL as string | undefined
const supabaseAnonKey = import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined

export const supabase = supabaseUrl && supabaseAnonKey
  ? createClient(supabaseUrl, supabaseAnonKey, { auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true } })
  : null

export const supabaseConfigured = Boolean(supabase)

export async function signInWithSupabase(email: string, password: string): Promise<AuthResponse> {
  if (!supabase) throw new Error('Supabase Auth is not configured.')
  return supabase.auth.signInWithPassword({ email, password })
}

export async function signUpWithSupabase(email: string, password: string, name: string, role: 'Parent' | 'Guardian'): Promise<AuthResponse> {
  if (!supabase) throw new Error('Supabase Auth is not configured.')
  return supabase.auth.signUp({ email, password, options: { data: { name, role }, emailRedirectTo: `${window.location.origin}/login` } })
}

export async function requestPasswordReset(email: string): Promise<void> {
  if (!supabase) throw new Error('Supabase Auth is not configured.')
  const { error } = await supabase.auth.resetPasswordForEmail(email, {
    redirectTo: `${window.location.origin}/login?reset=1`,
  })
  if (error) throw error
}

export async function updatePassword(password: string): Promise<void> {
  if (!supabase) throw new Error('Supabase Auth is not configured.')
  const { error } = await supabase.auth.updateUser({ password })
  if (error) throw error
}

export async function updateSupabaseProfile(name: string, role: 'Parent' | 'Guardian'): Promise<User | null> {
  if (!supabase) return null
  const { data, error } = await supabase.auth.updateUser({ data: { name, role } })
  if (error) throw error
  return data.user
}

export async function signOutSupabase(): Promise<void> {
  if (supabase) await supabase.auth.signOut()
}

export function userProfile(user: User): { id: string; email: string; name: string; role: 'Parent' | 'Guardian' } {
  const metadata = user.user_metadata || {}
  return {
    id: user.id,
    email: user.email || '',
    name: String(metadata.name || user.email?.split('@')[0] || 'Rakshak member'),
    role: metadata.role === 'Guardian' ? 'Guardian' : 'Parent',
  }
}

let syncedSupabaseAccessToken: string | null = null
const pendingSessionExchanges = new Map<string, Promise<void>>()
let sessionGeneration = 0

export function resetSyncedSupabaseToken(): void {
  sessionGeneration += 1
  syncedSupabaseAccessToken = null
  pendingSessionExchanges.clear()
}

export async function syncSupabaseSession(
  session: { access_token: string; user: User } | null,
): Promise<void> {
  if (!session) {
    resetSyncedSupabaseToken()
    clearStoredAuth()
    return
  }
  if (syncedSupabaseAccessToken === session.access_token && getAuthToken() && getStoredUser()) {
    return
  }
  const pending = pendingSessionExchanges.get(session.access_token)
  if (pending) return pending

  const generation = sessionGeneration
  const exchange = (async () => {
    if (!API_BASE) {
      clearStoredAuth()
      throw new Error('Rakshak account API is not configured for this deployment.')
    }
    let response: Response
    try {
      response = await fetch(`${API_BASE}/auth/supabase`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ access_token: session.access_token }),
        signal: AbortSignal.timeout(10000),
      })
    } catch {
      clearStoredAuth()
      throw new Error('Could not reach the Rakshak account API. Check your connection and try again.')
    }
    const data = await response.json().catch(() => null)
    if (!response.ok || !data?.token) {
      clearStoredAuth()
      throw new Error(data?.detail || 'Could not establish a Rakshak account session.')
    }
    if (generation !== sessionGeneration) {
      throw new Error('Your authentication session changed. Sign in again to continue.')
    }
    const profile: StoredUser = data.user
      ? {
          id: String(data.user.id),
          email: String(data.user.email),
          name: String(data.user.name),
          role: data.user.role === 'Guardian' ? 'Guardian' : 'Parent',
        }
      : userProfile(session.user)
    setStoredAuth(data.token, profile)
    syncedSupabaseAccessToken = session.access_token
  })()
  pendingSessionExchanges.set(session.access_token, exchange)
  try {
    await exchange
  } finally {
    if (pendingSessionExchanges.get(session.access_token) === exchange) {
      pendingSessionExchanges.delete(session.access_token)
    }
  }
}

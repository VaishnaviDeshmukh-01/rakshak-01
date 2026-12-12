import { createClient, type AuthResponse, type User } from '@supabase/supabase-js'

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

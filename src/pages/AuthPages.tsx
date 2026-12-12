import { useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { ArrowRight, Eye, EyeOff, LockKeyhole, ShieldCheck } from 'lucide-react'
import { API_BASE, setStoredAuth, type StoredUser } from '../api'
import {
  requestPasswordReset, signInWithSupabase, signUpWithSupabase,
  supabaseConfigured, updatePassword, userProfile,
} from '../auth'
import { Brand } from '../components/Layout'
import { analyzePasswordStrength } from '../passwordSafety'

export function LoginPage({ initialMode = 'login' }: { initialMode?: 'login' | 'register' }) {
  const navigate = useNavigate()
  const location = useLocation()
  const [mode, setMode] = useState<'login' | 'register'>(initialMode)
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [showConfirmPassword, setShowConfirmPassword] = useState(false)
  const [termsAccepted, setTermsAccepted] = useState(false)
  const [loading, setLoading] = useState(false)
  const [role, setRole] = useState<'Parent' | 'Guardian'>('Parent')
  const [error, setError] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [recoveryMode, setRecoveryMode] = useState(false)
  const [resetDismissed, setResetDismissed] = useState(false)
  const resetMode =
    !resetDismissed &&
    (new URLSearchParams(location.search).has('reset') ||
      window.sessionStorage.getItem('rakshak-password-recovery') === '1')

  const usesSupabase = supabaseConfigured
  const pwAnalysis = analyzePasswordStrength(password, { name, email })
  const strengthSegment = !password ? 0 : pwAnalysis.score >= 85 ? 4 : pwAnalysis.score >= 65 ? 3 : pwAnalysis.score >= 40 ? 2 : 1
  const strengthLabel = !password ? 'Enter a password' : pwAnalysis.tier

  const submit = async () => {
    if (loading) return
    setError('')
    setConfirmation('')

    if (!usesSupabase || !API_BASE) {
      setError('Supabase Auth and the Rakshak API must both be configured to sign in or register.')
      return
    }

    if (!resetMode) {
      if (!email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
        setError('Enter a valid email address.')
        return
      }
    }

    if (!recoveryMode) {
      if (password.length < 8) {
        setError('Use a password with at least 8 characters.')
        return
      }
    }

    if ((mode === 'register' && !recoveryMode) || resetMode) {
      if (mode === 'register' && !resetMode && name.trim().length < 2) {
        setError('Enter your full name (at least 2 characters).')
        return
      }
      if (resetMode && password !== confirmPassword) {
        setError('Your new passwords do not match.')
        return
      }
      if (mode === 'register' && !resetMode) {
        if (password !== confirmPassword) {
          setError('Your passwords do not match.')
          return
        }
        if (!termsAccepted) {
          setError('Accept the Terms of Use and Privacy Notice to create your account.')
          return
        }
      }
    }

    setLoading(true)
    try {
      if (recoveryMode) {
        await requestPasswordReset(email.trim())
        setConfirmation('If an account exists for that email, a password reset link has been sent.')
        return
      }

      if (resetMode) {
        await updatePassword(password)
        window.sessionStorage.removeItem('rakshak-password-recovery')
        setResetDismissed(true)
        setPassword('')
        setConfirmPassword('')
        setConfirmation('Password updated successfully. Sign in with your new password.')
        setMode('login')
        navigate('/login', { replace: true })
        return
      }

      const cleanEmail = email.trim()
      const result = mode === 'login'
        ? await signInWithSupabase(cleanEmail, password)
        : await signUpWithSupabase(cleanEmail, password, name.trim(), role)

      if (result.error) {
        const msg = result.error.message || 'Authentication failed.'
        if (/already registered/i.test(msg)) {
          throw new Error('An account with this email already exists. Try signing in or resetting your password.')
        }
        throw result.error
      }
      if (!result.data.user) {
        throw new Error('Authentication service did not return an account. Please try again.')
      }

      // Supabase obfuscates duplicate signups when email confirmation is on by returning an empty identities array.
      if (mode === 'register' && Array.isArray(result.data.user.identities) && result.data.user.identities.length === 0) {
        setError('An account with this email may already exist. Try signing in or resetting your password.')
        return
      }

      if (!result.data.session) {
        setConfirmation('Account created! Check your email inbox to verify your address before signing in.')
        setMode('login')
        setPassword('')
        setConfirmPassword('')
        return
      }

      const fallbackProfile = userProfile(result.data.user)
      const exchange = await fetch(`${API_BASE}/auth/supabase`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ access_token: result.data.session.access_token }),
      })
      const exchangeData = await exchange.json().catch(() => null)
      if (!exchange.ok || !exchangeData?.token) {
        throw new Error(exchangeData?.detail || 'Account service could not establish an API session.')
      }

      const storedProfile: StoredUser = exchangeData.user
        ? {
            id: String(exchangeData.user.id),
            email: String(exchangeData.user.email),
            name: String(exchangeData.user.name),
            role: exchangeData.user.role === 'Guardian' ? 'Guardian' : 'Parent',
          }
        : fallbackProfile

      setStoredAuth(exchangeData.token, storedProfile)
      const destination = (location.state as { from?: string } | null)?.from || '/dashboard'
      navigate(destination, { replace: true })
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed. Please try again.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="auth-shell">
      <div className="auth-topbar">
        <button type="button" className="landing-brand-btn" onClick={() => navigate('/')}>
          <Brand />
        </button>
        <button type="button" className="text-btn" onClick={() => navigate('/demo')}>
          Try limited demo <ArrowRight size={14} />
        </button>
      </div>

      <div className="login-wrap">
        <section className="login-card auth-card" aria-label="Authentication">
          <div className="auth-badge">
            <LockKeyhole size={14} />
            <span>Zero plaintext storage · Encrypted session exchange</span>
          </div>

          <h1>
            {resetMode
              ? 'Set a new password'
              : recoveryMode
                ? 'Reset your password'
                : mode === 'login'
                  ? 'Welcome back'
                  : 'Create your Rakshak shield'}
          </h1>
          <p className="auth-lead">
            {resetMode
              ? 'Choose a strong new password for your Rakshak account.'
              : recoveryMode
                ? 'Enter your email and we will send a secure reset link.'
                : mode === 'login'
                  ? 'Sign in to access security scanners, reports, and family alerts.'
                  : 'Register to persist scan reports, security scores, and guardian alerts.'}
          </p>

          {(!usesSupabase || !API_BASE) && (
            <div className="local-disclaimer">
              Supabase Auth (`VITE_SUPABASE_URL` / `VITE_SUPABASE_ANON_KEY`) and Backend API (`VITE_API_URL`) are not configured in this environment. You can still explore the{' '}
              <button type="button" className="inline-link" onClick={() => navigate('/demo')}>
                guided local demo
              </button>
              .
            </div>
          )}

          {!recoveryMode && !resetMode && (
            <div className="segmented two-col">
              <button
                type="button"
                className={mode === 'login' ? 'active' : ''}
                onClick={() => {
                  setMode('login')
                  setError('')
                  setConfirmation('')
                }}
              >
                Sign in
              </button>
              <button
                type="button"
                className={mode === 'register' ? 'active' : ''}
                onClick={() => {
                  setMode('register')
                  setError('')
                  setConfirmation('')
                }}
              >
                Create account
              </button>
            </div>
          )}

          <form
            onSubmit={event => {
              event.preventDefault()
              void submit()
            }}
            noValidate
          >
            {error && (
              <div className="error-state" role="alert">
                {error}
              </div>
            )}
            {confirmation && (
              <div className="success-state" role="status">
                {confirmation}
              </div>
            )}

            {!resetMode && (
              <>
                <label htmlFor="auth-email">Email address</label>
                <input
                  id="auth-email"
                  type="email"
                  value={email}
                  onChange={e => setEmail(e.target.value)}
                  placeholder="you@example.com"
                  autoComplete="email"
                  required
                />
              </>
            )}

            {mode === 'register' && !recoveryMode && !resetMode && (
              <>
                <label htmlFor="auth-name">Full name</label>
                <input
                  id="auth-name"
                  value={name}
                  onChange={e => setName(e.target.value)}
                  placeholder="Your full name"
                  autoComplete="name"
                  required
                />

                <label htmlFor="auth-role">Family protection role</label>
                <select
                  id="auth-role"
                  value={role}
                  onChange={e => setRole(e.target.value as 'Parent' | 'Guardian')}
                >
                  <option value="Parent">Parent / Primary Account</option>
                  <option value="Guardian">Guardian / Trusted Reviewer</option>
                </select>
              </>
            )}

            {!recoveryMode && (
              <>
                <label htmlFor="auth-password">{resetMode ? 'New password' : 'Password'}</label>
                <div className="password-field">
                  <input
                    id="auth-password"
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={e => setPassword(e.target.value)}
                    placeholder={mode === 'login' && !resetMode ? 'Enter your password' : 'At least 8 characters'}
                    autoComplete={resetMode ? 'new-password' : mode === 'login' ? 'current-password' : 'new-password'}
                    required
                    minLength={8}
                  />
                  <button
                    type="button"
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    onClick={() => setShowPassword(prev => !prev)}
                  >
                    {showPassword ? <EyeOff size={17} /> : <Eye size={17} />}
                  </button>
                </div>

                {(mode === 'register' || resetMode) && (
                  <>
                    <div className="password-strength" aria-live="polite">
                      <span className={`strength-meter strength-${strengthSegment}`} />
                      <span>Strength: {strengthLabel}</span>
                    </div>

                    <label htmlFor="auth-confirm-password">
                      {resetMode ? 'Confirm new password' : 'Confirm password'}
                    </label>
                    <div className="password-field">
                      <input
                        id="auth-confirm-password"
                        type={showConfirmPassword ? 'text' : 'password'}
                        value={confirmPassword}
                        onChange={e => setConfirmPassword(e.target.value)}
                        placeholder="Re-enter your password"
                        autoComplete="new-password"
                        required
                        minLength={8}
                      />
                      <button
                        type="button"
                        aria-label={showConfirmPassword ? 'Hide confirmation password' : 'Show confirmation password'}
                        onClick={() => setShowConfirmPassword(prev => !prev)}
                      >
                        {showConfirmPassword ? <EyeOff size={17} /> : <Eye size={17} />}
                      </button>
                    </div>
                  </>
                )}

                {mode === 'register' && !resetMode && (
                  <label className="terms-check">
                    <input
                      type="checkbox"
                      checked={termsAccepted}
                      onChange={e => setTermsAccepted(e.target.checked)}
                    />
                    <span>
                      I agree to the{' '}
                      <button type="button" className="inline-link" onClick={() => navigate('/terms')}>
                        Terms of Use
                      </button>{' '}
                      and{' '}
                      <button type="button" className="inline-link" onClick={() => navigate('/privacy')}>
                        Privacy Notice
                      </button>
                      .
                    </span>
                  </label>
                )}
              </>
            )}

            <button
              className="primary-btn full auth-submit"
              type="submit"
              disabled={
                loading ||
                !usesSupabase ||
                !API_BASE ||
                (!resetMode && !email.trim()) ||
                (!recoveryMode && password.length < 8) ||
                (resetMode && !confirmPassword) ||
                (mode === 'register' && !recoveryMode && !resetMode && (!name.trim() || !confirmPassword || !termsAccepted))
              }
            >
              <ShieldCheck size={16} />
              {loading
                ? 'Please wait…'
                : resetMode
                  ? 'Update password'
                  : recoveryMode
                    ? 'Send reset link'
                    : mode === 'login'
                      ? 'Sign in securely'
                      : 'Create Rakshak account'}
            </button>
          </form>

          <div className="auth-footer-links">
            {usesSupabase && mode === 'login' && !recoveryMode && !resetMode && (
              <button
                className="text-btn"
                type="button"
                onClick={() => {
                  setError('')
                  setConfirmation('')
                  setRecoveryMode(true)
                }}
              >
                Forgot password?
              </button>
            )}
            {(recoveryMode || resetMode) && (
              <button
                className="text-btn"
                type="button"
                onClick={() => {
                  setRecoveryMode(false)
                  setResetDismissed(true)
                  window.sessionStorage.removeItem('rakshak-password-recovery')
                  setError('')
                  setConfirmation('')
                }}
              >
                Back to sign in
              </button>
            )}
          </div>
        </section>
      </div>
    </div>
  )
}

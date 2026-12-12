import { useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { ArrowRight, Check, Eye, EyeOff, LockKeyhole, Mail, ShieldCheck, Users } from 'lucide-react'
import { API_BASE, authenticateWithApi } from '../api'
import {
  requestPasswordReset, signInWithSupabase, signUpWithSupabase,
  supabaseConfigured, syncSupabaseSession, updatePassword,
} from '../auth'
import { Brand } from '../components/Layout'
import { useAuthBootstrapStatus } from '../authState'
import { analyzePasswordStrength } from '../passwordSafety'

function readableAuthError(error: unknown): string {
  const message = error instanceof Error ? error.message : 'Authentication failed. Please try again.'
  if (/invalid login credentials/i.test(message)) return 'That email and password do not match. Check them and try again.'
  if (/email not confirmed/i.test(message)) return 'Verify your email address using the link we sent, then sign in.'
  if (/failed to fetch|network|timed out|timeout/i.test(message)) {
    return 'We could not reach an authentication service. Check your connection and try again.'
  }
  return message
}

export function LoginPage({ initialMode = 'login' }: { initialMode?: 'login' | 'register' }) {
  const navigate = useNavigate()
  const location = useLocation()
  const routeState = location.state as { from?: string; authError?: string } | null
  const authBootstrap = useAuthBootstrapStatus()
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
  const [error, setError] = useState(routeState?.authError || authBootstrap.error || '')
  const [confirmation, setConfirmation] = useState('')
  const [recoveryMode, setRecoveryMode] = useState(false)
  const [resetDismissed, setResetDismissed] = useState(false)
  const submitLock = useRef(false)
  const resetMode =
    !resetDismissed &&
    (new URLSearchParams(location.search).has('reset') ||
      window.sessionStorage.getItem('rakshak-password-recovery') === '1')

  const usesSupabase = supabaseConfigured
  const pwAnalysis = analyzePasswordStrength(password, { name, email })
  const strengthSegment = !password ? 0 : pwAnalysis.score >= 85 ? 4 : pwAnalysis.score >= 65 ? 3 : pwAnalysis.score >= 40 ? 2 : 1
  const strengthLabel = !password ? 'Enter a password' : pwAnalysis.tier

  const submit = async () => {
    if (loading || submitLock.current) return
    setError('')
    setConfirmation('')

    if (!recoveryMode && !resetMode && !API_BASE) {
      setError('The Rakshak account service is not configured for this deployment. Contact the administrator.')
      return
    }
    if ((recoveryMode || resetMode) && !usesSupabase) {
      setError('Password recovery is unavailable because this deployment uses Rakshak-managed accounts. Contact the administrator for help.')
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
      if ((mode === 'register' || resetMode) && (pwAnalysis.score < 45 || !pwAnalysis.checks.notCommon || !pwAnalysis.checks.noWeakPattern)) {
        setError('Choose a stronger password: avoid common words, personal details, repeated characters, and keyboard sequences.')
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

    submitLock.current = true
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
      if (!usesSupabase) {
        await authenticateWithApi(mode === 'login' ? 'login' : 'register', {
          email: cleanEmail,
          password,
          ...(mode === 'register' ? { name: name.trim(), role } : {}),
        })
        navigate(routeState?.from || '/dashboard', { replace: true })
        return
      }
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

      if (!result.data.session && mode === 'register') {
        setConfirmation('Account created! Check your email inbox to verify your address before signing in.')
        setMode('login')
        setPassword('')
        setConfirmPassword('')
        return
      }
      if (!result.data.session) {
        throw new Error('Sign-in did not return an active session. Verify your email address and try again.')
      }
      await syncSupabaseSession(result.data.session)
      const destination = routeState?.from || '/dashboard'
      navigate(destination, { replace: true })
    } catch (err) {
      setError(readableAuthError(err))
    } finally {
      submitLock.current = false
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

      <main className="auth-layout">
        <section className="auth-story" aria-label="Rakshak family protection">
          <span className="auth-story-kicker"><ShieldCheck size={15} /> FAMILY CYBER SAFETY</span>
          <h2>Feel safer about the messages and payments that matter.</h2>
          <p>Rakshak helps your family pause, understand warning signs, and ask a trusted person before acting.</p>
          <div className="auth-story-visual" aria-hidden="true">
            <div className="auth-orbit auth-orbit-one" />
            <div className="auth-orbit auth-orbit-two" />
            <div className="auth-shield"><ShieldCheck size={54} strokeWidth={1.5} /></div>
            <span className="auth-float auth-float-top"><LockKeyhole size={15} /> Private by design</span>
            <span className="auth-float auth-float-bottom"><Users size={15} /> Protection, together</span>
          </div>
          <div className="auth-trust-list">
            <span><Check size={15} /> Clear, explainable safety signals</span>
            <span><Check size={15} /> Family alerts share summaries—not messages</span>
            <span><Check size={15} /> Never ask for your UPI PIN or OTP</span>
          </div>
          <div className="auth-story-footer"><span className="auth-live-dot" /> Screening aid, not a guarantee</div>
        </section>

        <section className="login-card auth-card" aria-label="Authentication">
          <div className="auth-badge">
            <LockKeyhole size={14} />
            <span>{resetMode ? 'SECURE ACCOUNT RECOVERY' : 'YOUR FAMILY’S SAFETY, IN ONE PLACE'}</span>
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

          {!API_BASE && !recoveryMode && !resetMode && (
            <div className="local-disclaimer">
              {'Rakshak account service (VITE_API_URL) is not configured in this deployment. You can still explore the '}
              <button type="button" className="inline-link" onClick={() => navigate('/demo')}>
                guided local demo
              </button>
              .
            </div>
          )}

          {!recoveryMode && !resetMode && (
            <div className="auth-mode-switch" role="tablist" aria-label="Account access">
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'login'}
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
                role="tab"
                aria-selected={mode === 'register'}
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

                <label htmlFor="auth-role">I’m joining as</label>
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
                      <span>Password strength: {strengthLabel}</span>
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
                  <div className="terms-check">
                    <input
                      aria-label="I agree to the Terms of Use and Privacy Notice"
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
                  </div>
                )}
              </>
            )}

            <button
              className="primary-btn full auth-submit"
              type="submit"
              // Keep configuration failures actionable: submit() reports a clear
              // inline message when a service is missing instead of making the
              // primary action look broken or unresponsive.
              disabled={loading}
            >
              {recoveryMode ? <Mail size={16} /> : <ShieldCheck size={16} />}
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
            {!recoveryMode && !resetMode && (
              <span className="auth-switch-prompt">
                {mode === 'login' ? 'New to Rakshak?' : 'Already have an account?'}{' '}
                <button
                  type="button"
                  onClick={() => {
                    setMode(mode === 'login' ? 'register' : 'login')
                    setError('')
                    setConfirmation('')
                    setPassword('')
                    setConfirmPassword('')
                  }}
                >
                  {mode === 'login' ? 'Create account' : 'Sign in'}
                </button>
              </span>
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
      </main>
    </div>
  )
}

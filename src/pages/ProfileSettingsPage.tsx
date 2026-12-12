import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Eye, EyeOff, KeyRound, LockKeyhole, LogOut, Save, ShieldCheck, UserCheck, Users } from 'lucide-react'
import {
  API_BASE, apiFetch, clearStoredAuth, getAuthToken, getStoredUser,
  isAccountApiActive, updateStoredUser, type StoredUser,
} from '../api'
import { resetSyncedSupabaseToken, signOutSupabase, supabaseConfigured, updatePassword, updateSupabaseProfile } from '../auth'
import { PageTitle } from '../components/Layout'
import { analyzePasswordStrength } from '../passwordSafety'

type HealthInfo = {
  status: string
  history_storage: string
  durable_storage: boolean
  supabase_auth_configured: boolean
  hybrid_ai_configured: boolean
  url_reputation_configured: boolean
  family_invitation_email_configured: boolean
}

export function ProfileSettingsPage() {
  const navigate = useNavigate()
  const accountApiActive = isAccountApiActive()
  const [user, setUser] = useState<StoredUser | null>(() => getStoredUser())
  const [name, setName] = useState(() => getStoredUser()?.name || '')
  const [role] = useState<'Parent' | 'Guardian'>(() => getStoredUser()?.role || 'Parent')
  const [profileSaving, setProfileSaving] = useState(false)
  const [profileMessage, setProfileMessage] = useState('')
  const [profileError, setProfileError] = useState('')

  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPw, setShowPw] = useState(false)
  const [pwSaving, setPwSaving] = useState(false)
  const [pwMessage, setPwMessage] = useState('')
  const [pwError, setPwError] = useState('')

  const [health, setHealth] = useState<HealthInfo | null>(null)

  useEffect(() => {
    if (!API_BASE) return
    void fetch(`${API_BASE}/health`)
      .then(res => (res.ok ? res.json() : null))
      .then(data => {
        if (data) setHealth(data as HealthInfo)
      })
      .catch(() => undefined)
  }, [])

  const saveProfile = async (event: React.FormEvent) => {
    event.preventDefault()
    setProfileError('')
    setProfileMessage('')
    if (name.trim().length < 2) {
      setProfileError('Full name must be at least 2 characters.')
      return
    }
    setProfileSaving(true)
    try {
      if (supabaseConfigured) {
        await updateSupabaseProfile(name.trim(), role)
      }
      if (accountApiActive) {
        const res = await apiFetch<{ user: StoredUser }>('/profile', 'PATCH', {
          name: name.trim(),
          role,
        })
        if (res.user) {
          setUser(res.user)
          updateStoredUser(res.user)
        }
      } else if (user) {
        const next = { ...user, name: name.trim(), role }
        setUser(next)
        updateStoredUser(next)
      }
      setProfileMessage('Profile updated and synchronized.')
    } catch (err) {
      setProfileError(err instanceof Error ? err.message : 'Could not update profile.')
    } finally {
      setProfileSaving(false)
    }
  }

  const changePassword = async (event: React.FormEvent) => {
    event.preventDefault()
    setPwError('')
    setPwMessage('')
    if (!supabaseConfigured) {
      setPwError('Password management requires Supabase Auth configuration.')
      return
    }
    if (newPassword.length < 8) {
      setPwError('New password must be at least 8 characters.')
      return
    }
    if (newPassword !== confirmPassword) {
      setPwError('Passwords do not match.')
      return
    }
    setPwSaving(true)
    try {
      await updatePassword(newPassword)
      setNewPassword('')
      setConfirmPassword('')
      setPwMessage('Password updated successfully.')
    } catch (err) {
      setPwError(err instanceof Error ? err.message : 'Could not update password.')
    } finally {
      setPwSaving(false)
    }
  }

  const signOutAll = async () => {
    const token = getAuthToken()
    if (API_BASE && token) {
      await fetch(`${API_BASE}/auth/logout`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      }).catch(() => undefined)
    }
    await signOutSupabase().catch(() => undefined)
    resetSyncedSupabaseToken()
    clearStoredAuth()
    navigate('/login')
  }

  const pwStrength = analyzePasswordStrength(newPassword, user ? { name: user.name, email: user.email } : undefined)

  return (
    <>
      <PageTitle
        eyebrow="ACCOUNT & SECURITY SETTINGS"
        title="User Profile & Security Preferences"
        subtitle="Manage your Rakshak profile, family role, credentials, and inspect backend service capabilities."
      />

      <div className="settings-grid">
        <section className="panel">
          <div className="panel-heading">
            <div>
              <span className="section-kicker">IDENTITY &amp; FAMILY ROLE</span>
              <h2>Profile Information</h2>
            </div>
            <UserCheck size={18} />
          </div>

          <form onSubmit={e => void saveProfile(e)}>
            <label htmlFor="profile-email">Email Address</label>
            <input id="profile-email" value={user?.email || 'Local demo session'} disabled />

            <label htmlFor="profile-name">Full Name</label>
            <input
              id="profile-name"
              value={name}
              onChange={e => setName(e.target.value)}
              placeholder="Your name"
              required
              minLength={2}
            />

            <label htmlFor="profile-role">Family Protection Role</label>
            <select
              id="profile-role"
              value={role}
              disabled
              aria-describedby="profile-role-help"
            >
              <option value="Parent">Parent / Primary Account</option>
              <option value="Guardian">Guardian / Trusted Reviewer</option>
            </select>
            <small id="profile-role-help">Family role is set during registration to protect invitation and alert permissions.</small>

            {profileError && <div className="error-state" role="alert">{profileError}</div>}
            {profileMessage && <div className="success-state" role="status">{profileMessage}</div>}

            <button className="primary-btn full" type="submit" disabled={profileSaving || !user}>
              <Save size={15} /> {profileSaving ? 'Saving…' : 'Save Profile Changes'}
            </button>
          </form>
        </section>

        <section className="panel">
          <div className="panel-heading">
            <div>
              <span className="section-kicker">CREDENTIALS &amp; SESSION</span>
              <h2>Password &amp; Session Security</h2>
            </div>
            <KeyRound size={18} />
          </div>

          <form onSubmit={e => void changePassword(e)}>
            <label htmlFor="settings-new-pw">New Password</label>
            <div className="password-field">
              <input
                id="settings-new-pw"
                type={showPw ? 'text' : 'password'}
                value={newPassword}
                onChange={e => setNewPassword(e.target.value)}
                placeholder="At least 8 characters"
                autoComplete="new-password"
              />
              <button
                type="button"
                aria-label={showPw ? 'Hide password' : 'Show password'}
                onClick={() => setShowPw(p => !p)}
              >
                {showPw ? <EyeOff size={17} /> : <Eye size={17} />}
              </button>
            </div>
            {newPassword && (
              <div className="password-strength">
                <span>Strength: {pwStrength.tier} ({pwStrength.score}/100)</span>
              </div>
            )}

            <label htmlFor="settings-confirm-pw">Confirm New Password</label>
            <input
              id="settings-confirm-pw"
              type={showPw ? 'text' : 'password'}
              value={confirmPassword}
              onChange={e => setConfirmPassword(e.target.value)}
              placeholder="Re-enter new password"
              autoComplete="new-password"
            />

            {pwError && <div className="error-state" role="alert">{pwError}</div>}
            {pwMessage && <div className="success-state" role="status">{pwMessage}</div>}

            <button
              className="secondary-btn full"
              type="submit"
              disabled={pwSaving || !supabaseConfigured || !newPassword || !confirmPassword}
            >
              <LockKeyhole size={15} /> {pwSaving ? 'Updating…' : 'Update Account Password'}
            </button>
          </form>

          <div className="result-section">
            <h4>Quick Links</h4>
            <div className="settings-quick-actions">
              <button type="button" className="secondary-btn" onClick={() => navigate('/guardian')}>
                <Users size={15} /> Manage Family Links
              </button>
              <button type="button" className="danger-btn" onClick={() => void signOutAll()}>
                <LogOut size={15} /> Sign Out
              </button>
            </div>
          </div>
        </section>
      </div>

      <section className="panel settings-diagnostics">
        <div className="panel-heading">
          <div>
            <span className="section-kicker">SERVICE STATUS</span>
            <h2>Platform Capabilities &amp; Privacy Boundaries</h2>
          </div>
          <ShieldCheck size={18} />
        </div>
        <div className="tls-grid">
          <div>
            <span>Account API</span>
            <strong>{accountApiActive ? 'Connected' : 'Not signed in'}</strong>
          </div>
          <div>
            <span>Supabase Auth</span>
            <strong>{supabaseConfigured ? 'Configured' : 'Not configured'}</strong>
          </div>
          <div>
            <span>Database Storage</span>
            <strong>{health ? `${health.history_storage.toUpperCase()} (${health.durable_storage ? 'Durable' : 'Local'})` : 'Browser local only'}</strong>
          </div>
          <div>
            <span>AI Second Opinion</span>
            <strong>{health?.hybrid_ai_configured ? 'Configured' : 'Off (Deterministic rules)'}</strong>
          </div>
          <div>
            <span>Live Threat Feed</span>
            <strong>{health?.url_reputation_configured ? 'Google Safe Browsing active' : 'Not configured (Structural checks)'}</strong>
          </div>
          <div>
            <span>Family Invitation Email</span>
            <strong>{health?.family_invitation_email_configured ? 'Configured' : 'Not configured (share code manually)'}</strong>
          </div>
          <div>
            <span>Password Audit</span>
            <strong>100% Local In-Browser</strong>
          </div>
        </div>
      </section>
    </>
  )
}

import { useContext, useEffect, useState } from 'react'
import { Navigate, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import {
  Activity, Bell, BookOpen, CreditCard, Globe, History, Home, KeyRound,
  Link2, LogOut, Menu, MessageSquare, PhoneCall, Plus, Settings, ShieldCheck,
  Siren, UserCheck, Users, X,
} from 'lucide-react'
import {
  API_BASE, clearStoredAuth, getAuthToken, getStoredUser, isAccountApiActive, isLocalAuthSession,
  subscribeAuthChange, type StoredUser,
} from '../api'
import { resetSyncedSupabaseToken, signOutSupabase, supabase, syncSupabaseSession } from '../auth'
import { useSafetyActivityState } from '../useSafetyActivity'
import type { RiskFinding } from '../safety'
import { AuthBootstrapContext, type AuthBootstrapState } from '../authState'

export function Brand() {
  return (
    <div className="brand">
      <span className="brand-mark" aria-hidden="true">
        <ShieldCheck size={19} />
      </span>
      <span className="brand-wordmark">
        Rakshak<small>CYBER SHIELD</small>
      </span>
    </div>
  )
}

export function PageTitle({
  eyebrow,
  title,
  subtitle,
  action,
}: {
  eyebrow: string
  title: string
  subtitle?: string
  action?: React.ReactNode
}) {
  return (
    <header className="page-title">
      <div>
        <span className="page-eyebrow">{eyebrow}</span>
        <h1>{title}</h1>
        {subtitle && <p className="page-subtitle">{subtitle}</p>}
      </div>
      {action && <div className="page-title-action">{action}</div>}
    </header>
  )
}

export function FindingCard({ finding }: { finding: RiskFinding }) {
  return (
    <article className={`finding-card ${finding.severity}`}>
      <div className="finding-card-head">
        <strong>{finding.title}</strong>
        <span className={`sev-pill ${finding.severity}`}>
          {finding.severity.toUpperCase()}
          {finding.points > 0 ? ` · +${finding.points}` : ''}
        </span>
      </div>
      <p>{finding.explanation}</p>
      {finding.evidence && <code className="mono-chip">{finding.evidence}</code>}
    </article>
  )
}

export function RequireAuth() {
  const location = useLocation()
  const [, setTick] = useState(0)
  const authBootstrap = useContext(AuthBootstrapContext)
  useEffect(() => subscribeAuthChange(() => setTick(t => t + 1)), [])
  if (!authBootstrap.ready) {
    return <div className="auth-loading" role="status"><div className="spinner-ring" aria-hidden="true" /><span>Verifying your Rakshak session…</span></div>
  }
  const token = getAuthToken()
  const localSession = isLocalAuthSession(token)
  const hasSession = Boolean(
    getStoredUser() && token && (localSession || (API_BASE && !token.startsWith('local-session:'))),
  )
  return hasSession
    ? <Outlet />
    : <Navigate to="/login" replace state={{ from: location.pathname, authError: authBootstrap.error }} />
}

export function AuthSessionBridge({ children }: { children: React.ReactNode }) {
  const [state, setState] = useState<AuthBootstrapState>(() => ({
    ready: Boolean(!supabase && (!API_BASE || !getAuthToken() || isLocalAuthSession())),
    error: null,
  }))

  useEffect(() => {
    let active = true
    if (!supabase) {
      const token = getAuthToken()
      if (!API_BASE || !token || isLocalAuthSession(token)) {
        if (token && !API_BASE) clearStoredAuth()
        return () => { active = false }
      }
      void fetch(`${API_BASE}/me`, { headers: { Authorization: `Bearer ${token}` } })
        .then(response => {
          if (!response.ok) throw new Error('Your session expired. Sign in again.')
          return response.json()
        })
        .then(data => {
          if (!active) return
          if (data?.user) window.localStorage.setItem('rakshak-user', JSON.stringify(data.user))
          setState({ ready: true, error: null })
        })
        .catch(error => {
          clearStoredAuth()
          if (active) setState({ ready: true, error: error instanceof Error ? error.message : 'Could not restore your Rakshak session.' })
        })
      return () => { active = false }
    }
    const syncSession = async (session: Parameters<typeof syncSupabaseSession>[0], blockRoutes = false) => {
      if (!active) return
      if (blockRoutes) setState({ ready: false, error: null })
      try {
        await syncSupabaseSession(session)
        if (active) setState({ ready: true, error: null })
      } catch (error) {
        clearStoredAuth()
        if (active) {
          setState({
            ready: true,
            error: error instanceof Error ? error.message : 'Could not verify your Rakshak account session.',
          })
        }
      }
    }

    const { data: listener } = supabase.auth.onAuthStateChange((event, session) => {
      if (event === 'INITIAL_SESSION') return
      if (event === 'PASSWORD_RECOVERY') {
        window.sessionStorage.setItem('rakshak-password-recovery', '1')
      }
      void syncSession(session)
    })

    void supabase.auth
      .getSession()
      .then(({ data, error }) => {
        if (error) throw error
        return syncSession(data.session, true)
      })
      .catch(error => {
        clearStoredAuth()
        if (active) {
          setState({
            ready: true,
            error: error instanceof Error ? error.message : 'Could not restore your authentication session.',
          })
        }
      })

    return () => {
      active = false
      resetSyncedSupabaseToken()
      listener.subscription.unsubscribe()
    }
  }, [])

  return (
    <AuthBootstrapContext.Provider value={state}>
      {state.ready ? children : (
        <div className="auth-loading" role="status">
          <div className="spinner-ring" aria-hidden="true" />
          <span>Verifying your Rakshak session…</span>
        </div>
      )}
    </AuthBootstrapContext.Provider>
  )
}

function getInitials(name?: string | null): string {
  if (!name) return 'RK'
  const parts = name.trim().split(/\s+/).filter(Boolean)
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase()
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase()
}

type NavGroup = {
  label: string
  items: Array<{ path: string; label: string; icon: React.ComponentType<{ size?: number }> }>
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Command',
    items: [{ path: '/dashboard', label: 'Security Overview', icon: Home }],
  },
  {
    label: 'Security Scanners',
    items: [
      { path: '/website-scanner', label: 'Website Scanner', icon: Globe },
      { path: '/scanner', label: 'Message & OCR', icon: MessageSquare },
      { path: '/url-scanner', label: 'Phishing URL Detector', icon: Link2 },
      { path: '/upi', label: 'UPI Safety Checker', icon: CreditCard },
      { path: '/password-checker', label: 'Password Strength', icon: KeyRound },
      { path: '/arrest', label: 'Digital Arrest Mode', icon: Siren },
    ],
  },
  {
    label: 'Reports & Family',
    items: [
      { path: '/history', label: 'Reports & History', icon: History },
      { path: '/guardian', label: 'Guardian Alerts', icon: Bell },
      { path: '/community', label: 'Threat Reports', icon: Activity },
      { path: '/academy', label: 'Cyber Academy', icon: BookOpen },
      { path: '/emergency', label: 'Emergency Help', icon: PhoneCall },
    ],
  },
  {
    label: 'Account',
    items: [
      { path: '/profile', label: 'Profile', icon: UserCheck },
      { path: '/settings', label: 'Settings', icon: Settings },
    ],
  },
]

function Sidebar({
  open,
  close,
  user,
  accountApiActive,
}: {
  open: boolean
  close: () => void
  user: StoredUser | null
  accountApiActive: boolean
}) {
  const navigate = useNavigate()

  useEffect(() => {
    if (!open) return
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') close()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [open, close])

  const signOut = async () => {
    const token = getAuthToken()
    if (API_BASE && token && !isLocalAuthSession(token)) {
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

  return (
    <>
      {open && <button className="scrim" aria-label="Close navigation menu" onClick={close} />}
      <aside className={open ? 'sidebar open' : 'sidebar'} aria-label="Primary navigation">
        <div className="sidebar-head">
          <NavLink to={accountApiActive ? '/dashboard' : '/'} className="sidebar-brand-link" onClick={close}>
            <Brand />
          </NavLink>
          <button className="icon-btn close-menu" onClick={close} aria-label="Close navigation">
            <X size={18} />
          </button>
        </div>

        <nav className="sidebar-nav">
          {NAV_GROUPS.map(group => (
            <div className="nav-group" key={group.label}>
              <span className="nav-group-label">{group.label}</span>
              {group.items.map(item => {
                const Icon = item.icon
                return (
                  <NavLink
                    key={item.path}
                    to={item.path}
                    end={item.path === '/dashboard'}
                    onClick={close}
                  >
                    <Icon size={17} />
                    <span>{item.label}</span>
                  </NavLink>
                )
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-footer">
          {user ? (
            <div className="sidebar-user-card">
              <div className="guardian-avatar">{getInitials(user.name)}</div>
              <div className="sidebar-user-meta">
                <strong>{user.name}</strong>
                <small>
                  <span className="online-dot" />
                  {user.role} · {accountApiActive ? 'Synced' : isLocalAuthSession() ? 'This device only' : 'Local'}
                </small>
              </div>
              <button
                className="icon-btn"
                title="Family & guardian links"
                aria-label="Open family settings"
                onClick={() => {
                  close()
                  navigate('/guardian')
                }}
              >
                <Users size={15} />
              </button>
            </div>
          ) : (
            <div className="sidebar-user-card">
              <div className="guardian-avatar">DM</div>
              <div className="sidebar-user-meta">
                <strong>Demo Workspace</strong>
                <small>Browser-local screening</small>
              </div>
            </div>
          )}

          {accountApiActive ? (
            <button
              className="signout"
              onClick={() => {
                close()
                void signOut()
              }}
            >
              <LogOut size={16} /> Sign out
            </button>
          ) : (
            <button
              className="signout"
              onClick={() => {
                close()
                navigate('/login')
              }}
            >
              <ShieldCheck size={16} /> Sign in / Register
            </button>
          )}
        </div>
      </aside>
    </>
  )
}

export function Shell({ children }: { children?: React.ReactNode }) {
  const [menuOpen, setMenuOpen] = useState(false)
  const [user, setUser] = useState<StoredUser | null>(() => getStoredUser())
  const [accountApiActive, setAccountApiActive] = useState(() => isAccountApiActive())
  const { analytics } = useSafetyActivityState()
  const navigate = useNavigate()
  const location = useLocation()

  useEffect(() => {
    const sync = () => {
      setUser(getStoredUser())
      setAccountApiActive(isAccountApiActive())
    }
    sync()
    return subscribeAuthChange(sync)
  }, [])

  const isStandaloneAuthOrLanding = ['/','/landing','/login','/signup'].includes(location.pathname)
  if (isStandaloneAuthOrLanding) {
    return (
      <div className="app-shell standalone-shell">
        <main className="main-area standalone-main">{children || <Outlet />}</main>
      </div>
    )
  }

  return (
    <div className="app-shell">
      <Sidebar open={menuOpen} close={() => setMenuOpen(false)} user={user} accountApiActive={accountApiActive} />
      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button className="icon-btn menu-btn" onClick={() => setMenuOpen(true)} aria-label="Open menu">
              <Menu size={20} />
            </button>
            <div className="topbar-brand-mobile">
              <Brand />
            </div>
            <span className={`status-pill ${accountApiActive ? 'connected' : 'local'}`}>
              <span className="pill-dot" />
              {accountApiActive
                ? 'Account Protected · API Connected'
                : isLocalAuthSession()
                  ? 'Device-only account · no cloud sync'
                  : 'Local Screening Mode'}
            </span>
          </div>

          <div className="top-actions">
            <button className="secondary-btn compact-btn" onClick={() => navigate('/website-scanner')}>
              <Plus size={15} /> New Scan
            </button>
            <button
              className="icon-btn"
              aria-label={`Guardian notifications (${analytics.unread_alerts} unread)`}
              onClick={() => navigate('/guardian')}
            >
              <Bell size={18} />
              {analytics.unread_alerts > 0 && <span className="notification-badge">{analytics.unread_alerts}</span>}
            </button>
            <button
              className="avatar-btn"
              aria-label="Open user profile"
              onClick={() => navigate('/profile')}
              title={user ? `${user.name} (${user.role})` : 'Sign in'}
            >
              <span className="avatar">{getInitials(user?.name)}</span>
            </button>
          </div>
        </header>

        <main className="content">{children || <Outlet />}</main>

        <footer className="app-footer">
          <span>Rakshak Cyber Shield · Screening aid only — verify financial & legal requests independently.</span>
          <nav aria-label="Footer navigation">
            <NavLink to="/about">About</NavLink>
            <NavLink to="/privacy">Privacy</NavLink>
            <NavLink to="/terms">Terms</NavLink>
            <NavLink to="/emergency">1930 Help</NavLink>
          </nav>
        </footer>
      </div>
    </div>
  )
}

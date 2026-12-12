import { useEffect, useState } from 'react'
import { BrowserRouter, Navigate, NavLink, Outlet, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import {
  Activity, Bell, BookOpen, ChevronRight, CreditCard, Eye, EyeOff,
  History, Home, Image, Link2, LockKeyhole, LogOut, Menu, MessageSquare,
  PhoneCall, ShieldCheck, Siren, Users, X,
} from 'lucide-react'
import './App.css'
import './landing.css'
import './product.css'
import { analyzeMessage, type ScanResult } from './safety'
import { addDemoActivity } from './demoStore'
import { useSafetyActivityState } from './useSafetyActivity'
import { extractTextFromImage } from './ocr'
import { requestPasswordReset, signInWithSupabase, signOutSupabase, signUpWithSupabase, supabase, supabaseConfigured, updatePassword, userProfile } from './auth'
import { AcademyPage, CommunityPage, DigitalArrestPage, EmergencyPage, GuardianPage, GuidedDemoPage, HistoryPage as ActivityHistoryPage, LandingPage, ProductInfoPage, UpiSafetyPage, UrlScannerPage } from './ProductPages'

const API = import.meta.env.VITE_API_URL ? `${import.meta.env.VITE_API_URL.replace(/\/$/, '')}/api` : null
let syncedSupabaseAccessToken: string | null = null

async function postJson(path: string, body: object) {
  if (!API) throw new Error('Backend is not configured; using the on-device safety engine.')
  const token = window.localStorage.getItem('rakshak-auth-token')
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  if (token) headers.Authorization = `Bearer ${token}`
  const response = await fetch(`${API}${path}`, { method: 'POST', headers, body: JSON.stringify(body) })
  const data = await response.json().catch(() => null)
  if (!response.ok) throw new Error(data?.detail || 'The safety service could not be reached.')
  return data
}

function Brand() {
  return <div className="brand"><span className="brand-mark"><ShieldCheck size={20} /></span><span>Rakshak</span></div>
}

function RequireAuth() {
  const location = useLocation()
  const token = supabaseConfigured
    ? window.localStorage.getItem('rakshak-user')
    : window.localStorage.getItem('rakshak-auth-token')
  return token ? <Outlet /> : <Navigate to="/login" replace state={{ from: location.pathname }} />
}

async function syncSupabaseSession(session: { access_token: string; user: Parameters<typeof userProfile>[0] } | null) {
  if (!session) {
    syncedSupabaseAccessToken = null
    window.localStorage.removeItem('rakshak-auth-token')
    window.localStorage.removeItem('rakshak-user')
    return
  }
  if (syncedSupabaseAccessToken === session.access_token && window.localStorage.getItem('rakshak-auth-token')) return
  window.localStorage.removeItem('rakshak-auth-token')
  window.localStorage.removeItem('rakshak-user')
  if (!API) throw new Error('Rakshak account API is not configured for this deployment.')
  let appToken = session.access_token
  const response = await fetch(`${API}/auth/supabase`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ access_token: session.access_token }) })
  const data = await response.json().catch(() => null)
  if (!response.ok || !data?.token) throw new Error(data?.detail || 'Could not establish a Rakshak account session.')
  appToken = data.token
  window.localStorage.setItem('rakshak-auth-token', appToken)
  window.localStorage.setItem('rakshak-user', JSON.stringify(userProfile(session.user)))
  syncedSupabaseAccessToken = session.access_token
}

function AuthSessionBridge({ children }: { children: React.ReactNode }) {
  const [ready, setReady] = useState(!supabaseConfigured)
  useEffect(() => {
    if (!supabase) return
    let active = true
    void supabase.auth.getSession().then(({ data }) => syncSupabaseSession(data.session).catch(() => undefined)).finally(() => { if (active) setReady(true) })
    const { data: listener } = supabase.auth.onAuthStateChange((event, session) => { if (event === 'INITIAL_SESSION') return; void syncSupabaseSession(session).catch(() => {
      window.localStorage.removeItem('rakshak-auth-token')
      window.localStorage.removeItem('rakshak-user')
    }) })
    return () => { active = false; listener.subscription.unsubscribe() }
  }, [])
  return ready ? <>{children}</> : <div className="auth-loading" role="status">Loading your Rakshak session…</div>
}

function Sidebar({ open, close }: { open: boolean; close: () => void }) {
  const navigate = useNavigate()
  const signOut = async () => {
    const token = window.localStorage.getItem('rakshak-auth-token')
    if (API && token) {
      await fetch(`${API}/auth/logout`, { method: 'POST', headers: { Authorization: `Bearer ${token}` } }).catch(() => undefined)
    }
    await signOutSupabase().catch(() => undefined)
    syncedSupabaseAccessToken = null
    window.localStorage.removeItem('rakshak-auth-token')
    window.localStorage.removeItem('rakshak-user')
    navigate('/')
  }
  const items = [
    ['/dashboard', 'Overview', Home], ['/scanner', 'Message Scanner', ShieldCheck], ['/url-scanner', 'Phishing URL Scanner', Link2], ['/upi', 'UPI Safety', CreditCard],
    ['/arrest', 'Digital Arrest', Siren], ['/guardian', 'Guardian Alerts', Bell], ['/community', 'Threat Intelligence', Activity],
    ['/academy', 'Cyber Academy', BookOpen], ['/emergency', 'Emergency Help', PhoneCall], ['/history', 'History & Analytics', History], ['/family', 'Family & Settings', Users],
  ] as const
  return <>
    {open && <button className="scrim" aria-label="Close menu" onClick={close} />}
    <aside className={open ? 'sidebar open' : 'sidebar'}>
      <div className="sidebar-head"><Brand /><button className="icon-btn close-menu" onClick={close} aria-label="Close"><X size={18} /></button></div>
      <nav>
        {items.map(([path, label, Icon]) => <NavLink key={path} to={path} end={path === '/dashboard'} onClick={close}><Icon size={18} /><span>{label}</span></NavLink>)}
      </nav>
      <div className="guardian-card"><div className="guardian-avatar">DG</div><div><strong>Family links</strong><small><span className="online-dot" /> Check connection status</small></div></div>
      <button className="signout" onClick={() => { close(); void signOut() }}><LogOut size={17} /> Sign out</button>
    </aside>
  </>
}

function Shell() {
  const [menuOpen, setMenuOpen] = useState(false)
  const navigate = useNavigate()
  const accountApiActive = Boolean(API && window.localStorage.getItem('rakshak-auth-token'))
  return <div className="app-shell">
    <Sidebar open={menuOpen} close={() => setMenuOpen(false)} />
    <main className="main-area">
      <header className="topbar"><button className="icon-btn menu-btn" onClick={() => setMenuOpen(true)} aria-label="Open menu"><Menu size={20} /></button><Brand /><div className="top-actions"><button className="status-pill" onClick={() => navigate('/guardian')}><span /> {accountApiActive ? 'Account connected' : 'On-device mode'}</button><button className="icon-btn" aria-label="Notifications" onClick={() => navigate('/guardian')}><Bell size={18} /><span className="notification-dot" /></button><div className="avatar">AS</div></div></header>
      <div className="content"><Routes>
        <Route path="/" element={<LandingPage />} /><Route path="/demo" element={<GuidedDemoPage />} /><Route path="/landing" element={<LandingPage />} /><Route path="/login" element={<Login />} /><Route path="/signup" element={<Login initialMode="register" />} /><Route path="/about" element={<ProductInfoPage type="about" />} /><Route path="/privacy" element={<ProductInfoPage type="privacy" />} /><Route path="/terms" element={<ProductInfoPage type="terms" />} />
        <Route element={<RequireAuth />}>
          <Route path="/dashboard" element={<Dashboard />} /><Route path="/scanner" element={<Scanner />} /><Route path="/url-scanner" element={<UrlScannerPage />} /><Route path="/upi" element={<UpiSafetyPage />} />
          <Route path="/arrest" element={<DigitalArrestPage />} /><Route path="/guardian" element={<GuardianPage />} /><Route path="/community" element={<CommunityPage />} />
          <Route path="/academy" element={<AcademyPage />} /><Route path="/emergency" element={<EmergencyPage />} /><Route path="/history" element={<ActivityHistoryPage />} /><Route path="/family" element={<GuardianPage />} />
        </Route>
        <Route path="/classic/*" element={<Navigate to="/dashboard" replace />} />
        <Route path="*" element={<NotFound />} />
      </Routes></div>
    </main>
  </div>
}

function PageTitle({ eyebrow, title, action }: { eyebrow: string; title: string; action?: React.ReactNode }) {
  return <div className="page-title"><div><span>{eyebrow}</span><h1>{title}</h1></div>{action}</div>
}

function Dashboard() {
  const navigate = useNavigate()
  const { activity, status: activityStatus } = useSafetyActivityState()
  const accountApiActive = Boolean(API && window.localStorage.getItem('rakshak-auth-token'))
  const messages = activity.filter(item => item.kind === 'scan')
  const payments = activity.filter(item => item.kind === 'payment')
  const alerts = activity.filter(item => item.kind === 'alert' && !item.dismissed && !item.reviewed)
  const riskEvents = [...messages, ...payments]
  const safe = riskEvents.filter(item => item.risk_level === 'Safe').length
  const suspicious = riskEvents.filter(item => item.risk_level === 'Suspicious').length
  const dangerous = riskEvents.filter(item => item.risk_level === 'Dangerous').length
  const total = riskEvents.length
  const activityScore = total ? Math.max(0, 100 - dangerous * 12 - suspicious * 5) : null
  const safeEnd = total ? safe / total * 100 : 0
  const suspiciousEnd = total ? (safe + suspicious) / total * 100 : 0
  const chartBackground = `conic-gradient(#4bd3aa 0 ${safeEnd}%, #e8b44e ${safeEnd}% ${suspiciousEnd}%, #ee7377 ${suspiciousEnd}% 100%)`
  return <>
    <PageTitle eyebrow={accountApiActive ? 'ACCOUNT-SCOPED ACTIVITY' : 'ON-DEVICE ACTIVITY'} title="Family protection overview" action={<button className="primary-btn" onClick={() => navigate('/scanner')}><ShieldCheck size={17} /> Check a message</button>} />
    <div className="shield-state"><ShieldCheck size={19} /><div><strong>Rakshak safety checks are ready</strong><span>Screening runs only when you submit content. It does not monitor devices or block real payments.</span></div><span>{accountApiActive ? 'CONNECTED' : 'LOCAL FALLBACK'}</span></div>
    <section className="activity-score"><div><span className="section-kicker">ACTIVITY INDICATOR</span><strong>{activityScore === null ? '—' : activityScore}</strong></div><p>{activityScore === null ? 'Complete a safety check to calculate this activity indicator.' : `Formula: 100 − 12 × ${dangerous} dangerous check(s) − 5 × ${suspicious} suspicious check(s).` } This is not a measure of your actual protection or security.</p></section>
    <section className="metric-grid">
      <Metric icon={<ShieldCheck />} label="Messages scanned" value={String(messages.length)} detail={accountApiActive ? 'This account · saved history' : 'This browser · local history'} tone="green" />
      <Metric icon={<MessageSquare />} label="Suspicious messages" value={String(messages.filter(item => item.risk_level !== 'Safe').length)} detail="Screening signals, not verdicts" tone="blue" />
      <Metric icon={<CreditCard />} label="Risky payment checks" value={String(payments.filter(item => item.risk_level !== 'Safe').length)} detail="Illustrative risk checks" tone="amber" />
      <Metric icon={<Bell />} label="Active family alerts" value={String(alerts.length)} detail={accountApiActive ? 'Connected family inbox' : 'This browser only'} tone="violet" />
    </section>
    <div className="dashboard-grid">
      <section className="panel risk-panel"><div className="panel-heading"><div><span className="section-kicker">WEEKLY SECURITY</span><h2>Risk overview</h2></div><button className="text-btn" onClick={() => navigate('/history')}>View report <ChevronRight size={15} /></button></div>
        {total > 0 && activityStatus === 'ready' ? <div className="chart-wrap"><div className="donut" style={{ background: chartBackground }}><div><strong>{total}</strong><small>Recorded checks</small></div></div><div className="chart-legend"><Legend color="green" label="Safe" value={String(safe)} /><Legend color="amber" label="Suspicious" value={String(suspicious)} /><Legend color="red" label="Dangerous" value={String(dangerous)} /></div></div> : <div className="empty-dashboard"><ShieldCheck size={24} /><strong>{activityStatus === 'loading' ? 'Loading account activity…' : activityStatus === 'error' ? 'Activity is temporarily unavailable' : 'No recorded safety checks yet'}</strong><span>{activityStatus === 'loading' ? 'Your saved checks are being loaded.' : activityStatus === 'error' ? 'Rakshak could not load your account data. Try again shortly; no sample statistics are shown.' : 'Complete a safety check to see your real account activity here.'}</span>{activityStatus === 'ready' && <button className="text-btn" onClick={() => navigate('/scanner')}>Check a message <ChevronRight size={15} /></button>}</div>}
      </section>
      <section className="panel alerts-panel"><div className="panel-heading"><div><span className="section-kicker">LOCAL ACTIVITY</span><h2>Recent activity</h2></div><span className="count-badge">{activity.length}</span></div>
        {activity.slice(0, 3).map(item => <AlertItem key={item.id} tone={item.severity === 'high' || item.risk_level === 'Dangerous' ? 'red' : item.risk_level === 'Suspicious' || item.severity === 'medium' ? 'amber' : 'green'} title={item.title} detail={`${item.kind} · ${new Date(item.timestamp).toLocaleString()}`} onClick={() => navigate(item.kind === 'alert' ? '/guardian' : '/history')} />)}
        {activity.length === 0 && <div className="empty-activity">{activityStatus === 'loading' ? 'Loading saved activity…' : activityStatus === 'error' ? 'Recent activity could not be loaded. Please try again shortly.' : 'Your scans, payment checks and family alerts will appear here after you use a safety check.'}</div>}
      </section>
    </div>
    <section className="quick-section"><div className="panel-heading"><div><span className="section-kicker">SAFETY TOOLS</span><h2>Quick actions</h2></div></div><div className="quick-grid">
      <Quick icon={<MessageSquare />} title="Check a message" detail="Text, URLs or screenshots" onClick={() => navigate('/scanner')} /><Quick icon={<CreditCard />} title="Check a payment" detail="UPI ID or payment URI" onClick={() => navigate('/upi')} /><Quick icon={<Siren />} title="Digital arrest mode" detail="Immediate safety guidance" onClick={() => navigate('/arrest')} />
      <Quick icon={<Link2 />} title="Inspect a URL" detail="Offline structure checks" onClick={() => navigate('/url-scanner')} />
    </div></section>
  </>
}

function Metric({ icon, label, value, detail, tone }: { icon: React.ReactNode; label: string; value: string; detail: string; tone: string }) { return <article className="metric"><div className={`metric-icon ${tone}`}>{icon}</div><div><span>{label}</span><strong>{value}</strong><small>{detail}</small></div></article> }
function Legend({ color, label, value }: { color: string; label: string; value: string }) { return <div className="legend"><span className={color} /><span>{label}</span><strong>{value}</strong></div> }
function AlertItem({ tone, title, detail, onClick }: { tone: string; title: string; detail: string; onClick: () => void }) { return <button className="alert-item" onClick={onClick}><span className={`alert-dot ${tone}`} /><div><strong>{title}</strong><small>{detail}</small></div><ChevronRight size={16} /></button> }
function Quick({ icon, title, detail, onClick }: { icon: React.ReactNode; title: string; detail: string; onClick: () => void }) { return <button className="quick-card" onClick={onClick}><div className="quick-icon">{icon}</div><div><strong>{title}</strong><span>{detail}</span></div><ChevronRight size={17} /></button> }

function NotFound() { const navigate = useNavigate(); return <section className="panel not-found"><span className="section-kicker">PAGE NOT FOUND</span><h2>This Rakshak page isn’t available.</h2><p>Use the overview or open the guided safety demo.</p><div><button className="primary-btn" onClick={() => navigate('/dashboard')}>Go to overview</button><button className="secondary-btn" onClick={() => navigate('/demo')}>Try guided demo</button></div></section> }

function Scanner() {
  const navigate = useNavigate()
  const [text, setText] = useState('')
  const [result, setResult] = useState<ScanResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [analysisMode, setAnalysisMode] = useState(API ? 'Configured safety API' : 'On-device rules')
  const [ocrLoading, setOcrLoading] = useState(false)
  const [ocrStatus, setOcrStatus] = useState('')
  const [ocrConfidence, setOcrConfidence] = useState<number | null>(null)
  const scan = async (value = text, mediaType: 'text' | 'image' = 'text') => {
    if (!value.trim()) return
    setLoading(true)
    setError('')
    let analysis = analyzeMessage(value)
    if (API) {
      try {
        analysis = await postJson('/scans', { text: value, media_type: mediaType }) as ScanResult
        setAnalysisMode(analysis.analysis_mode || 'Hybrid safety screen')
      } catch {
        setError('Safety API unavailable. Showing the on-device result; this is not a guarantee of safety.')
        setAnalysisMode('On-device rules · API unavailable')
      }
    } else {
      setAnalysisMode('On-device rules')
    }
    setResult(analysis)
    addDemoActivity({ kind: 'scan', title: analysis.category, detail: `${analysis.risk_tier} · ${analysis.risk_score}/100`, risk_level: analysis.risk_level, risk_score: analysis.risk_score, findings: analysis.findings.map(finding => finding.title), explanation: analysis.explanation })
    setLoading(false)
  }
  const handleImage = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const image = event.target.files?.[0]
    event.target.value = ''
    if (!image) return
    if (!['image/jpeg', 'image/png', 'image/webp'].includes(image.type)) { setError('Choose a JPG, PNG, or WEBP image.'); return }
    if (image.size > 10 * 1024 * 1024) { setError('Choose an image smaller than 10 MB.'); return }
    setOcrLoading(true)
    setError('')
    setOcrStatus('Reading text on this device…')
    try {
      const extracted = await extractTextFromImage(image, progress => setOcrStatus(`Reading text on this device… ${Math.round(progress * 100)}%`))
      if (!extracted.text) { setError('No readable text was found. Try a clearer screenshot.'); return }
      setText(extracted.text)
      setOcrConfidence(extracted.confidence)
      setOcrStatus('Text extracted on this device. Review or edit it below, then analyze.')
    } catch {
      setError('Image text extraction failed. You can still paste the message manually.')
      setOcrStatus('')
    } finally {
      setOcrLoading(false)
    }
  }
  const demos = [
    ['Digital arrest', 'CBI cyber crime police is arresting you. Do not tell anyone and transfer ₹50,000 immediately to verify. Stay on this video call.'],
    ['Electricity bill', 'Your electricity supply will be disconnected today. Pay the urgent bill now through http://electric-bill-pay.example/UPI.'],
    ['Normal payment', 'You paid ₹450 to Sharma Kirana Store. UPI transaction completed successfully.'],
  ]
  return <>
    <PageTitle eyebrow="MESSAGE SAFETY SCREEN · EXPLAINABLE SIGNALS" title="Scam Scanner" />
    <div className="scanner-layout"><section className="panel scanner-input"><div className="input-tabs"><button className="active"><MessageSquare size={16} /> Message</button><button onClick={() => navigate('/url-scanner')}><Link2 size={16} /> URL Scanner</button><label className="input-tab-button"><Image size={16} /> {ocrLoading ? 'Reading…' : 'Upload image'}<input type="file" accept=".jpg,.jpeg,.png,.webp,image/jpeg,image/png,image/webp" onChange={event => void handleImage(event)} disabled={ocrLoading} /></label></div>
      <label htmlFor="scan-text">Paste suspicious content</label><textarea id="scan-text" value={text} onChange={e => setText(e.target.value)} placeholder="Paste an SMS, WhatsApp message, or financial alert…" />
      <p className="privacy-note"><LockKeyhole size={13} /> With an account API, submitted text is sent to Rakshak for screening. If the operator enables optional AI, text may also be sent to that provider. OCR stays on this device; the image is not uploaded. Do not paste OTPs, PINs, or passwords.</p>
      <div className="demo-strip"><span>Try a demo</span>{demos.map(([name, value]) => <button key={name} onClick={() => { setText(value); void scan(value) }}>{name}</button>)}</div>
      {ocrStatus && <div className="success-state" role="status">{ocrStatus}{ocrConfidence !== null ? ` OCR confidence: ${Math.round(ocrConfidence)}%.` : ''}</div>}{error && <div className="error-state" role="alert">{error}</div>}<button className="primary-btn full" disabled={loading || ocrLoading || !text.trim()} onClick={() => void scan(text, ocrConfidence === null ? 'text' : 'image')}>{loading ? 'Analyzing…' : 'Analyze for scams'}<ShieldCheck size={17} /></button>
      <small className="privacy-note"><LockKeyhole size={13} /> Image OCR runs in this browser. Rakshak stores derived safety results, not the uploaded image or raw message.</small>
    </section><section className="panel result-panel"><div className="panel-heading"><h2>Analysis</h2><span className="demo-tag">{analysisMode}</span></div>
      {!result ? <div className="empty-result"><div className="empty-ring"><ShieldCheck /></div><h3>Ready to scan</h3><p>Paste content or choose a scenario to inspect risk indicators.</p></div> : <Result result={result} />}
      {result && result.risk_level !== 'Safe' && <button className="primary-btn full" onClick={() => navigate('/upi', { state: { value: 'upi://pay?pa=verify-now@upi&pn=Unfamiliar%20Recipient&am=25000', recipientName: 'Unfamiliar recipient', amount: 25000, recipientFamiliar: false } })}>Continue to payment safety <ChevronRight size={16} /></button>}
    </section></div>
  </>
}

function Result({ result }: { result: ScanResult }) {
  const tone = result.risk_level.toLowerCase()
  return <div className="scan-result"><div className={`risk-score ${tone}`}><div><strong>{result.risk_score}</strong><span>/100</span></div><small>{result.risk_tier} · {result.risk_level}</small></div><div className="result-copy"><span>SCAM CATEGORY</span><h3>{result.category}</h3><p>{result.explanation}</p><small>{result.analysis_mode}</small></div>
    <div className="result-section"><h4>What was detected and why</h4><div className="result-findings">{result.findings.map(finding => <article className={`finding-card ${finding.severity}`} key={finding.code}><div><strong>{finding.title}</strong><span>{finding.severity.toUpperCase()} · +{finding.points}</span></div><p>{finding.explanation}</p></article>)}{result.findings.length === 0 && <p>No strong indicators were detected. Absence of indicators is not proof of safety.</p>}</div></div>
    {result.evidence.length > 0 && <div className="result-section"><h4>Language or details that matched</h4><div className="evidence-list">{result.evidence.map(item => <code key={item}>{item}</code>)}</div></div>}
    {result.psychological_techniques.length > 0 && <div className="result-section"><h4>Manipulation techniques</h4><p>{result.psychological_techniques.join(' · ')}</p></div>}
    <div className="next-steps"><h4>Recommended next steps</h4>{result.recommended_next_steps.map(step => <div key={step}><ShieldCheck size={15} /><span>{step}</span></div>)}</div>
  </div>
}

function Login({ initialMode = 'login' }: { initialMode?: 'login' | 'register' }) {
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
  const [resetMode, setResetMode] = useState(new URLSearchParams(location.search).has('reset'))
  const [recoveryMode, setRecoveryMode] = useState(false)
  const [confirmation, setConfirmation] = useState('')
  const usesSupabase = supabaseConfigured
  const passwordStrength = !password ? 0 : Math.min(4, [password.length >= 8, /[A-Z]/.test(password) && /[a-z]/.test(password), /\d/.test(password), /[^A-Za-z0-9]/.test(password)].filter(Boolean).length)
  const passwordLabel = ['', 'Weak', 'Fair', 'Good', 'Strong'][passwordStrength]

  const submit = async () => {
    if (loading) return
    setError('')
    setConfirmation('')
    if (!usesSupabase || !API) { setError('Supabase Auth and the Rakshak account API must both be configured before you can sign in.'); return }
    if (!email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) { setError('Enter a valid email address.'); return }
    if (!recoveryMode && password.length < 8) { setError('Use a password with at least 8 characters.'); return }
    if (mode === 'register' && !recoveryMode && !resetMode) {
      if (!name.trim()) { setError('Enter your full name.'); return }
      if (password !== confirmPassword) { setError('Your passwords do not match.'); return }
      if (!termsAccepted) { setError('Accept the Terms and Privacy Notice to create your account.'); return }
    }
    setLoading(true)
    try {
      if (usesSupabase) {
        if (recoveryMode) {
          await requestPasswordReset(email)
          setConfirmation('If an account exists for that email, a password reset link is on its way.')
          return
        }
        if (resetMode) {
          await updatePassword(password)
          setResetMode(false)
          setConfirmation('Password updated. Sign in with your new password.')
          setMode('login')
          return
        }
        const result = mode === 'login' ? await signInWithSupabase(email, password) : await signUpWithSupabase(email, password, name, role)
        if (result.error) throw result.error
        if (!result.data.user) throw new Error('Supabase did not return an account. Please try again.')
        if (!result.data.session) {
          setConfirmation('Your account request was accepted. Check your email and verify your address before signing in.')
          setMode('login')
          setPassword('')
          setConfirmPassword('')
          return
        }
        const profile = userProfile(result.data.user)
        let appToken = result.data.session.access_token
        if (API) {
          const exchange = await fetch(`${API}/auth/supabase`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ access_token: appToken }) })
          const exchangeData = await exchange.json().catch(() => null)
          if (!exchange.ok) throw new Error(exchangeData?.detail || 'Account service could not create an application session.')
          appToken = exchangeData.token
        }
        window.localStorage.setItem('rakshak-auth-token', appToken)
        window.localStorage.setItem('rakshak-user', JSON.stringify(profile))
      }
      const destination = (location.state as { from?: string } | null)?.from || '/dashboard'
      navigate(destination, { replace: true })
    } catch (e) { setError(e instanceof Error ? e.message : 'Authentication failed') }
    finally { setLoading(false) }
  }

  return <div className="login-wrap"><section className="login-card auth-card"><Brand /><h1>{resetMode ? 'Choose a new password' : recoveryMode ? 'Reset your password' : mode === 'login' ? 'Welcome back' : 'Create your family shield'}</h1><p>{resetMode ? 'Set a new password for your Rakshak account.' : recoveryMode ? 'We’ll email you a secure password reset link.' : mode === 'login' ? 'Sign in to protect your family across devices.' : 'Create an account to save checks and connect guardians.'}</p>{(!usesSupabase || !API) && <div className="local-disclaimer">Account service is not configured. Ask the administrator to configure Supabase Auth and the Rakshak API.</div>}{!recoveryMode && !resetMode && <div className="segmented"><button type="button" className={mode === 'login' ? 'active' : ''} onClick={() => { setMode('login'); setError(''); setConfirmation('') }}>Sign in</button><button type="button" className={mode === 'register' ? 'active' : ''} onClick={() => { setMode('register'); setError(''); setConfirmation('') }}>Create account</button></div>}<form onSubmit={event => { event.preventDefault(); void submit() }} noValidate>{error && <div className="error-state" role="alert">{error}</div>}{confirmation && <div className="success-state" role="status">{confirmation}</div>}<label htmlFor="auth-email">Email</label><input id="auth-email" type="email" value={email} onChange={e => setEmail(e.target.value)} placeholder="you@example.com" autoComplete="email" required />{mode === 'register' && !recoveryMode && !resetMode && <><label htmlFor="auth-name">Full name</label><input id="auth-name" value={name} onChange={e => setName(e.target.value)} placeholder="Your full name" autoComplete="name" required /><label htmlFor="auth-role">Family role</label><select id="auth-role" value={role} onChange={e => setRole(e.target.value as 'Parent' | 'Guardian')}><option value="Parent">Parent</option><option value="Guardian">Guardian</option></select></>}{!recoveryMode && <><label htmlFor="auth-password">{resetMode ? 'New password' : 'Password'}</label><div className="password-field"><input id="auth-password" type={showPassword ? 'text' : 'password'} value={password} onChange={e => setPassword(e.target.value)} placeholder={mode === 'login' && !resetMode ? 'Your password' : 'At least 8 characters'} autoComplete={resetMode ? 'new-password' : mode === 'login' ? 'current-password' : 'new-password'} required minLength={8} /><button type="button" aria-label={showPassword ? 'Hide password' : 'Show password'} onClick={() => setShowPassword(!showPassword)}>{showPassword ? <EyeOff size={17} /> : <Eye size={17} />}</button></div>{mode === 'register' && !recoveryMode && !resetMode && <><div className="password-strength" aria-live="polite"><span className={`strength-meter strength-${passwordStrength}`} /><span>Password strength: {passwordLabel || 'Enter a password'}</span></div><label htmlFor="auth-confirm-password">Confirm password</label><div className="password-field"><input id="auth-confirm-password" type={showConfirmPassword ? 'text' : 'password'} value={confirmPassword} onChange={e => setConfirmPassword(e.target.value)} placeholder="Re-enter your password" autoComplete="new-password" required minLength={8} /><button type="button" aria-label={showConfirmPassword ? 'Hide confirmation password' : 'Show confirmation password'} onClick={() => setShowConfirmPassword(!showConfirmPassword)}>{showConfirmPassword ? <EyeOff size={17} /> : <Eye size={17} />}</button></div><label className="terms-check"><input type="checkbox" checked={termsAccepted} onChange={e => setTermsAccepted(e.target.checked)} /><span>I agree to the <button type="button" className="inline-link" onClick={() => navigate('/terms')}>Terms</button> and <button type="button" className="inline-link" onClick={() => navigate('/privacy')}>Privacy Notice</button>.</span></label></>}</>}{resetMode || recoveryMode ? <button className="primary-btn full auth-submit" type="submit" disabled={loading || !usesSupabase || !API || !email.trim() || (resetMode && password.length < 8)}>{loading ? 'Please wait…' : resetMode ? 'Update password' : 'Send reset link'}</button> : <button className="primary-btn full auth-submit" type="submit" disabled={loading || !usesSupabase || !API || password.length < 8 || !email.trim() || (mode === 'register' && (!name.trim() || !confirmPassword || !termsAccepted))}>{loading ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create family shield'}</button>}</form>{usesSupabase && mode === 'login' && !recoveryMode && !resetMode && <button className="text-btn center" type="button" onClick={() => { setError(''); setConfirmation(''); setRecoveryMode(true) }}>Forgot password?</button>}{(recoveryMode || resetMode) && <button className="text-btn center" type="button" onClick={() => { setRecoveryMode(false); setResetMode(false) }}>Back to sign in</button>}<button className="text-btn center" type="button" onClick={() => navigate('/demo')}>Try limited demo</button></section></div>
}

export default function App() { return <BrowserRouter><AuthSessionBridge><Shell /></AuthSessionBridge></BrowserRouter> }

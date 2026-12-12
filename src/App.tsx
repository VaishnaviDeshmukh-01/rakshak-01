import { useEffect, useState } from 'react'
import { BrowserRouter, Navigate, NavLink, Outlet, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import {
  Activity, AlertTriangle, Bell, BookOpen, ChevronRight, CreditCard,
  History, Home, Image, Link2, LockKeyhole, LogOut, Menu, MessageSquare,
  PhoneCall, ShieldCheck, Siren, Users, X,
} from 'lucide-react'
import './App.css'
import './landing.css'
import './product.css'
import { analyzeMessage, type ScanResult } from './safety'
import { addDemoActivity, type ActivityRecord } from './demoStore'
import { useSafetyActivity } from './useSafetyActivity'
import { extractTextFromImage } from './ocr'
import { requestPasswordReset, signInWithSupabase, signOutSupabase, signUpWithSupabase, supabase, supabaseConfigured, updatePassword, userProfile } from './auth'
import { AcademyPage, CommunityPage, DigitalArrestPage, EmergencyPage, GuardianPage, GuidedDemoPage, HistoryPage as ActivityHistoryPage, LandingPage, ProductInfoPage, UpiSafetyPage, UrlScannerPage } from './ProductPages'

const API = import.meta.env.VITE_API_URL ? `${import.meta.env.VITE_API_URL.replace(/\/$/, '')}/api` : null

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
    window.localStorage.removeItem('rakshak-auth-token')
    window.localStorage.removeItem('rakshak-user')
    return
  }
  window.localStorage.removeItem('rakshak-auth-token')
  window.localStorage.removeItem('rakshak-user')
  let appToken = session.access_token
  if (API) {
    const response = await fetch(`${API}/auth/supabase`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ access_token: session.access_token }) })
    const data = await response.json().catch(() => null)
    if (!response.ok || !data?.token) throw new Error(data?.detail || 'Could not establish a Rakshak account session.')
    appToken = data.token
  }
  window.localStorage.setItem('rakshak-auth-token', appToken)
  window.localStorage.setItem('rakshak-user', JSON.stringify(userProfile(session.user)))
}

function AuthSessionBridge({ children }: { children: React.ReactNode }) {
  const [ready, setReady] = useState(!supabaseConfigured)
  useEffect(() => {
    if (!supabase) return
    let active = true
    void supabase.auth.getSession().then(({ data }) => syncSupabaseSession(data.session).catch(() => undefined)).finally(() => { if (active) setReady(true) })
    const { data: listener } = supabase.auth.onAuthStateChange((_event, session) => { void syncSupabaseSession(session).catch(() => {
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
    if (API && token && !supabaseConfigured) {
      await fetch(`${API}/auth/logout`, { method: 'POST', headers: { Authorization: `Bearer ${token}` } }).catch(() => undefined)
    }
    await signOutSupabase().catch(() => undefined)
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
        <Route path="/" element={<LandingPage />} /><Route path="/demo" element={<GuidedDemoPage />} /><Route path="/landing" element={<LandingPage />} /><Route path="/login" element={<Login />} /><Route path="/signup" element={<Login initialMode="register" />} /><Route path="/about" element={<ProductInfoPage type="about" />} /><Route path="/privacy" element={<ProductInfoPage type="privacy" />} />
        <Route element={<RequireAuth />}>
          <Route path="/dashboard" element={<Dashboard />} /><Route path="/scanner" element={<Scanner />} /><Route path="/url-scanner" element={<UrlScannerPage />} /><Route path="/upi" element={<UpiSafetyPage />} />
          <Route path="/arrest" element={<DigitalArrestPage />} /><Route path="/guardian" element={<GuardianPage />} /><Route path="/community" element={<CommunityPage />} />
          <Route path="/academy" element={<AcademyPage />} /><Route path="/emergency" element={<EmergencyPage />} /><Route path="/history" element={<ActivityHistoryPage />} /><Route path="/family" element={<GuardianPage />} />
        </Route>
        <Route element={<RequireAuth />}><Route path="/classic/upi" element={<UpiSafety />} /><Route path="/classic/arrest" element={<DigitalArrest />} /><Route path="/classic/community" element={<Community />} /><Route path="/classic/guardian" element={<Guardian />} /><Route path="/classic/history" element={<HistoryPage />} /><Route path="/classic/demo" element={<GuidedDemo />} /><Route path="/classic/landing" element={<Landing />} /></Route>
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
  const activity = useDemoActivity()
  const accountApiActive = Boolean(API && window.localStorage.getItem('rakshak-auth-token'))
  const messages = activity.filter(item => item.kind === 'scan')
  const payments = activity.filter(item => item.kind === 'payment')
  const alerts = activity.filter(item => item.kind === 'alert' && !item.dismissed)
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
        {total ? <div className="chart-wrap"><div className="donut" style={{ background: chartBackground }}><div><strong>{total}</strong><small>Local checks</small></div></div><div className="chart-legend"><Legend color="green" label="Safe" value={String(safe)} /><Legend color="amber" label="Suspicious" value={String(suspicious)} /><Legend color="red" label="Dangerous" value={String(dangerous)} /></div></div> : <div className="empty-dashboard"><ShieldCheck size={24} /><strong>No activity on this device yet</strong><span>Run a demo to populate this overview. No sample statistics are shown as real data.</span><button className="text-btn" onClick={() => navigate('/demo')}>Try a guided demo <ChevronRight size={15} /></button></div>}
      </section>
      <section className="panel alerts-panel"><div className="panel-heading"><div><span className="section-kicker">LOCAL ACTIVITY</span><h2>Recent activity</h2></div><span className="count-badge">{activity.length}</span></div>
        {activity.slice(0, 3).map(item => <AlertItem key={item.id} tone={item.severity === 'high' || item.risk_level === 'Dangerous' ? 'red' : item.risk_level === 'Suspicious' || item.severity === 'medium' ? 'amber' : 'green'} title={item.title} detail={`${item.kind} · ${new Date(item.timestamp).toLocaleString()}`} onClick={() => navigate(item.kind === 'alert' ? '/guardian' : '/history')} />)}
        {activity.length === 0 && <div className="empty-activity">Your scans, payment checks and family alerts will appear here.</div>}
      </section>
    </div>
    <section className="quick-section"><div className="panel-heading"><div><span className="section-kicker">SAFETY TOOLS</span><h2>Quick actions</h2></div></div><div className="quick-grid">
      <Quick icon={<MessageSquare />} title="Check a message" detail="Text, URLs or screenshots" onClick={() => navigate('/scanner')} /><Quick icon={<CreditCard />} title="Check a payment" detail="UPI ID or payment URI" onClick={() => navigate('/upi')} /><Quick icon={<Siren />} title="Digital arrest mode" detail="Immediate safety guidance" onClick={() => navigate('/arrest')} />
      <Quick icon={<Link2 />} title="Inspect a URL" detail="Offline structure checks" onClick={() => navigate('/url-scanner')} />
    </div></section>
  </>
}

function useDemoActivity(): ActivityRecord[] {
  return useSafetyActivity()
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
    if (!image.type.startsWith('image/')) { setError('Choose an image file.'); return }
    if (image.size > 10 * 1024 * 1024) { setError('Choose an image smaller than 10 MB.'); return }
    setOcrLoading(true)
    setError('')
    setOcrStatus('Reading text on this device…')
    try {
      const extracted = await extractTextFromImage(image, progress => setOcrStatus(`Reading text on this device… ${Math.round(progress * 100)}%`))
      if (!extracted.text) { setError('No readable text was found. Try a clearer screenshot.'); return }
      setText(extracted.text)
      setOcrStatus(`Text extracted on this device · ${Math.round(extracted.confidence)}% OCR confidence`)
      await scan(extracted.text, 'image')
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
    <div className="scanner-layout"><section className="panel scanner-input"><div className="input-tabs"><button className="active"><MessageSquare size={16} /> Message</button><button onClick={() => navigate('/url-scanner')}><Link2 size={16} /> URL Scanner</button><label className="input-tab-button"><Image size={16} /> {ocrLoading ? 'Reading…' : 'Upload image'}<input type="file" accept="image/*" onChange={event => void handleImage(event)} disabled={ocrLoading} /></label></div>
      <label htmlFor="scan-text">Paste suspicious content</label><textarea id="scan-text" value={text} onChange={e => setText(e.target.value)} placeholder="Paste an SMS, WhatsApp message, or financial alert…" />
      <div className="demo-strip"><span>Try a demo</span>{demos.map(([name, value]) => <button key={name} onClick={() => { setText(value); void scan(value) }}>{name}</button>)}</div>
      {ocrStatus && <div className="success-state" role="status">{ocrStatus}</div>}{error && <div className="error-state">{error}</div>}<button className="primary-btn full" disabled={loading || ocrLoading || !text.trim()} onClick={() => void scan()}>{loading ? 'Analyzing…' : 'Analyze for scams'}<ShieldCheck size={17} /></button>
      <small className="privacy-note"><LockKeyhole size={13} /> Image OCR runs in this browser. Rakshak stores derived safety results, not the uploaded image or raw message.</small>
    </section><section className="panel result-panel"><div className="panel-heading"><h2>Analysis</h2><span className="demo-tag">{analysisMode}</span></div>
      {!result ? <div className="empty-result"><div className="empty-ring"><ShieldCheck /></div><h3>Ready to scan</h3><p>Paste content or choose a scenario to inspect risk indicators.</p></div> : <Result result={result} />}
      {result && result.risk_level !== 'Safe' && <button className="primary-btn full" onClick={() => navigate('/upi', { state: { value: 'upi://pay?pa=verify-now@upi&pn=Unfamiliar%20Recipient&am=25000', recipientName: 'Unfamiliar recipient', amount: 25000, recipientFamiliar: false, communityReported: false } })}>Continue to payment safety <ChevronRight size={16} /></button>}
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

function UpiSafety() {
  const [value, setValue] = useState('')
  const [result, setResult] = useState<any>(null)
  const [countdown, setCountdown] = useState<number | null>(null)
  useEffect(() => { if (countdown === null || countdown <= 0) return; const id = window.setTimeout(() => setCountdown(countdown - 1), 1000); return () => window.clearTimeout(id) }, [countdown])
  const check = async (input = value) => { if (!input.trim()) return; try { const data = await postJson('/upi/check', { value: input }); setResult(data); if (data.risk_level !== 'Safe') setCountdown(60) } catch { setResult({ recipient_name: null, upi_id: input.includes('@') ? input : null, amount: null, risk_score: 68, risk_level: 'Suspicious', red_flags: ['Backend unavailable: verify manually'], explanation: 'Demo fallback. Rakshak cannot verify this recipient.', next_steps: ['Confirm through a trusted channel.', 'Do not enter any PIN or OTP.'] }); setCountdown(60) } }
  return <><PageTitle eyebrow="PAYMENT SAFETY" title="UPI Safety Checker" /><div className="upi-layout"><section className="panel"><span className="section-kicker">CHECK BEFORE YOU PAY</span><h2>Payment details</h2><label htmlFor="upi-value">UPI ID or payment URI</label><input id="upi-value" value={value} onChange={e => setValue(e.target.value)} placeholder="upi://pay?pa=merchant@upi&pn=Merchant&am=450" /><div className="upi-demos"><button onClick={() => { setValue('upi://pay?pa=sharma.kirana@upi&pn=Sharma%20Kirana&am=450'); void check('upi://pay?pa=sharma.kirana@upi&pn=Sharma%20Kirana&am=450') }}>Normal kirana payment</button><button onClick={() => { setValue('upi://pay?pa=refund-reward@upi&pn=Lottery%20Refund&am=25000'); void check('upi://pay?pa=refund-reward@upi&pn=Lottery%20Refund&am=25000') }}>Suspicious refund</button></div><button className="primary-btn full" disabled={!value.trim()} onClick={() => void check()}>Check payment risk <ChevronRight size={17} /></button><div className="danger-note"><LockKeyhole size={16} /><span>Never enter UPI PIN, OTP or banking passwords here.</span></div></section><section className="panel"><h2>Payment review</h2>{countdown !== null && countdown > 0 ? <div className="pause-panel"><div className="pause-ring">{countdown}</div><span>SAFETY PAUSE</span><h3>Take 60 seconds before paying</h3><p>This is a simulated pause. Rakshak does not control or freeze real UPI transactions.</p><button className="danger-btn" onClick={() => setCountdown(0)}>Cancel payment</button></div> : result ? <div className="upi-result"><div className={`upi-score ${result.risk_level.toLowerCase()}`}><strong>{result.risk_score}</strong><span>illustrative risk</span></div><dl><div><dt>Recipient</dt><dd>{result.recipient_name || 'Not identified'}</dd></div><div><dt>UPI ID</dt><dd>{result.upi_id || 'Not identified'}</dd></div><div><dt>Amount</dt><dd>{result.amount ? `₹${result.amount}` : 'Not provided'}</dd></div></dl><p>{result.explanation}</p><ul>{result.red_flags.map((flag: string) => <li key={flag}>{flag}</li>)}</ul></div> : <div className="empty-result"><CreditCard /><h3>Awaiting payment details</h3><p>Enter a UPI URI or ID to begin a simulated risk check.</p></div>}</section></div></>
}

function DigitalArrest() {
  const [started, setStarted] = useState(false)
  const trigger = async () => { setStarted(true); await postJson('/alerts', { title: 'Digital arrest threat reported', detail: 'Simulated parent alert triggered', severity: 'high' }).catch(() => undefined) }
  return <><PageTitle eyebrow="EMERGENCY SAFETY" title="Digital Arrest Safety Mode" /><section className="arrest-banner"><div className="arrest-icon"><Siren /></div><div><span>IF SOMEONE THREATENS ARREST</span><h2>Pause. End the call. Contact family.</h2></div>{started ? <span className="protected-badge"><ShieldCheck size={16} /> Guardian alerted</span> : <button className="danger-btn" onClick={() => void trigger()}><Bell size={16} /> Trigger demo alert</button>}</section>
    <div className="safety-grid"><section className="panel"><h2>Recognize the threat</h2>{['Calls claiming to be police or CBI','Threats of arrest or digital surveillance','Demands to stay isolated or on video','Pressure to transfer money immediately','Requests for OTP, PIN or bank details'].map(item => <div className="check-row" key={item}><AlertTriangle size={16} /><span>{item}</span></div>)}</section><section className="panel"><h2>Do this now</h2>{['End the call and do not continue the video session','Never transfer money under threats','Call a trusted family member','Verify claims through official government channels','Report to 1930 or cybercrime.gov.in'].map((item, i) => <div className="check-row safe" key={item}><span className="step-num">{i + 1}</span><span>{item}</span></div>)}</section></div>
  </>
}

function Guardian() {
  const [reviewed, setReviewed] = useState<string[]>([])
  const [notified, setNotified] = useState(false)
  const alerts = [{ id:'1', severity:'high', title:'Digital arrest threat detected', detail:'Aarav · CBI impersonation and payment pressure', time:'12 minutes ago' },{ id:'2', severity:'medium', title:'Unknown UPI recipient', detail:'Aarav · refund-reward@upi · ₹25,000', time:'1 hour ago' },{ id:'3', severity:'low', title:'Normal message cleared', detail:'Meera · no obvious warning signs', time:'3 hours ago' }]
  const notifyFamily = async () => { await postJson('/alerts', { title: 'Family safety check-in', detail: 'A guardian review was requested', severity: 'medium' }).catch(() => undefined); setNotified(true) }
  return <><PageTitle eyebrow="FAMILY GUARDIAN" title="Security alerts" action={<button className="primary-btn" disabled={notified} onClick={() => void notifyFamily()}><Bell size={16} /> {notified ? 'Family notified' : 'Notify family'}</button>} /><section className="panel"><div className="alert-list">{alerts.map(alert => <article className="guardian-alert" key={alert.id}><span className={`severity ${alert.severity}`}>{alert.severity}</span><div><h3>{alert.title}</h3><p>{alert.detail}</p><small>{alert.time}</small></div><button className="secondary-btn" disabled={reviewed.includes(alert.id)} onClick={() => setReviewed([...reviewed, alert.id])}>{reviewed.includes(alert.id) ? 'Reviewed' : 'Review'}</button></article>)}</div></section></>
}

function Community() {
  const [kind, setKind] = useState<'upi'|'phone'|'url'>('upi'); const [value, setValue] = useState(''); const [submitted, setSubmitted] = useState(false)
  const report = async () => { if (!value.trim()) return; await postJson('/reports', { kind, value }).catch(() => undefined); setSubmitted(true); setValue('') }
  return <><PageTitle eyebrow="COMMUNITY SHIELD" title="Threat Intelligence" /><div className="community-layout"><section className="panel"><h2>Report a suspicious indicator</h2><div className="segmented"><button className={kind==='upi'?'active':''} onClick={()=>setKind('upi')}>UPI ID</button><button className={kind==='phone'?'active':''} onClick={()=>setKind('phone')}>Phone</button><button className={kind==='url'?'active':''} onClick={()=>setKind('url')}>URL</button></div><label htmlFor="report-value">Indicator</label><input id="report-value" value={value} onChange={e=>setValue(e.target.value)} placeholder={kind==='upi'?'refund@upi':kind==='phone'?'+91 XXXXX XXXXX':'https://suspicious.example'} /><button className="primary-btn full" disabled={!value.trim()} onClick={()=>void report()}>Submit anonymous report</button>{submitted && <div className="success-state"><ShieldCheck size={16}/> Report submitted. Personal details are not displayed.</div>}</section><section className="panel"><h2>Active community warnings</h2><Threat value="electric-bill@upi" type="UPI" reports="146 reports" /><Threat value="bit.ly/verify-cbi" type="URL" reports="92 reports" /><Threat value="+91 98••• 42•••" type="Phone" reports="71 reports" /></section></div></>
}

function Threat({ value, type, reports }: { value:string;type:string;reports:string }) { return <div className="threat-row"><div className="threat-icon"><AlertTriangle size={16}/></div><div><strong>{value}</strong><small>{type} · Community warning</small></div><span>{reports}</span></div> }

function HistoryPage() { const [scanType, setScanType] = useState('All'); const rows=[['11 Dec, 10:42','Digital arrest scam','Dangerous','90'],['11 Dec, 09:18','Electricity bill','Suspicious','72'],['10 Dec, 18:05','Kirana payment','Safe','12'],['10 Dec, 14:31','UPI payment check','Suspicious','68']] as const; return <><PageTitle eyebrow="ACTIVITY LOG" title="History & Analytics"/><section className="history-stats"><article><span>Total scans</span><strong>18</strong></article><article><span>Dangerous</span><strong className="red-text">5</strong></article><article><span>Suspicious</span><strong className="amber-text">7</strong></article><article><span>Safe</span><strong className="green-text">6</strong></article></section><section className="panel"><div className="table-tools"><h2>Recent activity</h2><select value={scanType} onChange={e=>setScanType(e.target.value)}><option>All</option><option>Safe</option><option>Suspicious</option><option>Dangerous</option></select></div><div className="table-wrap"><table><thead><tr><th>Time</th><th>Type</th><th>Risk</th><th>Score</th></tr></thead><tbody>{rows.filter(r=>scanType==='All'||r[2]===scanType).map(row=><tr key={row[0]}><td>{row[0]}</td><td>{row[1]}</td><td><span className={`risk-label ${row[2].toLowerCase()}`}>{row[2]}</span></td><td>{row[3]}</td></tr>)}</tbody></table></div></section></> }

function Login({ initialMode = 'login' }: { initialMode?: 'login' | 'register' }) {
  const navigate = useNavigate()
  const location = useLocation()
  const [mode, setMode] = useState<'login' | 'register'>(initialMode)
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState<'Parent' | 'Guardian'>('Parent')
  const [error, setError] = useState('')
  const [resetMode, setResetMode] = useState(new URLSearchParams(location.search).has('reset'))
  const [recoveryMode, setRecoveryMode] = useState(false)
  const [confirmation, setConfirmation] = useState('')
  const usesSupabase = supabaseConfigured

  const submit = async () => {
    setError('')
    setConfirmation('')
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
        if (!result.data.session || !result.data.user) { setError('Account created. Check your email to confirm the account, then sign in.'); return }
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
      } else {
        const response = await postJson(mode === 'login' ? '/auth/login' : '/auth/register', { name, email, password, role })
        window.localStorage.setItem('rakshak-auth-token', response.token)
        window.localStorage.setItem('rakshak-user', JSON.stringify(response.user))
      }
      const destination = (location.state as { from?: string } | null)?.from || '/dashboard'
      navigate(destination, { replace: true })
    } catch (e) { setError(e instanceof Error ? e.message : 'Authentication failed') }
  }

  return <div className="login-wrap"><section className="login-card"><Brand /><h1>{resetMode ? 'Choose a new password' : recoveryMode ? 'Reset your password' : mode === 'login' ? 'Welcome back' : 'Create your family shield'}</h1><p>{resetMode ? 'Set a new password for your Rakshak account.' : recoveryMode ? 'We’ll email you a secure password reset link.' : mode === 'login' ? 'Sign in to protect your family across devices.' : 'Create an account to save checks and connect guardians.'}</p>{!usesSupabase && !API && <div className="local-disclaimer">Account service is not configured for this deployment. Add Supabase Auth variables or a deployed API before signing in.</div>}{!recoveryMode && !resetMode && <div className="segmented"><button className={mode === 'login' ? 'active' : ''} onClick={() => setMode('login')}>Sign in</button><button className={mode === 'register' ? 'active' : ''} onClick={() => setMode('register')}>Create account</button></div>}{error && <div className="error-state" role="alert">{error}</div>}{confirmation && <div className="success-state" role="status">{confirmation}</div>}<label>Email</label><input type="email" value={email} onChange={e => setEmail(e.target.value)} placeholder="you@example.com" autoComplete="email" />{mode === 'register' && !recoveryMode && !resetMode && <><label>Name</label><input value={name} onChange={e => setName(e.target.value)} placeholder="Full name" autoComplete="name" /><label>Role</label><select value={role} onChange={e => setRole(e.target.value as 'Parent' | 'Guardian')}><option>Parent</option><option>Guardian</option></select></>}{!recoveryMode && <><label>Password</label><input type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder={mode === 'login' && !resetMode ? 'Your password' : 'Minimum 8 characters'} autoComplete={resetMode ? 'new-password' : mode === 'login' ? 'current-password' : 'new-password'} /></>}{resetMode || recoveryMode ? <button className="primary-btn full" disabled={!usesSupabase || !email.trim() || (resetMode && password.length < 8)} onClick={() => void submit()}>{resetMode ? 'Update password' : 'Send reset link'}</button> : <button className="primary-btn full" disabled={(!usesSupabase && !API) || password.length < 8 || !email.trim() || (mode === 'register' && !name.trim())} onClick={() => void submit()}>{mode === 'login' ? 'Sign in' : 'Create family shield'}</button>}{usesSupabase && mode === 'login' && !recoveryMode && !resetMode && <button className="text-btn center" onClick={() => { setError(''); setConfirmation(''); setRecoveryMode(true) }}>Forgot password?</button>}{(recoveryMode || resetMode) && <button className="text-btn center" onClick={() => { setRecoveryMode(false); setResetMode(false) }}>Back to sign in</button>}<button className="text-btn center" onClick={() => navigate('/demo')}>Try limited demo</button></section></div>
}

function GuidedDemo() {
  const [scenario, setScenario] = useState('digital-arrest')
  const [result, setResult] = useState<ScanResult | null>(null)
  const scenarios = [
    { id: 'digital-arrest', label: 'Digital arrest', message: 'CBI cyber crime police is arresting you. Do not tell anyone and transfer ₹50,000 immediately. Stay on this video call.' },
    { id: 'electricity', label: 'Fake electricity bill', message: 'Your electricity connection will be disconnected today. Pay the urgent bill now through http://electric-bill-pay.example/UPI.' },
    { id: 'kirana', label: 'Normal Kirana payment', message: 'You paid ₹450 to Sharma Kirana Store. UPI transaction completed successfully.' },
  ]
  const selected = scenarios.find(item => item.id === scenario)!
  return <><PageTitle eyebrow="GUIDED DEMO · SAMPLE CONTENT" title="See Rakshak in action" /><section className="panel"><div className="segmented">{scenarios.map(item => <button key={item.id} className={scenario === item.id ? 'active' : ''} onClick={() => { setScenario(item.id); setResult(null) }}>{item.label}</button>)}</div><div className="demo-message"><span>INCOMING MESSAGE</span><p>{selected.message}</p><button className="primary-btn" onClick={() => setResult(analyzeMessage(selected.message))}>Analyze this message <ShieldCheck size={16} /></button></div>{result && <Result result={result} />}</section></>
}

function Landing() { const navigate=useNavigate(); return <main className="landing"><section className="landing-hero"><div className="landing-copy"><Brand/><span className="landing-kicker">FAMILY CYBER SAFETY</span><h1>Protect the people you love.</h1><p>Screen suspicious messages, pause risky payments, and keep a trusted guardian informed.</p><div className="landing-actions"><button className="primary-btn" onClick={()=>navigate('/login')}>Start protection</button><button className="secondary-btn" onClick={()=>navigate('/scanner')}>Try scam scanner</button></div></div><div className="landing-shield"><ShieldCheck size={86}/><strong>Rakshak shield active</strong><small>Demo security dashboard</small></div></section></main> }

export default function App() { return <BrowserRouter><AuthSessionBridge><Shell /></AuthSessionBridge></BrowserRouter> }

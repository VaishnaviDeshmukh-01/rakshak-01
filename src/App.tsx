import { useEffect, useState } from 'react'
import { BrowserRouter, NavLink, Route, Routes, useNavigate } from 'react-router-dom'
import {
  Activity, AlertTriangle, Bell, ChevronRight, CreditCard,
  History, Home, Image, Link2, LockKeyhole, LogOut, Menu, MessageSquare,
  ShieldCheck, Siren, Users, X,
} from 'lucide-react'
import './App.css'
import './landing.css'

const API = `${import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'}/api`

type ScanResult = {
  risk_score: number; risk_level: 'Safe' | 'Suspicious' | 'Dangerous'; category: string
  explanation: string; red_flags: string[]; psychological_techniques: string[]
  recommended_next_steps: string[]; mode?: string
}

async function postJson(path: string, body: object) {
  const response = await fetch(`${API}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
  const data = await response.json().catch(() => null)
  if (!response.ok) throw new Error(data?.detail || 'The safety service could not be reached.')
  return data
}

function Brand() {
  return <div className="brand"><span className="brand-mark"><ShieldCheck size={20} /></span><span>Rakshak</span></div>
}

function Sidebar({ open, close }: { open: boolean; close: () => void }) {
  const navigate = useNavigate()
  const items = [
    ['/', 'Overview', Home], ['/scanner', 'Scam Scanner', ShieldCheck], ['/upi', 'UPI Safety', CreditCard],
    ['/arrest', 'Digital Arrest', Siren], ['/guardian', 'Guardian Alerts', Bell], ['/community', 'Threat Intelligence', Activity],
    ['/history', 'History & Analytics', History], ['/family', 'Family & Settings', Users],
  ] as const
  return <>
    {open && <button className="scrim" aria-label="Close menu" onClick={close} />}
    <aside className={open ? 'sidebar open' : 'sidebar'}>
      <div className="sidebar-head"><Brand /><button className="icon-btn close-menu" onClick={close} aria-label="Close"><X size={18} /></button></div>
      <nav>
        {items.map(([path, label, Icon]) => <NavLink key={path} to={path} end={path === '/'} onClick={close}><Icon size={18} /><span>{label}</span></NavLink>)}
      </nav>
      <div className="guardian-card"><div className="guardian-avatar">MS</div><div><strong>Meera Sharma</strong><small><span className="online-dot" /> Family guardian</small></div></div>
      <button className="signout" onClick={() => { close(); navigate('/login') }}><LogOut size={17} /> Sign out</button>
    </aside>
  </>
}

function Shell() {
  const [menuOpen, setMenuOpen] = useState(false)
  return <div className="app-shell">
    <Sidebar open={menuOpen} close={() => setMenuOpen(false)} />
    <main className="main-area">
      <header className="topbar"><button className="icon-btn menu-btn" onClick={() => setMenuOpen(true)} aria-label="Open menu"><Menu size={20} /></button><Brand /><div className="top-actions"><button className="status-pill"><span /> Demo mode</button><button className="icon-btn" aria-label="Notifications" onClick={() => window.location.assign('/guardian')}><Bell size={18} /><span className="notification-dot" /></button><div className="avatar">AS</div></div></header>
      <div className="content"><Routes>
        <Route path="/" element={<Dashboard />} /><Route path="/scanner" element={<Scanner />} /><Route path="/upi" element={<UpiSafety />} />
        <Route path="/arrest" element={<DigitalArrest />} /><Route path="/guardian" element={<Guardian />} /><Route path="/community" element={<Community />} />
        <Route path="/history" element={<HistoryPage />} /><Route path="/family" element={<Family />} /><Route path="/landing" element={<Landing />} /><Route path="/login" element={<Login />} />
      </Routes></div>
    </main>
  </div>
}

function PageTitle({ eyebrow, title, action }: { eyebrow: string; title: string; action?: React.ReactNode }) {
  return <div className="page-title"><div><span>{eyebrow}</span><h1>{title}</h1></div>{action}</div>
}

function Dashboard() {
  const navigate = useNavigate()
  return <>
    <PageTitle eyebrow="MONDAY, 11 DECEMBER" title="Good morning, Aarav" action={<button className="primary-btn" onClick={() => navigate('/scanner')}><ShieldCheck size={17} /> Run a scan</button>} />
    <section className="metric-grid">
      <Metric icon={<ShieldCheck />} label="Protection status" value="Protected" detail="All safety checks active" tone="green" />
      <Metric icon={<Activity />} label="Scans this week" value="18" detail="5% from last week" tone="blue" />
      <Metric icon={<AlertTriangle />} label="Threats blocked" value="7" detail="3 require review" tone="amber" />
      <Metric icon={<Users />} label="Family members" value="3" detail="2 connected" tone="violet" />
    </section>
    <div className="dashboard-grid">
      <section className="panel risk-panel"><div className="panel-heading"><div><span className="section-kicker">WEEKLY SECURITY</span><h2>Risk overview</h2></div><button className="text-btn" onClick={() => navigate('/history')}>View report <ChevronRight size={15} /></button></div>
        <div className="chart-wrap"><div className="donut"><div><strong>18</strong><small>Total scans</small></div></div><div className="chart-legend"><Legend color="green" label="Safe" value="6" /><Legend color="amber" label="Suspicious" value="7" /><Legend color="red" label="Dangerous" value="5" /></div></div>
      </section>
      <section className="panel alerts-panel"><div className="panel-heading"><div><span className="section-kicker">LIVE ACTIVITY</span><h2>Recent alerts</h2></div><span className="count-badge">3</span></div>
        <AlertItem tone="red" title="Digital arrest threat" detail="Aarav · 12 minutes ago" /><AlertItem tone="amber" title="Unknown UPI recipient" detail="Aarav · 1 hour ago" /><AlertItem tone="green" title="Suspicious link cleared" detail="Meera · 3 hours ago" />
      </section>
    </div>
    <section className="quick-section"><div className="panel-heading"><div><span className="section-kicker">SAFETY TOOLS</span><h2>Quick actions</h2></div></div><div className="quick-grid">
      <Quick icon={<MessageSquare />} title="Check a message" detail="Text, URLs or screenshots" onClick={() => navigate('/scanner')} /><Quick icon={<CreditCard />} title="Check a payment" detail="UPI ID or payment URI" onClick={() => navigate('/upi')} /><Quick icon={<Siren />} title="Digital arrest mode" detail="Immediate safety guidance" onClick={() => navigate('/arrest')} />
    </div></section>
  </>
}

function Metric({ icon, label, value, detail, tone }: { icon: React.ReactNode; label: string; value: string; detail: string; tone: string }) { return <article className="metric"><div className={`metric-icon ${tone}`}>{icon}</div><div><span>{label}</span><strong>{value}</strong><small>{detail}</small></div></article> }
function Legend({ color, label, value }: { color: string; label: string; value: string }) { return <div className="legend"><span className={color} /><span>{label}</span><strong>{value}</strong></div> }
function AlertItem({ tone, title, detail }: { tone: string; title: string; detail: string }) { return <button className="alert-item"><span className={`alert-dot ${tone}`} /><div><strong>{title}</strong><small>{detail}</small></div><ChevronRight size={16} /></button> }
function Quick({ icon, title, detail, onClick }: { icon: React.ReactNode; title: string; detail: string; onClick: () => void }) { return <button className="quick-card" onClick={onClick}><div className="quick-icon">{icon}</div><div><strong>{title}</strong><span>{detail}</span></div><ChevronRight size={17} /></button> }

function Scanner() {
  const [text, setText] = useState('')
  const [result, setResult] = useState<ScanResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const scan = async (value = text) => { if (!value.trim()) return; setLoading(true); setError(''); try { setResult(await postJson('/scans', { text: value, media_type: 'text' })) } catch (e) { setError(e instanceof Error ? e.message : 'Scan failed') } finally { setLoading(false) } }
  const demos = [
    ['Digital arrest', 'CBI cyber crime police is arresting you. Do not tell anyone and transfer ₹50,000 immediately to verify. Stay on this video call.'],
    ['Electricity bill', 'Your electricity supply will be disconnected today. Pay the urgent bill now through http://electric-bill-pay.example/UPI.'],
    ['Normal payment', 'You paid ₹450 to Sharma Kirana Store. UPI transaction completed successfully.'],
  ]
  return <>
    <PageTitle eyebrow="AI SCAM DETECTION" title="Scam Scanner" />
    <div className="scanner-layout"><section className="panel scanner-input"><div className="input-tabs"><button className="active"><MessageSquare size={16} /> Message</button><button><Link2 size={16} /> URL</button><button><Image size={16} /> Image</button></div>
      <label htmlFor="scan-text">Paste suspicious content</label><textarea id="scan-text" value={text} onChange={e => setText(e.target.value)} placeholder="Paste a message, URL or describe a screenshot…" />
      <div className="demo-strip"><span>Try a demo</span>{demos.map(([name, value]) => <button key={name} onClick={() => { setText(value); void scan(value) }}>{name}</button>)}</div>
      {error && <div className="error-state">{error}</div>}<button className="primary-btn full" disabled={loading || !text.trim()} onClick={() => void scan()}>{loading ? 'Analyzing…' : 'Analyze for scams'}<ShieldCheck size={17} /></button>
      <small className="privacy-note"><LockKeyhole size={13} /> Content is analyzed for safety. No OTP or PIN is requested or stored.</small>
    </section><section className="panel result-panel"><div className="panel-heading"><h2>Analysis</h2><span className="demo-tag">DEMO SAFE</span></div>
      {!result ? <div className="empty-result"><div className="empty-ring"><ShieldCheck /></div><h3>Ready to scan</h3><p>Paste content or choose a scenario to inspect risk indicators.</p></div> : <Result result={result} />}
    </section></div>
  </>
}

function Result({ result }: { result: ScanResult }) {
  const tone = result.risk_level.toLowerCase()
  return <div className="scan-result"><div className={`risk-score ${tone}`}><div><strong>{result.risk_score}</strong><span>/100</span></div><small>{result.risk_level} risk</small></div><div className="result-copy"><span>SCAM CATEGORY</span><h3>{result.category}</h3><p>{result.explanation}</p></div>
    <div className="result-section"><h4>Red flags</h4><div className="tag-grid">{result.red_flags.map(flag => <span key={flag}><AlertTriangle size={13} />{flag}</span>)}</div></div>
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

function Family() { const [name,setName]=useState(''); const [inviteSent,setInviteSent]=useState(false); const invite=async()=>{await postJson('/family/invitations',{name}).catch(()=>undefined);setInviteSent(true)}; return <><PageTitle eyebrow="FAMILY SHIELD" title="Family & Settings"/><div className="settings-grid"><section className="panel"><div className="panel-heading"><h2>Family members</h2><span className="count-badge">3</span></div>{[['AS','Aarav Sharma','Parent','Protected'],['MS','Meera Sharma','Guardian','Online'],['RS','Rohan Sharma','Parent','Away']].map(([initial,name,role,status])=><div className="member-row" key={name}><div className="member-avatar">{initial}</div><div><strong>{name}</strong><small>{role}</small></div><span className="member-status"><span/> {status}</span></div>)}</section><section className="panel"><h2>Invite family member</h2><label htmlFor="invite-name">Name or email</label><input id="invite-name" value={name} onChange={e=>setName(e.target.value)} placeholder="family@example.com"/><button className="primary-btn full" disabled={!name.trim()} onClick={()=>void invite()}>Send secure invitation</button>{inviteSent&&<div className="success-state"><ShieldCheck size={16}/> Demo invitation prepared. No email was sent.</div>}</section></div></> }

function Login() { const navigate=useNavigate(); const [mode,setMode]=useState<'login'|'register'>('login'); const [name,setName]=useState('Aarav Sharma'); const [email,setEmail]=useState('parent@example.com'); const [password,setPassword]=useState(''); const [role,setRole]=useState<'Parent'|'Guardian'>('Parent'); const [error,setError]=useState(''); const submit=async()=>{setError(''); try {await postJson(mode==='login'?'/auth/login':'/auth/register',{name,email,password,role});navigate('/')}catch(e){setError(e instanceof Error?e.message:'Authentication failed')}}; return <div className="login-wrap"><section className="login-card"><Brand/><h1>{mode==='login'? 'Protect your family':'Create your family shield'}</h1><p>{mode==='login'? 'Sign in to your Rakshak account.':'Register a local demo account.'}</p><div className="segmented"><button className={mode==='login'?'active':''} onClick={()=>setMode('login')}>Sign in</button><button className={mode==='register'?'active':''} onClick={()=>setMode('register')}>Register</button></div>{error&&<div className="error-state">{error}</div>}<label>Email</label><input value={email} onChange={e=>setEmail(e.target.value)} placeholder="you@example.com"/> {mode==='register'&&<><label>Name</label><input value={name} onChange={e=>setName(e.target.value)} placeholder="Full name"/><label>Role</label><select value={role} onChange={e=>setRole(e.target.value as 'Parent'|'Guardian')}><option>Parent</option><option>Guardian</option></select></>}<label>Password</label><input type="password" value={password} onChange={e=>setPassword(e.target.value)} placeholder="Minimum 8 characters"/><button className="primary-btn full" disabled={password.length<8} onClick={()=>void submit()}>{mode==='login'? 'Sign in':'Create account'}</button><button className="text-btn center" onClick={()=>navigate('/')}>Continue to demo dashboard</button></section></div> }

function Landing() { const navigate=useNavigate(); return <main className="landing"><section className="landing-hero"><div className="landing-copy"><Brand/><span className="landing-kicker">FAMILY CYBER SAFETY</span><h1>Protect the people you love.</h1><p>Screen suspicious messages, pause risky payments, and keep a trusted guardian informed.</p><div className="landing-actions"><button className="primary-btn" onClick={()=>navigate('/login')}>Start protection</button><button className="secondary-btn" onClick={()=>navigate('/scanner')}>Try scam scanner</button></div></div><div className="landing-shield"><ShieldCheck size={86}/><strong>Rakshak shield active</strong><small>Demo security dashboard</small></div></section></main> }

export default function App() { return <BrowserRouter><Shell /></BrowserRouter> }

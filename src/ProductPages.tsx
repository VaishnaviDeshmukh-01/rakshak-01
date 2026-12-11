import { useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { Activity, AlertTriangle, ArrowRight, Bell, Check, ChevronRight, CreditCard, ExternalLink, LockKeyhole, MessageSquare, ShieldAlert, ShieldCheck, Siren, Users, X } from 'lucide-react'
import { addDemoActivity, getDemoActivity, subscribeDemoActivity, updateDemoActivity, type ActivityRecord } from './demoStore'
import { analyzeMessage, checkPayment, type PaymentInput, type PaymentResult, type ScanResult } from './safety'

const API_ORIGIN = import.meta.env.VITE_API_URL?.replace(/\/$/, '')

async function postApi(path: string, body: object) {
  if (!API_ORIGIN) return null
  const response = await fetch(`${API_ORIGIN}/api${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  const data = await response.json().catch(() => null)
  if (!response.ok) throw new Error(data?.detail || 'Safety service unavailable')
  return data
}

function useActivity() {
  const [activity, setActivity] = useState<ActivityRecord[]>(() => getDemoActivity())
  useEffect(() => subscribeDemoActivity(() => setActivity(getDemoActivity())), [])
  return activity
}

function Heading({ eyebrow, title, action }: { eyebrow: string; title: string; action?: React.ReactNode }) {
  return <div className="page-title"><div><span>{eyebrow}</span><h1>{title}</h1></div>{action}</div>
}

type UpiRouteState = Partial<PaymentInput> & { recipientName?: string; amount?: number }

export function UpiSafetyPage() {
  const location = useLocation()
  const routeState = location.state as UpiRouteState | null
  const [value, setValue] = useState(routeState?.value || '')
  const [recipientName, setRecipientName] = useState(routeState?.recipientName || '')
  const [amount, setAmount] = useState(routeState?.amount ? String(routeState.amount) : '')
  const [recipientFamiliar, setRecipientFamiliar] = useState(routeState?.recipientFamiliar ?? false)
  const [communityReported, setCommunityReported] = useState(routeState?.communityReported ?? false)
  const [result, setResult] = useState<PaymentResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [mode, setMode] = useState(API_ORIGIN ? 'API configured' : 'Local rule-based demo')
  const [error, setError] = useState('')
  const [pauseActive, setPauseActive] = useState(false)
  const [remaining, setRemaining] = useState(60)
  const [pauseMessage, setPauseMessage] = useState('')
  const [guardianNotified, setGuardianNotified] = useState(false)

  useEffect(() => {
    if (!pauseActive || remaining <= 0) return
    const timer = window.setTimeout(() => setRemaining(value => Math.max(0, value - 1)), 1000)
    return () => window.clearTimeout(timer)
  }, [pauseActive, remaining])

  const makeInput = (overrides?: Partial<PaymentInput>): PaymentInput => ({
    value,
    recipientName,
    amount: amount.trim() && Number.isFinite(Number(amount)) ? Number(amount) : undefined,
    recipientFamiliar,
    communityReported,
    ...overrides,
  })

  const runCheck = async (input: PaymentInput = makeInput()) => {
    if (!input.value.trim()) return
    setLoading(true)
    setError('')
    setPauseMessage('')
    setGuardianNotified(false)
    const localResult = checkPayment(input)
    let checked = localResult
    if (API_ORIGIN) {
      try {
        checked = await postApi('/upi/check', {
          value: input.value,
          recipient_name: input.recipientName,
          amount: input.amount,
          recipient_familiar: input.recipientFamiliar,
          community_reported: input.communityReported,
        }) as PaymentResult || localResult
        setMode('Configured API · illustrative check')
      } catch {
        setError('API unavailable. Used the local rule-based screen; verify the recipient independently.')
        setMode('Local rule-based fallback')
      }
    } else {
      setMode('Local rule-based demo')
    }
    setResult(checked)
    addDemoActivity({
      kind: 'payment',
      title: 'UPI payment safety check',
      detail: `${checked.risk_level} · illustrative score ${checked.risk_score}/100`,
      risk_level: checked.risk_level,
      risk_score: checked.risk_score,
    })
    setPauseActive(checked.risk_score >= 60)
    setRemaining(60)
    setLoading(false)
  }

  const notifyGuardian = async () => {
    const details = `A risky payment check scored ${result?.risk_score ?? 0}/100. Review with your family before proceeding.`
    addDemoActivity({ kind: 'alert', title: 'Payment safety pause requested', detail: details, severity: 'high' })
    await postApi('/alerts', { title: 'Payment safety pause requested', detail: details, severity: 'high' }).catch(() => null)
    setGuardianNotified(true)
    setPauseMessage(API_ORIGIN ? 'Guardian alert sent to the configured demo API and saved on this device.' : 'Guardian alert saved in this browser only (demo mode).')
  }

  const stopPayment = () => {
    setPauseActive(false)
    addDemoActivity({ kind: 'alert', title: 'Simulated payment stopped', detail: 'The Rakshak safety simulation was cancelled. No real payment was sent.', severity: 'medium' })
    setPauseMessage('Stopped in the Rakshak simulation. No real payment was sent or blocked.')
  }

  const selectPayment = (input: PaymentInput) => {
    setValue(input.value)
    setRecipientName(input.recipientName || '')
    setAmount(input.amount === undefined ? '' : String(input.amount))
    setRecipientFamiliar(input.recipientFamiliar)
    setCommunityReported(input.communityReported)
    void runCheck(input)
  }

  const progress = ((60 - remaining) / 60) * 100
  return <>
    <Heading eyebrow="PAYMENT SAFETY · SIMULATION ONLY" title="UPI safety check" />
    <div className="upi-layout">
      <section className="panel payment-form">
        <p className="safety-callout"><ShieldAlert size={18} /><strong>Stop. Verify the recipient. Never share your UPI PIN or OTP.</strong></p>
        <label htmlFor="payment-value">UPI ID or payment URI</label>
        <input id="payment-value" value={value} onChange={event => setValue(event.target.value)} placeholder="merchant@upi or upi://pay?..." />
        <label htmlFor="recipient-name">Recipient name (optional)</label>
        <input id="recipient-name" value={recipientName} onChange={event => setRecipientName(event.target.value)} placeholder="Name shown in your payment app" />
        <label htmlFor="payment-amount">Payment amount (INR)</label>
        <input id="payment-amount" type="number" min="0" step="0.01" value={amount} onChange={event => setAmount(event.target.value)} placeholder="0.00" />
        <label className="choice-row"><input type="checkbox" checked={recipientFamiliar} onChange={event => setRecipientFamiliar(event.target.checked)} /><span>This is a recipient I have paid before</span></label>
        <label className="choice-row"><input type="checkbox" checked={communityReported} onChange={event => setCommunityReported(event.target.checked)} /><span>This recipient appears in a community warning</span></label>
        <div className="scenario-shortcuts">
          <span>Try a clearly labelled demo</span>
          <button onClick={() => selectPayment({ value: 'upi://pay?pa=sharma.kirana@upi&pn=Sharma%20Kirana&am=450', recipientName: 'Sharma Kirana', amount: 450, recipientFamiliar: true, communityReported: false })}>Familiar Kirana · ₹450</button>
          <button onClick={() => selectPayment({ value: 'upi://pay?pa=verify-now@upi&pn=Unknown%20Recipient&am=50000', recipientName: 'Unknown recipient', amount: 50000, recipientFamiliar: false, communityReported: false })}>Unknown recipient · ₹50,000</button>
          <button onClick={() => selectPayment({ value: 'upi://pay?pa=electricity-reconnect@upi&pn=Electricity%20Reconnect&am=25000', recipientName: 'Electricity reconnect', amount: 25000, recipientFamiliar: false, communityReported: false })}>Fake bill warning</button>
        </div>
        {error && <div className="error-state" role="status">{error}</div>}
        <button className="primary-btn full" disabled={loading || !value.trim()} onClick={() => void runCheck()}>{loading ? 'Checking risk…' : 'Check payment risk'} <ChevronRight size={16} /></button>
        <small className="privacy-note"><LockKeyhole size={13} /> Never enter an OTP, UPI PIN, or banking password. {mode}</small>
      </section>

      <section className="panel payment-result" aria-live="polite">
        <div className="panel-heading"><div><span className="section-kicker">ILLUSTRATIVE SCREENING</span><h2>Payment review</h2></div><span className="demo-tag">{mode}</span></div>
        {pauseActive && result ? <div className="safety-pause" role="alert">
          <div className="pause-score"><span>{result.risk_score}</span><small>risk / 100</small></div>
          <div className="pause-timer" style={{ background: `conic-gradient(#42d7b1 ${progress}%, #294556 ${progress}% 100%)` }}><div><strong>{String(remaining).padStart(2, '0')}</strong><small>seconds</small></div></div>
          <span className="pause-label">60-SECOND SAFETY PAUSE</span>
          <h3>Stop and verify before sending</h3>
          <p>{result.red_flags.join(' · ') || 'This check found risk indicators.'}</p>
          <p className="simulation-note">This is a simulation. Rakshak cannot intercept or freeze a real UPI payment.</p>
          <div className="pause-actions"><button className="danger-btn" onClick={stopPayment}><X size={15} /> Stop this payment</button><button className="primary-btn" disabled={guardianNotified} onClick={() => void notifyGuardian()}><Bell size={15} /> {guardianNotified ? 'Guardian notified' : 'Notify my guardian'}</button></div>
          {pauseMessage && <div className="success-state" role="status">{pauseMessage}</div>}
        </div> : result ? <div className="payment-summary">
          <div className={`risk-score ${result.risk_level.toLowerCase()}`}><div><strong>{result.risk_score}</strong><span>/100</span></div><small>{result.risk_level} · illustrative</small></div>
          <dl><div><dt>Recipient</dt><dd>{result.recipient_name || recipientName || 'Not identified'}</dd></div><div><dt>UPI ID</dt><dd>{result.upi_id || 'Not identified'}</dd></div><div><dt>Amount</dt><dd>{result.amount ? `₹${result.amount}` : 'Not entered'}</dd></div></dl>
          <ul>{result.red_flags.length ? result.red_flags.map(flag => <li key={flag}>{flag}</li>) : <li>No obvious warning signal was found. This is not a safety guarantee.</li>}</ul>
          <p>{result.explanation}</p>
          {pauseMessage && <div className="success-state" role="status">{pauseMessage}</div>}
        </div> : <div className="empty-result"><CreditCard /><h3>Review before you pay</h3><p>Enter payment details or choose a demo scenario. Rakshak will not ask for your PIN or OTP.</p></div>}
      </section>
    </div>
  </>
}

export function GuardianPage() {
  const activity = useActivity()
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const alerts = activity.filter(item => item.kind === 'alert' && !item.dismissed)
  const relatedActivity = activity.filter(item => item.kind === 'scan' || item.kind === 'payment').slice(0, 4)
  const markReviewed = (item: ActivityRecord) => updateDemoActivity(item.id, { reviewed: true })
  const dismiss = (item: ActivityRecord) => updateDemoActivity(item.id, { dismissed: true })

  return <>
    <Heading eyebrow="FAMILY GUARDIAN · BROWSER-LOCAL DEMO" title="Guardian protection" />
    <section className="guardian-overview"><div className="guardian-person"><div className="member-avatar">AS</div><div><strong>Parent profile</strong><small>Demo profile · same browser</small></div><span className="member-status"><span /> Connected locally</span></div><div className="guardian-person"><div className="member-avatar">MS</div><div><strong>Guardian profile</strong><small>Demo profile · same browser</small></div><span className="member-status"><span /> Connected locally</span></div></section>
    <section className="panel guardian-alerts"><div className="panel-heading"><div><span className="section-kicker">NOT REALTIME · THIS DEVICE ONLY</span><h2>Family alerts</h2></div><span className="count-badge">{alerts.length}</span></div>
      {alerts.map(item => <article className="guardian-alert" key={item.id}><span className={`severity ${item.severity || 'medium'}`}>{item.severity || 'medium'}</span><div className="guardian-alert-copy"><h3>{item.title}</h3><p>{item.detail}</p><small>{new Date(item.timestamp).toLocaleString()}</small>{item.reviewed && <span className="reviewed-label"><Check size={13} /> Reviewed</span>}{selectedId === item.id && <p className="alert-expanded">This local demo alert was created by a safety action in this browser. It does not notify a real person unless a backend integration is configured.</p>}</div><div className="alert-controls"><button className="secondary-btn" onClick={() => setSelectedId(selectedId === item.id ? null : item.id)}>{selectedId === item.id ? 'Hide details' : 'Details'}</button><button className="secondary-btn" onClick={() => markReviewed(item)} disabled={item.reviewed}>Mark reviewed</button><button className="text-btn" onClick={() => dismiss(item)} aria-label={`Dismiss ${item.title}`}><X size={15} /> Dismiss</button></div></article>)}
      {alerts.length === 0 && <div className="empty-dashboard"><Bell size={22} /><strong>No active family alerts</strong><span>When a demo safety pause sends an alert, it will appear here on this device.</span></div>}
    </section>
    <section className="panel related-activity"><div className="panel-heading"><div><span className="section-kicker">RECENT CHECKS</span><h2>Family activity</h2></div><span className="demo-tag">LOCAL DEMO</span></div>
      {relatedActivity.map(item => <div className="activity-row" key={item.id}><span className={`risk-label ${(item.risk_level || 'Safe').toLowerCase()}`}>{item.risk_level}</span><strong>{item.title}</strong><small>{item.detail}</small><time>{new Date(item.timestamp).toLocaleString()}</time></div>)}
      {relatedActivity.length === 0 && <p className="empty-activity">No scan or payment activity recorded on this device yet.</p>}
    </section>
  </>
}

export function DigitalArrestPage() {
  const [message, setMessage] = useState('')
  const [analysis, setAnalysis] = useState<ScanResult | null>(null)
  const [alertCreated, setAlertCreated] = useState(false)
  const checkSituation = () => {
    setAlertCreated(false)
    setAnalysis(analyzeMessage(message))
  }
  const alertGuardian = () => {
    if (!analysis) return
    addDemoActivity({ kind: 'alert', title: 'Digital arrest safety check requested', detail: `${analysis.risk_level} · family should review the situation`, severity: 'high' })
    void postApi('/alerts', { title: 'Digital arrest safety check requested', detail: `${analysis.risk_level} · family review requested`, severity: 'high' }).catch(() => null)
    setAlertCreated(true)
  }
  return <>
    <Heading eyebrow="EMERGENCY SAFETY · DEMO MODE" title="Someone Claims You’re Under Investigation? Stop and Verify." />
    <section className="arrest-banner"><div className="arrest-icon"><Siren /></div><div><span>TAKE A BREATH. YOU DO NOT HAVE TO ACT ALONE.</span><h2>Do not transfer money under threats.</h2><p>Real authorities do not demand money through video calls.</p></div></section>
    <div className="digital-arrest-grid"><section className="panel arrest-checker"><span className="section-kicker">INTERACTIVE SITUATION CHECKER</span><h2>What did they tell you?</h2><p>Paste a message or describe the call. Rakshak will screen the words for common pressure tactics.</p><textarea value={message} onChange={event => setMessage(event.target.value)} placeholder="Example: A caller said they were CBI and demanded money to avoid arrest…" aria-label="Describe the suspicious message or call" /><div className="situation-examples"><button onClick={() => setMessage('CBI police says I am under investigation. Stay on video call, do not tell family, and transfer money immediately.')}>Use a sample threat</button><button onClick={() => setMessage('A police officer called to confirm a public meeting time.')}>Use a normal sample</button></div><button className="primary-btn" disabled={!message.trim()} onClick={checkSituation}>Check this situation <ShieldCheck size={16} /></button>
      {analysis && <div className="situation-result"><div className={`risk-score ${analysis.risk_level.toLowerCase()}`}><div><strong>{analysis.risk_score}</strong><span>/100</span></div><small>{analysis.risk_level}</small></div><h3>{analysis.category}</h3><p>{analysis.explanation}</p><ul>{analysis.red_flags.map(flag => <li key={flag}>{flag}</li>)}</ul><button className="secondary-btn" onClick={alertGuardian} disabled={alertCreated}><Bell size={15} /> {alertCreated ? 'Guardian alert saved' : 'Notify my guardian'}</button>{alertCreated && <p className="local-disclaimer">Saved in this browser only. Realtime family delivery is not configured.</p>}</div>}
    </section><section className="panel arrest-guidance"><span className="section-kicker">IF YOU FEEL PRESSURED</span><h2>Six safe next steps</h2>{['Do not transfer money.', 'Never share OTPs or UPI PINs.', 'End suspicious calls.', 'Contact a trusted family member.', 'Verify claims through official channels.', 'Report cyber financial fraud through official Indian channels.'].map((step, index) => <div className="check-row safe" key={step}><span className="step-num">{index + 1}</span><span>{step}</span></div>)}<a className="official-link" href="https://cybercrime.gov.in/" target="_blank" rel="noreferrer">India cybercrime reporting portal <ExternalLink size={14} /></a><a className="official-link" href="tel:1930">Call 1930 to report financial cyber fraud</a></section></div>
  </>
}

export function CommunityPage() {
  const activity = useActivity()
  const [kind, setKind] = useState<'upi' | 'phone' | 'url'>('upi')
  const [value, setValue] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const reports = activity.filter(item => item.kind === 'report')
  const submitReport = async () => {
    const normalized = value.trim()
    if (!normalized) return
    if (kind === 'upi' && !normalized.includes('@')) { setMessage('Enter a UPI ID such as name@bank.'); return }
    if (kind === 'phone' && normalized.replace(/\D/g, '').length < 10) { setMessage('Enter a valid phone number.'); return }
    if (kind === 'url' && !/^https?:\/\//i.test(normalized)) { setMessage('Enter a full URL starting with http:// or https://.'); return }
    setBusy(true)
    setMessage('')
    try {
      await postApi('/reports', { kind, value: normalized }).catch(() => null)
      const duplicate = reports.some(item => item.detail.toLowerCase() === `${kind}: ${normalized}`.toLowerCase())
      if (!duplicate) addDemoActivity({ kind: 'report', title: 'Community indicator report', detail: `${kind}: ${normalized}` })
      setValue('')
      setMessage(duplicate ? 'This indicator is already recorded in this browser.' : 'Demo report saved locally. It is not shared with a community feed.')
    } finally {
      setBusy(false)
    }
  }
  return <>
    <Heading eyebrow="THREAT INTELLIGENCE · LOCAL DEMO" title="Community reports" />
    <div className="community-layout"><section className="panel"><h2>Report a suspicious indicator</h2><p className="local-disclaimer">No shared community service is configured. Reports made here stay in this browser and are not represented as global warnings.</p><div className="segmented"><button className={kind === 'upi' ? 'active' : ''} onClick={() => setKind('upi')}>UPI ID</button><button className={kind === 'phone' ? 'active' : ''} onClick={() => setKind('phone')}>Phone</button><button className={kind === 'url' ? 'active' : ''} onClick={() => setKind('url')}>URL</button></div><label htmlFor="community-value">Indicator</label><input id="community-value" value={value} onChange={event => setValue(event.target.value)} placeholder={kind === 'upi' ? 'merchant@bank' : kind === 'phone' ? '+91 98XXXXXX00' : 'https://example.com'} /><button className="primary-btn full" disabled={busy || !value.trim()} onClick={() => void submitReport()}>{busy ? 'Saving…' : 'Save local demo report'}</button>{message && <div className="success-state" role="status">{message}</div>}</section>
      <section className="panel"><div className="panel-heading"><div><span className="section-kicker">THIS BROWSER ONLY</span><h2>Recorded indicators</h2></div><span className="count-badge">{reports.length}</span></div>{reports.map(report => <div className="threat-row" key={report.id}><div className="threat-icon"><AlertTriangle size={16} /></div><div><strong>{report.detail}</strong><small>Local demo report · {new Date(report.timestamp).toLocaleString()}</small></div></div>)}{reports.length === 0 && <div className="empty-dashboard"><ShieldCheck size={22} /><strong>No reports recorded here</strong><span>There is no global threat feed connected to this demo.</span></div>}</section></div>
  </>
}

export function GuidedDemoPage() {
  const navigate = useNavigate()
  const [scenarioId, setScenarioId] = useState('digital-arrest')
  const [result, setResult] = useState<ScanResult | null>(null)
  const scenarios = [
    {
      id: 'digital-arrest', label: 'Digital arrest scam', tag: 'Dangerous',
      message: 'CBI cyber crime police is arresting you. Do not tell anyone and transfer ₹50,000 immediately. Stay on this video call.',
      payment: { value: 'upi://pay?pa=verify-now@upi&pn=Unknown%20Recipient&am=50000', recipientName: 'Unknown recipient', amount: 50000, recipientFamiliar: false, communityReported: false },
    },
    {
      id: 'electricity', label: 'Fake electricity bill', tag: 'Suspicious',
      message: 'Your electricity connection will be disconnected today. Pay the urgent bill now through http://electric-bill-pay.example/UPI.',
      payment: { value: 'upi://pay?pa=electricity-reconnect@upi&pn=Electricity%20Reconnect&am=25000', recipientName: 'Electricity reconnect', amount: 25000, recipientFamiliar: false, communityReported: false },
    },
    {
      id: 'kirana', label: 'Normal Kirana payment', tag: 'Safe',
      message: 'You paid ₹450 to Sharma Kirana Store. UPI transaction completed successfully.',
      payment: { value: 'upi://pay?pa=sharma.kirana@upi&pn=Sharma%20Kirana&am=450', recipientName: 'Sharma Kirana', amount: 450, recipientFamiliar: true, communityReported: false },
    },
  ] as const
  const scenario = scenarios.find(item => item.id === scenarioId)!
  const runScenario = () => {
    const analysis = analyzeMessage(scenario.message)
    setResult(analysis)
    addDemoActivity({ kind: 'scan', title: analysis.category, detail: `${analysis.risk_level} · ${analysis.risk_score}/100 · Guided demo`, risk_level: analysis.risk_level, risk_score: analysis.risk_score })
  }
  const continueToPayment = () => navigate('/upi', { state: scenario.payment })

  return <>
    <Heading eyebrow="GUIDED DEMO · REPRODUCIBLE SAMPLE SCENARIOS" title="Experience the Rakshak safety flow" />
    <section className="demo-scenario-tabs" aria-label="Choose a demo scenario">{scenarios.map(item => <button key={item.id} className={scenarioId === item.id ? 'active' : ''} onClick={() => { setScenarioId(item.id); setResult(null) }}><span>{item.tag}</span><strong>{item.label}</strong></button>)}</section>
    <div className="guided-demo-grid"><section className="panel demo-incoming"><span className="section-kicker">STEP 1 · MESSAGE ARRIVES</span><div className="message-bubble"><MessageSquare size={17} /><p>{scenario.message}</p></div><button className="primary-btn" onClick={runScenario}><Activity size={16} /> Analyze suspicious message</button><small>Sample scenario only. No real message is sent or collected.</small></section>
      <section className="panel demo-analysis"><span className="section-kicker">STEP 2 · RISK SCREEN</span>{result ? <><div className={`risk-score ${result.risk_level.toLowerCase()}`}><div><strong>{result.risk_score}</strong><span>/100</span></div><small>{result.risk_level}</small></div><h2>{result.category}</h2><p>{result.explanation}</p><div className="tag-grid">{result.red_flags.map(flag => <span key={flag}><AlertTriangle size={13} />{flag}</span>)}</div><div className="next-steps"><h4>Recommended next step</h4>{result.recommended_next_steps.slice(0, 2).map(step => <div key={step}><ShieldCheck size={15} /><span>{step}</span></div>)}</div><button className="primary-btn full" onClick={continueToPayment}>Continue to payment safety <ArrowRight size={16} /></button></> : <div className="empty-result"><ShieldCheck /><h3>Ready when you are</h3><p>Choose a scenario and run the sample message through Rakshak’s local rule-based screen.</p></div>}</section></div>
    <section className="workflow-steps" aria-label="Rakshak workflow"><span className={result ? 'complete' : 'current'}>1 <small>Message</small></span><i /><span className={result ? 'current' : ''}>2 <small>Analysis</small></span><i /><span>3 <small>Payment pause</small></span><i /><span>4 <small>Guardian review</small></span></section>
  </>
}

export function LandingPage() {
  const navigate = useNavigate()
  return <main className="landing-page">
    <header className="landing-nav"><a className="landing-brand" href="/" onClick={event => { event.preventDefault(); navigate('/') }}><span className="brand-mark"><ShieldCheck size={19} /></span>Rakshak</a><nav aria-label="Main"><a href="#protection">Protection</a><a href="#how-it-works">How it works</a><a href="#family-guardian">Family shield</a></nav><button className="landing-nav-action" onClick={() => navigate('/dashboard')}>Open dashboard <ChevronRight size={15} /></button></header>
    <section className="landing-hero-product"><div className="hero-copy"><span className="landing-kicker">FAMILY CYBER SAFETY SHIELD</span><h1>Protect Your Family From Digital Scams Before It’s Too Late.</h1><p>Rakshak detects suspicious messages, warns against risky payments, and connects families through intelligent cyber safety alerts.</p><div className="landing-actions"><button className="primary-btn" onClick={() => navigate('/dashboard')}>Explore Protection <ArrowRight size={16} /></button><button className="secondary-btn" onClick={() => navigate('/demo')}>Try Live Demo</button></div><small><LockKeyhole size={13} /> Clear guidance. No financial credentials collected.</small></div>
      <div className="product-preview" aria-label="Rakshak dashboard preview"><div className="preview-top"><span><i /> RAKSHAK SHIELD</span><span>FAMILY OVERVIEW · DEMO</span></div><div className="preview-status"><span className="preview-shield"><ShieldCheck size={23} /></span><div><small>Protection state</small><strong>Ready to review</strong></div><span className="preview-demo">SAMPLE DATA</span></div><div className="preview-flow"><div className="preview-message"><span>INCOMING MESSAGE</span><p>“Your account will be blocked. Verify KYC now.”</p><div className="preview-risk"><strong>84</strong><span>HIGH RISK</span></div></div><div className="preview-alert"><ShieldAlert size={18} /><div><strong>Pause before payment</strong><small>Verify with someone you trust.</small></div></div><div className="preview-guardian"><span className="member-avatar">MS</span><div><strong>Guardian alert ready</strong><small>Demo notification · local to device</small></div><Check size={16} /></div></div></div>
    </section>
    <section className="landing-features" id="protection"><div className="landing-section-heading"><span>THREE LAYERS OF FAMILY PROTECTION</span><h2>Make the risky moment easier to recognize.</h2></div><div className="feature-row"><article><span><MessageSquare /></span><h3>Understand the message</h3><p>Spot pressure, impersonation, suspicious links, and requests for codes before acting.</p><button onClick={() => navigate('/scanner')}>Open scam scanner <ArrowRight size={14} /></button></article><article><span><CreditCard /></span><h3>Pause a risky payment</h3><p>Review recipient details and take a 60-second pause in the Rakshak safety simulation.</p><button onClick={() => navigate('/upi')}>Check a payment <ArrowRight size={14} /></button></article><article><span><Users /></span><h3>Bring in family</h3><p>Save a local demo alert for a trusted guardian to review on this device.</p><button onClick={() => navigate('/guardian')}>Open guardian view <ArrowRight size={14} /></button></article></div></section>
    <section className="how-section" id="how-it-works"><div className="landing-section-heading"><span>HOW RAKSHAK WORKS</span><h2>From uncertainty to a safer next step.</h2></div><div className="how-steps"><div><b>01</b><strong>Share the suspicious message</strong><p>Paste a text, payment request, or URL into the scanner.</p></div><div><b>02</b><strong>Review the warning signs</strong><p>See the language and patterns that raised the illustrative risk score.</p></div><div><b>03</b><strong>Pause and verify</strong><p>Use a simulated 60-second pause before deciding what to do.</p></div><div><b>04</b><strong>Involve a guardian</strong><p>Record a local alert for family review in the guided demo.</p></div></div></section>
    <section className="protection-pair" id="family-guardian"><article className="protection-panel arrest-protection"><span><Siren size={19} /> DIGITAL ARREST MODE</span><h2>Someone Claims You’re Under Investigation? Stop and Verify.</h2><p>Real authorities do not demand money through video calls. End suspicious calls, contact someone you trust, and verify through official channels.</p><button className="secondary-btn" onClick={() => navigate('/arrest')}>Open safety mode <ArrowRight size={15} /></button></article><article className="protection-panel family-protection"><span><Bell size={18} /> FAMILY GUARDIAN</span><h2>Make it easier to ask for a second opinion.</h2><p>Rakshak puts a clear, reviewable safety alert into the family demo flow. Realtime delivery requires a configured backend.</p><button className="secondary-btn" onClick={() => navigate('/guardian')}>View guardian alerts <ArrowRight size={15} /></button></article></section>
    <section className="different-section"><span>BUILT FOR THE MOMENT THAT MATTERS</span><p>Rakshak explains why something looks risky and what to do next. It is a screening aid, not a guarantee, a payment blocker, or a substitute for official verification.</p></section>
    <section className="landing-final"><div><span>START WITH A SAMPLE SCENARIO</span><h2>Try the whole safety flow, step by step.</h2></div><button className="primary-btn" onClick={() => navigate('/demo')}>Launch guided demo <ArrowRight size={16} /></button></section>
    <footer className="landing-footer"><span>Rakshak · Family Cyber Safety Shield</span><span>Demo data is local to this browser. Never share your UPI PIN or OTP.</span></footer>
  </main>
}

export function HistoryPage() {
  const activity = useActivity()
  const [filter, setFilter] = useState('All')
  const visible = activity.filter(item => filter === 'All' || item.risk_level === filter)
  const counts = (risk: string) => activity.filter(item => item.risk_level === risk).length
  return <>
    <Heading eyebrow="LOCAL ACTIVITY · THIS DEVICE ONLY" title="History & risk distribution" />
    <section className="history-stats"><article><span>Checks recorded</span><strong>{activity.length}</strong></article><article><span>Dangerous</span><strong className="red-text">{counts('Dangerous')}</strong></article><article><span>Suspicious</span><strong className="amber-text">{counts('Suspicious')}</strong></article><article><span>Safe</span><strong className="green-text">{counts('Safe')}</strong></article></section>
    <section className="panel"><div className="table-tools"><h2>Recorded activity</h2><select value={filter} onChange={event => setFilter(event.target.value)}><option>All</option><option>Safe</option><option>Suspicious</option><option>Dangerous</option></select></div>
      {visible.length ? <div className="activity-table">{visible.map(item => <div className="activity-row" key={item.id}><time>{new Date(item.timestamp).toLocaleString()}</time><strong>{item.title}</strong><span>{item.kind}</span><span className={`risk-label ${(item.risk_level || 'Safe').toLowerCase()}`}>{item.risk_level || 'Alert'}</span><span>{item.risk_score === undefined ? '—' : `${item.risk_score}/100`}</span></div>)}</div> : <div className="empty-dashboard"><Activity size={22} /><strong>No matching activity yet</strong><span>Complete a guided scenario to create real local demo activity.</span></div>}
    </section>
  </>
}

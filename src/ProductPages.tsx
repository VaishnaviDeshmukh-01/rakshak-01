import { useCallback, useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { Activity, AlertTriangle, ArrowRight, Bell, Check, ChevronRight, CreditCard, ExternalLink, LockKeyhole, MessageSquare, ShieldAlert, ShieldCheck, Siren, Trash2, Users, X } from 'lucide-react'
import { addDemoActivity, updateDemoActivity, type ActivityRecord } from './demoStore'
import { useSafetyActivityState } from './useSafetyActivity'
import { analyzeMessage, analyzeUrl, checkPayment, type PaymentInput, type PaymentResult, type RiskFinding, type ScanResult, type UrlResult } from './safety'

const API_ORIGIN = import.meta.env.VITE_API_URL?.replace(/\/$/, '')

async function callApi(path: string, method: 'GET' | 'POST' | 'PATCH' | 'DELETE', body?: object) {
  if (!API_ORIGIN) return null
  const token = window.localStorage.getItem('rakshak-auth-token')
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  if (token) headers.Authorization = `Bearer ${token}`
  const response = await fetch(`${API_ORIGIN}/api${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  })
  const data = await response.json().catch(() => null)
  if (!response.ok) throw new Error(data?.detail || 'Safety service unavailable')
  return data
}

async function postApi(path: string, body: object) { return callApi(path, 'POST', body) }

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
      findings: checked.findings.map(finding => finding.title),
      explanation: checked.explanation,
    })
    setPauseActive(checked.risk_score >= 60)
    setRemaining(60)
    setLoading(false)
  }

  const notifyGuardian = async () => {
    const details = `A risky payment check scored ${result?.risk_score ?? 0}/100. Review with your family before proceeding.`
    addDemoActivity({ kind: 'alert', title: 'Payment safety pause requested', detail: details, severity: 'high' })
    const savedToAccount = await postApi('/alerts', { title: 'High-risk safety check', request_id: crypto.randomUUID() }).then(Boolean).catch(() => false)
    setGuardianNotified(true)
    setPauseMessage(savedToAccount ? 'Guardian alert saved to your authenticated account.' : 'Guardian alert saved in this browser only; server delivery was not confirmed.')
  }

  const stopPayment = async () => {
    setPauseActive(false)
    const details = 'The Rakshak safety simulation was cancelled. No real payment was sent.'
    addDemoActivity({ kind: 'alert', title: 'Simulated payment stopped', detail: details, severity: 'medium' })
    await postApi('/alerts', { title: 'Family safety check-in', request_id: crypto.randomUUID() }).catch(() => null)
    setPauseMessage('Stopped in the Rakshak simulation. No real payment was sent or blocked.')
  }

  const selectPayment = (input: PaymentInput) => {
    setValue(input.value)
    setRecipientName(input.recipientName || '')
    setAmount(input.amount === undefined ? '' : String(input.amount))
    setRecipientFamiliar(input.recipientFamiliar)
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
        <p className="local-disclaimer">No shared threat-intelligence feed is connected. Rakshak does not verify recipient reputation or actual bank transactions.</p>
        <div className="scenario-shortcuts">
          <span>Try a clearly labelled demo</span>
          <button onClick={() => selectPayment({ value: 'upi://pay?pa=sharma.kirana@upi&pn=Sharma%20Kirana&am=450', recipientName: 'Sharma Kirana', amount: 450, recipientFamiliar: true })}>Familiar Kirana · ₹450</button>
          <button onClick={() => selectPayment({ value: 'upi://pay?pa=verify-now@upi&pn=Unknown%20Recipient&am=50000', recipientName: 'Unknown recipient', amount: 50000, recipientFamiliar: false })}>Unknown recipient · ₹50,000</button>
          <button onClick={() => selectPayment({ value: 'upi://pay?pa=electricity-reconnect@upi&pn=Electricity%20Reconnect&am=25000', recipientName: 'Electricity reconnect', amount: 25000, recipientFamiliar: false })}>Fake bill warning</button>
        </div>
        {error && <div className="error-state" role="status">{error}</div>}
        <button className="primary-btn full" disabled={loading || !value.trim()} onClick={() => void runCheck()}>{loading ? 'Checking risk…' : 'Check payment risk'} <ChevronRight size={16} /></button>
        <small className="privacy-note"><LockKeyhole size={13} /> Never enter an OTP, UPI PIN, or banking password. {mode}</small>
      </section>

      <section className="panel payment-result" aria-live="polite">
        <div className="panel-heading"><div><span className="section-kicker">ILLUSTRATIVE SCREENING</span><h2>Payment review</h2></div><span className="demo-tag">{mode}</span></div>
        {pauseActive && result ? <div className="safety-pause" role="alert">
          <div className="pause-score"><span>{result.risk_score}</span><small>{result.risk_tier} · /100</small></div>
          <div className="pause-timer" style={{ background: `conic-gradient(#42d7b1 ${progress}%, #294556 ${progress}% 100%)` }}><div><strong>{String(remaining).padStart(2, '0')}</strong><small>seconds</small></div></div>
          <span className="pause-label">60-SECOND SAFETY PAUSE</span>
          <h3>Stop and verify before sending</h3>
          <div className="payment-pause-findings">{result.findings.map(finding => <FindingCard finding={finding} key={finding.code} />)}{result.findings.length === 0 && <p>No strong indicators were detected. Absence of indicators is not proof of safety.</p>}</div>
          <p className="simulation-note">This is a simulation. Rakshak cannot intercept or freeze a real UPI payment.</p>
          <div className="pause-actions"><button className="danger-btn" onClick={() => void stopPayment()}><X size={15} /> Stop this payment</button><button className="primary-btn" disabled={guardianNotified} onClick={() => void notifyGuardian()}><Bell size={15} /> {guardianNotified ? 'Guardian notified' : 'Notify my guardian'}</button></div>
          {pauseMessage && <div className="success-state" role="status">{pauseMessage}</div>}
        </div> : result ? <div className="payment-summary">
          <div className={`risk-score ${result.risk_level.toLowerCase()}`}><div><strong>{result.risk_score}</strong><span>/100</span></div><small>{result.risk_tier} · {result.risk_level}</small></div>
          <dl><div><dt>Recipient</dt><dd>{result.recipient_name || recipientName || 'Not identified'}</dd></div><div><dt>UPI ID</dt><dd>{result.upi_id || 'Not identified'}</dd></div><div><dt>Amount</dt><dd>{result.amount ? `₹${result.amount}` : 'Not entered'}</dd></div></dl>
          <div className="payment-result-findings">{result.findings.map(finding => <FindingCard finding={finding} key={finding.code} />)}{result.findings.length === 0 && <p>No obvious warning signal was found. This is not a safety guarantee.</p>}</div>
          <p>{result.explanation}</p>
          {pauseMessage && <div className="success-state" role="status">{pauseMessage}</div>}
        </div> : <div className="empty-result"><CreditCard /><h3>Review before you pay</h3><p>Enter payment details or choose a demo scenario. Rakshak will not ask for your PIN or OTP.</p></div>}
      </section>
    </div>
  </>
}

export function GuardianPage() {
  const { activity, status: activityStatus } = useSafetyActivityState()
  const accountApiActive = Boolean(API_ORIGIN && window.localStorage.getItem('rakshak-auth-token'))
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [family, setFamily] = useState<Array<{ id: string; name: string; email: string; role: string; status: string; is_owner: boolean; expires_at?: string | null }>>([])
  const [inviteName, setInviteName] = useState('')
  const [inviteEmail, setInviteEmail] = useState('')
  const [inviteCode, setInviteCode] = useState('')
  const [createdCode, setCreatedCode] = useState('')
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const alerts = activity.filter(item => item.kind === 'alert' && !item.dismissed)
  const relatedActivity = activity.filter(item => item.kind === 'scan' || item.kind === 'payment').slice(0, 4)

  const refreshFamily = useCallback(async () => {
    if (!accountApiActive) return
    try {
      const data = await callApi('/family', 'GET')
      if (data?.members) setFamily(data.members)
    } catch (error) { setMessage(error instanceof Error ? error.message : 'Could not load family links.') }
  }, [accountApiActive])
  useEffect(() => {
    if (!accountApiActive) return
    let mounted = true
    void callApi('/family', 'GET').then(data => { if (mounted && data?.members) setFamily(data.members) }).catch(error => { if (mounted) setMessage(error instanceof Error ? error.message : 'Could not load family links.') })
    return () => { mounted = false }
  }, [accountApiActive])

  const createInvite = async () => {
    if (!inviteName.trim() || !inviteEmail.trim() || busy) return
    setBusy(true); setMessage('')
    try {
      const data = await postApi('/family/invitations', { name: inviteName, email: inviteEmail })
      setCreatedCode(data?.invite_token || '')
      setMessage('Invitation created for this email. Share the one-time code privately; email delivery is not configured.')
      setInviteName(''); setInviteEmail('')
      await refreshFamily()
    } catch (error) { setMessage(error instanceof Error ? error.message : 'Could not create the invitation.') }
    finally { setBusy(false) }
  }
  const decideInvite = async (action: 'accept' | 'reject') => {
    if (!inviteCode.trim() || busy) return
    setBusy(true); setMessage('')
    try {
      await postApi('/family/invitations/' + action, { token: inviteCode.trim() })
      setMessage(action === 'accept' ? 'Family link connected. High-risk safety summaries will appear in both accounts.' : 'Invitation declined.')
      setInviteCode('')
      await refreshFamily()
    } catch (error) { setMessage(error instanceof Error ? error.message : 'Could not update the invitation.') }
    finally { setBusy(false) }
  }
  const disconnect = async (id: string) => {
    setBusy(true); setMessage('')
    try {
      await callApi('/family/' + encodeURIComponent(id), 'DELETE')
      await refreshFamily()
      setMessage('Family relationship updated.')
    } catch (error) { setMessage(error instanceof Error ? error.message : 'Could not update the family relationship.') }
    finally { setBusy(false) }
  }
  const updateRead = async (item: ActivityRecord) => {
    try {
      await callApi('/alerts/' + encodeURIComponent(item.id) + '/read', 'PATCH', { is_read: !item.reviewed })
      window.dispatchEvent(new Event('rakshak:activity-change'))
    } catch (error) { setMessage(error instanceof Error ? error.message : 'Could not update this alert.') }
  }
  const dismiss = async (item: ActivityRecord) => {
    try {
      await callApi('/history/' + encodeURIComponent(item.id), 'DELETE')
      window.dispatchEvent(new Event('rakshak:activity-change'))
    } catch (error) { setMessage(error instanceof Error ? error.message : 'Could not dismiss this alert.') }
  }
  const notifyFamily = async () => {
    setBusy(true); setMessage('')
    try {
      const data = await postApi('/alerts', { title: 'Family safety check-in', request_id: crypto.randomUUID() })
      setMessage(data?.recipients > 1 ? 'A private check-in was saved to connected family inboxes.' : 'Check-in saved to your inbox. No connected family account can receive it yet.')
      window.dispatchEvent(new Event('rakshak:activity-change'))
    } catch (error) { setMessage(error instanceof Error ? error.message : 'Could not create a family check-in.') }
    finally { setBusy(false) }
  }

  const connectedCount = family.filter(member => member.status === 'Connected').length
  return <>
    <Heading eyebrow="FAMILY GUARDIAN · ACCOUNT-SCOPED" title="Guardian protection" action={accountApiActive ? <button className="primary-btn" disabled={busy} onClick={() => void notifyFamily()}><Bell size={16} /> Request a check-in</button> : undefined} />
    <section className="panel family-link-panel">
      <div className="panel-heading"><div><span className="section-kicker">PRIVATE FAMILY LINKS</span><h2>Connect a parent or guardian</h2></div><span className="demo-tag">{accountApiActive ? 'ACCOUNT SERVICE' : 'SIGN IN TO CONNECT'}</span></div>
      <p className="local-disclaimer">Invitations are addressed to an email and expire after 7 days. Share the one-time code privately; Rakshak does not email invitations yet. Only connected accounts receive alert summaries, never message or image contents.</p>
      {accountApiActive ? <>
        <div className="family-link-form"><input value={inviteName} onChange={event => setInviteName(event.target.value)} placeholder="Family member name" aria-label="Family member name" /><input value={inviteEmail} onChange={event => setInviteEmail(event.target.value)} placeholder="Family member email" type="email" aria-label="Family member email" /><button className="secondary-btn" disabled={busy || !inviteName.trim() || !inviteEmail.trim()} onClick={() => void createInvite()}>{busy ? 'Working…' : 'Create invite'}</button></div>
        <div className="family-link-form"><input value={inviteCode} onChange={event => setInviteCode(event.target.value)} placeholder="One-time invite code" aria-label="Family invite code" /><button className="secondary-btn" disabled={busy || !inviteCode.trim()} onClick={() => void decideInvite('accept')}>Accept invite</button><button className="text-btn" disabled={busy || !inviteCode.trim()} onClick={() => void decideInvite('reject')}>Decline</button></div>
        {createdCode && <div className="invite-code"><strong>One-time invite code</strong><code>{createdCode}</code><button className="text-btn" onClick={() => { void navigator.clipboard?.writeText(createdCode); setMessage('Invite code copied. Share it only with the intended family member.') }}>Copy code</button></div>}
        {message && <div className="success-state" role="status">{message}</div>}
        <div className="family-members">{family.map(member => <div className="family-member" key={member.id}><span><strong>{member.name}</strong><small>{member.email} · {member.role} · {member.status}{member.expires_at && member.status === 'Pending' ? ' · expires ' + new Date(member.expires_at).toLocaleDateString() : ''}</small></span>{member.status === 'Connected' || (member.status === 'Pending' && member.is_owner) ? <button className="text-btn" disabled={busy} onClick={() => void disconnect(member.id)}>{member.status === 'Pending' ? 'Revoke invite' : 'Remove'}</button> : null}</div>)}{family.length === 0 && <small>{busy ? 'Loading family links…' : 'No family links yet.'}</small>}</div>
      </> : <p>Sign in and configure the account API to create a family link across devices.</p>}
    </section>
    <section className="guardian-overview"><div className="guardian-person"><div className="member-avatar">{connectedCount ? '✓' : '+'}</div><div><strong>{connectedCount ? connectedCount + ' connected account(s)' : 'No connected family member'}</strong><small>Connected accounts receive derived safety alerts</small></div><span className="member-status"><span /> {connectedCount ? 'Connected' : family.some(member => member.status === 'Pending') ? 'Pending invite' : 'Waiting'}</span></div></section>
    <section className="panel guardian-alerts"><div className="panel-heading"><div><span className="section-kicker">{accountApiActive ? 'ACCOUNT-SCOPED ALERTS' : 'THIS DEVICE ONLY'}</span><h2>Family alerts</h2></div><span className="count-badge">{alerts.filter(item => !item.reviewed).length} unread</span></div>
      {alerts.map(item => <article className="guardian-alert" key={item.id}><span className={'severity ' + (item.reviewed ? 'low' : item.severity || 'medium')}>{item.reviewed ? 'read' : item.severity || 'medium'}</span><div className="guardian-alert-copy"><h3>{item.title}</h3><p>{item.detail}</p><small>{new Date(item.timestamp).toLocaleString()}</small>{selectedId === item.id && <p className="alert-expanded">This alert contains a derived safety summary. The original message and image are not sent to linked accounts.</p>}</div><div className="alert-controls"><button className="secondary-btn" onClick={() => setSelectedId(selectedId === item.id ? null : item.id)}>{selectedId === item.id ? 'Hide details' : 'Details'}</button><button className="secondary-btn" onClick={() => void updateRead(item)}>{item.reviewed ? 'Mark unread' : 'Mark read'}</button><button className="text-btn" onClick={() => void dismiss(item)} aria-label={'Dismiss ' + item.title}><X size={15} /> Dismiss</button></div></article>)}
      {alerts.length === 0 && <div className="empty-dashboard"><Bell size={22} /><strong>{activityStatus === 'loading' ? 'Loading family inbox…' : activityStatus === 'error' ? 'Family inbox unavailable' : 'No active family alerts'}</strong><span>{activityStatus === 'error' ? 'Rakshak could not refresh this account’s alerts. The inbox is not confirmed current.' : 'Safety check-ins and high-risk alerts from connected accounts appear here.'}</span></div>}
    </section>
    <section className="panel related-activity"><div className="panel-heading"><div><span className="section-kicker">RECENT CHECKS</span><h2>Recent activity</h2></div><span className="demo-tag">{accountApiActive ? 'ACCOUNT HISTORY' : 'THIS DEVICE'}</span></div>
      {relatedActivity.map(item => <div className="activity-row" key={item.id}><span className={'risk-label ' + (item.risk_level || 'Safe').toLowerCase()}>{item.risk_level}</span><strong>{item.title}</strong><small>{item.detail}</small><time>{new Date(item.timestamp).toLocaleString()}</time></div>)}
      {relatedActivity.length === 0 && <p className="empty-activity">No scan or payment activity recorded yet.</p>}
    </section>
  </>
}
export function DigitalArrestPage() {
  const [message, setMessage] = useState('')
  const [analysis, setAnalysis] = useState<ScanResult | null>(null)
  const [alertCreated, setAlertCreated] = useState(false)
  const [alertStatus, setAlertStatus] = useState('')
  const checkSituation = () => {
    setAlertCreated(false)
    setAnalysis(analyzeMessage(message))
  }
  const alertGuardian = async () => {
    if (!analysis) return
    const detail = `${analysis.risk_level} · family should review the situation`
    addDemoActivity({ kind: 'alert', title: 'Digital arrest safety check requested', detail, severity: 'high' })
    const token = window.localStorage.getItem('rakshak-auth-token')
    const savedToAccount = API_ORIGIN && token
      ? await postApi('/alerts', { title: 'Digital arrest safety check requested', request_id: crypto.randomUUID() }).then(Boolean).catch(() => false)
      : false
    setAlertCreated(true)
    setAlertStatus(savedToAccount ? 'Saved to your authenticated account.' : 'Saved in this browser only; server delivery was not confirmed.')
  }
  return <>
    <Heading eyebrow="EMERGENCY SAFETY · GUIDED CHECK" title="Someone Claims You’re Under Investigation? Stop and Verify." />
    <section className="arrest-banner"><div className="arrest-icon"><Siren /></div><div><span>TAKE A BREATH. YOU DO NOT HAVE TO ACT ALONE.</span><h2>Do not transfer money under threats.</h2><p>Real authorities do not demand money through video calls.</p></div></section>
    <div className="digital-arrest-grid"><section className="panel arrest-checker"><span className="section-kicker">INTERACTIVE SITUATION CHECKER</span><h2>What did they tell you?</h2><p>Paste a message or describe the call. Rakshak will screen the words for common pressure tactics.</p><textarea value={message} onChange={event => setMessage(event.target.value)} placeholder="Example: A caller said they were CBI and demanded money to avoid arrest…" aria-label="Describe the suspicious message or call" /><div className="situation-examples"><button onClick={() => setMessage('CBI police says I am under investigation. Stay on video call, do not tell family, and transfer money immediately.')}>Use a sample threat</button><button onClick={() => setMessage('A police officer called to confirm a public meeting time.')}>Use a normal sample</button></div><button className="primary-btn" disabled={!message.trim()} onClick={checkSituation}>Check this situation <ShieldCheck size={16} /></button>
      {analysis && <div className="situation-result"><div className={`risk-score ${analysis.risk_level.toLowerCase()}`}><div><strong>{analysis.risk_score}</strong><span>/100</span></div><small>{analysis.risk_tier}</small></div><h3>{analysis.category}</h3><p>{analysis.explanation}</p><ul>{analysis.findings.map(finding => <li key={finding.code}>{finding.title}: {finding.explanation}</li>)}</ul><button className="secondary-btn" onClick={() => void alertGuardian()} disabled={alertCreated}><Bell size={15} /> {alertCreated ? 'Guardian alert saved' : 'Notify my guardian'}</button>{alertCreated && <p className="local-disclaimer">{alertStatus}</p>}</div>}
    </section><section className="panel arrest-guidance"><span className="section-kicker">IF YOU FEEL PRESSURED</span><h2>Six safe next steps</h2>{['Do not transfer money.', 'Never share OTPs or UPI PINs.', 'End suspicious calls.', 'Contact a trusted family member.', 'Verify claims through official channels.', 'Report cyber financial fraud through official Indian channels.'].map((step, index) => <div className="check-row safe" key={step}><span className="step-num">{index + 1}</span><span>{step}</span></div>)}<a className="official-link" href="https://cybercrime.gov.in/" target="_blank" rel="noreferrer">India cybercrime reporting portal <ExternalLink size={14} /></a><a className="official-link" href="tel:1930">Call 1930 to report financial cyber fraud</a></section></div>
  </>
}

export function CommunityPage() {
  const { activity, status: activityStatus } = useSafetyActivityState()
  const accountApiActive = Boolean(API_ORIGIN && window.localStorage.getItem('rakshak-auth-token'))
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
      const savedReport = accountApiActive ? await postApi('/reports', { kind, value: normalized }) : null
      const duplicate = reports.some(item => item.detail.toLowerCase() === `${kind}: ${normalized}`.toLowerCase())
      if (!accountApiActive && !duplicate) addDemoActivity({ kind: 'report', title: 'Community indicator report', detail: `${kind}: ${normalized}` })
      setValue('')
      setMessage(accountApiActive ? `Private report saved to your account (${savedReport.count} report(s)). It is not shared as a public threat feed.` : duplicate ? 'This indicator is already recorded in this browser.' : 'Demo report saved locally. It is not shared with a community feed.')
    } catch {
      setMessage('Report was not saved. Sign in again or use the local demo without configuring the API.')
    } finally {
      setBusy(false)
    }
  }
  return <>
    <Heading eyebrow={accountApiActive ? 'PRIVATE ACCOUNT REPORTS' : 'THREAT INTELLIGENCE · LOCAL DEMO'} title="Community reports" />
    <div className="community-layout"><section className="panel"><h2>Report a suspicious indicator</h2><p className="local-disclaimer">Reports are private to your account or this browser. Rakshak does not publish or claim a shared community threat feed.</p><div className="segmented"><button className={kind === 'upi' ? 'active' : ''} onClick={() => setKind('upi')}>UPI ID</button><button className={kind === 'phone' ? 'active' : ''} onClick={() => setKind('phone')}>Phone</button><button className={kind === 'url' ? 'active' : ''} onClick={() => setKind('url')}>URL</button></div><label htmlFor="community-value">Indicator</label><input id="community-value" value={value} onChange={event => setValue(event.target.value)} placeholder={kind === 'upi' ? 'merchant@bank' : kind === 'phone' ? '+91 98XXXXXX00' : 'https://example.com'} /><button className="primary-btn full" disabled={busy || !value.trim()} onClick={() => void submitReport()}>{busy ? 'Saving…' : accountApiActive ? 'Save private report' : 'Save local demo report'}</button>{message && <div className="success-state" role="status">{message}</div>}</section>
      <section className="panel"><div className="panel-heading"><div><span className="section-kicker">{accountApiActive ? 'PRIVATE ACCOUNT DATA' : 'THIS BROWSER ONLY'}</span><h2>Recorded indicators</h2></div><span className="count-badge">{reports.length}</span></div>{reports.map(report => <div className="threat-row" key={report.id}><div className="threat-icon"><AlertTriangle size={16} /></div><div><strong>{report.detail}</strong><small>{accountApiActive ? 'Private account report' : 'Local demo report'} · {new Date(report.timestamp).toLocaleString()}</small></div></div>)}{reports.length === 0 && <div className="empty-dashboard"><ShieldCheck size={22} /><strong>{activityStatus === 'loading' ? 'Loading reports…' : activityStatus === 'error' ? 'Reports unavailable' : 'No reports recorded here'}</strong><span>{activityStatus === 'error' ? 'Private account reports could not be loaded; this is not a confirmed empty state.' : 'There is no global threat feed connected.'}</span></div>}</section></div>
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
      payment: { value: 'upi://pay?pa=verify-now@upi&pn=Unknown%20Recipient&am=50000', recipientName: 'Unknown recipient', amount: 50000, recipientFamiliar: false },
    },
    {
      id: 'electricity', label: 'Fake electricity bill', tag: 'Suspicious',
      message: 'Your electricity connection will be disconnected today. Pay the urgent bill now through http://electric-bill-pay.example/UPI.',
      payment: { value: 'upi://pay?pa=electricity-reconnect@upi&pn=Electricity%20Reconnect&am=25000', recipientName: 'Electricity reconnect', amount: 25000, recipientFamiliar: false },
    },
    {
      id: 'kirana', label: 'Normal Kirana payment', tag: 'Safe',
      message: 'You paid ₹450 to Sharma Kirana Store. UPI transaction completed successfully.',
      payment: { value: 'upi://pay?pa=sharma.kirana@upi&pn=Sharma%20Kirana&am=450', recipientName: 'Sharma Kirana', amount: 450, recipientFamiliar: true },
    },
  ] as const
  const scenario = scenarios.find(item => item.id === scenarioId)!
  const runScenario = () => {
    const analysis = analyzeMessage(scenario.message)
    setResult(analysis)
    addDemoActivity({ kind: 'scan', title: analysis.category, detail: `${analysis.risk_tier} · ${analysis.risk_score}/100 · Guided demo`, risk_level: analysis.risk_level, risk_score: analysis.risk_score, findings: analysis.findings.map(finding => finding.title), explanation: analysis.explanation })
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
    <header className="landing-nav"><a className="landing-brand" href="/" onClick={event => { event.preventDefault(); navigate('/') }}><span className="brand-mark"><ShieldCheck size={19} /></span>Rakshak</a><nav aria-label="Main"><a href="#protection">Protection</a><a href="#how-it-works">How it works</a><a href="#family-guardian">Family shield</a></nav><div className="landing-account-actions"><button className="landing-signin" onClick={() => navigate('/login')}>Sign in</button><button className="landing-nav-action" onClick={() => navigate('/signup')}>Create family shield <ChevronRight size={15} /></button></div></header>
    <section className="landing-hero-product"><div className="hero-copy"><span className="landing-kicker">YOUR DIGITAL PAYMENT SAFETY SHIELD</span><h1>Protect Your Family From Digital Scams Before It’s Too Late.</h1><p>Rakshak detects suspicious messages, warns against risky payments, and connects families through intelligent cyber safety alerts.</p><strong className="product-tagline">Think Before You Click. Verify Before You Pay.</strong><div className="landing-actions"><button className="primary-btn" onClick={() => navigate('/signup')}>Get started <ArrowRight size={16} /></button><button className="secondary-btn" onClick={() => navigate('/demo')}>Try limited demo</button></div><small><LockKeyhole size={13} /> Create an account to save checks and connect your family.</small></div>
      <div className="product-preview" aria-label="Rakshak dashboard preview"><div className="preview-top"><span><i /> RAKSHAK SHIELD</span><span>FAMILY OVERVIEW · DEMO</span></div><div className="preview-status"><span className="preview-shield"><ShieldCheck size={23} /></span><div><small>Protection state</small><strong>Ready to review</strong></div><span className="preview-demo">SAMPLE DATA</span></div><div className="preview-flow"><div className="preview-message"><span>INCOMING MESSAGE</span><p>“Your account will be blocked. Verify KYC now.”</p><div className="preview-risk"><strong>84</strong><span>HIGH RISK</span></div></div><div className="preview-alert"><ShieldAlert size={18} /><div><strong>Pause before payment</strong><small>Verify with someone you trust.</small></div></div><div className="preview-guardian"><span className="member-avatar">MS</span><div><strong>Guardian alert ready</strong><small>Demo notification · local to device</small></div><Check size={16} /></div></div></div>
    </section>
    <section className="landing-features" id="protection"><div className="landing-section-heading"><span>THREE LAYERS OF FAMILY PROTECTION</span><h2>Make the risky moment easier to recognize.</h2></div><div className="feature-row"><article><span><MessageSquare /></span><h3>Understand the message</h3><p>Spot pressure, impersonation, suspicious links, and requests for codes before acting.</p><button onClick={() => navigate('/scanner')}>Open scam scanner <ArrowRight size={14} /></button></article><article><span><CreditCard /></span><h3>Pause a risky payment</h3><p>Review recipient details and take a 60-second pause in the Rakshak safety simulation.</p><button onClick={() => navigate('/upi')}>Check a payment <ArrowRight size={14} /></button></article><article><span><Users /></span><h3>Bring in family</h3><p>Save a local demo alert for a trusted guardian to review on this device.</p><button onClick={() => navigate('/guardian')}>Open guardian view <ArrowRight size={14} /></button></article></div></section>
    <section className="how-section" id="how-it-works"><div className="landing-section-heading"><span>HOW RAKSHAK WORKS</span><h2>From uncertainty to a safer next step.</h2></div><div className="how-steps"><div><b>01</b><strong>Share the suspicious message</strong><p>Paste a text, payment request, or URL into the scanner.</p></div><div><b>02</b><strong>Review the warning signs</strong><p>See the language and patterns that raised the illustrative risk score.</p></div><div><b>03</b><strong>Pause and verify</strong><p>Use a simulated 60-second pause before deciding what to do.</p></div><div><b>04</b><strong>Involve a guardian</strong><p>Record a local alert for family review in the guided demo.</p></div></div></section>
    <section className="protection-pair" id="family-guardian"><article className="protection-panel arrest-protection"><span><Siren size={19} /> DIGITAL ARREST MODE</span><h2>Someone Claims You’re Under Investigation? Stop and Verify.</h2><p>Real authorities do not demand money through video calls. End suspicious calls, contact someone you trust, and verify through official channels.</p><button className="secondary-btn" onClick={() => navigate('/arrest')}>Open safety mode <ArrowRight size={15} /></button></article><article className="protection-panel family-protection"><span><Bell size={18} /> FAMILY GUARDIAN</span><h2>Make it easier to ask for a second opinion.</h2><p>Rakshak puts a clear, reviewable safety alert into the family demo flow. Realtime delivery requires a configured backend.</p><button className="secondary-btn" onClick={() => navigate('/guardian')}>View guardian alerts <ArrowRight size={15} /></button></article></section>
    <section className="different-section"><span>BUILT FOR THE MOMENT THAT MATTERS</span><p>Rakshak explains why something looks risky and what to do next. It is a screening aid, not a guarantee, a payment blocker, or a substitute for official verification.</p></section>
    <section className="landing-final"><div><span>START WITH A SAMPLE SCENARIO</span><h2>Try the whole safety flow, step by step.</h2></div><button className="primary-btn" onClick={() => navigate('/demo')}>Launch guided demo <ArrowRight size={16} /></button></section>
    <footer className="landing-footer"><span>Rakshak · Digital Payment Safety Shield</span><nav aria-label="Legal and product links"><button onClick={() => navigate('/about')}>About</button><button onClick={() => navigate('/privacy')}>Privacy</button><button onClick={() => navigate('/emergency')}>Emergency help</button></nav><span>Demo activity stays in this browser. Never share your UPI PIN or OTP.</span></footer>
  </main>
}

export function UrlScannerPage() {
  const [value, setValue] = useState('')
  const [result, setResult] = useState<UrlResult | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const accountApiActive = Boolean(API_ORIGIN && window.localStorage.getItem('rakshak-auth-token'))
  const demos = [
    ['Lookalike login', 'https://paytm.com.verify-payment.example/account'],
    ['Shortened HTTP link', 'http://bit.ly/claim-refund'],
    ['Ordinary HTTPS', 'https://www.wikipedia.org/'],
  ]
  const check = async (input = value) => {
    setError('')
    setLoading(true)
    let domain: string | null = null
    try {
      try {
        const candidate = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : `https://${input}`)
        const { getDomain } = await import('tldts')
        domain = getDomain(candidate.hostname)
      } catch {
        setError('Public-suffix lookup unavailable. Showing basic URL structure findings only.')
      }
      let checked = analyzeUrl(input, domain)
      if (accountApiActive) {
        const remote = await postApi('/urls/check', { value: input, registrable_domain: domain }) as UrlResult
        const findings = [...new Map([...remote.findings, ...checked.findings].map(finding => [finding.code, finding])).values()]
        const score = Math.max(remote.risk_score, checked.risk_score)
        checked = { ...remote, findings, risk_score: score, risk_level: score >= 65 ? 'Dangerous' : score >= 30 ? 'Suspicious' : 'Safe', risk_tier: score >= 85 ? 'Critical' : score >= 65 ? 'High' : score >= 30 ? 'Medium' : 'Low', explanation: findings.map(finding => finding.explanation).join(' ') || checked.explanation, registrable_domain: remote.registrable_domain || domain }
      }
      setResult(checked)
      if (!accountApiActive) addDemoActivity({ kind: 'scan', title: checked.category, detail: `${checked.risk_tier} · ${checked.risk_score}/100 · URL structure`, risk_level: checked.risk_level, risk_score: checked.risk_score, findings: checked.findings.map(finding => finding.title), explanation: checked.explanation })
    } catch {
      setError('URL analysis service unavailable. No network lookup was performed.')
    } finally {
      setLoading(false)
    }
  }
  const tierColor = result?.risk_tier.toLowerCase() || 'low'
  return <>
    <Heading eyebrow="PHISHING URL SCANNER · OFFLINE CHECK" title="Inspect a link before opening it" />
    <div className="url-scanner-grid"><section className="panel url-input-panel"><p className="local-disclaimer">Rakshak parses the text only. It never opens the URL, checks a live reputation feed, or verifies a TLS certificate.</p><label htmlFor="url-check">Suspicious URL</label><input id="url-check" value={value} onChange={event => setValue(event.target.value)} onKeyDown={event => { if (event.key === 'Enter') void check() }} placeholder="https://example.com/account" />{error && <div className="error-state" role="alert">{error}</div>}<button className="primary-btn full" disabled={loading || !value.trim()} onClick={() => void check()}>{loading ? 'Inspecting structure…' : 'Inspect URL structure'} <ShieldCheck size={16} /></button><div className="scenario-shortcuts"><span>Fictional demo links</span>{demos.map(([label, sample]) => <button key={label} disabled={loading} onClick={() => { setValue(sample); void check(sample) }}>{label}</button>)}</div></section>
      <section className="panel url-result-panel" aria-live="polite"><div className="panel-heading"><div><span className="section-kicker">NO NETWORK LOOKUP</span><h2>Domain analysis</h2></div><span className="demo-tag">OFFLINE</span></div>{result ? <><div className={`url-score ${tierColor}`}><div><strong>{result.risk_score}</strong><span>/100</span></div><b>{result.risk_tier} risk</b></div><div className="domain-summary"><span>Hostname</span><strong>{result.hostname || 'Could not parse'}</strong></div><p>{result.explanation}</p><div className="finding-list">{result.findings.map(finding => <FindingCard finding={finding} key={finding.code} />)}{result.findings.length === 0 && <p>No obvious structural warning was detected. This does not prove a site is safe.</p>}</div><div className="url-limitations"><span>Certificate checked: No</span><span>Reputation: {result.reputation_provider === 'not_configured' ? 'Not configured' : 'Provider available'}</span><span>Reputation lookup: {result.reputation_lookup_at ? new Date(result.reputation_lookup_at).toLocaleString() : 'Not performed'}</span><span>Structure checked: {result.checked_at ? new Date(result.checked_at).toLocaleString() : 'Not recorded'}</span><span>URL opened: No</span></div><div className="next-steps"><h4>Recommended next step</h4>{result.recommended_next_steps.map(step => <div key={step}><ShieldCheck size={15} /><span>{step}</span></div>)}</div></> : <div className="empty-result"><ShieldCheck /><h3>Paste a link to inspect</h3><p>We will analyze visible URL structure only, without visiting it.</p></div>}</section></div>
  </>
}

function FindingCard({ finding }: { finding: RiskFinding }) {
  return <article className={`finding-card ${finding.severity}`}><div><strong>{finding.title}</strong><span>{finding.severity.toUpperCase()} · +{finding.points}</span></div><p>{finding.explanation}</p>{finding.evidence && <code>{finding.evidence}</code>}</article>
}

type AcademyLanguage = 'en' | 'hi' | 'mr'
type Lesson = { title: string; body: string; example: string; question: string; answers: string[]; correct: number; rationale: string }
const lessons: Record<AcademyLanguage, Lesson[]> = {
  en: [
    { title: 'UPI payment safety', body: 'Check the recipient name and exact UPI ID inside your trusted payment app before approving.', example: 'A caller asks you to scan a QR code to receive a refund.', question: 'What should you do with an unexpected refund QR?', answers: ['Scan it to receive money', 'Verify with the company through its official app or number', 'Share your UPI PIN with support'], correct: 1, rationale: 'A QR payment can initiate a payment. Verify the refund independently; never share a PIN.' },
    { title: 'Phishing links', body: 'Read the full hostname. Brand names in a subdomain do not prove a website belongs to that brand.', example: 'A message says your account will close unless you sign in through a shortened link.', question: 'What is the safer response?', answers: ['Open the link quickly', 'Open the official app or type the known address yourself', 'Forward the link to friends'], correct: 1, rationale: 'Use an independently found official app or address. Rakshak does not verify live domain reputation.' },
    { title: 'OTP safety', body: 'A one-time code is a secret that can authorize access or a transaction.', example: 'A caller says they need your OTP to stop a payment.', question: 'Should you read out the code?', answers: ['Yes, if they know your name', 'No. End the call and contact the provider independently', 'Only share the first half'], correct: 1, rationale: 'Never share OTPs, even with someone claiming to be support or an authority.' },
    { title: 'Fake customer care', body: 'Search results, social posts, and unsolicited callers can contain fake support numbers.', example: 'A support caller asks you to install a remote-control app.', question: 'What is the safe next step?', answers: ['Install it and let them help', 'Disconnect and call the number in the official app or card', 'Send a small test payment'], correct: 1, rationale: 'Remote access can expose your screen and financial activity. Use verified support channels.' },
    { title: 'Investment scams', body: 'No investment return is guaranteed. Verify firms and advisers with the relevant regulator.', example: 'A group promises to double your money in one week.', question: 'What is a warning sign?', answers: ['Guaranteed high returns with pressure to deposit', 'A written risk disclosure', 'Taking time to compare options'], correct: 0, rationale: 'Guaranteed high returns and urgency are common investment-fraud indicators.' },
    { title: 'Social engineering', body: 'Scammers use urgency, fear, secrecy, authority, and rewards to influence decisions.', example: 'A caller orders you not to tell family while they investigate you.', question: 'What helps break the pressure?', answers: ['Stay isolated on the call', 'Pause, end the call, and ask someone you trust', 'Transfer money to prove cooperation'], correct: 1, rationale: 'End the interaction and verify through independent official channels.' },
  ],
  hi: [
    { title: 'UPI भुगतान सुरक्षा', body: 'भुगतान मंज़ूर करने से पहले अपने भरोसेमंद ऐप में प्राप्तकर्ता का नाम और UPI ID जांचें।', example: 'कोई कॉल करके रिफंड पाने के लिए QR स्कैन करने को कहता है।', question: 'अनजान रिफंड QR के साथ क्या करें?', answers: ['पैसे पाने के लिए स्कैन करें', 'आधिकारिक ऐप या नंबर से पुष्टि करें', 'UPI PIN बताएं'], correct: 1, rationale: 'QR से भुगतान शुरू हो सकता है। PIN कभी साझा न करें।' },
    { title: 'फिशिंग लिंक', body: 'पूरा डोमेन ध्यान से पढ़ें। सबडोमेन में ब्रांड का नाम होने से साइट असली साबित नहीं होती।', example: 'छोटे लिंक से साइन इन न करने पर खाता बंद होने की धमकी।', question: 'सुरक्षित कदम क्या है?', answers: ['लिंक जल्दी खोलें', 'आधिकारिक ऐप या पता खुद खोलें', 'लिंक आगे भेजें'], correct: 1, rationale: 'पता स्वतंत्र रूप से खोजें; यह जांच लाइव डोमेन सत्यापन नहीं है।' },
    { title: 'OTP सुरक्षा', body: 'OTP एक गोपनीय कोड है जो खाते या भुगतान को अधिकृत कर सकता है।', example: 'कॉलर भुगतान रोकने के लिए OTP मांगता है।', question: 'क्या OTP बताना चाहिए?', answers: ['हाँ, अगर नाम जानता हो', 'नहीं, कॉल बंद कर आधिकारिक नंबर पर संपर्क करें', 'आधा कोड बताएं'], correct: 1, rationale: 'OTP किसी को भी न बताएं।' },
    { title: 'नकली ग्राहक सेवा', body: 'सर्च और सोशल पोस्ट में नकली हेल्पलाइन नंबर हो सकते हैं।', example: 'कॉलर रिमोट-कंट्रोल ऐप लगाने को कहता है।', question: 'क्या करें?', answers: ['ऐप लगाएं', 'कॉल बंद कर आधिकारिक ऐप/कार्ड से नंबर लें', 'छोटा भुगतान करें'], correct: 1, rationale: 'रिमोट एक्सेस आपकी स्क्रीन और वित्तीय गतिविधि दिखा सकता है।' },
    { title: 'निवेश धोखाधड़ी', body: 'निवेश में लाभ की गारंटी नहीं होती। सलाहकार और संस्था की नियामक से जांच करें।', example: 'एक समूह एक सप्ताह में पैसा दोगुना करने का वादा करता है।', question: 'चेतावनी का संकेत क्या है?', answers: ['दबाव के साथ ऊँचे लाभ की गारंटी', 'जोखिम की जानकारी', 'तुलना करने का समय'], correct: 0, rationale: 'गारंटी और जल्दबाजी आम धोखाधड़ी संकेत हैं।' },
    { title: 'सोशल इंजीनियरिंग', body: 'धोखेबाज़ डर, जल्दबाज़ी, गोपनीयता और इनाम का उपयोग करते हैं।', example: 'कॉलर परिवार को न बताने का आदेश देता है।', question: 'दबाव कैसे रोकें?', answers: ['कॉल पर अकेले रहें', 'कॉल बंद कर भरोसेमंद व्यक्ति से बात करें', 'सहयोग साबित करने को पैसे भेजें'], correct: 1, rationale: 'बातचीत रोकें और आधिकारिक माध्यम से पुष्टि करें।' },
  ],
  mr: [
    { title: 'UPI पेमेंट सुरक्षितता', body: 'पेमेंट मंजूर करण्यापूर्वी विश्वासू अॅपमध्ये प्राप्तकर्त्याचे नाव आणि UPI ID तपासा.', example: 'रिफंड मिळवण्यासाठी अनोळखी व्यक्ती QR स्कॅन करायला सांगते.', question: 'अनोळखी रिफंड QR बद्दल काय कराल?', answers: ['पैसे मिळवण्यासाठी स्कॅन करा', 'अधिकृत अॅप किंवा क्रमांकावरून खात्री करा', 'UPI PIN सांगा'], correct: 1, rationale: 'QR मुळे पेमेंट सुरू होऊ शकते. PIN कधीही सांगू नका.' },
    { title: 'फिशिंग लिंक', body: 'पूर्ण डोमेन वाचा. सबडोमेनमध्ये ब्रँडचे नाव असल्याने वेबसाइट खरी ठरत नाही.', example: 'लहान लिंकवर लॉगिन न केल्यास खाते बंद करण्याची धमकी.', question: 'सुरक्षित पर्याय कोणता?', answers: ['लिंक लगेच उघडा', 'अधिकृत अॅप किंवा पत्ता स्वतः उघडा', 'लिंक पुढे पाठवा'], correct: 1, rationale: 'अधिकृत पत्ता स्वतंत्रपणे शोधा; ही थेट प्रतिष्ठा तपासणी नाही.' },
    { title: 'OTP सुरक्षितता', body: 'OTP हा गुप्त कोड आहे जो खाते किंवा व्यवहार मंजूर करू शकतो.', example: 'पेमेंट थांबवण्यासाठी कॉलर OTP मागतो.', question: 'OTP सांगावा का?', answers: ['नाव माहित असेल तर हो', 'नाही, कॉल बंद करून अधिकृत क्रमांकावर संपर्क करा', 'अर्धा कोड सांगा'], correct: 1, rationale: 'OTP कोणालाही सांगू नका.' },
    { title: 'बनावट ग्राहक सेवा', body: 'शोध परिणाम आणि सोशल पोस्टमध्ये बनावट हेल्पलाइन क्रमांक असू शकतात.', example: 'कॉलर रिमोट-कंट्रोल अॅप बसवायला सांगतो.', question: 'सुरक्षित पाऊल कोणते?', answers: ['अॅप बसवा', 'कॉल बंद करून अधिकृत अॅप/कार्डवरील क्रमांक वापरा', 'लहान पेमेंट करा'], correct: 1, rationale: 'रिमोट प्रवेशामुळे स्क्रीन आणि आर्थिक माहिती उघड होऊ शकते.' },
    { title: 'गुंतवणूक फसवणूक', body: 'गुंतवणुकीत नफ्याची हमी नसते. संबंधित नियामकाकडून संस्था तपासा.', example: 'एका गटाचे एका आठवड्यात पैसे दुप्पट करण्याचे आश्वासन.', question: 'धोक्याचा संकेत कोणता?', answers: ['दबावासह जास्त परताव्याची हमी', 'जोखमीची माहिती', 'तुलना करण्यासाठी वेळ'], correct: 0, rationale: 'हमी आणि घाई हे सामान्य फसवणूक संकेत आहेत.' },
    { title: 'सोशल इंजिनिअरिंग', body: 'फसवणूक करणारे भीती, घाई, गुप्तता आणि बक्षीस यांचा वापर करतात.', example: 'कॉलर कुटुंबाला न सांगण्यास सांगतो.', question: 'दबाव कसा थांबवाल?', answers: ['कॉलवर एकटे राहा', 'कॉल बंद करून विश्वासू व्यक्तीशी बोला', 'सहकार्य सिद्ध करण्यासाठी पैसे पाठवा'], correct: 1, rationale: 'संवाद थांबवा आणि अधिकृत माध्यमातून खात्री करा.' },
  ],
}

const ACADEMY_SCORE_KEY = 'rakshak-academy-score-v1'
const ACADEMY_DONE_KEY = 'rakshak-academy-completed-v1'

export function AcademyPage() {
  const [language, setLanguage] = useState<AcademyLanguage>('en')
  const [selected, setSelected] = useState(0)
  const [answer, setAnswer] = useState<number | null>(null)
  const [score, setScore] = useState(() => Number(window.localStorage.getItem(ACADEMY_SCORE_KEY) || '0'))
  const [completed, setCompleted] = useState<string[]>(() => JSON.parse(window.localStorage.getItem(ACADEMY_DONE_KEY) || '[]') as string[])
  const lesson = lessons[language][selected]
  const selectLesson = (index: number) => { setSelected(index); setAnswer(null) }
  const submitAnswer = () => {
    if (answer === null || answer !== lesson.correct) return
    const key = `${language}-${selected}`
    if (completed.includes(key)) return
    const nextCompleted = [...completed, key]
    const nextScore = score + 1
    setCompleted(nextCompleted)
    setScore(nextScore)
    window.localStorage.setItem(ACADEMY_DONE_KEY, JSON.stringify(nextCompleted))
    window.localStorage.setItem(ACADEMY_SCORE_KEY, String(nextScore))
  }
  return <>
    <Heading eyebrow="CYBER AWARENESS ACADEMY · DEVICE-LOCAL PROGRESS" title="Learn the signals. Practice the pause." action={<label className="language-select">Language<select value={language} onChange={event => { setLanguage(event.target.value as AcademyLanguage); setAnswer(null) }}><option value="en">English</option><option value="hi">हिन्दी</option><option value="mr">मराठी</option></select></label>} />
    <div className="academy-layout"><nav className="panel lesson-list" aria-label="Learning topics">{lessons[language].map((item, index) => <button className={index === selected ? 'active' : ''} key={item.title} onClick={() => selectLesson(index)}><span>{String(index + 1).padStart(2, '0')}</span><strong>{item.title}</strong>{completed.includes(`${language}-${index}`) && <Check size={15} />}</button>)}</nav>
      <section className="panel lesson-content"><div className="lesson-meta"><span className="section-kicker">MODULE {String(selected + 1).padStart(2, '0')}</span><span className="score-chip">{score} correct answers on this device</span></div><h2>{lesson.title}</h2><p>{lesson.body}</p><blockquote>{lesson.example}</blockquote><div className="quiz-panel"><span className="section-kicker">QUICK CHECK</span><h3>{lesson.question}</h3><div className="quiz-answers">{lesson.answers.map((option, index) => <button className={answer === index ? 'selected' : ''} key={option} onClick={() => setAnswer(index)}>{String.fromCharCode(65 + index)}. {option}</button>)}</div><button className="primary-btn" disabled={answer === null || (answer === lesson.correct && completed.includes(`${language}-${selected}`))} onClick={submitAnswer}>{completed.includes(`${language}-${selected}`) ? 'Completed' : 'Check answer'}</button>{answer !== null && <p className={answer === lesson.correct ? 'quiz-feedback correct' : 'quiz-feedback'} role="status">{answer === lesson.correct ? lesson.rationale : 'Not quite. Review the lesson, then try again.'}</p>}</div></section></div>
  </>
}

export function EmergencyPage() {
  const steps = [
    ['Contact your bank immediately', 'Use the number in your official banking app or on your card. Ask about securing the account, card, and UPI access. Rakshak cannot freeze an account.'],
    ['Report quickly in India', 'Call 1930 for cyber financial fraud and submit the details at the official National Cyber Crime Reporting Portal.'],
    ['Preserve evidence', 'Save the message, phone number, screenshots, transaction reference/UTR, amount, time, and any payment-app complaint reference. Do not edit the originals.'],
    ['Report inside the payment app', 'Open the transaction in your UPI app and use its official Help or Report a problem flow. Follow the bank or provider’s instructions.'],
    ['Stop further contact', 'Do not send more money, share codes, install remote-access apps, or continue an intimidating call. Ask a trusted person to stay with you.'],
  ]
  return <>
    <Heading eyebrow="EMERGENCY FRAUD ASSISTANT · GUIDANCE ONLY" title="Think a payment or account was targeted?" />
    <section className="emergency-callout"><div><span>ACT QUICKLY, BUT USE OFFICIAL CHANNELS</span><h2>Contact your bank and report cyber financial fraud.</h2><p>Rakshak cannot reverse a payment, freeze an account, or file a report for you.</p></div><div className="emergency-actions"><a href="tel:1930">Call 1930</a><a href="https://cybercrime.gov.in/" target="_blank" rel="noreferrer">Open official reporting portal <ExternalLink size={14} /></a></div></section>
    <section className="panel emergency-steps"><span className="section-kicker">WHAT TO DO NEXT</span>{steps.map(([title, detail], index) => <article key={title}><span>{index + 1}</span><div><h3>{title}</h3><p>{detail}</p></div></article>)}</section>
    <p className="local-disclaimer">Use only contact information from your bank’s official app, card, or website typed manually. This page provides general guidance, not legal or financial advice.</p>
  </>
}

export function ProductInfoPage({ type }: { type: 'about' | 'privacy' | 'terms' }) {
  const isPrivacy = type === 'privacy'
  const isTerms = type === 'terms'
  const title = isPrivacy ? 'Privacy and data use' : isTerms ? 'Terms of use' : 'About Rakshak'
  return <><Heading eyebrow="RAKSHAK · TRANSPARENCY" title={title} /><section className="panel info-page">
    {isPrivacy ? <>
      <h2>What Rakshak stores and sends</h2>
      <p>Screenshot OCR runs in your browser. The image itself is not uploaded. When you submit extracted or pasted text to the configured API, the text is processed for that request; history stores derived scores, categories, findings, and explanations rather than the original text.</p>
      <p>Account history, family links, and alerts are stored by the configured Rakshak API. Family alerts contain a short safety summary, not the original message, image, URL, OTP, UPI PIN, or password. With no account API, the explicitly limited demo stores activity only in this browser.</p>
      <p>If an AI second-opinion provider is configured by the operator, submitted message text may be sent to that provider. The rules-only screen works without AI. Never enter an OTP, UPI PIN, password, or full banking credential.</p>
    </> : isTerms ? <>
      <h2>Use Rakshak as a screening aid</h2>
      <p>Rakshak provides heuristic indicators and general safety guidance. It is not a guarantee, a bank or payment-provider verifier, legal or financial advice, a transaction blocker, or an emergency service.</p>
      <p>Verify urgent requests independently through contact details you find yourself. You remain responsible for deciding whether to proceed. Do not use Rakshak to submit passwords, OTPs, UPI PINs, card security codes, or other credentials.</p>
      <p>Family alerts are available only to authenticated, connected accounts. Invite codes should be shared privately with the intended person. Invitation email delivery and push notifications are not implemented.</p>
    </> : <>
      <h2>Think Before You Click. Verify Before You Pay.</h2>
      <p>Rakshak helps families screen suspicious messages, URLs, and payment requests, explain warning signs, and request a second opinion from a linked family member.</p>
      <p>Its deterministic rules work without an AI service. URL analysis is structural only; no live reputation provider is implemented. Rakshak does not verify recipients with banks, inspect certificates, open submitted links, or block transactions.</p>
      <p>For suspected financial fraud in India, contact your bank through its official app or card and report through the official cybercrime channels.</p>
    </>}
  </section></>
}
export function HistoryPage() {
  const { activity, status: activityStatus } = useSafetyActivityState()
  const [riskFilter, setRiskFilter] = useState('All')
  const [typeFilter, setTypeFilter] = useState('All')
  const [search, setSearch] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [error, setError] = useState('')
  const accountApiActive = Boolean(API_ORIGIN && window.localStorage.getItem('rakshak-auth-token'))
  const records = activity.filter(item => item.kind === 'scan' || item.kind === 'payment')
  const visible = activity.filter(item =>
    (riskFilter === 'All' || item.risk_level === riskFilter) &&
    (typeFilter === 'All' || item.kind === typeFilter) &&
    (!search.trim() || (item.title + ' ' + item.detail).toLowerCase().includes(search.trim().toLowerCase()))
  )
  const counts = (risk: string) => records.filter(item => item.risk_level === risk).length
  const deleteRecord = async (id: string) => {
    setError('')
    try {
      if (accountApiActive) {
        await callApi('/history/' + encodeURIComponent(id), 'DELETE')
        window.dispatchEvent(new Event('rakshak:activity-change'))
      } else updateDemoActivity(id, { dismissed: true })
    } catch (reason) { setError(reason instanceof Error ? reason.message : 'Could not delete this record.') }
  }
  return <>
    <Heading eyebrow={accountApiActive ? 'PRIVATE ACCOUNT HISTORY' : 'LOCAL ACTIVITY · THIS DEVICE ONLY'} title="History & risk distribution" />
    <section className="history-stats"><article><span>Checks recorded</span><strong>{records.length}</strong></article><article><span>Dangerous</span><strong className="red-text">{counts('Dangerous')}</strong></article><article><span>Suspicious</span><strong className="amber-text">{counts('Suspicious')}</strong></article><article><span>Safe</span><strong className="green-text">{counts('Safe')}</strong></article></section>
    <section className="panel"><div className="table-tools history-tools"><h2>Recorded activity</h2><input aria-label="Search activity" placeholder="Search activity" value={search} onChange={event => setSearch(event.target.value)} /><select aria-label="Filter by risk" value={riskFilter} onChange={event => setRiskFilter(event.target.value)}><option>All</option><option>Safe</option><option>Suspicious</option><option>Dangerous</option></select><select aria-label="Filter by activity type" value={typeFilter} onChange={event => setTypeFilter(event.target.value)}><option value="All">All types</option><option value="scan">Messages and URLs</option><option value="payment">UPI checks</option><option value="alert">Alerts</option><option value="report">Reports</option></select></div>
      {error && <div className="error-state" role="alert">{error}</div>}
      {activityStatus === 'error' && <div className="error-state" role="alert">History could not be refreshed. The list may be incomplete; try again shortly.</div>}
      {visible.length ? <div className="activity-table">{visible.map(item => <div className="history-record" key={item.id}><div className="activity-row history-row"><button className="history-open" aria-expanded={selectedId === item.id} onClick={() => setSelectedId(selectedId === item.id ? null : item.id)}><time>{new Date(item.timestamp).toLocaleString()}</time><strong>{item.title}</strong><span>{item.kind}</span><span className={'risk-label ' + (item.risk_level || 'Safe').toLowerCase()}>{item.risk_level || 'Alert'}</span><span>{item.risk_score === undefined ? '—' : item.risk_score + '/100'}</span></button>{accountApiActive && <button className="text-btn history-delete" onClick={() => void deleteRecord(item.id)} aria-label={'Delete ' + item.title}><Trash2 size={15} /> Delete</button>}</div>{selectedId === item.id && <div className="history-detail"><p>{item.explanation || item.detail}</p>{item.findings && item.findings.length > 0 && <ul>{item.findings.map(finding => <li key={finding}>{finding}</li>)}</ul>}</div>}</div>)}</div> : <div className="empty-dashboard"><Activity size={22} /><strong>{activityStatus === 'loading' ? 'Loading account history…' : activityStatus === 'error' ? 'History unavailable' : 'No matching activity yet'}</strong><span>{activityStatus === 'error' ? 'Rakshak could not load your saved records; this is not a confirmed empty state.' : accountApiActive ? 'Your account history will appear here after a safety check.' : 'Local demo checks are kept on this device only.'}</span></div>}
    </section>
  </>
}

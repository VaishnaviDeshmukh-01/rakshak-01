import { useCallback, useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import {
  Activity, AlertTriangle, ArrowRight, Bell, Check, ChevronRight, CreditCard,
  ExternalLink, FileText, Globe, KeyRound, Link2, LockKeyhole, MessageSquare,
  ShieldAlert, ShieldCheck, Siren, Users, X,
} from 'lucide-react'
import { apiFetch, isAccountApiActive, notifyActivityChange } from './api'
import { Brand, FindingCard, PageTitle } from './components/Layout'
import { addDemoActivity } from './demoStore'
import {
  analyzeMessage, analyzeUrl, checkPayment,
  type PaymentInput, type PaymentResult, type ScanResult, type UrlResult,
} from './safety'
import { useSafetyActivityState } from './useSafetyActivity'

type UpiRouteState = Partial<PaymentInput> & { recipientName?: string; amount?: number }

export function UpiSafetyPage() {
  const location = useLocation()
  const navigate = useNavigate()
  const accountApiActive = isAccountApiActive()
  const routeState = location.state as UpiRouteState | null
  const [value, setValue] = useState(routeState?.value || '')
  const [recipientName, setRecipientName] = useState(routeState?.recipientName || '')
  const [amount, setAmount] = useState(routeState?.amount ? String(routeState.amount) : '')
  const [recipientFamiliar, setRecipientFamiliar] = useState(routeState?.recipientFamiliar ?? false)
  const [result, setResult] = useState<PaymentResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [mode, setMode] = useState(accountApiActive ? 'Backend rule screen' : 'Local rule-based demo')
  const [error, setError] = useState('')
  const [pauseActive, setPauseActive] = useState(false)
  const [remaining, setRemaining] = useState(60)
  const [pauseMessage, setPauseMessage] = useState('')
  const [guardianNotified, setGuardianNotified] = useState(false)

  useEffect(() => {
    if (!pauseActive || remaining <= 0) return
    const timer = window.setTimeout(() => setRemaining(prev => Math.max(0, prev - 1)), 1000)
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
    let savedToServer = false

    if (accountApiActive) {
      try {
        checked = await apiFetch<PaymentResult>('/upi/check', 'POST', {
          value: input.value,
          recipient_name: input.recipientName,
          amount: input.amount,
          recipient_familiar: input.recipientFamiliar,
        })
        setMode('Backend rule screen · no bank verification')
        savedToServer = true
        notifyActivityChange()
      } catch (err) {
        setError(
          err instanceof Error
            ? `${err.message} Used the local rule-based fallback; verify the recipient independently.`
            : 'API unavailable. Used the local rule-based fallback.',
        )
        setMode('Local rule-based fallback')
      }
    } else {
      setMode('Local rule-based demo')
    }

    setResult(checked)
    if (!savedToServer && !accountApiActive) {
      addDemoActivity({
        kind: 'payment',
        title: 'UPI payment safety check',
        detail: `${checked.risk_level} · score ${checked.risk_score}/100`,
        risk_level: checked.risk_level,
        risk_score: checked.risk_score,
        findings: checked.findings.map(finding => finding.title),
        explanation: checked.explanation,
      })
    }
    setPauseActive(checked.risk_score >= 60)
    setRemaining(60)
    setLoading(false)
  }

  const notifyGuardian = async () => {
    const details = `A risky payment check scored ${result?.risk_score ?? 0}/100. Review with your family before proceeding.`
    let savedToAccount = false
    if (accountApiActive) {
      savedToAccount = await apiFetch('/alerts', 'POST', {
        title: 'High-risk safety check',
        request_id: crypto.randomUUID(),
      })
        .then(() => {
          notifyActivityChange()
          return true
        })
        .catch(() => false)
    } else {
      addDemoActivity({ kind: 'alert', title: 'Payment safety pause requested', detail: details, severity: 'high' })
    }
    setGuardianNotified(true)
    setPauseMessage(
      savedToAccount
        ? 'Guardian alert saved to your authenticated account.'
        : 'Guardian alert saved in this browser only; server delivery was not confirmed.',
    )
  }

  const stopPayment = async () => {
    setPauseActive(false)
    if (accountApiActive) {
      await apiFetch('/alerts', 'POST', {
        title: 'Family safety check-in',
        request_id: crypto.randomUUID(),
      })
        .then(() => notifyActivityChange())
        .catch(() => undefined)
    } else {
      addDemoActivity({
        kind: 'alert',
        title: 'Simulated payment stopped',
        detail: 'The Rakshak safety simulation was cancelled. No real payment was sent.',
        severity: 'medium',
      })
    }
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
  return (
    <>
      <PageTitle
        eyebrow="PAYMENT SAFETY · STRUCTURAL SCREENING ONLY"
        title="UPI Safety Checker"
        subtitle="Validate UPI IDs and payment URIs, flag scam pretexts, and trigger a 60-second safety pause before paying."
      />
      <div className="upi-layout">
        <section className="panel payment-form">
          <p className="safety-callout">
            <ShieldAlert size={18} />
            <strong>Never enter your UPI PIN, OTP, or banking password. Rakshak never initiates payments.</strong>
          </p>
          <label htmlFor="payment-value">UPI ID or payment URI</label>
          <input
            id="payment-value"
            value={value}
            onChange={event => setValue(event.target.value)}
            placeholder="merchant@upi or upi://pay?pa=..."
          />
          <label htmlFor="recipient-name">Recipient name (optional)</label>
          <input
            id="recipient-name"
            value={recipientName}
            onChange={event => setRecipientName(event.target.value)}
            placeholder="Name shown in your payment app"
          />
          <label htmlFor="payment-amount">Payment amount (INR)</label>
          <input
            id="payment-amount"
            type="number"
            min="0"
            step="0.01"
            value={amount}
            onChange={event => setAmount(event.target.value)}
            placeholder="0.00"
          />
          <label className="choice-row">
            <input
              type="checkbox"
              checked={recipientFamiliar}
              onChange={event => setRecipientFamiliar(event.target.checked)}
            />
            <span>This is a recipient I have paid before</span>
          </label>
          <p className="local-disclaimer">
            Rakshak distinguishes suspicious structural indicators from confirmed fraud. It does not verify bank ownership or live NPCI merchant status.
          </p>
          <div className="scenario-shortcuts">
            <span>Try a sample scenario</span>
            <button
              type="button"
              onClick={() =>
                selectPayment({
                  value: 'upi://pay?pa=sharma.kirana@upi&pn=Sharma%20Kirana&am=450',
                  recipientName: 'Sharma Kirana',
                  amount: 450,
                  recipientFamiliar: true,
                })
              }
            >
              Familiar Kirana · ₹450
            </button>
            <button
              type="button"
              onClick={() =>
                selectPayment({
                  value: 'upi://pay?pa=verify-now@upi&pn=Unknown%20Recipient&am=50000',
                  recipientName: 'Unknown recipient',
                  amount: 50000,
                  recipientFamiliar: false,
                })
              }
            >
              Unknown recipient · ₹50,000
            </button>
            <button
              type="button"
              onClick={() =>
                selectPayment({
                  value: 'upi://pay?pa=electricity-reconnect@upi&pn=Electricity%20Reconnect&am=25000',
                  recipientName: 'Electricity reconnect',
                  amount: 25000,
                  recipientFamiliar: false,
                })
              }
            >
              Fake bill warning
            </button>
          </div>
          {error && (
            <div className="error-state" role="status">
              {error}
            </div>
          )}
          <button
            type="button"
            className="primary-btn full"
            disabled={loading || !value.trim()}
            onClick={() => void runCheck()}
          >
            {loading ? 'Checking risk…' : 'Check Payment Risk'} <ChevronRight size={16} />
          </button>
          <small className="privacy-note">
            <LockKeyhole size={13} /> {mode}
          </small>
        </section>

        <section className="panel payment-result" aria-live="polite">
          <div className="panel-heading">
            <div>
              <span className="section-kicker">RISK EVALUATION</span>
              <h2>Payment Review</h2>
            </div>
            <div className="header-actions-inline">
              <span className="demo-tag">{mode}</span>
              {result?.scan_id && (
                <button
                  type="button"
                  className="secondary-btn compact-btn"
                  onClick={() => navigate(`/history?report=${encodeURIComponent(result.scan_id!)}`)}
                >
                  <FileText size={14} /> Report
                </button>
              )}
            </div>
          </div>

          {pauseActive && result ? (
            <div className="safety-pause" role="alert">
              <div className="pause-score">
                <span>{result.risk_score}</span>
                <small>{result.risk_tier} · /100</small>
              </div>
              <div
                className="pause-timer"
                style={{ background: `conic-gradient(#06b6d4 ${progress}%, #1e3348 ${progress}% 100%)` }}
              >
                <div>
                  <strong>{String(remaining).padStart(2, '0')}</strong>
                  <small>seconds</small>
                </div>
              </div>
              <span className="pause-label">60-SECOND SAFETY PAUSE</span>
              <h3>Stop and verify before sending</h3>
              <div className="payment-pause-findings">
                {result.findings.map(finding => (
                  <FindingCard finding={finding} key={finding.code} />
                ))}
                {result.findings.length === 0 && (
                  <p>No strong indicators were detected. Absence of indicators is not proof of safety.</p>
                )}
              </div>
              <p className="simulation-note">
                This pause is an advisory simulation. Rakshak cannot intercept or freeze a real UPI payment.
              </p>
              <div className="pause-actions">
                <button type="button" className="danger-btn" onClick={() => void stopPayment()}>
                  <X size={15} /> Stop this payment
                </button>
                <button
                  type="button"
                  className="primary-btn"
                  disabled={guardianNotified}
                  onClick={() => void notifyGuardian()}
                >
                  <Bell size={15} /> {guardianNotified ? 'Guardian notified' : 'Notify my guardian'}
                </button>
              </div>
              {pauseMessage && (
                <div className="success-state" role="status">
                  {pauseMessage}
                </div>
              )}
            </div>
          ) : result ? (
            <div className="payment-summary">
              <div className="web-score-header">
                <div className={`risk-score ${result.risk_level.toLowerCase()}`}>
                  <div>
                    <strong>{result.risk_score}</strong>
                    <span>/100</span>
                  </div>
                  <small>{result.risk_tier} · {result.risk_level}</small>
                </div>
                <dl className="upi-dl">
                  <div>
                    <dt>Recipient</dt>
                    <dd>{result.recipient_name || recipientName || 'Not identified'}</dd>
                  </div>
                  <div>
                    <dt>UPI ID</dt>
                    <dd>{result.upi_id || 'Not identified'}</dd>
                  </div>
                  <div>
                    <dt>Amount</dt>
                    <dd>{result.amount ? `₹${result.amount}` : 'Not entered'}</dd>
                  </div>
                </dl>
              </div>
              <div className="payment-result-findings">
                {result.findings.map(finding => (
                  <FindingCard finding={finding} key={finding.code} />
                ))}
                {result.findings.length === 0 && (
                  <p className="muted-copy">No obvious warning signal was found. This is not a safety guarantee.</p>
                )}
              </div>
              <p className="muted-copy">{result.explanation}</p>
              <div className="next-steps">
                <h4>Safety Recommendations</h4>
                {(result.recommended_next_steps || result.next_steps).map(step => (
                  <div key={step}>
                    <ShieldCheck size={15} />
                    <span>{step}</span>
                  </div>
                ))}
              </div>
              {pauseMessage && (
                <div className="success-state" role="status">
                  {pauseMessage}
                </div>
              )}
            </div>
          ) : (
            <div className="empty-result">
              <div className="empty-ring">
                <CreditCard size={26} />
              </div>
              <h3>Review before you pay</h3>
              <p>Enter payment details or choose a demo scenario. Rakshak will never ask for your PIN or OTP.</p>
            </div>
          )}
        </section>
      </div>
    </>
  )
}

export function GuardianPage() {
  const { activity, status: activityStatus } = useSafetyActivityState()
  const accountApiActive = isAccountApiActive()
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [family, setFamily] = useState<
    Array<{
      id: string
      name: string
      email: string
      role: string
      status: string
      is_owner: boolean
      expires_at?: string | null
    }>
  >([])
  const [inviteName, setInviteName] = useState('')
  const [inviteEmail, setInviteEmail] = useState('')
  const [inviteCode, setInviteCode] = useState('')
  const [createdCode, setCreatedCode] = useState('')
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const alerts = activity.filter(item => item.kind === 'alert' && !item.dismissed)
  const relatedActivity = activity.filter(item => item.kind === 'scan' || item.kind === 'payment').slice(0, 4)

  const refreshFamily = useCallback(async () => {
    if (!accountApiActive) return
    try {
      const data = await apiFetch<{ members: typeof family }>('/family', 'GET')
      if (data?.members) setFamily(data.members)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load family links.')
    }
  }, [accountApiActive])

  useEffect(() => {
    if (!accountApiActive) return
    let mounted = true
    void apiFetch<{ members: typeof family }>('/family', 'GET')
      .then(data => {
        if (mounted && data?.members) setFamily(data.members)
      })
      .catch(err => {
        if (mounted) setError(err instanceof Error ? err.message : 'Could not load family links.')
      })
    return () => {
      mounted = false
    }
  }, [accountApiActive])

  const createInvite = async () => {
    if (!inviteName.trim() || !inviteEmail.trim() || busy) return
    setBusy(true)
    setMessage('')
    setError('')
    setCreatedCode('')
    try {
      const data = await apiFetch<{ invite_token?: string; delivery_status?: 'email_sent' | 'email_failed' | 'manual_code' }>('/family/invitations', 'POST', {
        name: inviteName.trim(),
        email: inviteEmail.trim(),
      })
      setCreatedCode(data?.invite_token || '')
      setMessage(
        data.delivery_status === 'email_sent'
          ? 'Invitation email sent. The one-time code is not shown here.'
          : data.delivery_status === 'email_failed'
            ? 'Invitation was created, but email delivery failed. Share the one-time code privately instead.'
            : 'Invitation created. Email delivery is not configured; share the one-time code privately.',
      )
      setInviteName('')
      setInviteEmail('')
      await refreshFamily()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not create the invitation.')
    } finally {
      setBusy(false)
    }
  }

  const decideInvite = async (action: 'accept' | 'reject') => {
    if (!inviteCode.trim() || busy) return
    setBusy(true)
    setMessage('')
    setError('')
    try {
      await apiFetch(`/family/invitations/${action}`, 'POST', { token: inviteCode.trim() })
      setMessage(
        action === 'accept'
          ? 'Family link connected. High-risk safety summaries will appear in both accounts.'
          : 'Invitation declined.',
      )
      setInviteCode('')
      await refreshFamily()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update the invitation.')
    } finally {
      setBusy(false)
    }
  }

  const disconnect = async (id: string) => {
    setBusy(true)
    setMessage('')
    setError('')
    try {
      await apiFetch(`/family/${encodeURIComponent(id)}`, 'DELETE')
      await refreshFamily()
      setMessage('Family relationship updated.')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update the family relationship.')
    } finally {
      setBusy(false)
    }
  }

  const updateRead = async (item: { id: string; reviewed?: boolean }) => {
    setError('')
    try {
      await apiFetch(`/alerts/${encodeURIComponent(item.id)}/read`, 'PATCH', { is_read: !item.reviewed })
      notifyActivityChange()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update this alert.')
    }
  }

  const dismiss = async (item: { id: string }) => {
    setError('')
    try {
      await apiFetch(`/history/${encodeURIComponent(item.id)}`, 'DELETE')
      notifyActivityChange()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not dismiss this alert.')
    }
  }

  const notifyFamily = async () => {
    setBusy(true)
    setMessage('')
    setError('')
    try {
      const data = await apiFetch<{ recipients?: number }>('/alerts', 'POST', {
        title: 'Family safety check-in',
        request_id: crypto.randomUUID(),
      })
      setMessage(
        (data?.recipients ?? 0) > 1
          ? 'A private check-in was saved to connected family inboxes.'
          : 'Check-in saved to your inbox. No connected family account can receive it yet.',
      )
      notifyActivityChange()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not create a family check-in.')
    } finally {
      setBusy(false)
    }
  }

  const connectedCount = family.filter(member => member.status === 'Connected').length
  return (
    <>
      <PageTitle
        eyebrow="FAMILY GUARDIAN · ACCOUNT-SCOPED ALERTS"
        title="Guardian Protection & Family Links"
        subtitle="Connect trusted family accounts to receive derived high-risk alert summaries without sharing raw messages or credentials."
        action={
          accountApiActive ? (
            <button type="button" className="primary-btn" disabled={busy} onClick={() => void notifyFamily()}>
              <Bell size={16} /> Request Check-In
            </button>
          ) : undefined
        }
      />

      <section className="panel family-link-panel">
        <div className="panel-heading">
          <div>
            <span className="section-kicker">PRIVATE FAMILY LINKS</span>
            <h2>Connect a Parent or Guardian</h2>
          </div>
          <span className="demo-tag">{accountApiActive ? 'ACCOUNT SERVICE' : 'SIGN IN TO CONNECT'}</span>
        </div>
        <p className="local-disclaimer">
          Invitations target a specific email and expire in 7 days. Share the one-time code privately. Connected accounts receive derived alert summaries only.
        </p>

        {accountApiActive ? (
          <>
            <div className="family-link-form">
              <input
                value={inviteName}
                onChange={event => setInviteName(event.target.value)}
                placeholder="Family member name"
                aria-label="Family member name"
              />
              <input
                value={inviteEmail}
                onChange={event => setInviteEmail(event.target.value)}
                placeholder="Family member email"
                type="email"
                aria-label="Family member email"
              />
              <button
                type="button"
                className="secondary-btn"
                disabled={busy || !inviteName.trim() || !inviteEmail.trim()}
                onClick={() => void createInvite()}
              >
                {busy ? 'Working…' : 'Create Invite'}
              </button>
            </div>
            <div className="family-link-form">
              <input
                value={inviteCode}
                onChange={event => setInviteCode(event.target.value)}
                placeholder="Paste one-time invite code to accept or decline"
                aria-label="Family invite code"
              />
              <button
                type="button"
                className="secondary-btn"
                disabled={busy || !inviteCode.trim()}
                onClick={() => void decideInvite('accept')}
              >
                Accept Invite
              </button>
              <button
                type="button"
                className="text-btn"
                disabled={busy || !inviteCode.trim()}
                onClick={() => void decideInvite('reject')}
              >
                Decline
              </button>
            </div>
            {createdCode && (
              <div className="invite-code">
                <strong>One-time invite code:</strong>
                <code>{createdCode}</code>
                <button
                  type="button"
                  className="text-btn"
                  onClick={() => {
                    void navigator.clipboard?.writeText(createdCode)
                    setMessage('Invite code copied. Share it only with the intended family member.')
                  }}
                >
                  Copy code
                </button>
              </div>
            )}
            {error && (
              <div className="error-state" role="alert">
                {error}
              </div>
            )}
            {message && (
              <div className="success-state" role="status">
                {message}
              </div>
            )}
            <div className="family-members">
              {family.map(member => (
                <div className="family-member" key={member.id}>
                  <span>
                    <strong>{member.name}</strong>
                    <small>
                      {member.email} · {member.role} · {member.status}
                      {member.expires_at && member.status === 'Pending'
                        ? ` · expires ${new Date(member.expires_at).toLocaleDateString()}`
                        : ''}
                    </small>
                  </span>
                  {(member.status === 'Connected' || (member.status === 'Pending' && member.is_owner)) && (
                    <button
                      type="button"
                      className="text-btn"
                      disabled={busy}
                      onClick={() => void disconnect(member.id)}
                    >
                      {member.status === 'Pending' ? 'Revoke invite' : 'Remove'}
                    </button>
                  )}
                </div>
              ))}
              {family.length === 0 && (
                <small className="muted-copy">{busy ? 'Loading family links…' : 'No family links configured yet.'}</small>
              )}
            </div>
          </>
        ) : (
          <p className="muted-copy">Sign in with a connected account API to create cross-device family links.</p>
        )}
      </section>

      <section className="guardian-overview">
        <div className="guardian-person">
          <div className="member-avatar">{connectedCount ? '✓' : '+'}</div>
          <div>
            <strong>{connectedCount ? `${connectedCount} connected account(s)` : 'No connected family member'}</strong>
            <small>Connected accounts receive derived safety alerts</small>
          </div>
          <span className="member-status">
            <span /> {connectedCount ? 'Connected' : family.some(member => member.status === 'Pending') ? 'Pending invite' : 'Waiting'}
          </span>
        </div>
      </section>

      <section className="panel guardian-alerts">
        <div className="panel-heading">
          <div>
            <span className="section-kicker">{accountApiActive ? 'ACCOUNT-SCOPED INBOX' : 'THIS DEVICE ONLY'}</span>
            <h2>Family Alerts</h2>
          </div>
          <span className="count-badge">{alerts.filter(item => !item.reviewed).length} unread</span>
        </div>
        {alerts.map(item => (
          <article className="guardian-alert" key={item.id}>
            <span className={`severity ${item.reviewed ? 'low' : item.severity || 'medium'}`}>
              {item.reviewed ? 'read' : item.severity || 'medium'}
            </span>
            <div className="guardian-alert-copy">
              <h3>{item.title}</h3>
              <p>{item.detail}</p>
              <small>{new Date(item.timestamp).toLocaleString()}</small>
              {selectedId === item.id && (
                <p className="alert-expanded">
                  This alert contains a derived safety summary. The original message, URL, and image are never shared with linked accounts.
                </p>
              )}
            </div>
            <div className="alert-controls">
              <button
                type="button"
                className="secondary-btn"
                onClick={() => setSelectedId(selectedId === item.id ? null : item.id)}
              >
                {selectedId === item.id ? 'Hide details' : 'Details'}
              </button>
              {accountApiActive && (
                <>
                  <button type="button" className="secondary-btn" onClick={() => void updateRead(item)}>
                    {item.reviewed ? 'Mark unread' : 'Mark read'}
                  </button>
                  <button
                    type="button"
                    className="text-btn"
                    onClick={() => void dismiss(item)}
                    aria-label={`Dismiss ${item.title}`}
                  >
                    <X size={15} /> Dismiss
                  </button>
                </>
              )}
            </div>
          </article>
        ))}
        {alerts.length === 0 && (
          <div className="empty-dashboard">
            <Bell size={22} />
            <strong>
              {activityStatus === 'loading'
                ? 'Loading family inbox…'
                : activityStatus === 'error'
                  ? 'Family inbox unavailable'
                  : 'No active family alerts'}
            </strong>
            <span>
              {activityStatus === 'error'
                ? 'Rakshak could not refresh this account’s alerts.'
                : 'Safety check-ins and high-risk alerts from connected accounts appear here.'}
            </span>
          </div>
        )}
      </section>

      <section className="panel related-activity">
        <div className="panel-heading">
          <div>
            <span className="section-kicker">RECENT CHECKS</span>
            <h2>Recent Activity</h2>
          </div>
          <span className="demo-tag">{accountApiActive ? 'ACCOUNT HISTORY' : 'THIS DEVICE'}</span>
        </div>
        {relatedActivity.map(item => (
          <div className="activity-row" key={item.id}>
            <span className={`risk-label ${(item.risk_level || 'Safe').toLowerCase()}`}>{item.risk_level}</span>
            <strong>{item.title}</strong>
            <small>{item.detail}</small>
            <time>{new Date(item.timestamp).toLocaleString()}</time>
          </div>
        ))}
        {relatedActivity.length === 0 && <p className="empty-activity">No scan or payment activity recorded yet.</p>}
      </section>
    </>
  )
}

export function DigitalArrestPage() {
  const accountApiActive = isAccountApiActive()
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
    let savedToAccount = false
    if (accountApiActive) {
      savedToAccount = await apiFetch('/alerts', 'POST', {
        title: 'Digital arrest safety check requested',
        request_id: crypto.randomUUID(),
      })
        .then(() => {
          notifyActivityChange()
          return true
        })
        .catch(() => false)
    } else {
      addDemoActivity({ kind: 'alert', title: 'Digital arrest safety check requested', detail, severity: 'high' })
    }
    setAlertCreated(true)
    setAlertStatus(
      savedToAccount
        ? 'Saved to your authenticated account.'
        : 'Saved in this browser only; server delivery was not confirmed.',
    )
  }

  return (
    <>
      <PageTitle
        eyebrow="EMERGENCY SAFETY · COERCION & IMPERSONATION CHECK"
        title="Digital Arrest & Authority Scam Defense"
        subtitle="Real police, CBI, courts, or customs officers never demand money or conduct arrests on video calls."
      />
      <section className="arrest-banner">
        <div className="arrest-icon">
          <Siren size={26} />
        </div>
        <div>
          <span>TAKE A BREATH. YOU DO NOT HAVE TO ACT ALONE.</span>
          <h2>Do not transfer money under threats.</h2>
          <p>End suspicious video calls, contact someone you trust, and verify independently.</p>
        </div>
      </section>
      <div className="digital-arrest-grid">
        <section className="panel arrest-checker">
          <span className="section-kicker">INTERACTIVE SITUATION CHECKER</span>
          <h2>What did they tell you?</h2>
          <p>Paste a message or describe the call. Rakshak screens for common coercion and isolation tactics.</p>
          <textarea
            value={message}
            onChange={event => setMessage(event.target.value)}
            placeholder="Example: A caller said they were CBI and demanded money to avoid arrest…"
            aria-label="Describe the suspicious message or call"
          />
          <div className="situation-examples">
            <button
              type="button"
              onClick={() =>
                setMessage(
                  'CBI police says I am under investigation. Stay on video call, do not tell family, and transfer money immediately.',
                )
              }
            >
              Use a sample threat
            </button>
            <button
              type="button"
              onClick={() => setMessage('A police officer called to confirm a public meeting time.')}
            >
              Use a normal sample
            </button>
          </div>
          <button type="button" className="primary-btn" disabled={!message.trim()} onClick={checkSituation}>
            Check This Situation <ShieldCheck size={16} />
          </button>
          {analysis && (
            <div className="situation-result">
              <div className={`risk-score ${analysis.risk_level.toLowerCase()}`}>
                <div>
                  <strong>{analysis.risk_score}</strong>
                  <span>/100</span>
                </div>
                <small>{analysis.risk_tier}</small>
              </div>
              <h3>{analysis.category}</h3>
              <p>{analysis.explanation}</p>
              <ul>
                {analysis.findings.map(finding => (
                  <li key={finding.code}>
                    {finding.title}: {finding.explanation}
                  </li>
                ))}
              </ul>
              <button
                type="button"
                className="secondary-btn"
                onClick={() => void alertGuardian()}
                disabled={alertCreated}
              >
                <Bell size={15} /> {alertCreated ? 'Guardian alert saved' : 'Notify my guardian'}
              </button>
              {alertCreated && <p className="local-disclaimer">{alertStatus}</p>}
            </div>
          )}
        </section>

        <section className="panel arrest-guidance">
          <span className="section-kicker">IF YOU FEEL PRESSURED</span>
          <h2>Six Safe Next Steps</h2>
          {[
            'Do not transfer money or pay any "verification deposit".',
            'Never share OTPs, UPI PINs, Aadhaar numbers, or banking passwords.',
            'End suspicious video or voice calls immediately.',
            'Contact a trusted family member or friend right away.',
            'Verify claims only through official government or bank contacts.',
            'Report cyber financial fraud at 1930 or cybercrime.gov.in.',
          ].map((step, index) => (
            <div className="check-row safe" key={step}>
              <span className="step-num">{index + 1}</span>
              <span>{step}</span>
            </div>
          ))}
          <a className="official-link" href="https://cybercrime.gov.in/" target="_blank" rel="noreferrer">
            India Cybercrime Reporting Portal <ExternalLink size={14} />
          </a>
          <a className="official-link" href="tel:1930">
            Call 1930 to report financial cyber fraud
          </a>
        </section>
      </div>
    </>
  )
}

export function CommunityPage() {
  const { activity, status: activityStatus } = useSafetyActivityState()
  const accountApiActive = isAccountApiActive()
  const [kind, setKind] = useState<'upi' | 'phone' | 'url'>('upi')
  const [value, setValue] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const reports = activity.filter(item => item.kind === 'report')

  const submitReport = async () => {
    const normalized = value.trim()
    if (!normalized) return
    setError('')
    setMessage('')
    if (kind === 'upi' && !normalized.includes('@')) {
      setError('Enter a UPI ID such as name@bank.')
      return
    }
    if (kind === 'phone' && normalized.replace(/\D/g, '').length < 10) {
      setError('Enter a valid phone number.')
      return
    }
    if (kind === 'url' && !/^https?:\/\//i.test(normalized)) {
      setError('Enter a full URL starting with http:// or https://.')
      return
    }
    setBusy(true)
    try {
      if (accountApiActive) {
        const savedReport = await apiFetch<{ count: number }>('/reports', 'POST', { kind, value: normalized })
        notifyActivityChange()
        setMessage(
          `Private report saved to your account (${savedReport.count} report(s)). It is not shared as a public threat feed.`,
        )
      } else {
        const duplicate = reports.some(item => item.detail.toLowerCase() === `${kind}: ${normalized}`.toLowerCase())
        if (!duplicate) addDemoActivity({ kind: 'report', title: 'Community indicator report', detail: `${kind}: ${normalized}` })
        setMessage(
          duplicate
            ? 'This indicator is already recorded in this browser.'
            : 'Demo report saved locally. It is not shared with a public community feed.',
        )
      }
      setValue('')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Report was not saved.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageTitle
        eyebrow={accountApiActive ? 'PRIVATE ACCOUNT REPORTS' : 'LOCAL INDICATOR LOG'}
        title="Threat Indicator Log"
        subtitle="Record suspicious UPI IDs, phone numbers, or URLs privately in your own account for family reference."
      />
      <div className="community-layout">
        <section className="panel">
          <h2>Report a Suspicious Indicator</h2>
          <p className="local-disclaimer">
            Reports are private to your account. Rakshak does not publish unverified submissions to a public threat feed.
          </p>
          <div className="segmented">
            <button type="button" className={kind === 'upi' ? 'active' : ''} onClick={() => setKind('upi')}>
              UPI ID
            </button>
            <button type="button" className={kind === 'phone' ? 'active' : ''} onClick={() => setKind('phone')}>
              Phone
            </button>
            <button type="button" className={kind === 'url' ? 'active' : ''} onClick={() => setKind('url')}>
              URL
            </button>
          </div>
          <label htmlFor="community-value">Indicator</label>
          <input
            id="community-value"
            value={value}
            onChange={event => setValue(event.target.value)}
            placeholder={
              kind === 'upi' ? 'merchant@bank' : kind === 'phone' ? '+91 98XXXXXX00' : 'https://example.com'
            }
          />
          <button
            type="button"
            className="primary-btn full"
            disabled={busy || !value.trim()}
            onClick={() => void submitReport()}
          >
            {busy ? 'Saving…' : accountApiActive ? 'Save Private Report' : 'Save Local Demo Report'}
          </button>
          {error && (
            <div className="error-state" role="alert">
              {error}
            </div>
          )}
          {message && (
            <div className="success-state" role="status">
              {message}
            </div>
          )}
        </section>

        <section className="panel">
          <div className="panel-heading">
            <div>
              <span className="section-kicker">{accountApiActive ? 'PRIVATE ACCOUNT DATA' : 'THIS BROWSER ONLY'}</span>
              <h2>Recorded Indicators</h2>
            </div>
            <span className="count-badge">{reports.length}</span>
          </div>
          {reports.map(report => (
            <div className="threat-row" key={report.id}>
              <div className="threat-icon">
                <AlertTriangle size={16} />
              </div>
              <div>
                <strong>{report.detail}</strong>
                <small>
                  {accountApiActive ? 'Private account report' : 'Local demo report'} ·{' '}
                  {new Date(report.timestamp).toLocaleString()}
                </small>
              </div>
            </div>
          ))}
          {reports.length === 0 && (
            <div className="empty-dashboard">
              <ShieldCheck size={22} />
              <strong>
                {activityStatus === 'loading'
                  ? 'Loading reports…'
                  : activityStatus === 'error'
                    ? 'Reports unavailable'
                    : 'No reports recorded yet'}
              </strong>
              <span>
                {activityStatus === 'error'
                  ? 'Private account reports could not be loaded.'
                  : 'Submitted indicators are stored privately in your account.'}
              </span>
            </div>
          )}
        </section>
      </div>
    </>
  )
}

export function UrlScannerPage() {
  const navigate = useNavigate()
  const [value, setValue] = useState('')
  const [result, setResult] = useState<UrlResult | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const accountApiActive = isAccountApiActive()

  const demos = [
    ['Lookalike login', 'https://paytm.com.verify-payment.example/account'],
    ['Typosquatting', 'https://paytrn-kyc.example/login'],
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
      let savedToServer = false
      if (accountApiActive) {
        const remote = await apiFetch<UrlResult>('/urls/check', 'POST', {
          value: input,
          registrable_domain: domain,
        })
        const findings = [...new Map([...remote.findings, ...checked.findings].map(f => [f.code, f])).values()]
        const score = Math.max(remote.risk_score, checked.risk_score)
        checked = {
          ...remote,
          findings,
          risk_score: score,
          risk_level: score >= 65 ? 'Dangerous' : score >= 30 ? 'Suspicious' : 'Safe',
          risk_tier: score >= 85 ? 'Critical' : score >= 65 ? 'High' : score >= 30 ? 'Medium' : 'Low',
          explanation: findings.map(f => f.explanation).join(' ') || checked.explanation,
          registrable_domain: remote.registrable_domain || domain,
        }
        savedToServer = true
        notifyActivityChange()
      }
      setResult(checked)
      if (!savedToServer && !accountApiActive) {
        addDemoActivity({
          kind: 'scan',
          title: checked.category,
          detail: `${checked.risk_tier} · ${checked.risk_score}/100 · URL structure`,
          risk_level: checked.risk_level,
          risk_score: checked.risk_score,
          findings: checked.findings.map(finding => finding.title),
          explanation: checked.explanation,
        })
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? `${err.message} Showing structural inspection only.`
          : 'URL analysis service unavailable.',
      )
    } finally {
      setLoading(false)
    }
  }

  const tierColor = result?.risk_tier.toLowerCase() || 'low'
  return (
    <>
      <PageTitle
        eyebrow="PHISHING URL DETECTOR · STRUCTURAL & LOOKALIKE ANALYSIS"
        title="Phishing URL Detector"
        subtitle="Safely inspect suspicious links for lookalike domains, typosquatting, IP hosts, shorteners, and risky redirects without opening them."
      />
      <div className="url-scanner-grid">
        <section className="panel url-input-panel">
          <p className="local-disclaimer">
            Rakshak inspects the URL structure safely without opening the page. Threat intelligence feeds are queried only when configured on the backend.
          </p>
          <label htmlFor="url-check">Suspicious URL</label>
          <input
            id="url-check"
            value={value}
            onChange={event => setValue(event.target.value)}
            onKeyDown={event => {
              if (event.key === 'Enter') void check()
            }}
            placeholder="https://example.com/account"
          />
          {error && (
            <div className="error-state" role="alert">
              {error}
            </div>
          )}
          <button
            type="button"
            className="primary-btn full"
            disabled={loading || !value.trim()}
            onClick={() => void check()}
          >
            {loading ? 'Inspecting structure…' : 'Inspect URL Structure'} <ShieldCheck size={16} />
          </button>
          <div className="scenario-shortcuts">
            <span>Fictional demo links</span>
            {demos.map(([label, sample]) => (
              <button
                type="button"
                key={label}
                disabled={loading}
                onClick={() => {
                  setValue(sample)
                  void check(sample)
                }}
              >
                {label}
              </button>
            ))}
          </div>
        </section>

        <section className="panel url-result-panel" aria-live="polite">
          <div className="panel-heading">
            <div>
              <span className="section-kicker">{result?.threat_feed_checked ? 'STRUCTURE + THREAT FEED' : 'STRUCTURAL SCREEN'}</span>
              <h2>Domain Analysis</h2>
            </div>
            <div className="header-actions-inline">
              <span className="demo-tag">{result?.threat_feed_checked ? 'FEED CHECKED' : 'NO LINK OPENED'}</span>
              {result?.scan_id && (
                <button
                  type="button"
                  className="secondary-btn compact-btn"
                  onClick={() => navigate(`/history?report=${encodeURIComponent(result.scan_id!)}`)}
                >
                  <FileText size={14} /> Report
                </button>
              )}
            </div>
          </div>

          {result ? (
            <>
              <div className={`url-score ${tierColor}`}>
                <div>
                  <strong>{result.risk_score}</strong>
                  <span>/100</span>
                </div>
                <b>{result.risk_tier} risk · {result.risk_level}</b>
              </div>
              <div className="domain-summary">
                <span>Hostname</span>
                <strong>{result.hostname || 'Could not parse'}</strong>
              </div>
              <p className="muted-copy">{result.explanation}</p>
              <div className="finding-list">
                {result.findings.map(finding => (
                  <FindingCard finding={finding} key={finding.code} />
                ))}
                {result.findings.length === 0 && (
                  <p className="muted-copy">No obvious structural warning was detected. This does not prove a site is safe.</p>
                )}
              </div>
              <div className="url-limitations">
                <span>URL opened: No</span>
                <span>
                  Threat intelligence: {result.reputation_provider === 'not_configured' ? 'Not configured' : result.reputation_provider}
                </span>
                <span>
                  Checked: {result.checked_at ? new Date(result.checked_at).toLocaleString() : 'Just now'}
                </span>
              </div>
              <div className="next-steps">
                <h4>Safety Recommendations</h4>
                {result.recommended_next_steps.map(step => (
                  <div key={step}>
                    <ShieldCheck size={15} />
                    <span>{step}</span>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <div className="empty-result">
              <div className="empty-ring">
                <Link2 size={26} />
              </div>
              <h3>Paste a link to inspect</h3>
              <p>Rakshak analyzes hostname structure, lookalike brand spoofing, and query parameters without visiting the link.</p>
            </div>
          )}
        </section>
      </div>
    </>
  )
}

export function GuidedDemoPage() {
  const navigate = useNavigate()
  const [scenarioId, setScenarioId] = useState('digital-arrest')
  const [result, setResult] = useState<ScanResult | null>(null)
  const scenarios = [
    {
      id: 'digital-arrest',
      label: 'Digital arrest scam',
      tag: 'Dangerous',
      message: 'CBI cyber crime police is arresting you. Do not tell anyone and transfer ₹50,000 immediately. Stay on this video call.',
      payment: { value: 'upi://pay?pa=verify-now@upi&pn=Unknown%20Recipient&am=50000', recipientName: 'Unknown recipient', amount: 50000, recipientFamiliar: false },
    },
    {
      id: 'electricity',
      label: 'Fake electricity bill',
      tag: 'Suspicious',
      message: 'Your electricity connection will be disconnected today. Pay the urgent bill now through http://electric-bill-pay.example/UPI.',
      payment: { value: 'upi://pay?pa=electricity-reconnect@upi&pn=Electricity%20Reconnect&am=25000', recipientName: 'Electricity reconnect', amount: 25000, recipientFamiliar: false },
    },
    {
      id: 'kirana',
      label: 'Normal Kirana payment',
      tag: 'Safe',
      message: 'You paid ₹450 to Sharma Kirana Store. UPI transaction completed successfully.',
      payment: { value: 'upi://pay?pa=sharma.kirana@upi&pn=Sharma%20Kirana&am=450', recipientName: 'Sharma Kirana', amount: 450, recipientFamiliar: true },
    },
  ] as const

  const scenario = scenarios.find(item => item.id === scenarioId)!
  const runScenario = () => {
    const analysis = analyzeMessage(scenario.message)
    setResult(analysis)
    addDemoActivity({
      kind: 'scan',
      title: analysis.category,
      detail: `${analysis.risk_tier} · ${analysis.risk_score}/100 · Guided demo`,
      risk_level: analysis.risk_level,
      risk_score: analysis.risk_score,
      findings: analysis.findings.map(finding => finding.title),
      explanation: analysis.explanation,
    })
  }

  return (
    <>
      <PageTitle
        eyebrow="GUIDED DEMO · REPRODUCIBLE SAMPLE SCENARIOS"
        title="Experience the Rakshak Safety Flow"
        subtitle="Step through real-world scam scenarios offline without creating an account."
      />
      <section className="demo-scenario-tabs" aria-label="Choose a demo scenario">
        {scenarios.map(item => (
          <button
            type="button"
            key={item.id}
            className={scenarioId === item.id ? 'active' : ''}
            onClick={() => {
              setScenarioId(item.id)
              setResult(null)
            }}
          >
            <span>{item.tag}</span>
            <strong>{item.label}</strong>
          </button>
        ))}
      </section>
      <div className="guided-demo-grid">
        <section className="panel demo-incoming">
          <span className="section-kicker">STEP 1 · MESSAGE ARRIVES</span>
          <div className="message-bubble">
            <MessageSquare size={17} />
            <p>{scenario.message}</p>
          </div>
          <button type="button" className="primary-btn" onClick={runScenario}>
            <Activity size={16} /> Analyze Suspicious Message
          </button>
          <small className="muted-copy">Sample scenario only. Runs locally in this browser.</small>
        </section>

        <section className="panel demo-analysis">
          <span className="section-kicker">STEP 2 · RISK SCREEN</span>
          {result ? (
            <>
              <div className={`risk-score ${result.risk_level.toLowerCase()}`}>
                <div>
                  <strong>{result.risk_score}</strong>
                  <span>/100</span>
                </div>
                <small>{result.risk_level}</small>
              </div>
              <h2>{result.category}</h2>
              <p className="muted-copy">{result.explanation}</p>
              <div className="tag-grid">
                {result.red_flags.map(flag => (
                  <span key={flag}>
                    <AlertTriangle size={13} />
                    {flag}
                  </span>
                ))}
              </div>
              <div className="next-steps">
                <h4>Recommended Next Step</h4>
                {result.recommended_next_steps.slice(0, 2).map(step => (
                  <div key={step}>
                    <ShieldCheck size={15} />
                    <span>{step}</span>
                  </div>
                ))}
              </div>
              <button
                type="button"
                className="primary-btn full"
                onClick={() => navigate('/upi', { state: scenario.payment })}
              >
                Continue to Payment Safety <ArrowRight size={16} />
              </button>
            </>
          ) : (
            <div className="empty-result">
              <div className="empty-ring">
                <ShieldCheck size={26} />
              </div>
              <h3>Ready when you are</h3>
              <p>Choose a scenario and run the sample message through Rakshak’s local rule-based screen.</p>
            </div>
          )}
        </section>
      </div>
      <section className="workflow-steps" aria-label="Rakshak workflow">
        <span className={result ? 'complete' : 'current'}>
          1 <small>Message</small>
        </span>
        <i />
        <span className={result ? 'current' : ''}>
          2 <small>Analysis</small>
        </span>
        <i />
        <span>
          3 <small>Payment pause</small>
        </span>
        <i />
        <span>
          4 <small>Guardian review</small>
        </span>
      </section>
    </>
  )
}

type AcademyLanguage = 'en' | 'hi' | 'mr'
type Lesson = {
  title: string
  body: string
  example: string
  question: string
  answers: string[]
  correct: number
  rationale: string
}

const lessons: Record<AcademyLanguage, Lesson[]> = {
  en: [
    {
      title: 'UPI payment safety',
      body: 'Check the recipient name and exact UPI ID inside your trusted payment app before approving.',
      example: 'A caller asks you to scan a QR code to receive a refund.',
      question: 'What should you do with an unexpected refund QR?',
      answers: [
        'Scan it to receive money',
        'Verify with the company through its official app or number',
        'Share your UPI PIN with support',
      ],
      correct: 1,
      rationale: 'A QR payment initiates an outgoing payment. Verify refunds independently; never share a PIN.',
    },
    {
      title: 'Phishing links',
      body: 'Read the full hostname from right to left. Brand names in a subdomain do not prove ownership.',
      example: 'A message says your account will close unless you sign in through a shortened link.',
      question: 'What is the safer response?',
      answers: [
        'Open the link quickly',
        'Open the official app or type the known address yourself',
        'Forward the link to friends',
      ],
      correct: 1,
      rationale: 'Always navigate via an independently found official app or typed domain.',
    },
    {
      title: 'OTP safety',
      body: 'A one-time code is a secret credential that authorizes account access or payments.',
      example: 'A caller says they need your OTP to stop a payment.',
      question: 'Should you read out the code?',
      answers: [
        'Yes, if they know your name',
        'No. End the call and contact the provider independently',
        'Only share the first half',
      ],
      correct: 1,
      rationale: 'Never share OTPs, even with someone claiming to be support or an authority.',
    },
    {
      title: 'Fake customer care',
      body: 'Search results and unsolicited callers can contain fake support numbers.',
      example: 'A support caller asks you to install a remote-control app.',
      question: 'What is the safe next step?',
      answers: [
        'Install it and let them help',
        'Disconnect and call the number in the official app or card',
        'Send a small test payment',
      ],
      correct: 1,
      rationale: 'Remote access exposes your screen and financial apps. Use verified support channels only.',
    },
    {
      title: 'Investment scams',
      body: 'No investment return is guaranteed. Verify firms and advisers with the relevant regulator.',
      example: 'A group promises to double your money in one week.',
      question: 'What is a warning sign?',
      answers: [
        'Guaranteed high returns with pressure to deposit',
        'A written risk disclosure',
        'Taking time to compare options',
      ],
      correct: 0,
      rationale: 'Guaranteed high returns and urgency are classic investment-fraud indicators.',
    },
    {
      title: 'Social engineering',
      body: 'Scammers use urgency, fear, secrecy, authority, and rewards to bypass careful thinking.',
      example: 'A caller orders you not to tell family while they investigate you.',
      question: 'What helps break the pressure?',
      answers: [
        'Stay isolated on the call',
        'Pause, end the call, and ask someone you trust',
        'Transfer money to prove cooperation',
      ],
      correct: 1,
      rationale: 'End the interaction and verify through independent official channels.',
    },
  ],
  hi: [
    {
      title: 'UPI भुगतान सुरक्षा',
      body: 'भुगतान मंज़ूर करने से पहले अपने भरोसेमंद ऐप में प्राप्तकर्ता का नाम और UPI ID जांचें।',
      example: 'कोई कॉल करके रिफंड पाने के लिए QR स्कैन करने को कहता है।',
      question: 'अनजान रिफंड QR के साथ क्या करें?',
      answers: ['पैसे पाने के लिए स्कैन करें', 'आधिकारिक ऐप या नंबर से पुष्टि करें', 'UPI PIN बताएं'],
      correct: 1,
      rationale: 'QR से भुगतान शुरू हो सकता है। PIN कभी साझा न करें।',
    },
    {
      title: 'फिशिंग लिंक',
      body: 'पूरा डोमेन ध्यान से पढ़ें। सबडोमेन में ब्रांड का नाम होने से साइट असली साबित नहीं होती।',
      example: 'छोटे लिंक से साइन इन न करने पर खाता बंद होने की धमकी।',
      question: 'सुरक्षित कदम क्या है?',
      answers: ['लिंक जल्दी खोलें', 'आधिकारिक ऐप या पता खुद खोलें', 'लिंक आगे भेजें'],
      correct: 1,
      rationale: 'पता स्वतंत्र रूप से खोजें; यह जांच लाइव डोमेन सत्यापन नहीं है।',
    },
    {
      title: 'OTP सुरक्षा',
      body: 'OTP एक गोपनीय कोड है जो खाते या भुगतान को अधिकृत कर सकता है।',
      example: 'कॉलर भुगतान रोकने के लिए OTP मांगता है।',
      question: 'क्या OTP बताना चाहिए?',
      answers: ['हाँ, अगर नाम जानता हो', 'नहीं, कॉल बंद कर आधिकारिक नंबर पर संपर्क करें', 'आधा कोड बताएं'],
      correct: 1,
      rationale: 'OTP किसी को भी न बताएं।',
    },
    {
      title: 'नकली ग्राहक सेवा',
      body: 'सर्च और सोशल पोस्ट में नकली हेल्पलाइन नंबर हो सकते हैं।',
      example: 'कॉलर रिमोट-कंट्रोल ऐप लगाने को कहता है।',
      question: 'क्या करें?',
      answers: ['ऐप लगाएं', 'कॉल बंद कर आधिकारिक ऐप/कार्ड से नंबर लें', 'छोटा भुगतान करें'],
      correct: 1,
      rationale: 'रिमोट एक्सेस आपकी स्क्रीन और वित्तीय गतिविधि दिखा सकता है।',
    },
    {
      title: 'निवेश धोखाधड़ी',
      body: 'निवेश में लाभ की गारंटी नहीं होती। सलाहकार और संस्था की नियामक से जांच करें।',
      example: 'एक समूह एक सप्ताह में पैसा दोगुना करने का वादा करता है।',
      question: 'चेतावनी का संकेत क्या है?',
      answers: ['दबाव के साथ ऊँचे लाभ की गारंटी', 'जोखिम की जानकारी', 'तुलना करने का समय'],
      correct: 0,
      rationale: 'गारंटी और जल्दबाजी आम धोखाधड़ी संकेत हैं।',
    },
    {
      title: 'सोशल इंजीनियरिंग',
      body: 'धोखेबाज़ डर, जल्दबाज़ी, गोपनीयता और इनाम का उपयोग करते हैं।',
      example: 'कॉलर परिवार को न बताने का आदेश देता है।',
      question: 'दबाव कैसे रोकें?',
      answers: ['कॉल पर अकेले रहें', 'कॉल बंद कर भरोसेमंद व्यक्ति से बात करें', 'सहयोग साबित करने को पैसे भेजें'],
      correct: 1,
      rationale: 'बातचीत रोकें और आधिकारिक माध्यम से पुष्टि करें।',
    },
  ],
  mr: [
    {
      title: 'UPI पेमेंट सुरक्षितता',
      body: 'पेमेंट मंजूर करण्यापूर्वी विश्वासू अॅपमध्ये प्राप्तकर्त्याचे नाव आणि UPI ID तपासा.',
      example: 'रिफंड मिळवण्यासाठी अनोळखी व्यक्ती QR स्कॅन करायला सांगते.',
      question: 'अनोळखी रिफंड QR बद्दल काय कराल?',
      answers: ['पैसे मिळवण्यासाठी स्कैन करा', 'अधिकृत अॅप किंवा क्रमांकावरून खात्री करा', 'UPI PIN सांगा'],
      correct: 1,
      rationale: 'QR मुळे पेमेंट सुरू होऊ शकते. PIN कधीही सांगू नका.',
    },
    {
      title: 'फिशिंग लिंक',
      body: 'पूर्ण डोमेन वाचा. सबडोमेनमध्ये ब्रँडचे नाव असल्याने वेबसाइट खरी ठरत नाही.',
      example: 'लहान लिंकवर लॉगिन न केल्यास खाते बंद करण्याची धमकी.',
      question: 'सुरक्षित पर्याय कोणता?',
      answers: ['लिंक लगेच उघडा', 'अधिकृत अॅप किंवा पत्ता स्वतः उघडा', 'लिंक पुढे पाठवा'],
      correct: 1,
      rationale: 'अधिकृत पत्ता स्वतंत्रपणे शोधा; ही थेट प्रतिष्ठा तपासणी नाही.',
    },
    {
      title: 'OTP सुरक्षितता',
      body: 'OTP हा गुप्त कोड आहे जो खाते किंवा व्यवहार मंजूर करू शकतो.',
      example: 'पेमेंट थांबवण्यासाठी कॉलर OTP मागतो.',
      question: 'OTP सांगावा का?',
      answers: ['नाव माहित असेल तर हो', 'नाही, कॉल बंद करून अधिकृत क्रमांकावर संपर्क करा', 'अर्धा कोड सांगा'],
      correct: 1,
      rationale: 'OTP कोणालाही सांगू नका.',
    },
    {
      title: 'बनावट ग्राहक सेवा',
      body: 'शोध परिणाम आणि सोशल पोस्टमध्ये बनावट हेल्पलाइन क्रमांक असू शकतात.',
      example: 'कॉलर रिमोट-कंट्रोल अॅप बसवायला सांगतो.',
      question: 'सुरक्षित पाऊल कोणते?',
      answers: ['अॅप बसवा', 'कॉल बंद करून अधिकृत अॅप/कार्डवरील क्रमांक वापरा', 'लहान पेमेंट करा'],
      correct: 1,
      rationale: 'रिमोट प्रवेशामुळे स्क्रीन आणि आर्थिक माहिती उघड होऊ शकते.',
    },
    {
      title: 'गुंतवणूक फसवणूक',
      body: 'गुंतवणुकीत नफ्याची हमी नसते. संबंधित नियामकाकडून संस्था तपासा.',
      example: 'एका गटाचे एका आठवड्यात पैसे दुप्पट करण्याचे आश्वासन.',
      question: 'धोक्याचा संकेत कोणता?',
      answers: ['दबावासह जास्त परताव्याची हमी', 'जोखमीची माहिती', 'तुलना करण्यासाठी वेळ'],
      correct: 0,
      rationale: 'हमी आणि घाई हे सामान्य फसवणूक संकेत आहेत.',
    },
    {
      title: 'सोशल इंजिनिअरिंग',
      body: 'फसवणूक करणारे भीती, घाई, गुप्तता आणि बक्षीस यांचा वापर करतात.',
      example: 'कॉलर कुटुंबाला न सांगण्यास सांगतो.',
      question: 'दबाव कसा थांबवाल?',
      answers: ['कॉलवर एकटे राहा', 'कॉल बंद करून विश्वासू व्यक्तीशी बोला', 'सहकार्य सिद्ध करण्यासाठी पैसे पाठवा'],
      correct: 1,
      rationale: 'संवाद थांबवा आणि अधिकृत माध्यमातून खात्री करा.',
    },
  ],
}

const ACADEMY_SCORE_KEY = 'rakshak-academy-score-v1'
const ACADEMY_DONE_KEY = 'rakshak-academy-completed-v1'

export function AcademyPage() {
  const [language, setLanguage] = useState<AcademyLanguage>('en')
  const [selected, setSelected] = useState(0)
  const [answer, setAnswer] = useState<number | null>(null)
  const [score, setScore] = useState(() => Number(window.localStorage.getItem(ACADEMY_SCORE_KEY) || '0'))
  const [completed, setCompleted] = useState<string[]>(() => {
    try {
      return JSON.parse(window.localStorage.getItem(ACADEMY_DONE_KEY) || '[]') as string[]
    } catch {
      return []
    }
  })

  const lesson = lessons[language][selected]
  const selectLesson = (index: number) => {
    setSelected(index)
    setAnswer(null)
  }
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

  return (
    <>
      <PageTitle
        eyebrow="CYBER AWARENESS ACADEMY · MULTILINGUAL"
        title="Learn the Signals. Practice the Pause."
        subtitle="Interactive modules in English, Hindi, and Marathi to help every family member recognize fraud."
        action={
          <label className="language-select">
            Language
            <select
              value={language}
              onChange={event => {
                setLanguage(event.target.value as AcademyLanguage)
                setAnswer(null)
              }}
            >
              <option value="en">English</option>
              <option value="hi">हिन्दी</option>
              <option value="mr">मराठी</option>
            </select>
          </label>
        }
      />
      <div className="academy-layout">
        <nav className="panel lesson-list" aria-label="Learning topics">
          {lessons[language].map((item, index) => (
            <button
              type="button"
              className={index === selected ? 'active' : ''}
              key={item.title}
              onClick={() => selectLesson(index)}
            >
              <span>{String(index + 1).padStart(2, '0')}</span>
              <strong>{item.title}</strong>
              {completed.includes(`${language}-${index}`) && <Check size={15} />}
            </button>
          ))}
        </nav>
        <section className="panel lesson-content">
          <div className="lesson-meta">
            <span className="section-kicker">MODULE {String(selected + 1).padStart(2, '0')}</span>
            <span className="score-chip">{score} completed on this device</span>
          </div>
          <h2>{lesson.title}</h2>
          <p>{lesson.body}</p>
          <blockquote>{lesson.example}</blockquote>
          <div className="quiz-panel">
            <span className="section-kicker">QUICK CHECK</span>
            <h3>{lesson.question}</h3>
            <div className="quiz-answers">
              {lesson.answers.map((option, index) => (
                <button
                  type="button"
                  className={answer === index ? 'selected' : ''}
                  key={option}
                  onClick={() => setAnswer(index)}
                >
                  {String.fromCharCode(65 + index)}. {option}
                </button>
              ))}
            </div>
            <button
              type="button"
              className="primary-btn"
              disabled={answer === null || (answer === lesson.correct && completed.includes(`${language}-${selected}`))}
              onClick={submitAnswer}
            >
              {completed.includes(`${language}-${selected}`) ? 'Completed' : 'Check Answer'}
            </button>
            {answer !== null && (
              <p className={answer === lesson.correct ? 'quiz-feedback correct' : 'quiz-feedback'} role="status">
                {answer === lesson.correct ? lesson.rationale : 'Not quite. Review the lesson, then try again.'}
              </p>
            )}
          </div>
        </section>
      </div>
    </>
  )
}

export function EmergencyPage() {
  const steps = [
    [
      'Contact your bank immediately',
      'Use the number inside your official banking app or on the back of your card to freeze cards or UPI access. Rakshak cannot freeze accounts.',
    ],
    [
      'Report quickly in India (1930)',
      'Call 1930 for cyber financial fraud and submit details at the official National Cyber Crime Reporting Portal.',
    ],
    [
      'Preserve all evidence',
      'Save messages, phone numbers, screenshots, transaction UTR/reference numbers, timestamps, and app complaint IDs without altering originals.',
    ],
    [
      'Report inside the payment app',
      'Open the transaction in your UPI app and use its official Help or Report a problem flow.',
    ],
    [
      'Stop further contact',
      'Do not send additional money, share codes, install remote-access apps, or remain on an intimidating call.',
    ],
  ]

  return (
    <>
      <PageTitle
        eyebrow="EMERGENCY FRAUD RESPONSE · GUIDANCE ONLY"
        title="Think a Payment or Account Was Targeted?"
        subtitle="Immediate official steps to limit damage and report cyber financial fraud."
      />
      <section className="emergency-callout">
        <div>
          <span>ACT QUICKLY THROUGH OFFICIAL CHANNELS</span>
          <h2>Contact your bank and call 1930 immediately.</h2>
          <p>Rakshak provides emergency guidance only; it cannot reverse a payment, freeze an account, or file police reports.</p>
        </div>
        <div className="emergency-actions">
          <a href="tel:1930">Call 1930 Helpline</a>
          <a href="https://cybercrime.gov.in/" target="_blank" rel="noreferrer">
            cybercrime.gov.in <ExternalLink size={14} />
          </a>
        </div>
      </section>
      <section className="panel emergency-steps">
        <span className="section-kicker">IMMEDIATE RESPONSE CHECKLIST</span>
        {steps.map(([title, detail], index) => (
          <article key={title}>
            <span>{index + 1}</span>
            <div>
              <h3>{title}</h3>
              <p>{detail}</p>
            </div>
          </article>
        ))}
      </section>
      <p className="local-disclaimer">
        Use only verified bank numbers from your card or official app. This guidance is informational, not legal or financial advice.
      </p>
    </>
  )
}

export function ProductInfoPage({ type }: { type: 'about' | 'privacy' | 'terms' }) {
  const isPrivacy = type === 'privacy'
  const isTerms = type === 'terms'
  const title = isPrivacy ? 'Privacy & Data Boundaries' : isTerms ? 'Terms of Use' : 'About Rakshak Cyber Shield'
  return (
    <>
      <PageTitle eyebrow="RAKSHAK · TRANSPARENCY & TRUST" title={title} />
      <section className="panel info-page">
        {isPrivacy ? (
          <>
            <h2>What Rakshak stores and processes</h2>
            <p>
              <strong>Password Strength Checker:</strong> Password evaluation runs 100% inside browser memory. Your password is never sent to any backend, logged, or stored in history.
            </p>
            <p>
              <strong>Screenshot OCR:</strong> Image text extraction runs locally via Tesseract.js. Screenshots are never uploaded. Scan history records derived risk scores, findings, and safe summaries—never raw private message text or full secret query strings.
            </p>
            <p>
              <strong>Website &amp; URL Scanners:</strong> The passive Website Security Scanner executes strictly on public HTTP/HTTPS targets on ports 80/443 with SSRF blocking against localhost, private networks, and metadata IPs.
            </p>
            <p>
              <strong>Family Alerts:</strong> Linked family accounts receive derived high-risk alert summaries only, never raw message text, URLs, VPAs, OTPs, or PINs.
            </p>
          </>
        ) : isTerms ? (
          <>
            <h2>Authorized Screening &amp; Advisory Scope</h2>
            <p>
              Rakshak is a cybersecurity screening and family protection aid. Its risk scores, header checks, and fraud indicators are advisory only and do not constitute a guarantee, penetration test, bank verification, or legal/financial advice.
            </p>
            <p>
              <strong>Authorized Website Scanning:</strong> You may use the Website Security Scanner only on domains you own or have explicit permission to inspect passively. Automated SSRF controls block private, loopback, and internal targets.
            </p>
            <p>
              Never enter OTPs, UPI PINs, banking passwords, or CVVs into any message, URL, or UPI tool.
            </p>
          </>
        ) : (
          <>
            <h2>Think Before You Click. Verify Before You Pay.</h2>
            <p>
              Rakshak unifies passive website posture scanning, scam message &amp; OCR screening, phishing URL analysis, UPI safety checks, local password auditing, and family guardian alerts in a single security command platform.
            </p>
            <p>
              Every finding explains what was observed, why it matters, its limitations, and concrete next steps—without fabricated reputation claims or silent failures.
            </p>
          </>
        )}
      </section>
    </>
  )
}

export function LandingPage() {
  const navigate = useNavigate()
  return (
    <main className="landing-page">
      <header className="landing-nav">
        <a
          className="landing-brand"
          href="/"
          onClick={event => {
            event.preventDefault()
            navigate('/')
          }}
        >
          <Brand />
        </a>
        <nav aria-label="Main">
          <a href="#suite">Security Suite</a>
          <a href="#how-it-works">How It Works</a>
          <a href="#family-guardian">Family Shield</a>
        </nav>
        <div className="landing-account-actions">
          <button type="button" className="landing-signin" onClick={() => navigate('/login')}>
            Sign in
          </button>
          <button type="button" className="primary-btn compact-btn" onClick={() => navigate('/signup')}>
            Get Started <ChevronRight size={15} />
          </button>
        </div>
      </header>

      <section className="landing-hero-product">
        <div className="hero-copy">
          <span className="landing-kicker">UNIFIED CYBERSECURITY &amp; ANTI-SCAM PLATFORM</span>
          <h1>Detect Scams, Harden Websites, and Protect Your Family Before Anyone Pays.</h1>
          <p>
            Rakshak combines SSRF-safe website posture scanning, phishing URL inspection, UPI payment screening, scam message &amp; OCR analysis, local password auditing, and family guardian alerts.
          </p>
          <strong className="product-tagline">Think Before You Click. Verify Before You Pay.</strong>
          <div className="landing-actions">
            <button type="button" className="primary-btn" onClick={() => navigate('/signup')}>
              Launch Security Console <ArrowRight size={16} />
            </button>
            <button type="button" className="secondary-btn" onClick={() => navigate('/demo')}>
              Try Guided Demo
            </button>
          </div>
          <small>
            <LockKeyhole size={13} /> Account-scoped history · Passive checks · Zero plaintext password storage
          </small>
        </div>

        <div className="product-preview" aria-label="Rakshak security console preview">
          <div className="preview-top">
            <span>
              <i /> RAKSHAK COMMAND
            </span>
            <span>LIVE POSTURE · SAMPLE</span>
          </div>
          <div className="preview-status">
            <span className="preview-shield">
              <ShieldCheck size={22} />
            </span>
            <div>
              <small>Security Shield</small>
              <strong>6 Active Protection Engines</strong>
            </div>
            <span className="preview-demo">PASSIVE + LOCAL</span>
          </div>
          <div className="preview-flow">
            <div className="preview-message">
              <span>WEBSITE &amp; PHISHING CHECK</span>
              <p>TLSv1.3 verified · Missing CSP &amp; HSTS headers flagged</p>
              <div className="preview-risk">
                <strong>33</strong>
                <span>MEDIUM</span>
              </div>
            </div>
            <div className="preview-alert">
              <ShieldAlert size={18} />
              <div>
                <strong>UPI &amp; Scam Pause Triggered</strong>
                <small>60-second verification hold on unfamiliar high-value transfer</small>
              </div>
            </div>
            <div className="preview-guardian">
              <span className="member-avatar">FG</span>
              <div>
                <strong>Guardian Alert Dispatched</strong>
                <small>Derived risk summary sent to linked family inbox</small>
              </div>
              <Check size={16} />
            </div>
          </div>
        </div>
      </section>

      <section className="landing-features" id="suite">
        <div className="landing-section-heading">
          <span>COMPLETE SECURITY TOOLKIT</span>
          <h2>Six specialized engines built for real-world threats.</h2>
        </div>
        <div className="feature-grid-6">
          <article>
            <span><Globe size={20} /></span>
            <h3>Website Security Scanner</h3>
            <p>Check availability, HTTPS enforcement, TLS certificate expiry, and HTTP security headers with SSRF protection.</p>
            <button type="button" onClick={() => navigate('/website-scanner')}>Open scanner <ArrowRight size={14} /></button>
          </article>
          <article>
            <span><MessageSquare size={20} /></span>
            <h3>Scam Message &amp; OCR</h3>
            <p>Detect digital arrest, fake KYC, OTP theft, and utility threats from pasted text or local screenshot OCR.</p>
            <button type="button" onClick={() => navigate('/scanner')}>Scan message <ArrowRight size={14} /></button>
          </article>
          <article>
            <span><Link2 size={20} /></span>
            <h3>Phishing URL Detector</h3>
            <p>Spot lookalike typosquatted domains, punycode, IP hosts, shorteners, and credential-stealing query params.</p>
            <button type="button" onClick={() => navigate('/url-scanner')}>Inspect URL <ArrowRight size={14} /></button>
          </article>
          <article>
            <span><CreditCard size={20} /></span>
            <h3>UPI Safety Checker</h3>
            <p>Validate UPI IDs and payment URIs, flag scam pretexts, and enforce a 60-second safety pause.</p>
            <button type="button" onClick={() => navigate('/upi')}>Check UPI <ArrowRight size={14} /></button>
          </article>
          <article>
            <span><KeyRound size={20} /></span>
            <h3>Password Strength Audit</h3>
            <p>Analyze entropy, leaked patterns, and keyboard walks 100% locally in your browser without network calls.</p>
            <button type="button" onClick={() => navigate('/password-checker')}>Audit password <ArrowRight size={14} /></button>
          </article>
          <article>
            <span><Users size={20} /></span>
            <h3>Family Guardian Alerts</h3>
            <p>Link trusted family members via one-time invite codes to receive privacy-preserving high-risk alerts.</p>
            <button type="button" onClick={() => navigate('/guardian')}>Family shield <ArrowRight size={14} /></button>
          </article>
        </div>
      </section>

      <section className="how-section" id="how-it-works">
        <div className="landing-section-heading">
          <span>HOW RAKSHAK WORKS</span>
          <h2>Transparent findings, zero guesswork.</h2>
        </div>
        <div className="how-steps">
          <div>
            <b>01</b>
            <strong>Submit content or domain</strong>
            <p>Inspect an authorized website, suspicious message, link, UPI request, or password.</p>
          </div>
          <div>
            <b>02</b>
            <strong>Review explainable signals</strong>
            <p>See exact severity tiers, evidence, and why each indicator raises risk.</p>
          </div>
          <div>
            <b>03</b>
            <strong>Act on remediation</strong>
            <p>Follow prioritized hardening steps or pause a high-risk payment before sending.</p>
          </div>
          <div>
            <b>04</b>
            <strong>Export reports &amp; alert family</strong>
            <p>Download JSON/HTML security reports and notify connected guardians automatically.</p>
          </div>
        </div>
      </section>

      <section className="protection-pair" id="family-guardian">
        <article className="protection-panel arrest-protection">
          <span><Siren size={18} /> DIGITAL ARREST SAFETY MODE</span>
          <h2>Targeted by an authority threat call?</h2>
          <p>Real police and government agencies never demand urgent transfers on video calls. Screen the situation and access 1930 escalation steps.</p>
          <button type="button" className="secondary-btn" onClick={() => navigate('/arrest')}>
            Open Safety Mode <ArrowRight size={15} />
          </button>
        </article>
        <article className="protection-panel family-protection">
          <span><Bell size={18} /> EMERGENCY RESPONSE</span>
          <h2>Need immediate fraud reporting guidance?</h2>
          <p>Access step-by-step bank freeze checklists, UTR preservation advice, and direct links to 1930 and cybercrime.gov.in.</p>
          <button type="button" className="secondary-btn" onClick={() => navigate('/emergency')}>
            Emergency Help <ArrowRight size={15} />
          </button>
        </article>
      </section>

      <section className="landing-final">
        <div>
          <span>READY TO SECURE YOUR ACCOUNTS &amp; FAMILY</span>
          <h2>Try the guided workflow or create your account.</h2>
        </div>
        <div className="hero-btn-group">
          <button type="button" className="secondary-btn" onClick={() => navigate('/demo')}>
            Guided Demo
          </button>
          <button type="button" className="primary-btn" onClick={() => navigate('/signup')}>
            Create Free Account <ArrowRight size={16} />
          </button>
        </div>
      </section>

      <footer className="landing-footer">
        <span>Rakshak · Family &amp; Web Cybersecurity Platform</span>
        <nav aria-label="Legal and product links">
          <button type="button" onClick={() => navigate('/about')}>About</button>
          <button type="button" onClick={() => navigate('/privacy')}>Privacy</button>
          <button type="button" onClick={() => navigate('/terms')}>Terms</button>
          <button type="button" onClick={() => navigate('/emergency')}>Emergency help</button>
        </nav>
        <span>Screening aid only. Never share OTPs, UPI PINs, or passwords.</span>
      </footer>
    </main>
  )
}

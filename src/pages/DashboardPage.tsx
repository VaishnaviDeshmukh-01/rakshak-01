import { useNavigate } from 'react-router-dom'
import {
  Activity, AlertTriangle, Bell, CheckCircle2, ChevronRight, CreditCard,
  Globe, KeyRound, Link2, MessageSquare, ShieldAlert, ShieldCheck, Siren,
} from 'lucide-react'
import { isAccountApiActive } from '../api'
import { PageTitle } from '../components/Layout'
import { useSafetyActivityState } from '../useSafetyActivity'

export function DashboardPage() {
  const navigate = useNavigate()
  const { activity, analytics, status } = useSafetyActivityState()
  const accountApiActive = isAccountApiActive()

  const scanHistory = activity.filter(item => item.kind === 'scan' || item.kind === 'payment')
  const recentAlerts = activity.filter(item => item.kind === 'alert' && !item.dismissed)
  const unreadAlerts = recentAlerts.filter(item => !item.reviewed)

  const totalScans = analytics.total_scans
  const criticalCount = analytics.finding_counts?.critical ?? analytics.critical
  const highCount = analytics.finding_counts?.high ?? analytics.high
  const mediumCount = analytics.finding_counts?.medium ?? analytics.medium
  const lowCount = analytics.finding_counts?.low ?? analytics.low

  const safeEnd = totalScans ? (analytics.safe / totalScans) * 100 : 0
  const suspiciousEnd = totalScans ? ((analytics.safe + analytics.suspicious) / totalScans) * 100 : 0
  const chartBackground = totalScans
    ? `conic-gradient(#10b981 0 ${safeEnd}%, #f59e0b ${safeEnd}% ${suspiciousEnd}%, #ef4444 ${suspiciousEnd}% 100%)`
    : 'conic-gradient(#1e3348 0 100%)'

  const scoreTone = analytics.security_score === null
    ? 'neutral'
    : analytics.security_score >= 80
      ? 'safe'
      : analytics.security_score >= 55
        ? 'suspicious'
        : 'dangerous'

  const recommendedActions: Array<{ title: string; detail: string; cta: string; path: string; priority: 'high' | 'medium' | 'info' }> = []
  if (unreadAlerts.length > 0) {
    recommendedActions.push({
      title: `Review ${unreadAlerts.length} unread family alert(s)`,
      detail: 'High-risk detections or family check-ins are waiting in your guardian inbox.',
      cta: 'Open Alerts',
      path: '/guardian',
      priority: 'high',
    })
  }
  if (criticalCount + highCount > 0) {
    recommendedActions.push({
      title: `Address ${criticalCount + highCount} critical/high finding(s)`,
      detail: 'Open your detailed scan reports to inspect remediation guidance and evidence.',
      cta: 'View Reports',
      path: '/history',
      priority: 'high',
    })
  }
  if (analytics.by_type.website === 0) {
    recommendedActions.push({
      title: 'Run a passive Website Security Scan',
      detail: 'Inspect HTTPS, TLS certificates, and HTTP security headers on an authorized domain.',
      cta: 'Scan Website',
      path: '/website-scanner',
      priority: 'info',
    })
  }
  if (totalScans === 0) {
    recommendedActions.push({
      title: 'Run your first scam or link screen',
      detail: 'Test a suspicious SMS, phishing URL, or UPI request to populate real safety telemetry.',
      cta: 'Open Scanner',
      path: '/scanner',
      priority: 'info',
    })
  }
  if (recommendedActions.length < 3) {
    recommendedActions.push({
      title: 'Audit password hygiene locally',
      detail: 'Check critical account passwords for length, diversity, and common patterns offline.',
      cta: 'Check Password',
      path: '/password-checker',
      priority: 'medium',
    })
  }

  return (
    <>
      <PageTitle
        eyebrow={accountApiActive ? 'SECURITY COMMAND CENTER · DATABASE SYNCED' : 'SECURITY COMMAND CENTER · LOCAL MODE'}
        title="Security & Family Protection Overview"
        subtitle="Real-time telemetry calculated strictly from your recorded scans, findings, and alerts."
        action={
          <div className="hero-btn-group">
            <button className="secondary-btn" onClick={() => navigate('/website-scanner')}>
              <Globe size={16} /> Website Scan
            </button>
            <button className="primary-btn" onClick={() => navigate('/scanner')}>
              <ShieldCheck size={16} /> Check Message
            </button>
          </div>
        }
      />

      <section className="dashboard-top-row">
        <article className="panel security-score-card">
          <div className="panel-heading">
            <div>
              <span className="section-kicker">POSTURE INDICATOR</span>
              <h2>Security Score</h2>
            </div>
            <span className={`demo-tag ${scoreTone}`}>
              {analytics.security_score === null ? 'NO SCANS YET' : `${analytics.security_score}/100`}
            </span>
          </div>
          <div className="score-card-body">
            <div className={`score-ring ${scoreTone}`}>
              <strong>{analytics.security_score === null ? '—' : analytics.security_score}</strong>
              <small>{analytics.security_score === null ? 'Pending' : 'of 100'}</small>
            </div>
            <div className="score-card-copy">
              <p>
                {analytics.security_score === null
                  ? 'Your account has no recorded scans yet. Run any scanner to compute your account posture score from real findings.'
                  : `Derived from ${totalScans} recorded scan(s) across websites, messages, URLs, and UPI requests.`}
              </p>
              <div className="severity-strip">
                <span className="sev-chip critical">Critical: {criticalCount}</span>
                <span className="sev-chip high">High: {highCount}</span>
                <span className="sev-chip medium">Medium: {mediumCount}</span>
                <span className="sev-chip low">Low: {lowCount}</span>
              </div>
            </div>
          </div>
        </article>

        <section className="metric-grid">
          <article className="metric">
            <div className="metric-icon blue">
              <Activity size={20} />
            </div>
            <div>
              <span>Total Security Scans</span>
              <strong>{totalScans}</strong>
              <small>
                {analytics.by_type.website} web · {analytics.by_type.message + analytics.by_type.url} msg/url · {analytics.by_type.payment} UPI
              </small>
            </div>
          </article>
          <article className="metric">
            <div className="metric-icon red">
              <ShieldAlert size={20} />
            </div>
            <div>
              <span>Critical &amp; High Findings</span>
              <strong>{criticalCount + highCount}</strong>
              <small>{criticalCount} critical · {highCount} high severity</small>
            </div>
          </article>
          <article className="metric">
            <div className="metric-icon amber">
              <AlertTriangle size={20} />
            </div>
            <div>
              <span>Medium &amp; Low Findings</span>
              <strong>{mediumCount + lowCount}</strong>
              <small>{mediumCount} medium · {lowCount} low severity</small>
            </div>
          </article>
          <article className="metric">
            <div className="metric-icon violet">
              <Bell size={20} />
            </div>
            <div>
              <span>Recent Alerts</span>
              <strong>{recentAlerts.length}</strong>
              <small>{unreadAlerts.length} unread in family inbox</small>
            </div>
          </article>
        </section>
      </section>

      <div className="dashboard-grid">
        <section className="panel risk-panel">
          <div className="panel-heading">
            <div>
              <span className="section-kicker">RECORDED DISTRIBUTION</span>
              <h2>Scan Risk Breakdown</h2>
            </div>
            <button className="text-btn" onClick={() => navigate('/history')}>
              Full Reports <ChevronRight size={15} />
            </button>
          </div>
          {totalScans > 0 && status === 'ready' ? (
            <div className="chart-wrap">
              <div className="donut" style={{ background: chartBackground }}>
                <div>
                  <strong>{totalScans}</strong>
                  <small>Total Scans</small>
                </div>
              </div>
              <div className="chart-legend">
                <div className="legend">
                  <span className="green" />
                  <span>Safe / Low</span>
                  <strong>{analytics.safe}</strong>
                </div>
                <div className="legend">
                  <span className="amber" />
                  <span>Suspicious / Medium</span>
                  <strong>{analytics.suspicious}</strong>
                </div>
                <div className="legend">
                  <span className="red" />
                  <span>Dangerous / High+</span>
                  <strong>{analytics.dangerous}</strong>
                </div>
              </div>
            </div>
          ) : (
            <div className="empty-dashboard">
              <ShieldCheck size={28} />
              <strong>
                {status === 'loading'
                  ? 'Loading account telemetry…'
                  : status === 'error'
                    ? 'Could not load scan telemetry'
                    : 'No scan records yet'}
              </strong>
              <span>
                {status === 'loading'
                  ? 'Fetching your account analytics from the database.'
                  : status === 'error'
                    ? 'Unable to connect to your account history. No placeholder or fake statistics are shown.'
                    : 'Run a website security scan, message scan, URL check, or UPI check to see real analytics here.'}
              </span>
              {status === 'ready' && (
                <button className="secondary-btn" onClick={() => navigate('/website-scanner')}>
                  Run first website scan <ChevronRight size={15} />
                </button>
              )}
            </div>
          )}
        </section>

        <section className="panel alerts-panel">
          <div className="panel-heading">
            <div>
              <span className="section-kicker">RECENT SCAN ACTIVITY</span>
              <h2>Latest Detections &amp; Alerts</h2>
            </div>
            <span className="count-badge">{activity.length}</span>
          </div>
          {activity.slice(0, 5).map(item => {
            const tone =
              item.severity === 'high' || item.risk_level === 'Dangerous'
                ? 'red'
                : item.risk_level === 'Suspicious' || item.severity === 'medium'
                  ? 'amber'
                  : 'green'
            return (
              <button
                key={item.id}
                className="alert-item"
                onClick={() =>
                  navigate(item.kind === 'alert' ? '/guardian' : `/history?report=${encodeURIComponent(item.id)}`)
                }
              >
                <span className={`alert-dot ${tone}`} />
                <div>
                  <strong>{item.title}</strong>
                  <small>
                    {(item.scan_type || item.kind).toUpperCase()} · {item.target_summary || new Date(item.timestamp).toLocaleString()}
                  </small>
                </div>
                <ChevronRight size={16} />
              </button>
            )
          })}
          {activity.length === 0 && (
            <div className="empty-activity">
              {status === 'loading'
                ? 'Loading recent activity…'
                : status === 'error'
                  ? 'Recent activity is unavailable.'
                  : 'Your completed scans, payment checks, and guardian alerts will appear here.'}
            </div>
          )}
        </section>
      </div>

      <section className="panel recommendations-panel">
        <div className="panel-heading">
          <div>
            <span className="section-kicker">PRIORITIZED GUIDANCE</span>
            <h2>Recommended Security Actions</h2>
          </div>
        </div>
        <div className="recommendations-grid">
          {recommendedActions.map(action => (
            <article className={`rec-card ${action.priority}`} key={action.title}>
              <div>
                <strong>{action.title}</strong>
                <p>{action.detail}</p>
              </div>
              <button className="secondary-btn" onClick={() => navigate(action.path)}>
                {action.cta} <ChevronRight size={14} />
              </button>
            </article>
          ))}
        </div>
      </section>

      <section className="quick-section">
        <div className="panel-heading">
          <div>
            <span className="section-kicker">ALL SECURITY MODULES</span>
            <h2>Quick Access to Security Tools</h2>
          </div>
        </div>
        <div className="quick-grid">
          <button className="quick-card" onClick={() => navigate('/website-scanner')}>
            <div className="quick-icon"><Globe size={18} /></div>
            <div>
              <strong>Website Security Scanner</strong>
              <span>HTTPS, TLS certs &amp; HTTP security headers</span>
            </div>
            <ChevronRight size={17} />
          </button>
          <button className="quick-card" onClick={() => navigate('/scanner')}>
            <div className="quick-icon"><MessageSquare size={18} /></div>
            <div>
              <strong>Scam Message &amp; OCR</strong>
              <span>SMS, WhatsApp &amp; screenshot analysis</span>
            </div>
            <ChevronRight size={17} />
          </button>
          <button className="quick-card" onClick={() => navigate('/url-scanner')}>
            <div className="quick-icon"><Link2 size={18} /></div>
            <div>
              <strong>Phishing URL Detector</strong>
              <span>Lookalike domains, shorteners &amp; params</span>
            </div>
            <ChevronRight size={17} />
          </button>
          <button className="quick-card" onClick={() => navigate('/upi')}>
            <div className="quick-icon"><CreditCard size={18} /></div>
            <div>
              <strong>UPI Safety Checker</strong>
              <span>VPA validation, URI checks &amp; safety pause</span>
            </div>
            <ChevronRight size={17} />
          </button>
          <button className="quick-card" onClick={() => navigate('/password-checker')}>
            <div className="quick-icon"><KeyRound size={18} /></div>
            <div>
              <strong>Password Strength Checker</strong>
              <span>100% local entropy &amp; pattern audit</span>
            </div>
            <ChevronRight size={17} />
          </button>
          <button className="quick-card" onClick={() => navigate('/arrest')}>
            <div className="quick-icon"><Siren size={18} /></div>
            <div>
              <strong>Digital Arrest Mode</strong>
              <span>Coercion detector &amp; 1930 escalation</span>
            </div>
            <ChevronRight size={17} />
          </button>
        </div>
      </section>

      {scanHistory.length > 0 && (
        <section className="panel compact-history-panel">
          <div className="panel-heading">
            <div>
              <span className="section-kicker">RECENT REPORTS</span>
              <h2>Latest Scan History</h2>
            </div>
            <button className="text-btn" onClick={() => navigate('/history')}>
              View all ({scanHistory.length}) <ChevronRight size={14} />
            </button>
          </div>
          <div className="compact-history-list">
            {scanHistory.slice(0, 4).map(item => (
              <div className="compact-history-row" key={item.id}>
                <CheckCircle2 size={15} className="muted-icon" />
                <div className="compact-history-title">
                  <strong>{item.title}</strong>
                  <small>{item.target_summary || item.kind} · {new Date(item.timestamp).toLocaleDateString()}</small>
                </div>
                <span className={`risk-label ${(item.risk_level || 'Safe').toLowerCase()}`}>
                  {item.risk_tier || item.risk_level || 'Low'} · {item.risk_score ?? 0}/100
                </span>
                <button
                  className="text-btn"
                  onClick={() => navigate(`/history?report=${encodeURIComponent(item.id)}`)}
                >
                  Report
                </button>
              </div>
            ))}
          </div>
        </section>
      )}
    </>
  )
}

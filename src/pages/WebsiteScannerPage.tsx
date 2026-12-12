import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  CheckCircle2, Clock, FileText, Globe, LockKeyhole, ShieldAlert,
  ShieldCheck, XCircle,
} from 'lucide-react'
import { apiFetch, isAccountApiActive, notifyActivityChange } from '../api'
import { FindingCard, PageTitle } from '../components/Layout'
import type { WebsiteScanResult } from '../safety'

const MONITORED_HEADERS = [
  { key: 'strict-transport-security', label: 'HSTS (Strict-Transport-Security)' },
  { key: 'content-security-policy', label: 'Content-Security-Policy' },
  { key: 'x-content-type-options', label: 'X-Content-Type-Options' },
  { key: 'x-frame-options', label: 'Clickjacking (X-Frame / frame-ancestors)' },
  { key: 'referrer-policy', label: 'Referrer-Policy' },
  { key: 'permissions-policy', label: 'Permissions-Policy' },
]

export function WebsiteScannerPage() {
  const navigate = useNavigate()
  const accountApiActive = isAccountApiActive()
  const [url, setUrl] = useState('')
  const [authorized, setAuthorized] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<WebsiteScanResult | null>(null)

  const runScan = async (targetUrl = url, autoAuth = authorized) => {
    const trimmed = targetUrl.trim()
    if (!trimmed) return
    if (!autoAuth) {
      setError('Confirm that you own this website or have explicit authorization before scanning.')
      return
    }
    if (!accountApiActive) {
      setError('Live passive website scanning requires a connected Rakshak backend API and signed-in session.')
      return
    }
    setLoading(true)
    setError('')
    try {
      const data = await apiFetch<WebsiteScanResult>('/website/scan', 'POST', {
        url: trimmed,
        authorized_to_test: true,
      })
      setResult(data)
      notifyActivityChange()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Website scan could not complete.')
    } finally {
      setLoading(false)
    }
  }

  const headerStatus = (headerKey: string): 'present' | 'missing' => {
    if (!result) return 'missing'
    if (headerKey === 'x-frame-options' && result.headers_present.includes('csp:frame-ancestors')) {
      return 'present'
    }
    return result.headers_present.includes(headerKey) ? 'present' : 'missing'
  }

  return (
    <>
      <PageTitle
        eyebrow="PASSIVE SECURITY ASSESSMENT · SSRF-PROTECTED BACKEND"
        title="Website Security Scanner"
        subtitle="Inspect availability, HTTPS enforcement, TLS certificates, HTTP security headers, and configuration hygiene."
      />

      <div className="scanner-layout">
        <section className="panel scanner-input">
          <div className="local-disclaimer">
            <ShieldAlert size={15} />
            <span>
              <strong>Authorized passive checks only:</strong> Rakshak checks public HTTP/TLS configuration on ports 80/443 and blocks localhost, private networks, and metadata IPs. This is not a full penetration test.
            </span>
          </div>

          <label htmlFor="website-url-input">Target Website URL</label>
          <input
            id="website-url-input"
            type="url"
            value={url}
            onChange={e => setUrl(e.target.value)}
            onKeyDown={e => {
              if (e.key === 'Enter') void runScan()
            }}
            placeholder="https://example.com"
          />

          <label className="terms-check">
            <input
              type="checkbox"
              checked={authorized}
              onChange={e => setAuthorized(e.target.checked)}
            />
            <span>
              I confirm that I own this website or have explicit authorization to perform a passive security configuration check.
            </span>
          </label>

          <div className="scenario-shortcuts">
            <span>Public reference targets</span>
            <button
              type="button"
              disabled={loading}
              onClick={() => {
                setUrl('https://example.com')
                setAuthorized(true)
              }}
            >
              example.com
            </button>
            <button
              type="button"
              disabled={loading}
              onClick={() => {
                setUrl('https://www.wikipedia.org')
                setAuthorized(true)
              }}
            >
              wikipedia.org
            </button>
          </div>

          {error && (
            <div className="error-state" role="alert">
              {error}
            </div>
          )}

          <button
            className="primary-btn full"
            disabled={loading || !url.trim() || !authorized}
            onClick={() => void runScan()}
          >
            <Globe size={16} />
            {loading ? 'Inspecting TLS & HTTP headers…' : 'Run Passive Security Scan'}
          </button>

          <small className="privacy-note">
            <LockKeyhole size={13} />
            DNS resolution is validated and pinned to public IPs on the backend; redirects to private/internal networks are blocked.
          </small>
        </section>

        <section className="panel result-panel" aria-live="polite">
          <div className="panel-heading">
            <div>
              <span className="section-kicker">INSPECTION TELEMETRY</span>
              <h2>Security Posture Report</h2>
            </div>
            {result?.scan_id && (
              <button
                className="secondary-btn compact-btn"
                onClick={() => navigate(`/history?report=${encodeURIComponent(result.scan_id!)}`)}
              >
                <FileText size={14} /> Open Report
              </button>
            )}
          </div>

          {!result ? (
            <div className="empty-result">
              <div className="empty-ring">
                <Globe size={26} />
              </div>
              <h3>Ready to inspect</h3>
              <p>Enter an authorized public domain to inspect HTTPS, TLS certificate validity, and security headers.</p>
            </div>
          ) : (
            <div className="website-report">
              <div className="web-score-header">
                <div className={`risk-score ${result.risk_level.toLowerCase()}`}>
                  <div>
                    <strong>{result.risk_score}</strong>
                    <span>/100</span>
                  </div>
                  <small>{result.risk_tier}</small>
                </div>
                <div className="web-status-grid">
                  <div className="status-chip">
                    <Globe size={14} />
                    <span>{result.hostname}</span>
                  </div>
                  <div className="status-chip">
                    <CheckCircle2 size={14} />
                    <span>HTTP {result.http_status} · {result.available ? 'Reachable' : 'Server Error'}</span>
                  </div>
                  <div className="status-chip">
                    <Clock size={14} />
                    <span>{result.latency_ms} ms · {result.redirect_count} redirect(s)</span>
                  </div>
                  <div className="status-chip">
                    <LockKeyhole size={14} />
                    <span>{result.https_enabled ? 'HTTPS Active' : 'No HTTPS'}</span>
                  </div>
                </div>
              </div>

              <p className="web-summary-copy">{result.explanation}</p>

              <div className="result-section">
                <h4>TLS / Certificate Details</h4>
                {result.tls.tls_checked ? (
                  <div className="tls-grid">
                    <div><span>Status</span><strong>{result.tls.tls_valid ? 'Trusted Certificate' : 'Verification Failed'}</strong></div>
                    <div><span>Protocol</span><strong>{result.tls.tls_version || '—'}</strong></div>
                    <div><span>Cipher</span><strong>{result.tls.cipher || '—'}</strong></div>
                    <div><span>Issuer</span><strong>{result.tls.cert_issuer || '—'}</strong></div>
                    <div>
                      <span>Expiry</span>
                      <strong>
                        {result.tls.cert_days_remaining !== null
                          ? `${result.tls.cert_days_remaining} days left`
                          : result.tls.tls_error || '—'}
                      </strong>
                    </div>
                    <div><span>security.txt</span><strong>{result.security_txt_present ? 'Found' : 'Not detected'}</strong></div>
                  </div>
                ) : (
                  <p className="muted-copy">TLS inspection skipped because the final endpoint did not serve HTTPS.</p>
                )}
              </div>

              <div className="result-section">
                <h4>HTTP Security Headers</h4>
                <div className="headers-matrix">
                  {MONITORED_HEADERS.map(h => {
                    const present = headerStatus(h.key) === 'present'
                    return (
                      <div className={`header-check ${present ? 'pass' : 'fail'}`} key={h.key}>
                        {present ? <CheckCircle2 size={15} /> : <XCircle size={15} />}
                        <span>{h.label}</span>
                        <b>{present ? 'Present' : 'Missing'}</b>
                      </div>
                    )
                  })}
                </div>
              </div>

              <div className="result-section">
                <h4>Detailed Findings ({result.findings.length})</h4>
                <div className="result-findings">
                  {result.findings.map(finding => (
                    <FindingCard finding={finding} key={finding.code} />
                  ))}
                  {result.findings.length === 0 && (
                    <p className="muted-copy">All monitored passive security headers and TLS checks passed.</p>
                  )}
                </div>
              </div>

              <div className="next-steps">
                <h4>Remediation Recommendations</h4>
                {result.recommended_next_steps.map(step => (
                  <div key={step}>
                    <ShieldCheck size={15} />
                    <span>{step}</span>
                  </div>
                ))}
              </div>

              {result.limitations && (
                <p className="limitations-note">{result.limitations}</p>
              )}
            </div>
          )}
        </section>
      </div>
    </>
  )
}

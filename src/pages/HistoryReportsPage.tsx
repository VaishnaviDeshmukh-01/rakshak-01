import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Activity, Copy, Download, FileText, Printer, Search, Trash2, X } from 'lucide-react'
import { apiFetch, isAccountApiActive, notifyActivityChange } from '../api'
import { FindingCard, PageTitle } from '../components/Layout'
import { updateDemoActivity } from '../demoStore'
import type { RiskFinding } from '../safety'
import { useSafetyActivityState, type ExtendedActivityRecord } from '../useSafetyActivity'

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function defaultLimitations(scanType?: string): string {
  if (scanType === 'website') {
    return 'Passive HTTP and TLS inspection only. Not a full penetration test or active vulnerability exploit scan.'
  }
  if (scanType === 'url') {
    return 'URL structure check without visiting the page. Live threat feeds are only queried if configured.'
  }
  if (scanType === 'payment') {
    return 'Structural and contextual UPI screening only. Rakshak does not verify bank ownership or block payments.'
  }
  return 'Heuristic screening aid only. Raw private message text and uploaded images are not persisted.'
}

function buildReportPayload(item: ExtendedActivityRecord) {
  return {
    scan_id: item.id,
    scan_date: item.timestamp,
    target: item.target_summary || item.kind,
    scan_type: item.scan_type || item.kind,
    risk_score: item.risk_score ?? 0,
    risk_tier: item.risk_tier || 'Low',
    risk_level: item.risk_level || 'Safe',
    title: item.title,
    explanation: item.explanation || item.detail,
    analysis_mode: item.analysis_mode || 'Rakshak safety screen',
    findings: (item.rawFindings?.length
      ? item.rawFindings
      : (item.findings || []).map((title, idx) => ({
          code: `finding-${idx + 1}`,
          title,
          severity: ((item.risk_tier || 'medium').toLowerCase() as RiskFinding['severity']),
          explanation: item.explanation || item.detail,
          points: 0,
        }))) as RiskFinding[],
    remediation: item.remediation?.length
      ? item.remediation
      : ['Verify requests independently through an official channel before acting.'],
    limitations: item.limitations || defaultLimitations(item.scan_type || item.kind),
    metadata: item.metadata || {},
  }
}

function downloadFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  URL.revokeObjectURL(url)
}

export function HistoryReportsPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const { activity, analytics, status } = useSafetyActivityState()
  const accountApiActive = isAccountApiActive()

  const [severityFilter, setSeverityFilter] = useState('All')
  const [typeFilter, setTypeFilter] = useState('All')
  const [search, setSearch] = useState('')
  const [error, setError] = useState('')
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null)
  const [copiedId, setCopiedId] = useState(false)

  const reportParam = searchParams.get('report')
  const selectedReport = reportParam ? activity.find(item => item.id === reportParam) ?? null : null

  const openReport = (item: ExtendedActivityRecord) => {
    setCopiedId(false)
    setSearchParams({ report: item.id })
  }

  const closeReport = () => {
    setSearchParams({})
  }

  const visible = activity.filter(item => {
    const tier = (item.risk_tier || (item.severity === 'high' ? 'High' : item.severity === 'medium' ? 'Medium' : 'Low')).toLowerCase()
    const matchesSeverity = severityFilter === 'All' || tier === severityFilter.toLowerCase()
    const effectiveType = item.scan_type || item.kind
    const matchesType = typeFilter === 'All' || effectiveType === typeFilter
    const needle = search.trim().toLowerCase()
    const matchesSearch =
      !needle ||
      `${item.id} ${item.title} ${item.detail} ${item.target_summary || ''}`.toLowerCase().includes(needle)
    return matchesSeverity && matchesType && matchesSearch
  })

  const deleteRecord = async (id: string) => {
    setError('')
    try {
      if (accountApiActive) {
        await apiFetch(`/history/${encodeURIComponent(id)}`, 'DELETE')
        notifyActivityChange()
      } else {
        updateDemoActivity(id, { dismissed: true })
      }
      if (selectedReport?.id === id) closeReport()
      setConfirmDeleteId(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not delete this record.')
    }
  }

  const exportJson = (item: ExtendedActivityRecord) => {
    const payload = buildReportPayload(item)
    downloadFile(`rakshak-report-${item.id.slice(0, 8)}.json`, JSON.stringify(payload, null, 2), 'application/json')
  }

  const exportHtml = (item: ExtendedActivityRecord) => {
    const r = buildReportPayload(item)
    const findingsHtml = r.findings.length
      ? r.findings
          .map(
            f => `<li><strong>[${escapeHtml(String(f.severity).toUpperCase())}] ${escapeHtml(f.title)}</strong><br/><span>${escapeHtml(f.explanation)}</span>${f.evidence ? `<br/><code>Evidence: ${escapeHtml(f.evidence)}</code>` : ''}</li>`,
          )
          .join('')
      : '<li>No findings recorded.</li>'
    const remediationHtml = r.remediation.map(step => `<li>${escapeHtml(step)}</li>`).join('')
    const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Rakshak Security Report ${escapeHtml(r.scan_id)}</title>
<style>body{font-family:Segoe UI,sans-serif;max-width:860px;margin:32px auto;padding:0 20px;color:#0f172a;line-height:1.5}h1{margin-bottom:4px}.meta{background:#f1f5f9;padding:16px;border-radius:8px;margin:16px 0}code{background:#e2e8f0;padding:2px 6px;border-radius:4px}li{margin-bottom:10px}</style>
</head>
<body>
  <h1>Rakshak Security Report</h1>
  <p>Generated on ${escapeHtml(new Date().toLocaleString())}</p>
  <div class="meta">
    <p><strong>Scan ID:</strong> <code>${escapeHtml(r.scan_id)}</code></p>
    <p><strong>Scan Date:</strong> ${escapeHtml(new Date(r.scan_date).toLocaleString())}</p>
    <p><strong>Target:</strong> ${escapeHtml(String(r.target))}</p>
    <p><strong>Scan Type:</strong> ${escapeHtml(String(r.scan_type))}</p>
    <p><strong>Risk Score:</strong> ${r.risk_score}/100 (${escapeHtml(r.risk_tier)} · ${escapeHtml(r.risk_level)})</p>
    <p><strong>Analysis Mode:</strong> ${escapeHtml(r.analysis_mode)}</p>
  </div>
  <h2>Summary &amp; Explanation</h2>
  <p>${escapeHtml(r.explanation)}</p>
  <h2>Findings</h2>
  <ul>${findingsHtml}</ul>
  <h2>Remediation Recommendations</h2>
  <ul>${remediationHtml}</ul>
  <h2>Scope &amp; Limitations</h2>
  <p>${escapeHtml(r.limitations)}</p>
</body>
</html>`
    downloadFile(`rakshak-report-${item.id.slice(0, 8)}.html`, html, 'text/html')
  }

  const reportView = selectedReport ? buildReportPayload(selectedReport) : null

  return (
    <>
      <PageTitle
        eyebrow={accountApiActive ? 'AUTHORIZED SCAN REPORTS & ARCHIVE' : 'LOCAL BROWSER HISTORY'}
        title="Scan History & Security Reports"
        subtitle="Inspect full findings, filter by risk severity, download portable reports, or delete your own records."
      />

      <section className="history-stats">
        <article>
          <span>Total Scans</span>
          <strong>{analytics.total_scans}</strong>
        </article>
        <article>
          <span>Critical</span>
          <strong className="red-text">{analytics.critical}</strong>
        </article>
        <article>
          <span>High Risk</span>
          <strong className="orange-text">{analytics.high}</strong>
        </article>
        <article>
          <span>Medium Risk</span>
          <strong className="amber-text">{analytics.medium}</strong>
        </article>
        <article>
          <span>Low / Safe</span>
          <strong className="green-text">{analytics.low}</strong>
        </article>
      </section>

      <section className="panel">
        <div className="table-tools history-tools">
          <h2>Recorded Checks ({visible.length})</h2>
          <div className="search-input-wrap">
            <Search size={15} />
            <input
              aria-label="Search scan history"
              placeholder="Search target, ID, title…"
              value={search}
              onChange={event => setSearch(event.target.value)}
            />
          </div>
          <select
            aria-label="Filter by risk severity"
            value={severityFilter}
            onChange={event => setSeverityFilter(event.target.value)}
          >
            <option value="All">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
          <select
            aria-label="Filter by scan type"
            value={typeFilter}
            onChange={event => setTypeFilter(event.target.value)}
          >
            <option value="All">All Scan Types</option>
            <option value="website">Website Scanner</option>
            <option value="message">Message / OCR</option>
            <option value="url">Phishing URL</option>
            <option value="payment">UPI Safety</option>
            <option value="alert">Family Alerts</option>
            <option value="report">Threat Reports</option>
          </select>
        </div>

        {error && (
          <div className="error-state" role="alert">
            {error}
          </div>
        )}
        {status === 'error' && (
          <div className="error-state" role="alert">
            History could not be refreshed. Try again shortly.
          </div>
        )}

        {visible.length > 0 ? (
          <div className="activity-table">
            {visible.map(item => {
              const effectiveType = item.scan_type || item.kind
              const tier = item.risk_tier || (item.severity === 'high' ? 'High' : item.severity === 'medium' ? 'Medium' : 'Low')
              return (
                <div className="history-record" key={item.id}>
                  <div className="history-row">
                    <button
                      type="button"
                      className="history-open"
                      onClick={() => openReport(item)}
                    >
                      <time>{new Date(item.timestamp).toLocaleString()}</time>
                      <div className="history-title-col">
                        <strong>{item.title}</strong>
                        <small>{item.target_summary || item.detail}</small>
                      </div>
                      <span className="type-badge">{effectiveType}</span>
                      <span className={`risk-label ${(item.risk_level || 'Safe').toLowerCase()}`}>
                        {tier}
                      </span>
                      <span className="score-cell">
                        {item.risk_score === undefined ? '—' : `${item.risk_score}/100`}
                      </span>
                    </button>
                    <div className="history-row-actions">
                      <button
                        type="button"
                        className="secondary-btn compact-btn"
                        onClick={() => openReport(item)}
                      >
                        <FileText size={14} /> Report
                      </button>
                      {item.kind !== 'report' && (
                        confirmDeleteId === item.id ? (
                          <div className="confirm-delete-group">
                            <button
                              type="button"
                              className="danger-btn compact-btn"
                              onClick={() => void deleteRecord(item.id)}
                            >
                              Confirm
                            </button>
                            <button
                              type="button"
                              className="text-btn"
                              onClick={() => setConfirmDeleteId(null)}
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            className="icon-btn"
                            onClick={() => setConfirmDeleteId(item.id)}
                            aria-label={`Delete ${item.title}`}
                            title="Delete record"
                          >
                            <Trash2 size={15} />
                          </button>
                        )
                      )}
                    </div>
                  </div>
                </div>
              )
            })}
          </div>
        ) : (
          <div className="empty-dashboard">
            <Activity size={24} />
            <strong>
              {status === 'loading'
                ? 'Loading account reports…'
                : status === 'error'
                  ? 'Reports unavailable'
                  : 'No matching scan records'}
            </strong>
            <span>
              {status === 'error'
                ? 'Could not load your saved reports from the backend.'
                : 'Adjust filters or run a new security scan to generate your first detailed report.'}
            </span>
          </div>
        )}
      </section>

      {selectedReport && reportView && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="report-modal-title">
          <div className="report-modal panel">
            <div className="report-modal-header">
              <div>
                <span className="section-kicker">DETAILED SECURITY REPORT</span>
                <h2 id="report-modal-title">{reportView.title}</h2>
              </div>
              <button type="button" className="icon-btn" onClick={closeReport} aria-label="Close report">
                <X size={18} />
              </button>
            </div>

            <div className="report-meta-grid">
              <div>
                <span>Scan ID</span>
                <strong className="mono-inline">
                  {reportView.scan_id}
                  <button
                    type="button"
                    className="inline-copy-btn"
                    onClick={() => {
                      void navigator.clipboard?.writeText(reportView.scan_id)
                      setCopiedId(true)
                    }}
                    aria-label="Copy scan ID"
                  >
                    <Copy size={12} /> {copiedId ? 'Copied' : ''}
                  </button>
                </strong>
              </div>
              <div>
                <span>Scan Date</span>
                <strong>{new Date(reportView.scan_date).toLocaleString()}</strong>
              </div>
              <div>
                <span>Target</span>
                <strong>{reportView.target}</strong>
              </div>
              <div>
                <span>Scan Type</span>
                <strong>{String(reportView.scan_type).toUpperCase()}</strong>
              </div>
              <div>
                <span>Risk Score &amp; Tier</span>
                <strong>{reportView.risk_score}/100 · {reportView.risk_tier} ({reportView.risk_level})</strong>
              </div>
              <div>
                <span>Analysis Mode</span>
                <strong>{reportView.analysis_mode}</strong>
              </div>
            </div>

            <div className="result-section">
              <h4>Explanation</h4>
              <p className="muted-copy">{reportView.explanation}</p>
            </div>

            <div className="result-section">
              <h4>Findings &amp; Evidence ({reportView.findings.length})</h4>
              <div className="result-findings">
                {reportView.findings.map((finding, idx) => (
                  <FindingCard
                    key={`${finding.code}-${idx}`}
                    finding={{
                      code: finding.code || `f-${idx}`,
                      title: finding.title,
                      explanation: finding.explanation,
                      severity: (finding.severity as 'info' | 'low' | 'medium' | 'high' | 'critical') || 'medium',
                      points: finding.points ?? 0,
                      evidence: finding.evidence,
                    }}
                  />
                ))}
                {reportView.findings.length === 0 && (
                  <p className="muted-copy">No warning findings recorded for this event.</p>
                )}
              </div>
            </div>

            <div className="next-steps">
              <h4>Remediation Recommendations</h4>
              {reportView.remediation.map(step => (
                <div key={step}>
                  <span>• {step}</span>
                </div>
              ))}
            </div>

            <div className="result-section">
              <h4>Limitations</h4>
              <p className="limitations-note">{reportView.limitations}</p>
            </div>

            <div className="report-modal-actions">
              <button type="button" className="secondary-btn" onClick={() => exportJson(selectedReport)}>
                <Download size={15} /> Download JSON
              </button>
              <button type="button" className="secondary-btn" onClick={() => exportHtml(selectedReport)}>
                <FileText size={15} /> Download HTML Report
              </button>
              <button type="button" className="secondary-btn" onClick={() => window.print()}>
                <Printer size={15} /> Print / PDF
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  )
}

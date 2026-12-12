import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ChevronRight, FileText, Image, Link2, LockKeyhole, MessageSquare, ShieldCheck } from 'lucide-react'
import { apiFetch, isAccountApiActive, notifyActivityChange } from '../api'
import { FindingCard, PageTitle } from '../components/Layout'
import { addDemoActivity } from '../demoStore'
import { analyzeMessage, type ScanResult } from '../safety'

export function ScannerPage() {
  const navigate = useNavigate()
  const accountApiActive = isAccountApiActive()
  const [text, setText] = useState(() => {
    const shared = window.sessionStorage.getItem('rakshak-shared-content') || ''
    window.sessionStorage.removeItem('rakshak-shared-content')
    return shared
  })
  const [result, setResult] = useState<ScanResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [analysisMode, setAnalysisMode] = useState(accountApiActive ? 'Configured safety API' : 'On-device rules')
  const [ocrLoading, setOcrLoading] = useState(false)
  const [ocrStatus, setOcrStatus] = useState('')
  const [ocrConfidence, setOcrConfidence] = useState<number | null>(null)
  const [allowAiAnalysis, setAllowAiAnalysis] = useState(false)

  const scan = async (value = text, mediaType: 'text' | 'image' = 'text') => {
    if (!value.trim()) return
    setLoading(true)
    setError('')
    let analysis = analyzeMessage(value)
    let savedToServer = false
    if (accountApiActive) {
      try {
        analysis = await apiFetch<ScanResult>('/scans', 'POST', {
          text: value,
          media_type: mediaType,
          allow_ai_analysis: allowAiAnalysis,
        })
        setAnalysisMode(analysis.analysis_mode || 'Hybrid safety screen')
        savedToServer = true
        notifyActivityChange()
      } catch (err) {
        setError(
          err instanceof Error
            ? `${err.message} Showing the on-device fallback screen; this is not saved to your account.`
            : 'Safety API unavailable. Showing the on-device result.',
        )
        setAnalysisMode('On-device rules · API unavailable')
      }
    } else {
      setAnalysisMode('On-device rules')
    }
    setResult(analysis)
    if (!savedToServer && !accountApiActive) {
      addDemoActivity({
        kind: 'scan',
        title: analysis.category,
        detail: `${analysis.risk_tier} · ${analysis.risk_score}/100`,
        risk_level: analysis.risk_level,
        risk_score: analysis.risk_score,
        findings: analysis.findings.map(finding => finding.title),
        explanation: analysis.explanation,
      })
    }
    setLoading(false)
  }

  const handleImage = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const image = event.target.files?.[0]
    event.target.value = ''
    if (!image) return
    if (!['image/jpeg', 'image/png', 'image/webp'].includes(image.type)) {
      setError('Choose a JPG, PNG, or WEBP image.')
      return
    }
    if (image.size > 10 * 1024 * 1024) {
      setError('Choose an image smaller than 10 MB.')
      return
    }
    setOcrLoading(true)
    setError('')
    setOcrStatus('Reading text on this device…')
    try {
      const { extractTextFromImage } = await import('../ocr')
      const extracted = await extractTextFromImage(image, progress =>
        setOcrStatus(`Reading text on this device… ${Math.round(progress * 100)}%`),
      )
      if (!extracted.text) {
        setError('No readable text was found. Try a clearer screenshot.')
        setOcrStatus('')
        return
      }
      setText(extracted.text)
      setOcrConfidence(extracted.confidence)
      setOcrStatus('Text extracted locally in your browser. Review or edit below, then analyze.')
    } catch {
      setError('Image text extraction failed. You can still paste the message manually.')
      setOcrStatus('')
    } finally {
      setOcrLoading(false)
    }
  }

  const demos = [
    [
      'Digital arrest',
      'CBI cyber crime police is arresting you. Do not tell anyone and transfer ₹50,000 immediately to verify. Stay on this video call.',
    ],
    [
      'Electricity bill',
      'Your electricity supply will be disconnected today. Pay the urgent bill now through http://electric-bill-pay.example/UPI.',
    ],
    [
      'Normal payment',
      'You paid ₹450 to Sharma Kirana Store. UPI transaction completed successfully.',
    ],
  ] as const

  return (
    <>
      <PageTitle
        eyebrow="MESSAGE & OCR SAFETY SCREEN · EXPLAINABLE SIGNALS"
        title="Scam Message Scanner"
        subtitle="Screen suspicious SMS, WhatsApp messages, or screenshots (via local OCR) for coercion and fraud patterns."
      />
      <div className="scanner-layout">
        <section className="panel scanner-input">
          <div className="input-tabs">
            <button type="button" className="active">
              <MessageSquare size={16} /> Message Text
            </button>
            <button type="button" onClick={() => navigate('/url-scanner')}>
              <Link2 size={16} /> Phishing URL
            </button>
            <label className="input-tab-button">
              <Image size={16} /> {ocrLoading ? 'Reading…' : 'Upload Screenshot (OCR)'}
              <input
                type="file"
                accept=".jpg,.jpeg,.png,.webp,image/jpeg,image/png,image/webp"
                onChange={event => void handleImage(event)}
                disabled={ocrLoading}
              />
            </label>
          </div>

          <label htmlFor="scan-text">Paste suspicious content</label>
          <textarea
            id="scan-text"
            value={text}
            onChange={e => setText(e.target.value)}
            placeholder="Paste an SMS, WhatsApp message, or financial alert…"
          />

          <p className="privacy-note">
            <LockKeyhole size={13} />
            Screenshot OCR runs locally in this browser; images are never uploaded. History stores derived risk indicators only, never raw message text. Do not paste OTPs, PINs, or passwords.
          </p>

          <label className="choice-row">
            <input
              type="checkbox"
              checked={allowAiAnalysis}
              onChange={event => setAllowAiAnalysis(event.target.checked)}
            />
            <span>Allow an optional AI second opinion. If enabled by Rakshak, the message text is sent to the configured AI provider; otherwise rules run on the Rakshak API only.</span>
          </label>

          <div className="demo-strip">
            <span>Try a sample</span>
            {demos.map(([name, value]) => (
              <button
                type="button"
                key={name}
                disabled={loading}
                onClick={() => {
                  setText(value)
                  setOcrConfidence(null)
                  void scan(value, 'text')
                }}
              >
                {name}
              </button>
            ))}
          </div>

          {ocrStatus && (
            <div className="success-state" role="status">
              {ocrStatus}
              {ocrConfidence !== null ? ` OCR confidence: ${Math.round(ocrConfidence)}%.` : ''}
            </div>
          )}
          {error && (
            <div className="error-state" role="alert">
              {error}
            </div>
          )}

          <button
            type="button"
            className="primary-btn full"
            disabled={loading || ocrLoading || !text.trim()}
            onClick={() => void scan(text, ocrConfidence === null ? 'text' : 'image')}
          >
            <ShieldCheck size={17} />
            {loading ? 'Analyzing…' : 'Analyze for Scam Indicators'}
          </button>
        </section>

        <section className="panel result-panel" aria-live="polite">
          <div className="panel-heading">
            <div>
              <span className="section-kicker">SCREENING RESULT</span>
              <h2>Analysis</h2>
            </div>
            <div className="header-actions-inline">
              <span className="demo-tag">{analysisMode}</span>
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

          {!result ? (
            <div className="empty-result">
              <div className="empty-ring">
                <ShieldCheck size={26} />
              </div>
              <h3>Ready to scan</h3>
              <p>Paste message content, upload a screenshot, or pick a sample scenario to inspect risk indicators.</p>
            </div>
          ) : (
            <div className="scan-result">
              <div className="web-score-header">
                <div className={`risk-score ${result.risk_level.toLowerCase()}`}>
                  <div>
                    <strong>{result.risk_score}</strong>
                    <span>/100</span>
                  </div>
                  <small>{result.risk_tier} · {result.risk_level}</small>
                </div>
                <div className="result-copy-inline">
                  <span className="section-kicker">SCAM CATEGORY</span>
                  <h3>{result.category}</h3>
                  <p>{result.explanation}</p>
                </div>
              </div>

              <div className="result-section">
                <h4>What was detected and why</h4>
                <div className="result-findings">
                  {result.findings.map(finding => (
                    <FindingCard finding={finding} key={finding.code} />
                  ))}
                  {result.findings.length === 0 && (
                    <p className="muted-copy">No strong indicators were detected. Absence of indicators is not proof of safety.</p>
                  )}
                </div>
              </div>

              {result.evidence.length > 0 && (
                <div className="result-section">
                  <h4>Matched Signals</h4>
                  <div className="evidence-list">
                    {result.evidence.map(item => (
                      <code className="mono-chip" key={item}>
                        {item}
                      </code>
                    ))}
                  </div>
                </div>
              )}

              {result.psychological_techniques.length > 0 && (
                <div className="result-section">
                  <h4>Manipulation Techniques</h4>
                  <p className="muted-copy">{result.psychological_techniques.join(' · ')}</p>
                </div>
              )}

              <div className="next-steps">
                <h4>Recommended Next Steps</h4>
                {result.recommended_next_steps.map(step => (
                  <div key={step}>
                    <ShieldCheck size={15} />
                    <span>{step}</span>
                  </div>
                ))}
              </div>

              {result.risk_level !== 'Safe' && (
                <button
                  type="button"
                  className="primary-btn full"
                  onClick={() =>
                    navigate('/upi', {
                      state: {
                        value: 'upi://pay?pa=verify-now@upi&pn=Unfamiliar%20Recipient&am=25000',
                        recipientName: 'Unfamiliar recipient',
                        amount: 25000,
                        recipientFamiliar: false,
                      },
                    })
                  }
                >
                  Continue to Payment Safety <ChevronRight size={16} />
                </button>
              )}
            </div>
          )}
        </section>
      </div>
    </>
  )
}

import { useState } from 'react'
import { CheckCircle2, Copy, Eye, EyeOff, KeyRound, LockKeyhole, RefreshCw, ShieldCheck, XCircle } from 'lucide-react'
import { getStoredUser } from '../api'
import { PageTitle } from '../components/Layout'
import { analyzePasswordStrength, generateStrongPassword } from '../passwordSafety'

export function PasswordCheckerPage() {
  const user = getStoredUser()
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [checkPersonal, setCheckPersonal] = useState(true)
  const [copied, setCopied] = useState(false)

  const analysis = analyzePasswordStrength(
    password,
    checkPersonal && user ? { name: user.name, email: user.email } : undefined,
  )

  const scoreClass =
    analysis.score >= 85
      ? 'safe'
      : analysis.score >= 68
        ? 'good'
        : analysis.score >= 45
          ? 'suspicious'
          : 'dangerous'

  const checklist = [
    { label: 'At least 12 characters (minimum 8)', ok: analysis.checks.recommendedLength },
    { label: 'Uppercase letters (A–Z)', ok: analysis.checks.hasUpper },
    { label: 'Lowercase letters (a–z)', ok: analysis.checks.hasLower },
    { label: 'Numbers (0–9)', ok: analysis.checks.hasDigit },
    { label: 'Special symbols (!@#$…)', ok: analysis.checks.hasSymbol },
    { label: 'Not a common leaked password', ok: analysis.checks.notCommon },
    { label: 'No keyboard walk, sequence, or repeat', ok: analysis.checks.noWeakPattern },
  ]

  const createGenerated = () => {
    setPassword(generateStrongPassword(18))
    setShowPassword(true)
    setCopied(false)
  }

  return (
    <>
      <PageTitle
        eyebrow="100% LOCAL IN-BROWSER AUDIT · ZERO TRANSMISSION"
        title="Password Strength Checker"
        subtitle="Test password entropy, character diversity, common breach patterns, and weak sequences completely offline."
      />

      <div className="scanner-layout">
        <section className="panel scanner-input">
          <div className="local-disclaimer">
            <LockKeyhole size={15} />
            <span>
              <strong>Strict Privacy Guarantee:</strong> Your password is analyzed strictly in browser memory. It is never sent to any server, logged, or stored in scan history.
            </span>
          </div>

          <label htmlFor="pw-check-input">Enter a password to audit</label>
          <div className="password-field">
            <input
              id="pw-check-input"
              type={showPassword ? 'text' : 'password'}
              value={password}
              onChange={e => {
                setPassword(e.target.value)
                setCopied(false)
              }}
              placeholder="Type or generate a password…"
              autoComplete="off"
              spellCheck={false}
            />
            <button
              type="button"
              aria-label={showPassword ? 'Hide password' : 'Show password'}
              onClick={() => setShowPassword(prev => !prev)}
            >
              {showPassword ? <EyeOff size={17} /> : <Eye size={17} />}
            </button>
          </div>

          {user && (
            <label className="choice-row">
              <input
                type="checkbox"
                checked={checkPersonal}
                onChange={e => setCheckPersonal(e.target.checked)}
              />
              <span>Check against my local profile name/email ({user.email})</span>
            </label>
          )}

          <div className="pw-generator-bar">
            <button type="button" className="secondary-btn" onClick={createGenerated}>
              <RefreshCw size={15} /> Generate 18-char strong password
            </button>
            {password && (
              <button
                type="button"
                className="secondary-btn"
                onClick={() => {
                  void navigator.clipboard?.writeText(password)
                  setCopied(true)
                }}
              >
                <Copy size={15} /> {copied ? 'Copied' : 'Copy'}
              </button>
            )}
            {password && (
              <button type="button" className="text-btn" onClick={() => setPassword('')}>
                Clear
              </button>
            )}
          </div>

          <div className="result-section">
            <h4>Hygiene Checklist</h4>
            <div className="pw-checklist">
              {checklist.map(item => (
                <div className={`pw-check-item ${item.ok && password ? 'ok' : 'pending'}`} key={item.label}>
                  {item.ok && password ? <CheckCircle2 size={15} /> : <XCircle size={15} />}
                  <span>{item.label}</span>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className="panel result-panel" aria-live="polite">
          <div className="panel-heading">
            <div>
              <span className="section-kicker">OFFLINE ENTROPY &amp; PATTERN ENGINE</span>
              <h2>Strength Analysis</h2>
            </div>
            <span className="demo-tag">ON-DEVICE ONLY</span>
          </div>

          {!password ? (
            <div className="empty-result">
              <div className="empty-ring">
                <KeyRound size={26} />
              </div>
              <h3>Enter a password to evaluate</h3>
              <p>Rakshak checks length, diversity, keyboard walks, sequences, and common leaked patterns locally.</p>
            </div>
          ) : (
            <div className="pw-analysis">
              <div className="pw-score-row">
                <div className={`risk-score ${scoreClass}`}>
                  <div>
                    <strong>{analysis.score}</strong>
                    <span>/100</span>
                  </div>
                  <small>{analysis.tier}</small>
                </div>
                <div className="pw-metrics">
                  <div>
                    <span>Length</span>
                    <strong>{analysis.length} chars</strong>
                  </div>
                  <div>
                    <span>Estimated Entropy</span>
                    <strong>{analysis.entropyBits} bits</strong>
                  </div>
                  <div>
                    <span>Offline Crack Est.</span>
                    <strong>{analysis.crackTimeOffline}</strong>
                  </div>
                  <div>
                    <span>Online Throttled Est.</span>
                    <strong>{analysis.crackTimeOnline}</strong>
                  </div>
                </div>
              </div>

              <div className="pw-bar-track" aria-hidden="true">
                <div className={`pw-bar-fill ${scoreClass}`} style={{ width: `${analysis.score}%` }} />
              </div>

              {analysis.issues.length > 0 && (
                <div className="result-section">
                  <h4>Detected Weaknesses ({analysis.issues.length})</h4>
                  <div className="result-findings">
                    {analysis.issues.map(issue => (
                      <article className={`finding-card ${issue.severity}`} key={issue.code}>
                        <div className="finding-card-head">
                          <strong>{issue.title}</strong>
                          <span className={`sev-pill ${issue.severity}`}>{issue.severity.toUpperCase()}</span>
                        </div>
                        <p>{issue.explanation}</p>
                      </article>
                    ))}
                  </div>
                </div>
              )}

              <div className="next-steps">
                <h4>Improvement Recommendations</h4>
                {analysis.recommendations.map(rec => (
                  <div key={rec}>
                    <ShieldCheck size={15} />
                    <span>{rec}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>
    </>
  )
}

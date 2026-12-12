export type RiskLevel = 'Safe' | 'Suspicious' | 'Dangerous'
export type RiskTier = 'Low' | 'Medium' | 'High' | 'Critical'
export type FindingSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical'

export type RiskFinding = {
  code: string
  title: string
  explanation: string
  severity: FindingSeverity
  points: number
  evidence?: string
}

export type ExplainableResult = {
  scan_id?: string
  risk_score: number
  risk_tier: RiskTier
  risk_level: RiskLevel
  category: string
  findings: RiskFinding[]
  explanation: string
  recommended_next_steps: string[]
  analysis_mode: string
  target_summary?: string | null
  limitations?: string | null
}

export type WebsiteScanResult = ExplainableResult & {
  hostname: string
  final_scheme: string
  http_status: number
  available: boolean
  https_enabled: boolean
  latency_ms: number
  redirect_count: number
  redirect_chain: Array<{
    from_scheme: string
    from_host: string
    status: number
    to_scheme: string
    to_host: string
  }>
  security_txt_present: boolean
  tls: {
    tls_checked: boolean
    tls_valid: boolean | null
    tls_version: string | null
    cipher: string | null
    cert_subject: string | null
    cert_issuer: string | null
    cert_expires_at: string | null
    cert_days_remaining: number | null
    tls_error: string | null
  }
  headers_present: string[]
  headers_missing: string[]
  checked_at: string
}

export type ScanResult = ExplainableResult & {
  red_flags: string[]
  psychological_techniques: string[]
  evidence: string[]
  mode: string
}

export type UrlResult = ExplainableResult & {
  url: string
  hostname: string | null
  registrable_domain: string | null
  certificate_checked: false
  threat_feed_checked: false
  reputation_provider?: string
  reputation_lookup_at?: string | null
  checked_at?: string
}

export type PaymentInput = {
  value: string
  recipientName?: string
  amount?: number
  recipientFamiliar: boolean
}

export type PaymentResult = ExplainableResult & {
  recipient_name: string | null
  upi_id: string | null
  amount: string | null
  recipient_familiar: boolean
  red_flags: string[]
  next_steps: string[]
}

const urgencyTerms = ['urgent', 'immediately', 'within 24 hours', 'today', 'right now', 'now', 'act fast']
const moneyTerms = ['pay', 'payment', 'money', 'transfer', 'upi', 'fine', 'fee', 'deposit', 'send funds']
const credentialTerms = ['otp', 'one time password', 'verification code', 'upi pin', 'password', 'banking details']
const shorteners = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'cutt.ly', 'rb.gy'])
const knownBrandDomains: Record<string, string[]> = {
  google: ['google.com', 'google.co.in'],
  paytm: ['paytm.com'],
  phonepe: ['phonepe.com'],
  upi: ['npci.org.in'],
  sbi: ['sbi.co.in', 'onlinesbi.sbi'],
  hdfc: ['hdfcbank.com'],
  icici: ['icicibank.com'],
  axis: ['axisbank.com'],
  kotak: ['kotak.com'],
  uidai: ['uidai.gov.in'],
  irctc: ['irctc.co.in'],
}

function editDistance(a: string, b: string): number {
  if (a === b) return 0
  if (a.length < b.length) [a, b] = [b, a]
  if (!b.length) return a.length
  let prev = Array.from({ length: b.length + 1 }, (_, idx) => idx)
  for (let i = 1; i <= a.length; i += 1) {
    const curr = [i]
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      curr.push(Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
    }
    prev = curr
  }
  return prev[b.length]
}

function normalizeConfusables(label: string): string {
  return label
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
}

function termPattern(term: string): RegExp {
  const phrase = term.trim().split(/\s+/).map(part => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('\\s+')
  return new RegExp(`(^|[^a-z0-9])${phrase}([^a-z0-9]|$)`, 'i')
}

function hasTerm(text: string, terms: string[]): boolean {
  return terms.some(term => termPattern(term).test(text))
}

function uniqueFindings(findings: RiskFinding[]): RiskFinding[] {
  return [...new Map(findings.map(finding => [finding.code, finding])).values()]
}

function riskSummary(findings: RiskFinding[], safeScore = 5) {
  const score = Math.min(100, safeScore + uniqueFindings(findings).reduce((sum, finding) => sum + finding.points, 0))
  const risk_tier: RiskTier = score >= 85 ? 'Critical' : score >= 65 ? 'High' : score >= 30 ? 'Medium' : 'Low'
  const risk_level: RiskLevel = score >= 65 ? 'Dangerous' : score >= 30 ? 'Suspicious' : 'Safe'
  return { risk_score: score, risk_tier, risk_level }
}

function shortExplanation(findings: RiskFinding[], emptyText: string): string {
  if (findings.length === 0) return emptyText
  return findings.map(finding => finding.explanation).join(' ')
}

function extractUrls(text: string): string[] {
  return [...text.matchAll(/(?:https?:\/\/|www\.|(?:bit\.ly|tinyurl\.com|t\.co)\/)[^\s<>()]+/gi)]
    .map(match => match[0].replace(/[.,!?;:'"\]]+$/, ''))
    .slice(0, 5)
}

export function analyzeUrl(input: string, registrableDomain?: string | null): UrlResult {
  const raw = input.trim()
  let parsed: URL | null = null
  try {
    parsed = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`)
  } catch {
    parsed = null
  }

  const findings: RiskFinding[] = []
  if (!parsed || !['http:', 'https:'].includes(parsed.protocol)) {
    findings.push({ code: 'invalid-url', title: 'URL could not be parsed', explanation: 'The input is not a valid HTTP or HTTPS web address. Do not follow it until you can independently confirm the exact address.', severity: 'medium', points: 35, evidence: raw.slice(0, 120) })
  }

  const host = parsed?.hostname.toLowerCase() || ''
  if (host && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    findings.push({ code: 'ip-host', title: 'IP address used as website host', explanation: 'The address points directly to a numeric IP instead of a recognizable domain. This can be used to hide who operates a site, but is not proof of malicious activity.', severity: 'high', points: 28, evidence: host })
  }
  if (host && shorteners.has(host)) {
    findings.push({ code: 'shortener', title: 'Link-shortening service', explanation: 'The final destination is hidden behind a short link. Do not open it unless the sender and destination are independently verified.', severity: 'medium', points: 22, evidence: host })
  }
  if (host.includes('xn--')) {
    findings.push({ code: 'punycode', title: 'Encoded internationalized domain', explanation: 'This host contains an encoded label that can make lookalike characters difficult to distinguish. Check the spelling through an official source.', severity: 'high', points: 25, evidence: host })
  }
  if (parsed?.username || parsed?.password) {
    findings.push({ code: 'userinfo', title: 'Text before the host may mislead', explanation: 'The URL includes user information before the actual host, a pattern that can make a destination look like a different brand.', severity: 'high', points: 28, evidence: `${parsed.username ? 'username@' : ''}${host}` })
  }
  if (parsed && parsed.port && !['80', '443'].includes(parsed.port)) {
    findings.push({ code: 'nonstandard-port', title: 'Non-standard web port', explanation: 'The URL uses a non-standard port. This is uncommon for ordinary public payment and account pages; verify the destination before proceeding.', severity: 'medium', points: 12, evidence: `:${parsed.port}` })
  }
  if (host) {
    const labels = host.split('.')
    const brandsInSubdomain = Object.keys(knownBrandDomains).filter(brand => labels.slice(0, -2).some(label => label.includes(brand)))
    for (const brand of brandsInSubdomain) {
      const official = knownBrandDomains[brand].some(domain => host === domain || host.endsWith(`.${domain}`))
      if (!official) {
        findings.push({ code: `brand-lookalike-${brand}`, title: `Brand name appears outside its official domain`, explanation: `The hostname contains “${brand}” but does not end in a known ${brand} domain. Brand words in a URL do not prove affiliation.`, severity: 'high', points: 25, evidence: host })
      }
    }
    if (labels.length >= 4 && labels.slice(-3, -1).some(label => knownBrandDomains[label])) {
      findings.push({ code: 'misleading-subdomain', title: 'Potentially misleading subdomain structure', explanation: 'The important website owner is the final registered domain, not text at the beginning of the address. Read the host from right to left.', severity: 'medium', points: 18, evidence: host })
    }
    const primaryLabel = labels.length >= 2 ? labels[labels.length - 2] : labels[0] || ''
    const candidateParts = [primaryLabel, ...primaryLabel.split('-').filter(part => part.length >= 4)]
    const targetTokens = ['paytm', 'phonepe', 'hdfcbank', 'icicibank', 'onlinesbi', 'axisbank', 'google', 'amazon', 'flipkart', 'incometax']
    const officialSet = new Set([...Object.values(knownBrandDomains).flat(), 'amazon.in', 'amazon.com', 'flipkart.com', 'incometax.gov.in'])
    const isOfficial = officialSet.has(host) || [...officialSet].some(domain => host.endsWith(`.${domain}`))
    if (!isOfficial) {
      let foundTypo = false
      for (const part of candidateParts) {
        const normPart = normalizeConfusables(part)
        for (const token of targetTokens) {
          if (part !== token && (editDistance(part, token) === 1 || (normPart === token && part !== token))) {
            findings.push({ code: 'typosquat-lookalike', title: 'Potential lookalike or typosquatted domain', explanation: `The domain label “${part}” closely resembles “${token}”. Verify the exact address in an official app.`, severity: 'high', points: 28, evidence: host })
            foundTypo = true
            break
          }
        }
        if (foundTypo) break
      }
    }
    if (['.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.xyz', '.click', '.loan', '.zip'].some(tld => host.endsWith(tld))) {
      if (['login', 'verify', 'kyc', 'bank', 'upi', 'refund', 'account', 'update'].some(word => raw.toLowerCase().includes(word))) {
        findings.push({ code: 'suspicious-tld-lure', title: 'High-risk TLD paired with account/payment keywords', explanation: 'The link combines an uncommon low-trust domain ending with account or verification keywords.', severity: 'medium', points: 18, evidence: host })
      }
    }
  }
  if (parsed && parsed.protocol === 'http:') {
    findings.push({ code: 'no-https', title: 'Connection does not use HTTPS', explanation: 'This URL uses HTTP, so the connection is not protected by HTTPS. HTTPS alone would not prove that a site is legitimate.', severity: 'low', points: 10, evidence: parsed.protocol.slice(0, -1) })
  }
  if (parsed) {
    const suspiciousParams = [...parsed.searchParams.keys()].filter(key => /^(?:redirect|return|continue|next|url|target|token|otp|pin|password|passwd|secret)$/i.test(key))
    if (suspiciousParams.length) {
      findings.push({ code: 'sensitive-url-params', title: 'Sensitive or redirect-style query parameters', explanation: 'The address includes parameters often used to pass credentials or redirect users. Do not enter private information into a page reached through an unsolicited link.', severity: 'medium', points: Math.min(24, 12 + suspiciousParams.length * 3), evidence: suspiciousParams.join(', ') })
    }
  }

  const checkedFindings = uniqueFindings(findings)
  const score = riskSummary(checkedFindings)
  const recommendation = score.risk_level === 'Dangerous'
    ? 'Do not open or enter information on this address. Find the organization through its official app or a manually typed address.'
    : score.risk_level === 'Suspicious'
      ? 'Pause. Confirm the full domain with the organization using a separate trusted channel.'
      : 'No strong URL warning was found. This is not a guarantee; use the organization’s official app for payments.'

  return {
    ...score,
    category: checkedFindings.length ? 'Suspicious URL indicators' : 'No obvious URL warning indicators',
    findings: checkedFindings,
    explanation: shortExplanation(checkedFindings, 'No obvious URL warning indicators were found in this offline check.'),
    recommended_next_steps: [recommendation],
    analysis_mode: 'Offline URL structure check · no network lookup',
    url: raw,
    hostname: parsed?.hostname || null,
    registrable_domain: parsed ? registrableDomain || parsed.hostname.split('.').slice(-2).join('.') : null,
    certificate_checked: false,
    threat_feed_checked: false,
    reputation_provider: 'not_configured',
    reputation_lookup_at: null,
    checked_at: new Date().toISOString(),
  }
}

export function analyzeMessage(text: string): ScanResult {
  const sample = text.toLowerCase()
  const findings: RiskFinding[] = []
  const techniques: string[] = []
  const evidence: string[] = []
  const money = hasTerm(sample, ['pay', 'payment', 'money', 'transfer', 'upi', 'fine', 'fee', 'deposit', 'send funds'])
  const urgency = hasTerm(sample, urgencyTerms)

  const add = (finding: RiskFinding, tactic?: string, matched?: string[]) => {
    findings.push(finding)
    if (tactic) techniques.push(tactic)
    if (matched) evidence.push(...matched)
  }

  const authorityClaim = hasTerm(sample, ['police', 'cbi', 'crime branch', 'customs officer', 'court officer', 'income tax', 'ed officer', 'narcotics bureau', 'cyber cell'])
  const arrestClaim = hasTerm(sample, ['arrest', 'arresting', 'digital arrest', 'under investigation', 'case against you'])
  if (authorityClaim && arrestClaim) {
    add({ code: 'authority-arrest', title: 'Authority impersonation and arrest threat', explanation: 'Scammers can pretend to be police or investigators and use arrest threats to make people act without checking.', severity: 'high', points: 30 }, 'Fear and authority pressure', ['authority claim', 'arrest or investigation claim'])
    if (hasTerm(sample, ['video call', 'stay on the call', 'do not tell anyone', 'stay alone', 'isolate'])) {
      add({ code: 'isolation-pressure', title: 'Isolation or video-call pressure', explanation: 'Pressure to stay on a call or keep the situation secret can stop someone asking family for help.', severity: 'high', points: 18 }, 'Isolation', ['video call or secrecy instruction'])
    }
  }
  if (authorityClaim && !arrestClaim && money && urgency) {
    add({ code: 'authority-payment-pressure', title: 'Authority impersonation with urgent payment pressure', explanation: 'A request to urgently transfer money while claiming government or police authority should be verified through an independently found official channel.', severity: 'high', points: 28 }, 'Authority pressure and urgency', ['government or police identity claim', 'urgent money request'])
  }

  if (hasTerm(sample, ['kyc', 'know your customer']) && hasTerm(sample, ['expire', 'update', 'suspend', 'block', 'verify', 'limited'])) {
    add({ code: 'kyc-block-threat', title: 'KYC or account-access threat', explanation: 'Unexpected threats to block an account unless the user follows a link or acts immediately are a common impersonation pattern.', severity: 'medium', points: 22 }, 'Fear of losing account access', ['KYC', 'account access threat'])
  }
  if (hasTerm(sample, ['electricity', 'electric bill', 'power bill']) && hasTerm(sample, ['disconnect', 'disconnection', 'cut off', 'suspend'])) {
    add({ code: 'utility-disconnect', title: 'Threatened utility disconnection', explanation: 'A sudden disconnection threat paired with a payment demand may be used to rush a payment. Verify the bill through the provider’s official app or number.', severity: 'medium', points: 22 }, 'Urgency and fear', ['electricity bill', 'disconnection threat'])
  }
  if (hasTerm(sample, credentialTerms) && hasTerm(sample, ['share', 'tell', 'send', 'enter', 'provide', 'reply', 'read out'])) {
    add({ code: 'credential-request', title: 'Request to disclose a code or credential', explanation: 'A one-time code, PIN, or password should not be shared with a caller or entered through a message link.', severity: 'critical', points: 38 }, 'Credential harvesting', ['OTP, PIN, password, or verification code request'])
  }
  if (hasTerm(sample, ['customer support', 'customer care', 'helpline', 'support agent']) && hasTerm(sample, ['anydesk', 'screen share', 'remote access', 'refund', 'install this app'])) {
    add({ code: 'fake-support-remote', title: 'Support impersonation with remote-access or refund pretext', explanation: 'Unsolicited support contacts that ask for remote access or use a refund story can expose accounts and payment apps.', severity: 'high', points: 28 }, 'Trust exploitation', ['support identity', 'remote access or refund request'])
  }
  if (hasTerm(sample, ['lottery', 'prize winner', 'you have won', 'claim your reward', 'reward credited']) && money) {
    add({ code: 'reward-fee', title: 'Prize or reward tied to payment', explanation: 'A request to pay a fee to receive an unexpected prize or reward is a common fraud pattern.', severity: 'high', points: 26 }, 'Reward bait and financial pressure', ['prize or reward claim', 'payment request'])
  }
  if (hasTerm(sample, ['refund', 'cashback', 'reversal']) && hasTerm(sample, ['pay fee', 'processing fee', 'transfer', 'send money', 'scan qr', 'scan this qr', 'enter upi pin', 'pay first'])) {
    add({ code: 'refund-payment-request', title: 'Refund claim paired with a payment or credential request', explanation: 'A refund should not require sending money or sharing credentials. Verify through the provider’s official app or contact channel.', severity: 'high', points: 32 }, 'Refund bait and payment manipulation', ['refund or reversal claim', 'payment or credential request'])
  }
  if (hasTerm(sample, ['job offer', 'work from home', 'joining fee', 'registration fee', 'earn per day', 'data entry job']) && hasTerm(sample, ['fee', 'deposit', 'guaranteed', 'pay', 'payment'])) {
    add({ code: 'job-fee', title: 'Job offer requests upfront payment', explanation: 'A job offer that asks applicants to pay a joining, training, or registration fee deserves independent verification.', severity: 'high', points: 24 }, 'Opportunity pressure', ['job offer', 'upfront payment'])
  }
  if (hasTerm(sample, ['investment', 'trading', 'crypto', 'stock tips', 'returns']) && hasTerm(sample, ['guaranteed', 'double your', 'risk free', 'daily profit', 'assured returns'])) {
    add({ code: 'guaranteed-returns', title: 'Investment return guarantee claim', explanation: 'Promises of guaranteed, unusually high, or risk-free investment returns are a warning sign. Verify the firm with the relevant regulator before sending funds.', severity: 'high', points: 28 }, 'Greed and certainty framing', ['investment context', 'guaranteed return claim'])
  }
  if (hasTerm(sample, ['bank account', 'account', 'debit card']) && hasTerm(sample, ['blocked', 'blocking', 'suspended', 'frozen'])) {
    add({ code: 'account-block-threat', title: 'Threat of account suspension', explanation: 'A sudden account-blocking claim can be used to push users to a fake verification page or disclose credentials.', severity: 'medium', points: 20 }, 'Fear of loss', ['account suspension threat'])
  }
  if (urgency && money) {
    const urgencyEvidence = urgencyTerms.filter(term => termPattern(term).test(sample))
    add({ code: 'urgent-payment', title: 'Urgent payment or transfer pressure', explanation: 'Urgency paired with a payment request is designed to reduce time for independent verification.', severity: 'medium', points: 14 }, 'Artificial urgency', urgencyEvidence)
  } else if (urgency) {
    add({ code: 'urgency-only', title: 'Urgency language', explanation: 'Urgency language can pressure people to act before checking a claim. This indicator alone does not establish fraud.', severity: 'low', points: 5 }, 'Artificial urgency', urgencyTerms.filter(term => termPattern(term).test(sample)))
  }

  const urls = extractUrls(text)
  for (const url of urls) {
    const urlResult = analyzeUrl(url)
    if (urlResult.findings.length > 0) {
      const strongest = Math.max(...urlResult.findings.map(finding => finding.points))
      add({ code: `message-url-${url}`, title: 'URL has structural warning indicators', explanation: 'A link in this message has features that deserve checking. Rakshak did not open the link or check it against a live threat feed.', severity: strongest >= 25 ? 'high' : 'medium', points: Math.min(22, Math.round(strongest * 0.65)) }, undefined, [url])
    }
  }

  const unique = uniqueFindings(findings)
  const score = riskSummary(unique, 5)
  const category = unique.length === 0
    ? 'No obvious scam indicators'
    : unique.some(finding => finding.code === 'authority-arrest') ? 'Digital arrest impersonation'
      : unique[0].title
  const recommendations = score.risk_tier === 'Critical' || score.risk_tier === 'High'
    ? ['Pause. Do not pay or share codes. Show the message to someone you trust.', 'Verify the sender using a phone number or app you find independently.']
    : score.risk_tier === 'Medium'
      ? ['Check the sender and request through an official channel before responding.', 'Do not enter payment details or codes through an unsolicited link.']
      : ['No strong warning was found. This does not prove the sender or request is safe.', 'Never share an OTP, UPI PIN, or password.']

  return {
    ...score,
    category,
    findings: unique,
    explanation: shortExplanation(unique, 'No obvious scam indicators were found in this message. This screen is not a guarantee of safety.'),
    red_flags: unique.map(finding => finding.title),
    psychological_techniques: [...new Set(techniques)],
    evidence: [...new Set(evidence)],
    recommended_next_steps: category === 'Digital arrest impersonation'
      ? ['End the call and do not stay isolated.', 'Real authorities do not demand money through video calls.', 'Verify through official channels.', 'Report cyber financial fraud at 1930 or cybercrime.gov.in.']
      : recommendations,
    mode: 'On-device rules',
    analysis_mode: 'On-device explainable rules · no AI service configured',
  }
}

function validVpa(value: string): boolean {
  return /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,254}@[a-zA-Z][a-zA-Z0-9]{1,62}$/.test(value)
}

export function checkPayment(input: PaymentInput): PaymentResult {
  const raw = input.value.trim()
  const findings: RiskFinding[] = []
  let upiId: string | null = null
  let recipientName: string | null = input.recipientName?.trim() || null
  let amount = input.amount
  let params: URLSearchParams | null = null
  let parsedUrl: URL | null = null

  if (/^upi:/i.test(raw)) {
    try { parsedUrl = new URL(raw) } catch { parsedUrl = null }
    if (!parsedUrl || parsedUrl.protocol.toLowerCase() !== 'upi:') {
      findings.push({ code: 'malformed-upi-uri', title: 'Malformed UPI payment URI', explanation: 'The URI could not be parsed as a UPI address. Do not pay from a malformed request; ask the sender for verified details.', severity: 'high', points: 32, evidence: raw.slice(0, 120) })
    } else {
      const segments = parsedUrl.pathname.split('/').filter(Boolean)
      if (segments.length && segments[0].toLowerCase() !== 'pay') {
        findings.push({ code: 'unexpected-upi-action', title: 'Unexpected UPI URI action', explanation: 'A standard pay link usually uses the pay action. This URI has a different action; check it in your official payment app without approving anything.', severity: 'medium', points: 18, evidence: segments[0] })
      }
      params = parsedUrl.searchParams
      for (const key of ['pa', 'pn', 'am', 'cu', 'tn']) {
        if (params.getAll(key).length > 1) findings.push({ code: `duplicate-${key}`, title: `Duplicate ${key} payment parameter`, explanation: 'The payment URI repeats a key field, so the recipient app may interpret the request differently. Do not approve it until clarified.', severity: 'high', points: 24, evidence: key })
      }
      upiId = params.get('pa')
      recipientName = params.get('pn') || recipientName
      const uriAmount = params.get('am')
      if (uriAmount !== null) {
        const parsedAmount = Number(uriAmount)
        if (!Number.isFinite(parsedAmount) || parsedAmount <= 0) findings.push({ code: 'invalid-amount', title: 'Invalid amount in payment URI', explanation: 'The amount is missing, zero, negative, or not numeric. Confirm the intended value independently.', severity: 'medium', points: 20, evidence: uriAmount.slice(0, 40) })
        else amount = parsedAmount
      }
      const currency = params.get('cu')
      if (currency && currency.toUpperCase() !== 'INR') findings.push({ code: 'unexpected-currency', title: 'Non-INR currency parameter', explanation: 'This URI specifies a currency other than INR. Confirm the request with the recipient and your bank.', severity: 'medium', points: 18, evidence: currency.slice(0, 10) })
      const text = `${params.get('tn') || ''} ${params.get('url') || ''}`.toLowerCase()
      if (hasTerm(text, credentialTerms)) findings.push({ code: 'credential-in-uri', title: 'Credential-related words in payment details', explanation: 'Payment descriptions should not ask for PINs, OTPs, or passwords. Never disclose those details to complete a payment.', severity: 'critical', points: 38, evidence: 'credential-related payment description' })
      if (hasTerm(text, urgencyTerms) && hasTerm(text, moneyTerms)) findings.push({ code: 'pressure-in-uri', title: 'Urgency or pressure in payment description', explanation: 'A payment description that urges immediate action reduces time to verify the recipient.', severity: 'medium', points: 16, evidence: 'urgent payment wording' })
      const suspiciousParams = [...params.keys()].filter(key => /^(?:url|redirect|return|token|otp|pin|password|secret)$/i.test(key))
      if (suspiciousParams.length) findings.push({ code: 'suspicious-upi-params', title: 'Unexpected sensitive or redirect-style URI fields', explanation: 'The URI includes fields not needed for a basic payment request. Review it in your trusted payment app and do not provide credentials.', severity: 'high', points: 24, evidence: suspiciousParams.join(', ') })
    }
  } else {
    upiId = raw.includes('@') ? raw : null
    if (!upiId) findings.push({ code: 'missing-vpa', title: 'UPI ID not found', explanation: 'Enter a UPI ID such as name@bank or a UPI payment URI. No recipient identity was verified.', severity: 'medium', points: 20 })
  }

  if (upiId && !validVpa(upiId)) findings.push({ code: 'invalid-vpa-format', title: 'UPI ID format looks unusual', explanation: 'This value does not match a common UPI ID structure. A format match would still not verify that the account exists or belongs to the named person.', severity: 'medium', points: 22, evidence: upiId.slice(0, 100) })
  if (upiId && validVpa(upiId) && !input.recipientFamiliar) findings.push({ code: 'new-recipient', title: 'Recipient is marked as unfamiliar', explanation: 'You marked this recipient as unfamiliar. Verify the exact handle and name in your trusted payment app before proceeding.', severity: 'medium', points: 14 })
  if (amount !== undefined && amount >= 100000) findings.push({ code: 'very-large-amount', title: 'Very large payment amount', explanation: 'The amount is high enough to merit a separate recipient and purpose check before approval.', severity: 'medium', points: 24, evidence: String(amount) })
  else if (amount !== undefined && amount >= 25000) findings.push({ code: 'large-amount', title: 'Large payment amount', explanation: 'The amount is above a review threshold. This is context only, not evidence that the payment is fraudulent.', severity: 'low', points: 12, evidence: String(amount) })
  if (hasTerm(raw.toLowerCase(), ['refund', 'lottery', 'police', 'reward', 'verify', 'electricity', 'reconnect', 'disconnect'])) {
    findings.push({ code: 'scam-context', title: 'Payment text includes a common scam pretext', explanation: 'Refund, prize, authority, verification, or utility-reconnection language can be used in scams. Verify the request independently.', severity: 'medium', points: 20, evidence: 'payment text contains a common scam pretext' })
  }

  const unique = uniqueFindings(findings)
  const summary = riskSummary(unique)
  return {
    ...summary,
    category: unique.length ? 'UPI request indicators' : 'No obvious UPI warning indicators',
    findings: unique,
    explanation: shortExplanation(unique, 'No obvious structural warning was found. Rakshak did not verify the recipient with a bank or payment provider.'),
    recipient_name: recipientName,
    upi_id: upiId,
    amount: amount === undefined ? null : String(amount),
    recipient_familiar: input.recipientFamiliar,
    red_flags: unique.map(finding => finding.title),
    next_steps: summary.risk_tier === 'High' || summary.risk_tier === 'Critical'
      ? ['Do not approve this request yet. Verify the recipient and purpose through a separate trusted channel.', 'Never share your UPI PIN, OTP, or password.']
      : ['Stop. Verify the recipient name and exact UPI ID in your trusted payment app.', 'Never share your UPI PIN, OTP, or password.'],
    recommended_next_steps: summary.risk_tier === 'High' || summary.risk_tier === 'Critical'
      ? ['Do not approve this request yet. Verify the recipient and purpose through a separate trusted channel.', 'Never share your UPI PIN, OTP, or password.']
      : ['Stop. Verify the recipient name and exact UPI ID in your trusted payment app.', 'Never share your UPI PIN, OTP, or password.'],
    analysis_mode: 'Offline structure and context check · no bank verification',
  }
}

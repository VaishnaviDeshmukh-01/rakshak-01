export type RiskLevel = 'Safe' | 'Suspicious' | 'Dangerous'

export type ScanResult = {
  risk_score: number
  risk_level: RiskLevel
  category: string
  explanation: string
  red_flags: string[]
  psychological_techniques: string[]
  recommended_next_steps: string[]
  evidence: string[]
  mode: string
}

export type PaymentInput = {
  value: string
  recipientName?: string
  amount?: number
  recipientFamiliar: boolean
  communityReported: boolean
}

export type PaymentResult = {
  recipient_name: string | null
  upi_id: string | null
  amount: string | null
  recipient_familiar: boolean
  community_reported: boolean
  risk_score: number
  risk_level: RiskLevel
  explanation: string
  red_flags: string[]
  next_steps: string[]
}

const includes = (text: string, terms: string[]) => terms.some(term => text.includes(term))

export function analyzeMessage(text: string): ScanResult {
  const sample = text.toLowerCase()
  const redFlags: string[] = []
  const techniques: string[] = []
  const evidence: string[] = []
  let score = 8
  let category = 'No obvious scam indicators'
  const money = includes(sample, ['pay', 'payment', 'money', 'transfer', 'upi', 'fine', 'fee', 'deposit'])
  const urgency = includes(sample, ['urgent', 'immediately', 'within 24 hours', 'today', 'right now', 'now'])
  const link = sample.match(/(?:https?:\/\/|www\.|bit\.ly\/|tinyurl\.com\/|t\.co\/)[^\s]+/)

  if (includes(sample, ['police', 'cbi', 'crime branch', 'customs officer']) && includes(sample, ['arrest', 'digital arrest', 'under investigation', 'case against you'])) {
    score += 32
    category = 'Digital arrest impersonation'
    redFlags.push('Police or agency impersonation', 'Threat of arrest')
    techniques.push('Fear', 'Authority pressure')
    evidence.push(...['police', 'cbi', 'arrest', 'investigation'].filter(term => sample.includes(term)))
    if (includes(sample, ['video call', 'stay on the call', 'do not tell anyone', 'stay alone', 'isolate'])) {
      score += 14
      redFlags.push('Video-call intimidation or isolation')
      techniques.push('Isolation')
      evidence.push(...['video call', 'do not tell anyone', 'stay alone'].filter(term => sample.includes(term)))
    }
  }

  if (includes(sample, ['kyc', 'know your customer']) && includes(sample, ['expire', 'update', 'suspend', 'block', 'verify', 'limited'])) {
    score += 28
    category = 'Fake KYC or account-blocking message'
    redFlags.push('KYC or account-blocking pressure')
    techniques.push('Fear of losing account access')
    evidence.push(...['kyc', 'expire', 'update', 'suspend', 'block'].filter(term => sample.includes(term)))
  }

  if (includes(sample, ['electricity', 'electric bill', 'power bill']) && includes(sample, ['disconnect', 'disconnection', 'cut off', 'suspend'])) {
    score += 27
    category = 'Fake electricity bill warning'
    redFlags.push('Threatened service disconnection')
    techniques.push('Urgency and fear')
    evidence.push(...['electricity', 'electric bill', 'power bill', 'disconnect', 'disconnection'].filter(term => sample.includes(term)))
  }

  if (includes(sample, ['otp', 'one time password', 'verification code']) && includes(sample, ['share', 'tell', 'send', 'enter', 'provide', 'reply'])) {
    score += 34
    category = 'OTP or credential theft attempt'
    redFlags.push('Request to disclose a one-time code')
    techniques.push('Credential harvesting')
    evidence.push(...['otp', 'one time password', 'verification code', 'share', 'enter'].filter(term => sample.includes(term)))
  }

  if (includes(sample, ['customer support', 'customer care', 'helpline', 'support agent']) && includes(sample, ['anydesk', 'screen share', 'remote access', 'refund', 'install this app'])) {
    score += 34
    category = 'Fake customer-support scam'
    redFlags.push('Support impersonation with remote-access or refund pretext')
    techniques.push('Trust exploitation')
    evidence.push(...['customer support', 'customer care', 'anydesk', 'screen share', 'remote access', 'refund'].filter(term => sample.includes(term)))
  }

  if (includes(sample, ['lottery', 'prize winner', 'you have won', 'claim your reward']) && money) {
    score += 30
    category = 'Lottery or reward-fee scam'
    redFlags.push('Prize claim linked to a payment request')
    techniques.push('Reward bait', 'Financial pressure')
    evidence.push(...['lottery', 'prize winner', 'you have won', 'claim your reward'].filter(term => sample.includes(term)))
  }

  if (includes(sample, ['bank account', 'account', 'debit card']) && includes(sample, ['blocked', 'blocking', 'suspended', 'frozen'])) {
    score += 24
    category = 'Bank account blocking threat'
    redFlags.push('Threat of account suspension')
    techniques.push('Fear of loss')
  }

  if (urgency && money) {
    score += 18
    redFlags.push('Urgent payment or transfer pressure')
    techniques.push('Artificial urgency')
    evidence.push(...['urgent', 'immediately', 'within 24 hours', 'today', 'right now', 'now'].filter(term => sample.includes(term)))
  } else if (urgency) {
    score += 8
    redFlags.push('Urgency language')
    techniques.push('Artificial urgency')
  }

  if (link) {
    score += 20
    redFlags.push('Unverified link included in the message')
    evidence.push(link[0].slice(0, 180))
  }

  const uniqueFlags = [...new Set(redFlags)]
  const level: RiskLevel = uniqueFlags.length === 0 ? 'Safe' : score >= 65 ? 'Dangerous' : score >= 25 ? 'Suspicious' : 'Safe'
  const explanation = uniqueFlags.length === 0
    ? 'No obvious scam indicators were found in this text. This screening is not a guarantee of safety.'
    : `The message contains indicators such as ${[...new Set(evidence)].join(', ') || 'coercive or unusual wording'}. These patterns can pressure people into sharing information or sending money. This screening is not a guarantee.`

  let nextSteps = ['Do not share OTPs, UPI PINs, passwords, or banking details.', 'Verify the claim using an official contact method.']
  if (level !== 'Safe') nextSteps = ['Pause and show this message to a trusted family member.', ...nextSteps]
  if (category === 'Digital arrest impersonation') nextSteps = ['End the call and do not stay isolated.', 'Real authorities do not demand money through video calls.', 'Verify through official channels.', 'Report cyber financial fraud at 1930 or cybercrime.gov.in.']

  return {
    risk_score: Math.min(score, 100),
    risk_level: level,
    category,
    explanation,
    red_flags: uniqueFlags,
    psychological_techniques: [...new Set(techniques)],
    recommended_next_steps: nextSteps,
    evidence: [...new Set(evidence)],
    mode: 'Local rule-based demo',
  }
}

export function checkPayment(input: PaymentInput): PaymentResult {
  const raw = input.value.trim()
  let uri: URL | null = null
  try { uri = new URL(raw) } catch { /* Plain UPI IDs are accepted too. */ }
  const upiId = uri?.protocol === 'upi:' ? uri.searchParams.get('pa') : raw.includes('@') ? raw : null
  const recipientName = (uri?.protocol === 'upi:' ? uri.searchParams.get('pn') : null) || input.recipientName?.trim() || null
  const uriAmount = uri?.protocol === 'upi:' ? Number(uri.searchParams.get('am')) : undefined
  const amount = input.amount ?? (uriAmount && Number.isFinite(uriAmount) ? uriAmount : undefined)
  const redFlags: string[] = []
  let score = 8
  if (!upiId) { score += 15; redFlags.push('UPI recipient could not be identified') }
  if (!input.recipientFamiliar) { score += 18; redFlags.push('Recipient is marked as unfamiliar') }
  if (input.communityReported) { score += 65; redFlags.push('This recipient is flagged by community reports') }
  if (amount !== undefined && amount >= 100000) { score += 30; redFlags.push('Very large payment amount: verify independently') }
  else if (amount !== undefined && amount >= 25000) { score += 20; redFlags.push('Large payment amount: review carefully') }
  if (includes(raw.toLowerCase(), ['refund', 'lottery', 'police', 'reward', 'verify', 'electricity', 'reconnect', 'disconnect'])) { score += 28; redFlags.push('Payment context contains common scam pretexts') }
  score = Math.min(score, 100)
  const level: RiskLevel = score >= 65 ? 'Dangerous' : score >= 25 ? 'Suspicious' : 'Safe'

  return {
    recipient_name: recipientName,
    upi_id: upiId,
    amount: amount === undefined ? null : String(amount),
    recipient_familiar: input.recipientFamiliar,
    community_reported: input.communityReported,
    risk_score: score,
    risk_level: level,
    explanation: 'Illustrative screen only. Rakshak cannot verify a recipient or freeze a real UPI payment.',
    red_flags: redFlags,
    next_steps: ['Stop. Verify the recipient through a trusted channel.', 'Never share your UPI PIN or OTP.', 'Cancel if the payment context is unexpected.'],
  }
}

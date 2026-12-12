export type PasswordStrengthTier = 'Very Weak' | 'Weak' | 'Fair' | 'Strong' | 'Very Strong'

export type PasswordIssue = {
  code: string
  title: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  explanation: string
}

export type PasswordAnalysis = {
  score: number
  tier: PasswordStrengthTier
  entropyBits: number
  crackTimeOffline: string
  crackTimeOnline: string
  length: number
  checks: {
    minLength: boolean
    recommendedLength: boolean
    hasLower: boolean
    hasUpper: boolean
    hasDigit: boolean
    hasSymbol: boolean
    notCommon: boolean
    noWeakPattern: boolean
  }
  issues: PasswordIssue[]
  recommendations: string[]
}

const COMMON_PASSWORDS = new Set([
  '123456', '12345678', '123456789', '1234567890', 'password', 'password1', 'password123',
  'qwerty', 'qwerty123', 'qwertyuiop', 'admin', 'admin123', 'welcome', 'welcome1', 'welcome123',
  'letmein', 'iloveyou', 'abc123', 'monkey', 'dragon', 'baseball', 'football', 'master',
  'sunshine', 'princess', 'india', 'india123', 'indian', 'bharat', 'mumbai', 'delhi',
  'passw0rd', 'p@ssword', 'p@ssw0rd', 'rakshak', 'rakshak123', 'test1234', 'changeme',
  '00000000', '11111111', '88888888', '987654321', 'asdfghjkl', 'zxcvbnm', 'trustno1',
])

const KEYBOARD_ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890', '0987654321']

function normalizeLeet(input: string): string {
  return input
    .toLowerCase()
    .replace(/@/g, 'a')
    .replace(/0/g, 'o')
    .replace(/[1!|]/g, 'i')
    .replace(/3/g, 'e')
    .replace(/[4]/g, 'a')
    .replace(/[$5]/g, 's')
    .replace(/7/g, 't')
}

function hasSequentialRun(input: string, minRun = 4): boolean {
  const lower = input.toLowerCase()
  let asc = 1
  let desc = 1
  for (let i = 1; i < lower.length; i += 1) {
    const prev = lower.charCodeAt(i - 1)
    const curr = lower.charCodeAt(i)
    const isAlphaNum = /[a-z0-9]/.test(lower[i]) && /[a-z0-9]/.test(lower[i - 1])
    if (isAlphaNum && curr === prev + 1) {
      asc += 1
      desc = 1
    } else if (isAlphaNum && curr === prev - 1) {
      desc += 1
      asc = 1
    } else {
      asc = 1
      desc = 1
    }
    if (asc >= minRun || desc >= minRun) return true
  }
  return false
}

function hasKeyboardWalk(input: string): boolean {
  const lower = input.toLowerCase()
  for (const row of KEYBOARD_ROWS) {
    for (let i = 0; i <= row.length - 4; i += 1) {
      const slice = row.slice(i, i + 4)
      const reversed = slice.split('').reverse().join('')
      if (lower.includes(slice) || lower.includes(reversed)) return true
    }
  }
  return false
}

function formatCrackEstimate(seconds: number): string {
  if (seconds < 1) return 'Instant (< 1 second)'
  if (seconds < 60) return `${Math.round(seconds)} seconds`
  if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`
  if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`
  if (seconds < 86400 * 365) return `${Math.round(seconds / 86400)} days`
  const years = seconds / (86400 * 365)
  if (years < 1000) return `${Math.round(years)} years`
  if (years < 1_000_000) return `${Math.round(years / 1000)}k years`
  return 'Millions+ years'
}

export function analyzePasswordStrength(
  password: string,
  personalContext?: { name?: string; email?: string },
): PasswordAnalysis {
  const length = password.length
  const hasLower = /[a-z]/.test(password)
  const hasUpper = /[A-Z]/.test(password)
  const hasDigit = /\d/.test(password)
  const hasSymbol = /[^A-Za-z0-9\s]/.test(password)
  const hasNonAscii = /[^\x20-\x7E]/.test(password)

  const lower = password.toLowerCase()
  const strippedDigits = lower.replace(/[\d!@#$%^&*_.-]+$/g, '')
  const leet = normalizeLeet(password)
  const isCommon = COMMON_PASSWORDS.has(lower) || COMMON_PASSWORDS.has(leet) || (strippedDigits.length >= 4 && COMMON_PASSWORDS.has(strippedDigits))

  const hasRepeat = /(.)\1{2,}/.test(password)
  const hasSequence = hasSequentialRun(password, 4)
  const hasWalk = hasKeyboardWalk(password)
  const hasYearPattern = /(?:19\d\d|20[0-3]\d)/.test(password)

  let matchesPersonal = false
  if (personalContext) {
    const tokens = [
      ...(personalContext.name || '').toLowerCase().split(/\s+/),
      ...((personalContext.email || '').toLowerCase().split('@')[0] || '').split(/[._-]/),
    ].filter(tok => tok.length >= 3)
    matchesPersonal = tokens.some(tok => lower.includes(tok))
  }

  let poolSize = 0
  if (hasLower) poolSize += 26
  if (hasUpper) poolSize += 26
  if (hasDigit) poolSize += 10
  if (hasSymbol) poolSize += 32
  if (hasNonAscii) poolSize += 64
  if (/\s/.test(password)) poolSize += 1

  const rawEntropy = length > 0 && poolSize > 0 ? length * Math.log2(poolSize) : 0
  let penaltyBits = 0
  if (isCommon) penaltyBits += 40
  if (hasWalk) penaltyBits += 15
  if (hasSequence) penaltyBits += 15
  if (hasRepeat) penaltyBits += 12
  if (matchesPersonal) penaltyBits += 18
  const entropyBits = Math.max(0, Math.round(rawEntropy - penaltyBits))

  const issues: PasswordIssue[] = []
  const recommendations: string[] = []

  if (length < 8) {
    issues.push({
      code: 'too-short',
      title: 'Password is shorter than 8 characters',
      severity: 'critical',
      explanation: 'Short passwords can be guessed rapidly by automated tools even with symbols.',
    })
    recommendations.push('Use at least 12–16 characters, or a 4-word random passphrase.')
  } else if (length < 12) {
    issues.push({
      code: 'below-recommended-length',
      title: 'Length is below 12 characters',
      severity: 'medium',
      explanation: 'Passwords of 8–11 characters offer limited resistance against fast offline cracking.',
    })
    recommendations.push('Extend your password to 12 or more characters.')
  }

  if (isCommon) {
    issues.push({
      code: 'common-password',
      title: 'Matches a commonly leaked password or variation',
      severity: 'critical',
      explanation: 'Attackers test common dictionary passwords and simple number/symbol substitutions first.',
    })
    recommendations.push('Avoid common words, predictable substitutions (like @ for a), and trailing digits like 123.')
  }

  if (hasWalk) {
    issues.push({
      code: 'keyboard-walk',
      title: 'Contains a predictable keyboard pattern',
      severity: 'high',
      explanation: 'Adjacent key sequences (such as qwerty or asdf) drastically reduce effective randomness.',
    })
    recommendations.push('Remove adjacent keyboard runs.')
  }

  if (hasSequence) {
    issues.push({
      code: 'sequential-chars',
      title: 'Contains sequential characters or numbers',
      severity: 'high',
      explanation: 'Sequences like 1234 or abcd are easy for password crackers to guess.',
    })
    recommendations.push('Avoid alphabetical or numerical sequences.')
  }

  if (hasRepeat) {
    issues.push({
      code: 'repeated-chars',
      title: 'Contains 3+ repeated characters in a row',
      severity: 'medium',
      explanation: 'Repeated characters add length without adding real entropy.',
    })
    recommendations.push('Replace repeated characters with varied words or characters.')
  }

  if (hasYearPattern) {
    issues.push({
      code: 'year-pattern',
      title: 'Contains a calendar year pattern',
      severity: 'low',
      explanation: 'Years (like birth years or current years) are frequently appended to weak passwords.',
    })
  }

  if (matchesPersonal) {
    issues.push({
      code: 'personal-info',
      title: 'Includes part of your name or email handle',
      severity: 'high',
      explanation: 'Personal details are often targeted in credential stuffing and spear-phishing.',
    })
    recommendations.push('Do not include your name, email, or family names in passwords.')
  }

  const diversityCount = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length
  if (length > 0 && diversityCount < 3) {
    issues.push({
      code: 'low-diversity',
      title: 'Limited character variety',
      severity: 'medium',
      explanation: 'Mixing uppercase, lowercase, digits, and symbols increases the search space.',
    })
    if (!hasUpper) recommendations.push('Add uppercase letters.')
    if (!hasLower) recommendations.push('Add lowercase letters.')
    if (!hasDigit) recommendations.push('Add numbers.')
    if (!hasSymbol) recommendations.push('Add special characters (e.g., !, #, %, ?).')
  }

  let score = 0
  if (length > 0) {
    score = Math.min(45, length * 3) + diversityCount * 11
    if (length >= 14) score += 11
    if (isCommon) score = Math.min(score, 15)
    if (hasWalk) score -= 18
    if (hasSequence) score -= 18
    if (hasRepeat) score -= 12
    if (matchesPersonal) score -= 20
    if (hasYearPattern) score -= 6
    score = Math.max(4, Math.min(100, score))
  }

  const tier: PasswordStrengthTier = score >= 85
    ? 'Very Strong'
    : score >= 68
      ? 'Strong'
      : score >= 45
        ? 'Fair'
        : score >= 25
          ? 'Weak'
          : 'Very Weak'

  // Approximate combinations from adjusted entropy; offline fast hash ~1e10/sec, online throttled ~10/sec.
  const combinations = Math.pow(2, Math.min(80, entropyBits))
  const crackTimeOffline = length ? formatCrackEstimate(combinations / 1e10) : '—'
  const crackTimeOnline = length ? formatCrackEstimate(combinations / 10) : '—'

  if (recommendations.length === 0 && length > 0) {
    recommendations.push('Use a unique password for every account and enable two-factor authentication (2FA).')
    recommendations.push('Store long passwords in a reputable password manager.')
  }

  return {
    score,
    tier,
    entropyBits,
    crackTimeOffline,
    crackTimeOnline,
    length,
    checks: {
      minLength: length >= 8,
      recommendedLength: length >= 12,
      hasLower,
      hasUpper,
      hasDigit,
      hasSymbol,
      notCommon: !isCommon,
      noWeakPattern: !hasWalk && !hasSequence && !hasRepeat && !matchesPersonal,
    },
    issues,
    recommendations: [...new Set(recommendations)],
  }
}

export function generateStrongPassword(length = 18): string {
  const lowers = 'abcdefghijkmnopqrstuvwxyz'
  const uppers = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
  const digits = '23456789'
  const symbols = '!@#$%^&*-_+='
  const all = lowers + uppers + digits + symbols
  const pick = (pool: string) => {
    const arr = new Uint32Array(1)
    window.crypto.getRandomValues(arr)
    return pool[arr[0] % pool.length]
  }
  const chars = [pick(lowers), pick(uppers), pick(digits), pick(symbols)]
  while (chars.length < length) {
    chars.push(pick(all))
  }
  // Fisher-Yates shuffle using crypto RNG
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const arr = new Uint32Array(1)
    window.crypto.getRandomValues(arr)
    const j = arr[0] % (i + 1)
    const tmp = chars[i]
    chars[i] = chars[j]
    chars[j] = tmp
  }
  return chars.join('')
}

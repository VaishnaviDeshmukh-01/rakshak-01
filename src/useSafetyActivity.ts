import { useCallback, useEffect, useState } from 'react'
import { apiFetch, isAccountApiActive, subscribeAuthChange } from './api'
import { getDemoActivity, subscribeDemoActivity, type ActivityRecord } from './demoStore'
import type { RiskFinding } from './safety'

export type ExtendedActivityRecord = ActivityRecord & {
  scan_type?: string
  risk_tier?: string
  target_summary?: string | null
  remediation?: string[]
  limitations?: string | null
  analysis_mode?: string | null
  metadata?: Record<string, unknown>
  rawFindings?: RiskFinding[]
}

export type AnalyticsSummary = {
  total_scans: number
  dangerous: number
  suspicious: number
  safe: number
  critical: number
  high: number
  medium: number
  low: number
  finding_counts: {
    critical: number
    high: number
    medium: number
    low: number
    info: number
  }
  by_type: {
    message: number
    website: number
    url: number
    payment: number
  }
  unread_alerts: number
  security_score: number | null
}

type StoredEvent = {
  id: string
  event_type: string
  title: string
  risk_score: number
  risk_level: ActivityRecord['risk_level']
  risk_tier: string
  findings: RiskFinding[]
  remediation?: string[]
  target_summary?: string | null
  limitations?: string | null
  analysis_mode?: string | null
  metadata?: Record<string, unknown>
  explanation: string
  severity?: ActivityRecord['severity']
  is_read?: boolean
  timestamp: string
}

type StoredReport = { id: string; kind: string; value: string; count: number; created_at: string }

function asActivity(event: StoredEvent): ExtendedActivityRecord {
  const kind: ActivityRecord['kind'] = event.event_type === 'payment'
    ? 'payment'
    : event.event_type === 'alert'
      ? 'alert'
      : event.event_type === 'report'
        ? 'report'
        : 'scan'
  return {
    id: event.id,
    kind,
    scan_type: event.event_type,
    title: event.title,
    detail: event.explanation,
    timestamp: event.timestamp,
    risk_score: event.risk_score,
    risk_level: event.risk_level,
    risk_tier: event.risk_tier,
    severity: event.severity,
    reviewed: event.is_read,
    findings: event.findings?.map(finding => finding.title) || [],
    rawFindings: event.findings || [],
    remediation: event.remediation || [],
    target_summary: event.target_summary,
    limitations: event.limitations,
    analysis_mode: event.analysis_mode,
    metadata: event.metadata || {},
    explanation: event.explanation,
  }
}

function deriveLocalAnalytics(records: ExtendedActivityRecord[]): AnalyticsSummary {
  const scans = records.filter(item => !item.dismissed && (item.kind === 'scan' || item.kind === 'payment'))
  const alerts = records.filter(item => !item.dismissed && item.kind === 'alert')
  const total = scans.length
  const dangerous = scans.filter(i => i.risk_level === 'Dangerous').length
  const suspicious = scans.filter(i => i.risk_level === 'Suspicious').length
  const safe = scans.filter(i => i.risk_level === 'Safe').length
  const critical = scans.filter(i => (i.risk_score ?? 0) >= 85).length
  const high = scans.filter(i => (i.risk_score ?? 0) >= 65 && (i.risk_score ?? 0) < 85).length
  const medium = scans.filter(i => (i.risk_score ?? 0) >= 30 && (i.risk_score ?? 0) < 65).length
  const low = scans.filter(i => (i.risk_score ?? 0) < 30).length
  const avgRisk = total ? scans.reduce((acc, item) => acc + (item.risk_score ?? 0), 0) / total : 0
  return {
    total_scans: total,
    dangerous,
    suspicious,
    safe,
    critical,
    high,
    medium,
    low,
    finding_counts: {
      critical,
      high,
      medium,
      low,
      info: 0,
    },
    by_type: {
      message: scans.filter(i => i.kind === 'scan').length,
      website: 0,
      url: 0,
      payment: scans.filter(i => i.kind === 'payment').length,
    },
    unread_alerts: alerts.filter(a => !a.reviewed).length,
    security_score: total ? Math.max(0, Math.min(100, Math.round(100 - avgRisk))) : null,
  }
}

export type ActivityLoadStatus = 'loading' | 'ready' | 'error'

export function useSafetyActivityState(): {
  activity: ExtendedActivityRecord[]
  analytics: AnalyticsSummary
  status: ActivityLoadStatus
  refresh: () => Promise<void>
} {
  const [accountMode, setAccountMode] = useState(() => isAccountApiActive())
  const [activity, setActivity] = useState<ExtendedActivityRecord[]>(() => (accountMode ? [] : getDemoActivity().filter(i => !i.dismissed)))
  const [analytics, setAnalytics] = useState<AnalyticsSummary>(() => deriveLocalAnalytics(accountMode ? [] : getDemoActivity()))
  const [status, setStatus] = useState<ActivityLoadStatus>(() => (accountMode ? 'loading' : 'ready'))

  const refresh = useCallback(async () => {
    const activeAccount = isAccountApiActive()
    setAccountMode(activeAccount)
    if (!activeAccount) {
      const local = getDemoActivity().filter(item => !item.dismissed)
      setActivity(local)
      setAnalytics(deriveLocalAnalytics(local))
      setStatus('ready')
      return
    }
    try {
      const [history, reports, analyticsData] = await Promise.all([
        apiFetch<{ events: StoredEvent[] }>('/history?limit=150'),
        apiFetch<{ reports: StoredReport[] }>('/reports'),
        apiFetch<AnalyticsSummary>('/analytics'),
      ])
      const reportEvents: ExtendedActivityRecord[] = reports.reports.map(report => ({
        id: `report-${report.id}`,
        kind: 'report',
        scan_type: 'report',
        title: 'Private threat indicator report',
        detail: `${report.kind}: ${report.value} · ${report.count} report(s)`,
        target_summary: `${report.kind.toUpperCase()} · ${report.value}`,
        timestamp: report.created_at,
      }))
      const combined = [...history.events.map(asActivity), ...reportEvents].sort((a, b) =>
        b.timestamp.localeCompare(a.timestamp),
      )
      setActivity(combined)
      setAnalytics(analyticsData)
      setStatus('ready')
    } catch {
      setActivity([])
      setAnalytics(deriveLocalAnalytics([]))
      setStatus('error')
    }
  }, [])

  useEffect(() => {
    let mounted = true
    const run = () => {
      if (mounted) void refresh()
    }
    run()
    const poll = window.setInterval(run, 15000)
    const unsubDemo = subscribeDemoActivity(run)
    const unsubAuth = subscribeAuthChange(run)
    return () => {
      mounted = false
      window.clearInterval(poll)
      unsubDemo()
      unsubAuth()
    }
  }, [refresh])

  return { activity, analytics, status, refresh }
}

export function useSafetyActivity(): ExtendedActivityRecord[] {
  return useSafetyActivityState().activity
}

import { useEffect, useState } from 'react'
import { getDemoActivity, subscribeDemoActivity, type ActivityRecord } from './demoStore'

const API_ORIGIN = import.meta.env.VITE_API_URL?.replace(/\/$/, '')

type StoredEvent = {
  id: string
  event_type: string
  title: string
  risk_score: number
  risk_level: ActivityRecord['risk_level']
  risk_tier: string
  findings: Array<{ title: string }>
  explanation: string
  severity?: ActivityRecord['severity']
  is_read?: boolean
  timestamp: string
}

type StoredReport = { id: string; kind: string; value: string; count: number; created_at: string }

function asActivity(event: StoredEvent): ActivityRecord {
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
    title: event.title,
    detail: event.explanation,
    timestamp: event.timestamp,
    risk_score: event.risk_score,
    risk_level: event.risk_level,
    severity: event.severity,
    reviewed: event.is_read,
    findings: event.findings?.map(finding => finding.title) || [],
    explanation: event.explanation,
  }
}

export type ActivityLoadStatus = 'loading' | 'ready' | 'error'

export function useSafetyActivityState(): { activity: ActivityRecord[]; status: ActivityLoadStatus } {
  const accountMode = Boolean(API_ORIGIN && window.localStorage.getItem('rakshak-auth-token'))
  const [activity, setActivity] = useState<ActivityRecord[]>(() => accountMode ? [] : getDemoActivity())
  const [status, setStatus] = useState<ActivityLoadStatus>(() => accountMode ? 'loading' : 'ready')

  useEffect(() => {
    let active = true
    const refresh = async () => {
      if (!API_ORIGIN) {
        setActivity(getDemoActivity())
        setStatus('ready')
        return
      }
      try {
        const headers: Record<string, string> = {}
        const token = window.localStorage.getItem('rakshak-auth-token')
        if (token) headers.Authorization = `Bearer ${token}`
        const [historyResponse, reportsResponse] = await Promise.all([
          fetch(`${API_ORIGIN}/api/history`, { headers }),
          fetch(`${API_ORIGIN}/api/reports`, { headers }),
        ])
        if (!historyResponse.ok || !reportsResponse.ok) throw new Error('History service unavailable')
        const history = await historyResponse.json() as { events: StoredEvent[] }
        const reports = await reportsResponse.json() as { reports: StoredReport[] }
        const reportEvents: ActivityRecord[] = reports.reports.map(report => ({
          id: `report-${report.id}`,
          kind: 'report',
          title: 'Private community indicator report',
          detail: `${report.kind}: ${report.value} · ${report.count} report(s) from you`,
          timestamp: report.created_at,
        }))
        if (active) {
          setActivity([...history.events.map(asActivity), ...reportEvents].sort((a, b) => b.timestamp.localeCompare(a.timestamp)))
          setStatus('ready')
        }
      } catch {
        if (active) {
          setActivity(accountMode ? [] : getDemoActivity())
          setStatus(accountMode ? 'error' : 'ready')
        }
      }
    }
    void refresh()
    const poll = window.setInterval(() => void refresh(), 15000)
    const unsubscribe = subscribeDemoActivity(() => void refresh())
    return () => {
      active = false
      window.clearInterval(poll)
      unsubscribe()
    }
  }, [accountMode])

  return { activity, status }
}

export function useSafetyActivity(): ActivityRecord[] {
  return useSafetyActivityState().activity
}

export type ActivityKind = 'scan' | 'payment' | 'alert' | 'report'
export type ActivityRecord = {
  id: string
  kind: ActivityKind
  title: string
  detail: string
  timestamp: string
  risk_score?: number
  risk_level?: 'Safe' | 'Suspicious' | 'Dangerous'
  severity?: 'low' | 'medium' | 'high'
  reviewed?: boolean
  dismissed?: boolean
  findings?: string[]
  explanation?: string
}

const STORAGE_KEY = 'rakshak-demo-activity-v1'
const EVENT_NAME = 'rakshak:activity-change'

export function getDemoActivity(): ActivityRecord[] {
  if (typeof window === 'undefined') return []
  try {
    const stored = JSON.parse(window.localStorage.getItem(STORAGE_KEY) || '[]')
    return Array.isArray(stored) ? stored : []
  } catch {
    return []
  }
}

export function addDemoActivity(record: Omit<ActivityRecord, 'id' | 'timestamp'>): ActivityRecord {
  const activity: ActivityRecord = {
    ...record,
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: new Date().toISOString(),
  }
  const next = [activity, ...getDemoActivity()].slice(0, 100)
  window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next))
  window.dispatchEvent(new Event(EVENT_NAME))
  return activity
}

export function updateDemoActivity(id: string, changes: Partial<ActivityRecord>): void {
  const next = getDemoActivity().map(item => item.id === id ? { ...item, ...changes } : item)
  window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next))
  window.dispatchEvent(new Event(EVENT_NAME))
}

export function subscribeDemoActivity(onChange: () => void): () => void {
  window.addEventListener(EVENT_NAME, onChange)
  window.addEventListener('storage', onChange)
  return () => {
    window.removeEventListener(EVENT_NAME, onChange)
    window.removeEventListener('storage', onChange)
  }
}

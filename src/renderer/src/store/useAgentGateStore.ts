import { create } from 'zustand'
import type {
  AgentGateBridge,
  ApprovalDecisionPayload,
  ApprovalRequestRecord,
  EventFilterMode,
  NavSection,
  PolicyRuleRecord,
  SessionRecord,
  ToolEventRecord,
  UpsertPolicyRuleInput
} from '../../../shared/types'

const MAX_RENDERER_EVENTS = 500

export interface AgentGateState {
  activeSection: NavSection
  sessions: SessionRecord[]
  selectedSessionId: string | null
  events: ToolEventRecord[]
  selectedEventId: number | null
  rules: PolicyRuleRecord[]
  pendingApprovals: ApprovalRequestRecord[]
  filterMode: EventFilterMode
  searchQuery: string
  connectedProxies: number
  initialized: boolean
  setActiveSection: (section: NavSection) => void
  setSelectedSessionId: (sessionId: string | null, bridge?: AgentGateBridge) => Promise<void>
  setSelectedEventId: (eventId: number | null) => void
  setFilterMode: (mode: EventFilterMode) => void
  setSearchQuery: (query: string) => void
  loadInitialData: (bridge?: AgentGateBridge) => Promise<void>
  subscribeToUpdates: (bridge?: AgentGateBridge) => () => void
  applyIncomingEvent: (event: ToolEventRecord) => void
  applySessionChange: (session: SessionRecord) => void
  applySessionEnded: (sessionId: string) => void
  setConnectedProxies: (count: number) => void
  enqueueApproval: (approval: ApprovalRequestRecord) => void
  removeApproval: (approvalId: string) => void
  submitApprovalDecision: (
    decision: ApprovalDecisionPayload,
    bridge?: AgentGateBridge
  ) => Promise<boolean>
  upsertRule: (
    input: UpsertPolicyRuleInput,
    bridge?: AgentGateBridge
  ) => Promise<PolicyRuleRecord | null>
  deleteRule: (id: string, bridge?: AgentGateBridge) => Promise<boolean>
  reorderRules: (orderedIds: string[], bridge?: AgentGateBridge) => Promise<PolicyRuleRecord[]>
}

function resolveBridge(bridge?: AgentGateBridge): AgentGateBridge | null {
  if (bridge) {
    return bridge
  }
  if (typeof window !== 'undefined' && window.agentgate) {
    return window.agentgate
  }
  return null
}

export function filterEvents(
  events: ToolEventRecord[],
  filterMode: EventFilterMode,
  searchQuery: string,
  selectedSessionId: string | null
): ToolEventRecord[] {
  const query = searchQuery.trim().toLowerCase()
  return events.filter((event) => {
    if (selectedSessionId && event.sessionId !== selectedSessionId) {
      return false
    }
    if (filterMode === 'allowed' && event.decision !== 'allowed') {
      return false
    }
    if (filterMode === 'blocked' && event.decision !== 'blocked') {
      return false
    }
    if (filterMode === 'redacted' && !event.redacted) {
      return false
    }
    if (query.length > 0) {
      const haystack = [
        event.toolName,
        event.ruleId ?? '',
        event.errorMessage ?? '',
        JSON.stringify(event.request),
        JSON.stringify(event.response)
      ]
        .join(' ')
        .toLowerCase()
      if (!haystack.includes(query)) {
        return false
      }
    }
    return true
  })
}

export function formatEventTime(isoTimestamp: string): string {
  const date = new Date(isoTimestamp)
  if (Number.isNaN(date.getTime())) {
    return isoTimestamp
  }
  return date.toLocaleTimeString([], {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    fractionalSecondDigits: 3
  })
}

export function formatLatency(latencyMs: number): string {
  return `${latencyMs.toFixed(1)} ms`
}

export function countEventsByFilter(
  events: ToolEventRecord[],
  selectedSessionId: string | null
): Record<EventFilterMode, number> {
  const scoped = selectedSessionId
    ? events.filter((event) => event.sessionId === selectedSessionId)
    : events
  return {
    all: scoped.length,
    allowed: scoped.filter((event) => event.decision === 'allowed').length,
    blocked: scoped.filter((event) => event.decision === 'blocked').length,
    redacted: scoped.filter((event) => event.redacted).length
  }
}

export interface HighlightedJsonSegment {
  text: string
  redacted: boolean
}

export interface HighlightedJsonLine {
  lineNumber: number
  hasRedaction: boolean
  segments: HighlightedJsonSegment[]
}

const REDACTED_TOKEN = '[REDACTED]'

export function buildHighlightedJsonLines(value: unknown): HighlightedJsonLine[] {
  const formatted = JSON.stringify(value ?? null, null, 2) ?? 'null'
  return formatted.split('\n').map((line, index) => {
    if (!line.includes(REDACTED_TOKEN)) {
      return {
        lineNumber: index + 1,
        hasRedaction: false,
        segments: [{ text: line, redacted: false }]
      }
    }
    const parts = line.split(REDACTED_TOKEN)
    const segments: HighlightedJsonSegment[] = []
    parts.forEach((part, partIndex) => {
      if (part.length > 0) {
        segments.push({ text: part, redacted: false })
      }
      if (partIndex < parts.length - 1) {
        segments.push({ text: REDACTED_TOKEN, redacted: true })
      }
    })
    return {
      lineNumber: index + 1,
      hasRedaction: true,
      segments
    }
  })
}

export function getRemainingApprovalSeconds(expiresAt: string, nowMs: number = Date.now()): number {
  const expiresMs = new Date(expiresAt).getTime()
  if (Number.isNaN(expiresMs)) {
    return 0
  }
  return Math.max(0, Math.ceil((expiresMs - nowMs) / 1000))
}

export const useAgentGateStore = create<AgentGateState>((set, get) => ({
  activeSection: 'live',
  sessions: [],
  selectedSessionId: null,
  events: [],
  selectedEventId: null,
  rules: [],
  pendingApprovals: [],
  filterMode: 'all',
  searchQuery: '',
  connectedProxies: 0,
  initialized: false,

  setActiveSection: (activeSection) => set({ activeSection }),

  setSelectedSessionId: async (selectedSessionId, bridge) => {
    set({ selectedSessionId, selectedEventId: null })
    const api = resolveBridge(bridge)
    if (!api) {
      return
    }
    const events = await api.listEvents(
      selectedSessionId
        ? { sessionId: selectedSessionId, limit: MAX_RENDERER_EVENTS }
        : { limit: MAX_RENDERER_EVENTS }
    )
    if (get().selectedSessionId === selectedSessionId) {
      set({ events })
    }
  },

  setSelectedEventId: (selectedEventId) => set({ selectedEventId }),

  setFilterMode: (filterMode) => set({ filterMode }),

  setSearchQuery: (searchQuery) => set({ searchQuery }),

  loadInitialData: async (bridge) => {
    const api = resolveBridge(bridge)
    if (!api) {
      return
    }
    const selectedSessionId = get().selectedSessionId
    const [sessions, events, rules, connectedProxies, pendingApprovals] = await Promise.all([
      api.listSessions(100),
      api.listEvents(
        selectedSessionId
          ? { sessionId: selectedSessionId, limit: MAX_RENDERER_EVENTS }
          : { limit: MAX_RENDERER_EVENTS }
      ),
      api.listRules(),
      api.getConnectionCount(),
      api.listPendingApprovals()
    ])
    set({
      sessions,
      events,
      rules,
      connectedProxies,
      pendingApprovals,
      initialized: true
    })
  },

  subscribeToUpdates: (bridge) => {
    const api = resolveBridge(bridge)
    if (!api) {
      return () => {}
    }
    const unsubEvent = api.onToolEvent((event) => {
      get().applyIncomingEvent(event)
    })
    const unsubSession = api.onSessionChange((session) => {
      get().applySessionChange(session)
    })
    const unsubEnded = api.onSessionEnded((sessionId) => {
      get().applySessionEnded(sessionId)
    })
    const unsubCount = api.onConnectionCount((count) => {
      get().setConnectedProxies(count)
    })
    const unsubApprovalReq = api.onApprovalRequired((approval) => {
      get().enqueueApproval(approval)
    })
    const unsubApprovalRes = api.onApprovalResolved((approvalId) => {
      get().removeApproval(approvalId)
    })
    return () => {
      unsubEvent()
      unsubSession()
      unsubEnded()
      unsubCount()
      unsubApprovalReq()
      unsubApprovalRes()
    }
  },

  applyIncomingEvent: (event) => {
    set((state) => {
      if (state.selectedSessionId && event.sessionId !== state.selectedSessionId) {
        return state
      }
      const deduped = state.events.filter((existing) => existing.id !== event.id)
      const next = [event, ...deduped].slice(0, MAX_RENDERER_EVENTS)
      return { events: next }
    })
  },

  applySessionChange: (session) => {
    set((state) => {
      const rest = state.sessions.filter((existing) => existing.id !== session.id)
      return { sessions: [session, ...rest] }
    })
  },

  applySessionEnded: (sessionId) => {
    set((state) => ({
      sessions: state.sessions.map((session) =>
        session.id === sessionId
          ? {
              ...session,
              status: 'ended',
              endedAt: session.endedAt ?? new Date().toISOString()
            }
          : session
      )
    }))
  },

  setConnectedProxies: (connectedProxies) => set({ connectedProxies }),

  enqueueApproval: (approval) => {
    set((state) => {
      if (state.pendingApprovals.some((existing) => existing.approvalId === approval.approvalId)) {
        return state
      }
      return { pendingApprovals: [...state.pendingApprovals, approval] }
    })
  },

  removeApproval: (approvalId) => {
    set((state) => ({
      pendingApprovals: state.pendingApprovals.filter(
        (approval) => approval.approvalId !== approvalId
      )
    }))
  },

  submitApprovalDecision: async (decision, bridge) => {
    const api = resolveBridge(bridge)
    if (!api) {
      return false
    }
    const sent = await api.submitApprovalDecision(decision)
    if (sent) {
      get().removeApproval(decision.approvalId)
    }
    return sent
  },

  upsertRule: async (input, bridge) => {
    const api = resolveBridge(bridge)
    if (!api) {
      return null
    }
    const saved = await api.upsertRule(input)
    const rules = await api.listRules()
    set({ rules })
    return saved
  },

  deleteRule: async (id, bridge) => {
    const api = resolveBridge(bridge)
    if (!api) {
      return false
    }
    const deleted = await api.deleteRule(id)
    if (deleted) {
      const rules = await api.listRules()
      set({ rules })
    }
    return deleted
  },

  reorderRules: async (orderedIds, bridge) => {
    const api = resolveBridge(bridge)
    if (!api) {
      return get().rules
    }
    const rules = await api.reorderRules(orderedIds)
    set({ rules })
    return rules
  }
}))

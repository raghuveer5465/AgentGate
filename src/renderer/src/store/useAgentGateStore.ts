import { create } from 'zustand'
import type {
  AgentGateBridge,
  EventFilterMode,
  NavSection,
  PolicyRuleRecord,
  SessionRecord,
  ToolEventRecord
} from '../../../shared/types'

const MAX_RENDERER_EVENTS = 500

export interface AgentGateState {
  activeSection: NavSection
  sessions: SessionRecord[]
  selectedSessionId: string | null
  events: ToolEventRecord[]
  selectedEventId: number | null
  rules: PolicyRuleRecord[]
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

export const useAgentGateStore = create<AgentGateState>((set, get) => ({
  activeSection: 'live',
  sessions: [],
  selectedSessionId: null,
  events: [],
  selectedEventId: null,
  rules: [],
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
    set({ events })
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
    const [sessions, events, rules, connectedProxies] = await Promise.all([
      api.listSessions(100),
      api.listEvents(
        selectedSessionId
          ? { sessionId: selectedSessionId, limit: MAX_RENDERER_EVENTS }
          : { limit: MAX_RENDERER_EVENTS }
      ),
      api.listRules(),
      api.getConnectionCount()
    ])
    set({
      sessions,
      events,
      rules,
      connectedProxies,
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
    return () => {
      unsubEvent()
      unsubSession()
      unsubEnded()
      unsubCount()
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

  setConnectedProxies: (connectedProxies) => set({ connectedProxies })
}))

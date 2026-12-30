import { beforeEach, describe, expect, it, vi } from 'vitest'
import type {
  AgentGateBridge,
  PolicyRuleRecord,
  SessionRecord,
  ToolEventRecord
} from '../../../../shared/types'
import { filterEvents, useAgentGateStore } from '../useAgentGateStore'

function createMockBridge(): {
  bridge: AgentGateBridge
  emitEvent: (event: ToolEventRecord) => void
  emitSession: (session: SessionRecord) => void
  emitEnded: (sessionId: string) => void
  emitCount: (count: number) => void
} {
  let eventListener: ((event: ToolEventRecord) => void) | null = null
  let sessionListener: ((session: SessionRecord) => void) | null = null
  let endedListener: ((sessionId: string) => void) | null = null
  let countListener: ((count: number) => void) | null = null

  const initialSession: SessionRecord = {
    id: 'sess-1',
    command: 'node',
    args: ['server.js'],
    allowedRoots: ['sandbox'],
    status: 'active',
    startedAt: '2026-12-30T10:00:00.000Z',
    endedAt: null
  }

  const initialEvent: ToolEventRecord = {
    id: 1,
    sessionId: 'sess-1',
    createdAt: '2026-12-30T10:00:01.000Z',
    toolName: 'read_text_file',
    decision: 'allowed',
    redacted: false,
    ruleId: 'allow-readonly-filesystem-tools',
    matchedAction: 'allow',
    latencyMs: 3.4,
    request: { params: { name: 'read_text_file', arguments: { path: 'sandbox/notes.txt' } } },
    response: { result: { content: [{ type: 'text', text: 'hello' }] } },
    errorMessage: null
  }

  const initialRule: PolicyRuleRecord = {
    id: 'block-env-path',
    action: 'block',
    toolName: null,
    argumentRegex: null,
    pathRegex: '\\.env$',
    enabled: true,
    createdAt: '2026-12-30T09:00:00.000Z',
    updatedAt: '2026-12-30T09:00:00.000Z'
  }

  const bridge: AgentGateBridge = {
    listSessions: vi.fn(async () => [initialSession]),
    listEvents: vi.fn(async () => [initialEvent]),
    listRules: vi.fn(async () => [initialRule]),
    upsertRule: vi.fn(async () => initialRule),
    deleteRule: vi.fn(async () => true),
    getConnectionCount: vi.fn(async () => 1),
    onToolEvent: (listener) => {
      eventListener = listener
      return () => {
        eventListener = null
      }
    },
    onSessionChange: (listener) => {
      sessionListener = listener
      return () => {
        sessionListener = null
      }
    },
    onSessionEnded: (listener) => {
      endedListener = listener
      return () => {
        endedListener = null
      }
    },
    onConnectionCount: (listener) => {
      countListener = listener
      return () => {
        countListener = null
      }
    }
  }

  return {
    bridge,
    emitEvent: (event) => eventListener?.(event),
    emitSession: (session) => sessionListener?.(session),
    emitEnded: (sessionId) => endedListener?.(sessionId),
    emitCount: (count) => countListener?.(count)
  }
}

describe('useAgentGateStore', () => {
  beforeEach(() => {
    useAgentGateStore.setState({
      activeSection: 'live',
      sessions: [],
      selectedSessionId: null,
      events: [],
      selectedEventId: null,
      rules: [],
      filterMode: 'all',
      searchQuery: '',
      connectedProxies: 0,
      initialized: false
    })
  })

  it('loads initial state and receives live IPC updates', async () => {
    const mock = createMockBridge()
    await useAgentGateStore.getState().loadInitialData(mock.bridge)

    const initialState = useAgentGateStore.getState()
    expect(initialState.initialized).toBe(true)
    expect(initialState.sessions).toHaveLength(1)
    expect(initialState.events).toHaveLength(1)
    expect(initialState.rules).toHaveLength(1)
    expect(initialState.connectedProxies).toBe(1)

    const unsubscribe = useAgentGateStore.getState().subscribeToUpdates(mock.bridge)
    mock.emitEvent({
      id: 2,
      sessionId: 'sess-1',
      createdAt: '2026-12-30T10:00:02.000Z',
      toolName: 'read_text_file',
      decision: 'blocked',
      redacted: false,
      ruleId: 'block-env-path',
      matchedAction: 'block',
      latencyMs: 0,
      request: { arguments: { path: 'sandbox/.env' } },
      response: { error: { code: -32001 } },
      errorMessage: 'Blocked'
    })
    mock.emitEnded('sess-1')
    mock.emitCount(0)

    const updated = useAgentGateStore.getState()
    expect(updated.events).toHaveLength(2)
    expect(updated.events[0].id).toBe(2)
    expect(updated.sessions[0].status).toBe('ended')
    expect(updated.connectedProxies).toBe(0)

    unsubscribe()
  })

  it('filters events by decision, redacted status, search query, and session', () => {
    const sampleEvents: ToolEventRecord[] = [
      {
        id: 1,
        sessionId: 's1',
        createdAt: '2026-12-30T10:00:01.000Z',
        toolName: 'read_text_file',
        decision: 'allowed',
        redacted: true,
        ruleId: 'allow-readonly-filesystem-tools',
        matchedAction: 'allow',
        latencyMs: 4,
        request: { path: 'sandbox/config.json' },
        response: { apiKey: '[REDACTED]' },
        errorMessage: null
      },
      {
        id: 2,
        sessionId: 's2',
        createdAt: '2026-12-30T10:00:02.000Z',
        toolName: 'write_file',
        decision: 'blocked',
        redacted: false,
        ruleId: 'ask-mutating-filesystem-tools',
        matchedAction: 'ask',
        latencyMs: 0,
        request: { path: 'sandbox/notes.txt' },
        response: { error: { code: -32001 } },
        errorMessage: 'Blocked'
      }
    ]

    expect(filterEvents(sampleEvents, 'all', '', null)).toHaveLength(2)
    expect(filterEvents(sampleEvents, 'allowed', '', null)).toHaveLength(1)
    expect(filterEvents(sampleEvents, 'blocked', '', null)).toHaveLength(1)
    expect(filterEvents(sampleEvents, 'redacted', '', null)).toHaveLength(1)
    expect(filterEvents(sampleEvents, 'all', 'config.json', null)).toHaveLength(1)
    expect(filterEvents(sampleEvents, 'all', '', 's2')).toHaveLength(1)
  })
})

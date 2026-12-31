import { beforeEach, describe, expect, it, vi } from 'vitest'
import type {
  AgentGateBridge,
  ApprovalRequestRecord,
  PolicyRuleRecord,
  SessionRecord,
  ToolEventRecord
} from '../../../../shared/types'
import {
  buildHighlightedJsonLines,
  countEventsByFilter,
  filterEvents,
  formatLatency,
  getRemainingApprovalSeconds,
  useAgentGateStore
} from '../useAgentGateStore'

function createMockBridge(): {
  bridge: AgentGateBridge
  emitEvent: (event: ToolEventRecord) => void
  emitSession: (session: SessionRecord) => void
  emitEnded: (sessionId: string) => void
  emitCount: (count: number) => void
  emitApprovalRequired: (approval: ApprovalRequestRecord) => void
  emitApprovalResolved: (approvalId: string) => void
} {
  let eventListener: ((event: ToolEventRecord) => void) | null = null
  let sessionListener: ((session: SessionRecord) => void) | null = null
  let endedListener: ((sessionId: string) => void) | null = null
  let countListener: ((count: number) => void) | null = null
  let approvalReqListener: ((approval: ApprovalRequestRecord) => void) | null = null
  let approvalResListener: ((approvalId: string) => void) | null = null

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
    sortOrder: 0,
    createdAt: '2026-12-30T09:00:00.000Z',
    updatedAt: '2026-12-30T09:00:00.000Z'
  }

  const bridge: AgentGateBridge = {
    listSessions: vi.fn(async () => [initialSession]),
    listEvents: vi.fn(async () => [initialEvent]),
    listRules: vi.fn(async () => [initialRule]),
    upsertRule: vi.fn(async () => initialRule),
    deleteRule: vi.fn(async () => true),
    reorderRules: vi.fn(async () => [initialRule]),
    getConnectionCount: vi.fn(async () => 1),
    copyMcpConfig: vi.fn(async () => '{}'),
    listPendingApprovals: vi.fn(async () => []),
    submitApprovalDecision: vi.fn(async () => true),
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
    },
    onApprovalRequired: (listener) => {
      approvalReqListener = listener
      return () => {
        approvalReqListener = null
      }
    },
    onApprovalResolved: (listener) => {
      approvalResListener = listener
      return () => {
        approvalResListener = null
      }
    }
  }

  return {
    bridge,
    emitEvent: (event) => eventListener?.(event),
    emitSession: (session) => sessionListener?.(session),
    emitEnded: (sessionId) => endedListener?.(sessionId),
    emitCount: (count) => countListener?.(count),
    emitApprovalRequired: (approval) => approvalReqListener?.(approval),
    emitApprovalResolved: (approvalId) => approvalResListener?.(approvalId)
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
      pendingApprovals: [],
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

    expect(countEventsByFilter(sampleEvents, null)).toEqual({
      all: 2,
      allowed: 1,
      blocked: 1,
      redacted: 1
    })
    expect(countEventsByFilter(sampleEvents, 's1')).toEqual({
      all: 1,
      allowed: 1,
      blocked: 0,
      redacted: 1
    })
    expect(formatLatency(12.34)).toBe('12.3 ms')
  })

  it('highlights redacted JSON lines and tokens without mutating unredacted lines', () => {
    const lines = buildHighlightedJsonLines({
      serviceName: 'agentgate-demo',
      apiKey: '[REDACTED]',
      note: 'prefix [REDACTED] suffix'
    })

    const serviceLine = lines.find((line) =>
      line.segments.some((segment) => segment.text.includes('serviceName'))
    )
    expect(serviceLine?.hasRedaction).toBe(false)

    const apiKeyLine = lines.find((line) =>
      line.segments.some((segment) => segment.text.includes('apiKey'))
    )
    expect(apiKeyLine?.hasRedaction).toBe(true)
    expect(apiKeyLine?.segments.some((segment) => segment.redacted)).toBe(true)

    const noteLine = lines.find((line) =>
      line.segments.some((segment) => segment.text.includes('prefix'))
    )
    expect(noteLine?.hasRedaction).toBe(true)
    expect(noteLine?.segments).toEqual([
      { text: '  "note": "prefix ', redacted: false },
      { text: '[REDACTED]', redacted: true },
      { text: ' suffix"', redacted: false }
    ])
  })

  it('manages pending approval queue, countdown, and decision submission', async () => {
    const mock = createMockBridge()
    await useAgentGateStore.getState().loadInitialData(mock.bridge)
    const unsubscribe = useAgentGateStore.getState().subscribeToUpdates(mock.bridge)

    const approvalOne: ApprovalRequestRecord = {
      approvalId: 'app-1',
      sessionId: 'sess-1',
      requestId: 10,
      toolName: 'write_file',
      arguments: { path: 'sandbox/a.txt', content: '[REDACTED]' },
      hasRedactedArgs: true,
      ruleId: 'ask-mutating-filesystem-tools',
      reason: 'Blocked by rule "ask-mutating-filesystem-tools"',
      createdAt: '2026-12-31T09:00:00.000Z',
      expiresAt: '2026-12-31T09:00:45.000Z'
    }
    const approvalTwo: ApprovalRequestRecord = {
      ...approvalOne,
      approvalId: 'app-2',
      requestId: 11,
      hasRedactedArgs: false,
      arguments: { path: 'sandbox/b.txt', content: 'safe' }
    }

    mock.emitApprovalRequired(approvalOne)
    mock.emitApprovalRequired(approvalOne)
    mock.emitApprovalRequired(approvalTwo)
    expect(useAgentGateStore.getState().pendingApprovals).toHaveLength(2)

    expect(
      getRemainingApprovalSeconds(
        '2026-12-31T09:00:45.000Z',
        new Date('2026-12-31T09:00:30.200Z').getTime()
      )
    ).toBe(15)

    const submitted = await useAgentGateStore
      .getState()
      .submitApprovalDecision(
        { approvalId: 'app-1', decision: 'approve', scope: 'once' },
        mock.bridge
      )
    expect(submitted).toBe(true)
    expect(useAgentGateStore.getState().pendingApprovals.map((a) => a.approvalId)).toEqual([
      'app-2'
    ])

    mock.emitApprovalResolved('app-2')
    expect(useAgentGateStore.getState().pendingApprovals).toHaveLength(0)

    await useAgentGateStore
      .getState()
      .upsertRule({ id: 'block-env-path', action: 'block', enabled: true }, mock.bridge)
    expect(mock.bridge.upsertRule).toHaveBeenCalledTimes(1)

    await useAgentGateStore.getState().reorderRules(['block-env-path'], mock.bridge)
    expect(mock.bridge.reorderRules).toHaveBeenCalledWith(['block-env-path'])

    await useAgentGateStore.getState().deleteRule('block-env-path', mock.bridge)
    expect(mock.bridge.deleteRule).toHaveBeenCalledWith('block-env-path')

    unsubscribe()
  })
})

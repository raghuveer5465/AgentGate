import { readFileSync } from 'node:fs'
import { connect, type Socket } from 'node:net'
import { homedir } from 'node:os'
import path from 'node:path'
import { redactValue } from './redactor.ts'

export const DEFAULT_APPROVAL_TIMEOUT_MS = 45000

export interface TelemetryConfig {
  endpoint: string
  token: string
}

export interface SessionTelemetryPayload {
  id: string
  command: string
  args: string[]
  allowedRoots: string[]
  startedAt: string
}

export interface ToolEventTelemetryPayload {
  sessionId: string
  createdAt: string
  toolName: string
  decision: 'allowed' | 'blocked'
  redacted: boolean
  ruleId: string | null
  matchedAction: 'allow' | 'ask' | 'block' | null
  latencyMs: number
  request: unknown
  response: unknown
  errorMessage: string | null
}

export interface ApprovalTelemetryRequest {
  approvalId: string
  sessionId: string
  requestId: string | number
  toolName: string
  arguments: Record<string, unknown>
  hasRedactedArgs: boolean
  ruleId: string
  reason: string
  createdAt: string
  expiresAt: string
}

export interface ApprovalTelemetryOutcome {
  approved: boolean
  decision: 'approve' | 'block' | 'edit'
  cancelled?: boolean
  editedArguments?: Record<string, unknown>
  scope?: 'once' | 'session'
  reason: string
}

export interface TelemetryClient {
  sendSessionStart: (session: SessionTelemetryPayload) => void
  sendToolEvent: (event: ToolEventTelemetryPayload) => void
  requestApproval: (
    request: ApprovalTelemetryRequest,
    timeoutMs?: number
  ) => Promise<ApprovalTelemetryOutcome>
  cancelApproval: (approvalId: string) => void
  close: (sessionId: string) => Promise<void>
}

interface PendingApprovalResolver {
  resolve: (outcome: ApprovalTelemetryOutcome) => void
  timer: ReturnType<typeof setTimeout>
}

const MAX_PENDING_LINES = 250

export function readTelemetryConfig(configPath?: string): TelemetryConfig | null {
  const envEndpoint = process.env.AGENTGATE_IPC_ENDPOINT
  const envToken = process.env.AGENTGATE_IPC_TOKEN
  if (envEndpoint && envToken) {
    return { endpoint: envEndpoint, token: envToken }
  }

  const targetPath =
    configPath ?? process.env.AGENTGATE_IPC_CONFIG ?? path.join(homedir(), '.agentgate', 'ipc.json')

  try {
    const raw = JSON.parse(readFileSync(targetPath, 'utf8')) as Partial<TelemetryConfig>
    if (typeof raw.endpoint === 'string' && typeof raw.token === 'string' && raw.token.length > 0) {
      return { endpoint: raw.endpoint, token: raw.token }
    }
    return null
  } catch {
    return null
  }
}

export function createTelemetryClient(
  options: {
    configPath?: string
    disabled?: boolean
    onRulesSync?: (rules: unknown[]) => void
  } = {}
): TelemetryClient {
  const disconnectedApproval = (reason: string): Promise<ApprovalTelemetryOutcome> =>
    Promise.resolve({
      approved: false,
      decision: 'block',
      reason
    })

  if (options.disabled) {
    return {
      sendSessionStart: () => {},
      sendToolEvent: () => {},
      requestApproval: () => disconnectedApproval('Blocked: AgentGate approval UI is unavailable'),
      cancelApproval: () => {},
      close: async () => {}
    }
  }

  const config = readTelemetryConfig(options.configPath)
  if (!config) {
    return {
      sendSessionStart: () => {},
      sendToolEvent: () => {},
      requestApproval: () =>
        disconnectedApproval('Blocked: AgentGate app is closed or not connected'),
      cancelApproval: () => {},
      close: async () => {}
    }
  }

  let state: 'connecting' | 'connected' | 'disconnected' = 'connecting'
  const pendingLines: string[] = []
  const pendingApprovals = new Map<string, PendingApprovalResolver>()
  let socket: Socket | null = null
  let closed = false
  let inboundBuffer = ''

  const failAllPendingApprovals = (reason: string): void => {
    for (const [approvalId, pending] of pendingApprovals.entries()) {
      clearTimeout(pending.timer)
      pendingApprovals.delete(approvalId)
      pending.resolve({
        approved: false,
        decision: 'block',
        reason
      })
    }
  }

  const flushPending = (): void => {
    if (!socket || state !== 'connected' || !socket.writable) {
      return
    }
    while (pendingLines.length > 0) {
      const line = pendingLines.shift()!
      socket.write(line)
    }
  }

  const enqueueLine = (payload: Record<string, unknown>): void => {
    if (closed || state === 'disconnected') {
      return
    }
    const line = JSON.stringify(redactValue(payload)) + '\n'
    if (state === 'connected' && socket && socket.writable) {
      socket.write(line)
      return
    }
    if (pendingLines.length < MAX_PENDING_LINES) {
      pendingLines.push(line)
    }
  }

  const handleServerLine = (line: string): void => {
    let parsed: unknown
    try {
      parsed = JSON.parse(line)
    } catch {
      return
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return
    }
    const record = parsed as Record<string, unknown>
    if (record.type === 'rules_sync' && Array.isArray(record.rules)) {
      options.onRulesSync?.(record.rules)
      return
    }
    if (record.type !== 'approval_decision' || typeof record.approvalId !== 'string') {
      return
    }
    const pending = pendingApprovals.get(record.approvalId)
    if (!pending) {
      return
    }
    clearTimeout(pending.timer)
    pendingApprovals.delete(record.approvalId)

    const decision = record.decision
    if (decision === 'approve') {
      pending.resolve({
        approved: true,
        decision: 'approve',
        scope: record.scope === 'session' ? 'session' : 'once',
        reason: typeof record.reason === 'string' ? record.reason : 'Approved by user'
      })
      return
    }

    if (
      decision === 'edit' &&
      typeof record.editedArguments === 'object' &&
      record.editedArguments !== null &&
      !Array.isArray(record.editedArguments)
    ) {
      pending.resolve({
        approved: true,
        decision: 'edit',
        editedArguments: record.editedArguments as Record<string, unknown>,
        scope: 'once',
        reason: typeof record.reason === 'string' ? record.reason : 'Approved with edited arguments'
      })
      return
    }

    pending.resolve({
      approved: false,
      decision: 'block',
      reason: typeof record.reason === 'string' ? record.reason : 'User denied tool call'
    })
  }

  try {
    socket = connect(config.endpoint)
    socket.setEncoding('utf8')
    socket.unref()
  } catch {
    state = 'disconnected'
    socket = null
  }

  if (socket) {
    socket.once('connect', () => {
      if (closed || !socket) {
        return
      }
      state = 'connected'
      socket.write(JSON.stringify({ type: 'auth', token: config.token }) + '\n')
      flushPending()
    })

    socket.on('data', (chunk: string) => {
      inboundBuffer += chunk
      const lines = inboundBuffer.split('\n')
      inboundBuffer = lines.pop() ?? ''
      for (const rawLine of lines) {
        const line = rawLine.replace(/\r$/, '').trim()
        if (line.length > 0) {
          handleServerLine(line)
        }
      }
    })

    socket.on('error', () => {
      state = 'disconnected'
      pendingLines.length = 0
      failAllPendingApprovals('Blocked: connection to AgentGate app was lost')
      socket?.destroy()
      socket = null
    })

    socket.on('close', () => {
      state = 'disconnected'
      pendingLines.length = 0
      failAllPendingApprovals('Blocked: connection to AgentGate app closed')
      socket = null
    })
  }

  const waitForInitialConnect = async (): Promise<void> => {
    if (state !== 'connecting' || !socket) {
      return
    }
    await new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, 250)
      timer.unref()
      socket?.once('connect', () => {
        clearTimeout(timer)
        resolve()
      })
      socket?.once('error', () => {
        clearTimeout(timer)
        resolve()
      })
      socket?.once('close', () => {
        clearTimeout(timer)
        resolve()
      })
    })
  }

  return {
    sendSessionStart: (session) => {
      enqueueLine({ type: 'session_start', session })
    },
    sendToolEvent: (event) => {
      enqueueLine({ type: 'tool_event', event })
    },
    requestApproval: async (request, timeoutMs = DEFAULT_APPROVAL_TIMEOUT_MS) => {
      if (state === 'connecting') {
        await waitForInitialConnect()
      }
      if (closed || state !== 'connected' || !socket || !socket.writable) {
        return {
          approved: false,
          decision: 'block',
          reason: 'Blocked: AgentGate app is closed or not connected'
        }
      }

      return new Promise<ApprovalTelemetryOutcome>((resolve) => {
        const timer = setTimeout(() => {
          pendingApprovals.delete(request.approvalId)
          if (state === 'connected' && socket && socket.writable) {
            enqueueLine({ type: 'approval_expired', approvalId: request.approvalId })
          }
          resolve({
            approved: false,
            decision: 'block',
            reason: `Blocked: approval timed out after ${Math.round(timeoutMs / 1000)}s without user response`
          })
        }, timeoutMs)
        timer.unref()

        pendingApprovals.set(request.approvalId, { resolve, timer })
        enqueueLine({ type: 'approval_required', approval: request })
      })
    },
    cancelApproval: (approvalId) => {
      const pending = pendingApprovals.get(approvalId)
      if (!pending) {
        return
      }
      clearTimeout(pending.timer)
      pendingApprovals.delete(approvalId)
      if (state === 'connected' && socket && socket.writable) {
        enqueueLine({ type: 'approval_expired', approvalId })
      }
      pending.resolve({
        approved: false,
        decision: 'block',
        cancelled: true,
        reason: 'Cancelled: client cancelled request while awaiting approval'
      })
    },
    close: async (sessionId) => {
      if (closed) {
        return
      }
      if (state === 'connecting' && socket) {
        await waitForInitialConnect()
      }

      failAllPendingApprovals('Blocked: proxy session closed')

      if (state === 'connected' && socket && socket.writable) {
        enqueueLine({
          type: 'session_end',
          sessionId,
          endedAt: new Date().toISOString()
        })
        closed = true
        await new Promise<void>((resolve) => {
          const timer = setTimeout(() => {
            socket?.destroy()
            resolve()
          }, 250)
          timer.unref()
          socket?.end(() => {
            clearTimeout(timer)
            resolve()
          })
        })
        return
      }

      closed = true
      pendingLines.length = 0
      socket?.destroy()
      socket = null
    }
  }
}

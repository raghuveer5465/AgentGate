import { readFileSync } from 'node:fs'
import { connect, type Socket } from 'node:net'
import { homedir } from 'node:os'
import path from 'node:path'
import { redactValue } from './redactor.ts'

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

export interface TelemetryClient {
  sendSessionStart: (session: SessionTelemetryPayload) => void
  sendToolEvent: (event: ToolEventTelemetryPayload) => void
  close: (sessionId: string) => Promise<void>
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
  } = {}
): TelemetryClient {
  if (options.disabled) {
    return {
      sendSessionStart: () => {},
      sendToolEvent: () => {},
      close: async () => {}
    }
  }

  const config = readTelemetryConfig(options.configPath)
  if (!config) {
    return {
      sendSessionStart: () => {},
      sendToolEvent: () => {},
      close: async () => {}
    }
  }

  let state: 'connecting' | 'connected' | 'disconnected' = 'connecting'
  const pendingLines: string[] = []
  let socket: Socket | null = null
  let closed = false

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

  try {
    socket = connect(config.endpoint)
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

    socket.on('error', () => {
      state = 'disconnected'
      pendingLines.length = 0
      socket?.destroy()
      socket = null
    })

    socket.on('close', () => {
      state = 'disconnected'
      pendingLines.length = 0
      socket = null
    })
  }

  return {
    sendSessionStart: (session) => {
      enqueueLine({ type: 'session_start', session })
    },
    sendToolEvent: (event) => {
      enqueueLine({ type: 'tool_event', event })
    },
    close: async (sessionId) => {
      if (closed) {
        return
      }
      if (state === 'connecting' && socket) {
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, 150)
          timer.unref()
          socket?.once('connect', () => {
            clearTimeout(timer)
            resolve()
          })
          socket?.once('error', () => {
            clearTimeout(timer)
            resolve()
          })
        })
      }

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

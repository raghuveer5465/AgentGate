import { randomBytes, timingSafeEqual } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server, type Socket } from 'node:net'
import { homedir, tmpdir } from 'node:os'
import path from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import {
  endSession,
  insertToolEvent,
  upsertSession,
  type CreateSessionInput,
  type CreateToolEventInput,
  type SessionRecord,
  type ToolEventRecord
} from './db'

export interface IpcConnectionConfig {
  endpoint: string
  token: string
  pid: number
}

export interface TelemetryServerOptions {
  endpoint?: string
  configPath?: string
  token?: string
  onSessionChange?: (session: SessionRecord) => void
  onSessionEnded?: (sessionId: string) => void
  onToolEvent?: (event: ToolEventRecord) => void
  onConnectionCountChange?: (count: number) => void
  onUnauthorized?: () => void
}

export interface TelemetryServerHandle {
  endpoint: string
  configPath: string
  token: string
  getConnectedCount: () => number
  close: () => Promise<void>
}

export function getDefaultIpcEndpoint(): string {
  if (process.platform === 'win32') {
    return '\\\\.\\pipe\\agentgate-events'
  }
  return path.join(tmpdir(), 'agentgate-events.sock')
}

export function getDefaultIpcConfigPath(): string {
  return process.env.AGENTGATE_IPC_CONFIG || path.join(homedir(), '.agentgate', 'ipc.json')
}

function tokensMatch(provided: string, expected: string): boolean {
  const providedBuf = Buffer.from(provided, 'utf8')
  const expectedBuf = Buffer.from(expected, 'utf8')
  if (providedBuf.length !== expectedBuf.length) {
    return false
  }
  return timingSafeEqual(providedBuf, expectedBuf)
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function handleAuthenticatedMessage(
  db: DatabaseSync,
  message: Record<string, unknown>,
  options: TelemetryServerOptions
): void {
  const type = message.type
  if (type === 'session_start' && isRecord(message.session)) {
    const raw = message.session
    if (typeof raw.id !== 'string' || typeof raw.command !== 'string') {
      return
    }
    const input: CreateSessionInput = {
      id: raw.id,
      command: raw.command,
      args: Array.isArray(raw.args)
        ? raw.args.filter((v): v is string => typeof v === 'string')
        : [],
      allowedRoots: Array.isArray(raw.allowedRoots)
        ? raw.allowedRoots.filter((v): v is string => typeof v === 'string')
        : [],
      startedAt: typeof raw.startedAt === 'string' ? raw.startedAt : undefined
    }
    const stored = upsertSession(db, input)
    options.onSessionChange?.(stored)
    return
  }

  if (type === 'session_end' && typeof message.sessionId === 'string') {
    const endedAt = typeof message.endedAt === 'string' ? message.endedAt : undefined
    endSession(db, message.sessionId, endedAt)
    options.onSessionEnded?.(message.sessionId)
    return
  }

  if (type === 'tool_event' && isRecord(message.event)) {
    const raw = message.event
    if (
      typeof raw.sessionId !== 'string' ||
      typeof raw.toolName !== 'string' ||
      (raw.decision !== 'allowed' && raw.decision !== 'blocked') ||
      typeof raw.latencyMs !== 'number'
    ) {
      return
    }
    const matchedAction =
      raw.matchedAction === 'allow' || raw.matchedAction === 'ask' || raw.matchedAction === 'block'
        ? raw.matchedAction
        : null
    const input: CreateToolEventInput = {
      sessionId: raw.sessionId,
      createdAt: typeof raw.createdAt === 'string' ? raw.createdAt : undefined,
      toolName: raw.toolName,
      decision: raw.decision,
      redacted: typeof raw.redacted === 'boolean' ? raw.redacted : undefined,
      ruleId: typeof raw.ruleId === 'string' ? raw.ruleId : null,
      matchedAction,
      latencyMs: raw.latencyMs,
      request: raw.request ?? null,
      response: raw.response ?? null,
      errorMessage: typeof raw.errorMessage === 'string' ? raw.errorMessage : null
    }
    const stored = insertToolEvent(db, input)
    options.onToolEvent?.(stored)
  }
}

export async function startTelemetryServer(
  db: DatabaseSync,
  options: TelemetryServerOptions = {}
): Promise<TelemetryServerHandle> {
  const endpoint = options.endpoint ?? getDefaultIpcEndpoint()
  const configPath = options.configPath ?? getDefaultIpcConfigPath()
  const token = options.token ?? randomBytes(32).toString('hex')

  if (process.platform !== 'win32' && existsSync(endpoint)) {
    try {
      rmSync(endpoint, { force: true })
    } catch {
      rmSync(endpoint, { force: true })
    }
  }

  const activeSockets = new Set<Socket>()
  const authenticatedSockets = new Set<Socket>()

  const notifyCount = (): void => {
    options.onConnectionCountChange?.(authenticatedSockets.size)
  }

  const server: Server = createServer((socket) => {
    activeSockets.add(socket)
    let authenticated = false
    let buffer = ''

    const authTimer = setTimeout(() => {
      if (!authenticated) {
        options.onUnauthorized?.()
        socket.destroy()
      }
    }, 2000)
    authTimer.unref()

    const cleanupSocket = (): void => {
      clearTimeout(authTimer)
      activeSockets.delete(socket)
      if (authenticatedSockets.delete(socket)) {
        notifyCount()
      }
    }

    socket.setEncoding('utf8')
    socket.on('error', () => {
      cleanupSocket()
    })
    socket.on('close', cleanupSocket)

    socket.on('data', (chunk: string) => {
      buffer += chunk
      const lines = buffer.split('\n')
      buffer = lines.pop() ?? ''

      for (const rawLine of lines) {
        const line = rawLine.replace(/\r$/, '').trim()
        if (line.length === 0) {
          continue
        }
        let parsed: unknown
        try {
          parsed = JSON.parse(line)
        } catch {
          if (!authenticated) {
            options.onUnauthorized?.()
          }
          socket.destroy()
          return
        }
        if (!isRecord(parsed)) {
          if (!authenticated) {
            options.onUnauthorized?.()
          }
          socket.destroy()
          return
        }

        if (!authenticated) {
          if (
            parsed.type !== 'auth' ||
            typeof parsed.token !== 'string' ||
            !tokensMatch(parsed.token, token)
          ) {
            options.onUnauthorized?.()
            socket.destroy()
            return
          }
          authenticated = true
          clearTimeout(authTimer)
          authenticatedSockets.add(socket)
          notifyCount()
          continue
        }

        handleAuthenticatedMessage(db, parsed, options)
      }
    })
  })

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(endpoint, () => {
      server.removeListener('error', reject)
      resolve()
    })
  })

  mkdirSync(path.dirname(configPath), { recursive: true })
  const configPayload: IpcConnectionConfig = {
    endpoint,
    token,
    pid: process.pid
  }
  writeFileSync(configPath, JSON.stringify(configPayload, null, 2) + '\n', { mode: 0o600 })

  const close = async (): Promise<void> => {
    for (const socket of activeSockets) {
      socket.destroy()
    }
    activeSockets.clear()
    authenticatedSockets.clear()
    notifyCount()

    await new Promise<void>((resolve) => {
      server.close(() => resolve())
    })

    try {
      if (existsSync(configPath)) {
        const existing = JSON.parse(
          readFileSync(configPath, 'utf8')
        ) as Partial<IpcConnectionConfig>
        if (existing.pid === process.pid) {
          rmSync(configPath, { force: true })
        }
      }
    } catch {
      return
    }
  }

  return {
    endpoint,
    configPath,
    token,
    getConnectedCount: () => authenticatedSockets.size,
    close
  }
}

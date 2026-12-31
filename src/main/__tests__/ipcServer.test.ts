import { mkdtempSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import path from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { listSessions, listToolEvents, openDatabase } from '../db'
import { startTelemetryServer, type TelemetryServerHandle } from '../ipcServer'

function getTestEndpoint(name: string): string {
  const unique = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\agentgate-test-${name}-${unique}`
  }
  return path.join(tmpdir(), `agentgate-test-${name}-${unique}.sock`)
}

describe('authenticated telemetry IPC server', () => {
  let tempDir: string
  let db: DatabaseSync
  let server: TelemetryServerHandle

  beforeEach(async () => {
    tempDir = mkdtempSync(path.join(tmpdir(), 'agentgate-ipc-'))
    db = openDatabase(path.join(tempDir, 'agentgate.db'))
    server = await startTelemetryServer(db, {
      endpoint: getTestEndpoint('ipc'),
      configPath: path.join(tempDir, 'ipc.json')
    })
  })

  afterEach(async () => {
    await server.close()
    db.close()
    rmSync(tempDir, { recursive: true, force: true })
  })

  it('rejects unauthenticated senders and stores nothing', async () => {
    const socket = connect(server.endpoint)
    const receivedLines: string[] = []
    socket.setEncoding('utf8')
    socket.on('data', (chunk: string) => {
      receivedLines.push(...chunk.split('\n').filter((line) => line.trim().length > 0))
    })
    await new Promise<void>((resolve) => socket.once('connect', () => resolve()))

    socket.write(JSON.stringify({ type: 'auth', token: 'wrong-token' }) + '\n')
    socket.write(
      JSON.stringify({
        type: 'tool_event',
        event: {
          sessionId: 'evil-session',
          toolName: 'read_text_file',
          decision: 'allowed',
          latencyMs: 1,
          request: {},
          response: {}
        }
      }) + '\n'
    )

    await new Promise<void>((resolve) => {
      socket.once('close', () => resolve())
      setTimeout(() => {
        socket.destroy()
        resolve()
      }, 500)
    })

    expect(listSessions(db)).toHaveLength(0)
    expect(listToolEvents(db)).toHaveLength(0)
  })

  it('rejects messages sent before an auth frame', async () => {
    const socket = connect(server.endpoint)
    const receivedLines: string[] = []
    socket.setEncoding('utf8')
    socket.on('data', (chunk: string) => {
      receivedLines.push(...chunk.split('\n').filter((line) => line.trim().length > 0))
    })
    await new Promise<void>((resolve) => socket.once('connect', () => resolve()))

    socket.write(
      JSON.stringify({
        type: 'session_start',
        session: { id: 'unauth-sess', command: 'node', args: [], allowedRoots: [] }
      }) + '\n'
    )

    await new Promise<void>((resolve) => {
      socket.once('close', () => resolve())
      setTimeout(() => {
        socket.destroy()
        resolve()
      }, 500)
    })

    expect(listSessions(db)).toHaveLength(0)
  })

  it('accepts authenticated senders, updates counts, and redacts stored events', async () => {
    const counts: number[] = []
    await server.close()
    server = await startTelemetryServer(db, {
      endpoint: getTestEndpoint('auth'),
      configPath: path.join(tempDir, 'ipc.json'),
      onConnectionCountChange: (count) => counts.push(count)
    })

    const socket = connect(server.endpoint)
    const receivedLines: string[] = []
    socket.setEncoding('utf8')
    socket.on('data', (chunk: string) => {
      receivedLines.push(...chunk.split('\n').filter((line) => line.trim().length > 0))
    })
    await new Promise<void>((resolve) => socket.once('connect', () => resolve()))

    socket.write(JSON.stringify({ type: 'auth', token: server.token }) + '\n')
    socket.write(
      JSON.stringify({
        type: 'session_start',
        session: {
          id: 'auth-sess-1',
          command: 'node',
          args: ['server.js'],
          allowedRoots: ['sandbox']
        }
      }) + '\n'
    )
    socket.write(
      JSON.stringify({
        type: 'tool_event',
        event: {
          sessionId: 'auth-sess-1',
          toolName: 'read_text_file',
          decision: 'allowed',
          latencyMs: 5.5,
          request: { arguments: { apiKey: 'sk-should-redact-123456' } },
          response: { content: [{ type: 'text', text: 'Bearer supersecrettokenvalue' }] }
        }
      }) + '\n'
    )
    socket.write(JSON.stringify({ type: 'session_end', sessionId: 'auth-sess-1' }) + '\n')

    await new Promise((resolve) => setTimeout(resolve, 150))
    socket.end()
    await new Promise<void>((resolve) => socket.once('close', () => resolve()))

    const sessions = listSessions(db)
    expect(sessions).toHaveLength(1)
    expect(sessions[0].status).toBe('ended')

    const events = listToolEvents(db, { sessionId: 'auth-sess-1' })
    expect(events).toHaveLength(1)
    expect(events[0].redacted).toBe(true)
    expect(JSON.stringify(events[0].request)).not.toContain('sk-should-redact')
    expect(JSON.stringify(events[0].response)).not.toContain('supersecrettokenvalue')
    expect(counts).toContain(1)
    expect(counts.at(-1)).toBe(0)
    expect(receivedLines.some((line) => JSON.parse(line).type === 'rules_sync')).toBe(true)
  })
})

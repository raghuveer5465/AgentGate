import { spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import type { DatabaseSync } from 'node:sqlite'
import { listSessions, listToolEvents, openDatabase } from '../../main/db.ts'
import { startTelemetryServer, type TelemetryServerHandle } from '../../main/ipcServer.ts'
import { runRapidProxyStress } from '../../../scripts/stress-proxy.ts'

function getTestEndpoint(name: string): string {
  const unique = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\agentgate-proxy-test-${name}-${unique}`
  }
  return path.join(tmpdir(), `agentgate-proxy-test-${name}-${unique}.sock`)
}

function runProxySession(
  ipcConfigPath: string,
  requests: Array<Record<string, unknown>>,
  expectedResponseIds: number[]
): Promise<{ exitCode: number | null; stdoutLines: string[] }> {
  return new Promise((resolve) => {
    const sandboxDir = path.resolve('sandbox')
    const proxy = spawn(
      process.execPath,
      [
        path.resolve('src', 'proxy', 'cli.ts'),
        '--',
        process.execPath,
        path.resolve(
          'node_modules',
          '@modelcontextprotocol',
          'server-filesystem',
          'dist',
          'index.js'
        ),
        sandboxDir
      ],
      {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: {
          ...process.env,
          AGENTGATE_IPC_CONFIG: ipcConfigPath
        }
      }
    )

    const stdoutLines: string[] = []
    const seenIds = new Set<number>()
    let stdoutBuf = ''
    let settledInput = false

    const maybeCloseInput = (): void => {
      if (settledInput) {
        return
      }
      if (expectedResponseIds.every((id) => seenIds.has(id))) {
        settledInput = true
        proxy.stdin.end()
      }
    }

    proxy.stdout.setEncoding('utf8')
    proxy.stdout.on('data', (chunk: string) => {
      stdoutBuf += chunk
      const parts = stdoutBuf.split('\n')
      stdoutBuf = parts.pop() ?? ''
      for (const part of parts) {
        const trimmed = part.trim()
        if (trimmed.length > 0) {
          stdoutLines.push(trimmed)
          try {
            const parsed = JSON.parse(trimmed) as { id?: number }
            if (typeof parsed.id === 'number') {
              seenIds.add(parsed.id)
              maybeCloseInput()
            }
          } catch {
            continue
          }
        }
      }
    })

    ;(async () => {
      for (const msg of requests) {
        proxy.stdin.write(JSON.stringify(msg) + '\n')
        await new Promise((r) => setTimeout(r, 50))
      }
      maybeCloseInput()
      setTimeout(() => {
        if (!settledInput) {
          settledInput = true
          proxy.stdin.end()
        }
      }, 5000).unref()
    })()

    proxy.once('exit', (exitCode) => {
      resolve({ exitCode, stdoutLines })
    })
  })
}

describe('proxy telemetry integration', () => {
  let tempDir: string
  let db: DatabaseSync
  let server: TelemetryServerHandle

  beforeEach(async () => {
    tempDir = mkdtempSync(path.join(tmpdir(), 'agentgate-telemetry-'))
    db = openDatabase(path.join(tempDir, 'agentgate.db'))
    server = await startTelemetryServer(db, {
      endpoint: getTestEndpoint('telemetry'),
      configPath: path.join(tempDir, 'ipc.json')
    })
  })

  afterEach(async () => {
    await server.close()
    db.close()
    rmSync(tempDir, { recursive: true, force: true })
  })

  it('enforces rules without waiting or crashing when the app is closed', async () => {
    await server.close()
    const missingConfig = path.join(tempDir, 'missing-ipc.json')
    const sandboxDir = path.resolve('sandbox')
    const initReq = JSON.parse(
      readFileSync(path.resolve('samples', 'initialize.request.json'), 'utf8')
    )

    const result = await runProxySession(
      missingConfig,
      [
        initReq,
        { jsonrpc: '2.0', method: 'notifications/initialized' },
        {
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'read_text_file',
            arguments: { path: path.join(sandboxDir, 'notes.txt') }
          }
        },
        {
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'read_text_file', arguments: { path: path.join(sandboxDir, '.env') } }
        }
      ],
      [1, 2, 3]
    )

    expect(result.exitCode).toBe(0)
    const parsed = result.stdoutLines.map(
      (line) => JSON.parse(line) as { id: number; result?: unknown; error?: { code: number } }
    )
    expect(parsed.find((m) => m.id === 2)?.result).toBeDefined()
    expect(parsed.find((m) => m.id === 3)?.error?.code).toBe(-32001)
  }, 15000)

  it('streams redacted session and tool events to the main process SQLite database', async () => {
    const sandboxDir = path.resolve('sandbox')
    const initReq = JSON.parse(
      readFileSync(path.resolve('samples', 'initialize.request.json'), 'utf8')
    )
    const configReq = JSON.parse(
      readFileSync(path.resolve('samples', 'tools-call-read-config.request.json'), 'utf8')
    )

    const result = await runProxySession(
      server.configPath,
      [
        initReq,
        { jsonrpc: '2.0', method: 'notifications/initialized' },
        configReq,
        {
          jsonrpc: '2.0',
          id: 9,
          method: 'tools/call',
          params: { name: 'read_text_file', arguments: { path: path.join(sandboxDir, '.env') } }
        }
      ],
      [1, 5, 9]
    )

    expect(result.exitCode).toBe(0)

    const sessions = listSessions(db)
    expect(sessions).toHaveLength(1)
    expect(sessions[0].status).toBe('ended')

    const events = listToolEvents(db, { sessionId: sessions[0].id })
    expect(events).toHaveLength(2)

    const blockedEvent = events.find((e) => e.decision === 'blocked')
    expect(blockedEvent?.ruleId).toBe('block-env-path')

    const allowedEvent = events.find((e) => e.decision === 'allowed')
    expect(allowedEvent?.redacted).toBe(true)
    expect(JSON.stringify(allowedEvent?.response)).not.toContain('sk-demo-')
  }, 15000)

  it('captures all 30 rapid calls without loss and preserves history across restart', async () => {
    const dbPath = path.join(tempDir, 'agentgate.db')
    const summary = await runRapidProxyStress({
      count: 30,
      ipcConfigPath: server.configPath
    })

    expect(summary.exitCode).toBe(0)
    expect(summary.totalSent).toBe(30)
    expect(summary.totalReceived).toBe(30)
    expect(summary.allowed).toBe(18)
    expect(summary.blocked).toBe(12)
    expect(summary.redacted).toBe(6)
    expect(summary.rawSecretsLeaked).toBe(0)

    await server.close()
    db.close()

    db = openDatabase(dbPath)
    server = await startTelemetryServer(db, {
      endpoint: getTestEndpoint('restart'),
      configPath: path.join(tempDir, 'ipc.json')
    })

    const sessionsAfterRestart = listSessions(db)
    expect(sessionsAfterRestart).toHaveLength(1)
    expect(sessionsAfterRestart[0].status).toBe('ended')

    const eventsAfterRestart = listToolEvents(db, {
      sessionId: sessionsAfterRestart[0].id,
      limit: 100
    })
    expect(eventsAfterRestart).toHaveLength(30)
    expect(eventsAfterRestart.filter((event) => event.decision === 'allowed')).toHaveLength(18)
    expect(eventsAfterRestart.filter((event) => event.decision === 'blocked')).toHaveLength(12)
    expect(eventsAfterRestart.filter((event) => event.redacted)).toHaveLength(6)
    expect(JSON.stringify(eventsAfterRestart)).not.toContain('sk-demo-')
  }, 20000)
})

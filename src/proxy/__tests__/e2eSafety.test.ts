import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { PassThrough } from 'node:stream'
import type { DatabaseSync } from 'node:sqlite'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { listToolEvents, openDatabase } from '../../main/db.ts'
import { startTelemetryServer, type TelemetryServerHandle } from '../../main/ipcServer.ts'
import type { ApprovalRequestRecord } from '../../shared/types.ts'
import { startStdioProxy } from '../proxy.ts'
import { DEFAULT_RULES } from '../rules.ts'

function getTestEndpoint(name: string): string {
  const unique = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\agentgate-e2e-${name}-${unique}`
  }
  return path.join(tmpdir(), `agentgate-e2e-${name}-${unique}.sock`)
}

function createIo(): {
  input: PassThrough
  output: PassThrough
  errorOutput: PassThrough
  responses: Array<Record<string, unknown>>
  stderrChunks: string[]
} {
  const input = new PassThrough()
  const output = new PassThrough()
  const errorOutput = new PassThrough()
  const responses: Array<Record<string, unknown>> = []
  const stderrChunks: string[] = []
  let buffer = ''

  output.setEncoding('utf8')
  output.on('data', (chunk: string) => {
    buffer += chunk
    const lines = buffer.split('\n')
    buffer = lines.pop() ?? ''
    for (const line of lines) {
      const trimmed = line.trim()
      if (trimmed.length > 0) {
        responses.push(JSON.parse(trimmed) as Record<string, unknown>)
      }
    }
  })

  errorOutput.setEncoding('utf8')
  errorOutput.on('data', (chunk: string) => {
    stderrChunks.push(chunk)
  })

  return { input, output, errorOutput, responses, stderrChunks }
}

async function waitFor(predicate: () => boolean, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error('Timed out waiting for condition')
    }
    await new Promise((resolve) => setTimeout(resolve, 20))
  }
}

describe('end-to-end deletion, overwrite, and secret leak safety', () => {
  let tempDir: string
  let sandboxDir: string
  let outsideDir: string
  let db: DatabaseSync
  let server: TelemetryServerHandle
  let approvals: ApprovalRequestRecord[]

  beforeEach(async () => {
    tempDir = mkdtempSync(path.join(tmpdir(), 'agentgate-e2e-'))
    sandboxDir = mkdtempSync(path.join(tmpdir(), 'agentgate-e2e-sandbox-'))
    outsideDir = mkdtempSync(path.join(tmpdir(), 'agentgate-e2e-outside-'))
    approvals = []
    db = openDatabase(path.join(tempDir, 'agentgate.db'))
    server = await startTelemetryServer(db, {
      endpoint: getTestEndpoint('safety'),
      configPath: path.join(tempDir, 'ipc.json'),
      onApprovalRequired: (approval) => approvals.push(approval)
    })
  })

  afterEach(async () => {
    await server.close()
    db.close()
    rmSync(tempDir, { recursive: true, force: true })
    rmSync(sandboxDir, { recursive: true, force: true })
    rmSync(outsideDir, { recursive: true, force: true })
  })

  it('protects deletion, blocks [REDACTED] overwrites, and prevents secret leaks end-to-end', async () => {
    const deletableFile = path.join(sandboxDir, 'deletable.txt')
    const envFile = path.join(sandboxDir, '.env')
    const configFile = path.join(sandboxDir, 'config.json')
    const outsideFile = path.join(outsideDir, 'host.txt')

    writeFileSync(deletableFile, 'keep me until approved')
    writeFileSync(envFile, 'OPENAI_API_KEY=sk-env-secret-9999999999')
    writeFileSync(
      configFile,
      JSON.stringify({ serviceName: 'demo', apiKey: 'sk-demo-fake99887766554433221100' }, null, 2)
    )
    writeFileSync(outsideFile, 'outside host file')

    const io = createIo()
    const proxyPromise = startStdioProxy({
      command: process.execPath,
      args: [
        path.resolve(
          'node_modules',
          '@modelcontextprotocol',
          'server-filesystem',
          'dist',
          'index.js'
        ),
        '--allow-unconfirmed-delete',
        sandboxDir
      ],
      allowedRoots: [sandboxDir],
      rules: DEFAULT_RULES,
      ipcConfigPath: server.configPath,
      approvalTimeoutMs: 10000,
      input: io.input,
      output: io.output,
      errorOutput: io.errorOutput
    })

    const initReq = JSON.parse(
      readFileSync(path.resolve('samples', 'initialize.request.json'), 'utf8')
    )
    io.input.write(JSON.stringify(initReq) + '\n')
    await waitFor(() => io.responses.some((msg) => msg.id === 1))
    io.input.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n')

    io.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 101,
        method: 'tools/call',
        params: { name: 'delete_file', arguments: { path: envFile } }
      }) + '\n'
    )
    io.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 102,
        method: 'tools/call',
        params: { name: 'delete_file', arguments: { path: outsideFile } }
      }) + '\n'
    )
    await waitFor(
      () => io.responses.some((msg) => msg.id === 101) && io.responses.some((msg) => msg.id === 102)
    )
    expect(approvals).toHaveLength(0)
    expect(existsSync(envFile)).toBe(true)
    expect(existsSync(outsideFile)).toBe(true)

    io.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 103,
        method: 'tools/call',
        params: { name: 'delete_file', arguments: { path: deletableFile } }
      }) + '\n'
    )
    await waitFor(() => approvals.length === 1)
    expect(
      server.resolveApproval({
        approvalId: approvals[0].approvalId,
        decision: 'block',
        reason: 'User denied tool call "delete_file"'
      })
    ).toBe(true)
    await waitFor(() => io.responses.some((msg) => msg.id === 103))
    expect(existsSync(deletableFile)).toBe(true)

    io.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 104,
        method: 'tools/call',
        params: { name: 'delete_file', arguments: { path: deletableFile } }
      }) + '\n'
    )
    await waitFor(() => approvals.length === 2)
    expect(
      server.resolveApproval({
        approvalId: approvals[1].approvalId,
        decision: 'approve',
        scope: 'once'
      })
    ).toBe(true)
    await waitFor(() => io.responses.some((msg) => msg.id === 104))
    expect(existsSync(deletableFile)).toBe(false)

    io.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 105,
        method: 'tools/call',
        params: { name: 'read_text_file', arguments: { path: configFile } }
      }) + '\n'
    )
    await waitFor(() => io.responses.some((msg) => msg.id === 105))
    const configResp = io.responses.find((msg) => msg.id === 105) as {
      result: { content: Array<{ text: string }> }
    }
    expect(JSON.parse(configResp.result.content[0].text).apiKey).toBe('[REDACTED]')

    io.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 106,
        method: 'tools/call',
        params: {
          name: 'write_file',
          arguments: {
            path: configFile,
            content: configResp.result.content[0].text
          }
        }
      }) + '\n'
    )
    io.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 107,
        method: 'tools/call',
        params: {
          name: 'edit_file',
          arguments: {
            path: configFile,
            edits: [{ oldText: 'demo', newText: '[REDACTED]' }]
          }
        }
      }) + '\n'
    )
    await waitFor(
      () => io.responses.some((msg) => msg.id === 106) && io.responses.some((msg) => msg.id === 107)
    )
    expect(approvals).toHaveLength(2)
    expect(JSON.parse(readFileSync(configFile, 'utf8')).apiKey).toBe(
      'sk-demo-fake99887766554433221100'
    )

    io.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 108,
        method: 'tools/call',
        params: {
          name: 'write_file',
          arguments: {
            path: path.join(sandboxDir, 'new-secret.txt'),
            content: 'API_KEY=sk-live-secretvalue123456'
          }
        }
      }) + '\n'
    )
    await waitFor(() => approvals.length === 3)
    expect(approvals[2].hasRedactedArgs).toBe(true)
    expect(JSON.stringify(approvals[2].arguments)).not.toContain('sk-live-secretvalue123456')
    expect(
      server.resolveApproval({
        approvalId: approvals[2].approvalId,
        decision: 'approve',
        scope: 'once'
      })
    ).toBe(true)
    await waitFor(() => io.responses.some((msg) => msg.id === 108))

    io.input.end()
    expect(await proxyPromise).toBe(0)

    const allStderr = io.stderrChunks.join('')
    const allStdout = JSON.stringify(io.responses)
    const allDbEvents = listToolEvents(db)
    const allDbText = JSON.stringify(allDbEvents)

    for (const secret of [
      'sk-env-secret-9999999999',
      'sk-demo-fake99887766554433221100',
      'sk-live-secretvalue123456'
    ]) {
      expect(allStderr).not.toContain(secret)
      expect(allStdout).not.toContain(secret)
      expect(allDbText).not.toContain(secret)
    }
  }, 20000)
})

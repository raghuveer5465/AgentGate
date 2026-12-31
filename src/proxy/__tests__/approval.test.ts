import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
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
import { DEFAULT_APPROVAL_TIMEOUT_MS } from '../telemetry.ts'

function getTestEndpoint(name: string): string {
  const unique = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\agentgate-approval-${name}-${unique}`
  }
  return path.join(tmpdir(), `agentgate-approval-${name}-${unique}.sock`)
}

function createProxyStreams(): {
  input: PassThrough
  output: PassThrough
  errorOutput: PassThrough
  responses: Array<Record<string, unknown>>
} {
  const input = new PassThrough()
  const output = new PassThrough()
  const errorOutput = new PassThrough()
  const responses: Array<Record<string, unknown>> = []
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

  return { input, output, errorOutput, responses }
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

describe('ask approval hold, timeout, and disconnect behavior', () => {
  let tempDir: string
  let db: DatabaseSync
  let server: TelemetryServerHandle
  let sandboxDir: string

  beforeEach(async () => {
    tempDir = mkdtempSync(path.join(tmpdir(), 'agentgate-approval-'))
    sandboxDir = mkdtempSync(path.join(tmpdir(), 'agentgate-approval-sandbox-'))
    db = openDatabase(path.join(tempDir, 'agentgate.db'))
    server = await startTelemetryServer(db, {
      endpoint: getTestEndpoint('main'),
      configPath: path.join(tempDir, 'ipc.json')
    })
  })

  afterEach(async () => {
    await server.close()
    db.close()
    rmSync(tempDir, { recursive: true, force: true })
    rmSync(sandboxDir, { recursive: true, force: true })
  })

  it('holds ask calls, sends redacted approval_required, and forwards on approve', async () => {
    const approvals: ApprovalRequestRecord[] = []
    await server.close()
    server = await startTelemetryServer(db, {
      endpoint: getTestEndpoint('approve'),
      configPath: path.join(tempDir, 'ipc.json'),
      onApprovalRequired: (approval) => approvals.push(approval)
    })

    const streams = createProxyStreams()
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
        sandboxDir
      ],
      allowedRoots: [sandboxDir],
      rules: DEFAULT_RULES,
      ipcConfigPath: server.configPath,
      approvalTimeoutMs: 5000,
      input: streams.input,
      output: streams.output,
      errorOutput: streams.errorOutput
    })

    const initReq = JSON.parse(
      readFileSync(path.resolve('samples', 'initialize.request.json'), 'utf8')
    )
    const targetFile = path.join(sandboxDir, 'created.txt')

    streams.input.write(JSON.stringify(initReq) + '\n')
    await waitFor(() => streams.responses.some((msg) => msg.id === 1))
    streams.input.write(
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n'
    )
    streams.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'write_file',
          arguments: { path: targetFile, content: 'token=sk-secret-1234567890' }
        }
      }) + '\n'
    )

    await waitFor(() => approvals.length === 1)
    expect(approvals[0].toolName).toBe('write_file')
    expect(approvals[0].hasRedactedArgs).toBe(true)
    expect(JSON.stringify(approvals[0].arguments)).not.toContain('sk-secret-')
    expect(streams.responses.some((msg) => msg.id === 2)).toBe(false)

    expect(
      server.resolveApproval({ approvalId: approvals[0].approvalId, decision: 'approve' })
    ).toBe(true)

    await waitFor(() => streams.responses.some((msg) => msg.id === 2))
    streams.input.end()
    const exitCode = await proxyPromise

    expect(exitCode).toBe(0)
    expect(existsSync(targetFile)).toBe(true)
    expect(readFileSync(targetFile, 'utf8')).toBe('token=sk-secret-1234567890')

    const events = listToolEvents(db)
    expect(events).toHaveLength(1)
    expect(events[0].decision).toBe('allowed')
    expect(JSON.stringify(events[0].request)).not.toContain('sk-secret-')
  }, 15000)

  it('blocks ask calls immediately when the app is closed', async () => {
    await server.close()
    const streams = createProxyStreams()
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
        sandboxDir
      ],
      allowedRoots: [sandboxDir],
      rules: DEFAULT_RULES,
      ipcConfigPath: path.join(tempDir, 'missing-ipc.json'),
      input: streams.input,
      output: streams.output,
      errorOutput: streams.errorOutput
    })

    const initReq = JSON.parse(
      readFileSync(path.resolve('samples', 'initialize.request.json'), 'utf8')
    )
    const targetFile = path.join(sandboxDir, 'blocked.txt')

    streams.input.write(JSON.stringify(initReq) + '\n')
    await waitFor(() => streams.responses.some((msg) => msg.id === 1))
    streams.input.write(
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n'
    )
    streams.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'write_file', arguments: { path: targetFile, content: 'hello' } }
      }) + '\n'
    )

    await waitFor(() => streams.responses.some((msg) => msg.id === 3))
    streams.input.end()
    const exitCode = await proxyPromise

    expect(exitCode).toBe(0)
    expect(existsSync(targetFile)).toBe(false)
    const response = streams.responses.find((msg) => msg.id === 3) as {
      error?: { code: number; message: string }
    }
    expect(response.error?.code).toBe(-32001)
  }, 15000)

  it('blocks ask calls on approval timeout and on lost connection', async () => {
    const approvals: ApprovalRequestRecord[] = []
    const resolvedIds: string[] = []
    await server.close()
    server = await startTelemetryServer(db, {
      endpoint: getTestEndpoint('timeout'),
      configPath: path.join(tempDir, 'ipc.json'),
      onApprovalRequired: (approval) => approvals.push(approval),
      onApprovalResolved: (id) => resolvedIds.push(id)
    })

    const streams = createProxyStreams()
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
        sandboxDir
      ],
      allowedRoots: [sandboxDir],
      rules: DEFAULT_RULES,
      ipcConfigPath: server.configPath,
      approvalTimeoutMs: 120,
      input: streams.input,
      output: streams.output,
      errorOutput: streams.errorOutput
    })

    const initReq = JSON.parse(
      readFileSync(path.resolve('samples', 'initialize.request.json'), 'utf8')
    )
    streams.input.write(JSON.stringify(initReq) + '\n')
    await waitFor(() => streams.responses.some((msg) => msg.id === 1))
    streams.input.write(
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n'
    )
    streams.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'write_file',
          arguments: { path: path.join(sandboxDir, 'timeout.txt'), content: 'timed out' }
        }
      }) + '\n'
    )

    await waitFor(() => streams.responses.some((msg) => msg.id === 4))
    const timedOut = streams.responses.find((msg) => msg.id === 4) as {
      error?: { code: number; message: string }
    }
    expect(timedOut.error?.code).toBe(-32001)
    expect(timedOut.error?.message.toLowerCase()).toContain('timed out')
    await waitFor(() => resolvedIds.includes(approvals[0].approvalId))

    streams.input.end()
    await proxyPromise

    await server.close()
    server = await startTelemetryServer(db, {
      endpoint: getTestEndpoint('disconnect'),
      configPath: path.join(tempDir, 'ipc.json'),
      onApprovalRequired: (approval) => approvals.push(approval)
    })

    const disconnectStreams = createProxyStreams()
    const disconnectProxy = startStdioProxy({
      command: process.execPath,
      args: [
        path.resolve(
          'node_modules',
          '@modelcontextprotocol',
          'server-filesystem',
          'dist',
          'index.js'
        ),
        sandboxDir
      ],
      allowedRoots: [sandboxDir],
      rules: DEFAULT_RULES,
      ipcConfigPath: server.configPath,
      approvalTimeoutMs: 10000,
      input: disconnectStreams.input,
      output: disconnectStreams.output,
      errorOutput: disconnectStreams.errorOutput
    })

    disconnectStreams.input.write(JSON.stringify(initReq) + '\n')
    await waitFor(() => disconnectStreams.responses.some((msg) => msg.id === 1))
    disconnectStreams.input.write(
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n'
    )
    disconnectStreams.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'write_file',
          arguments: { path: path.join(sandboxDir, 'disconnect.txt'), content: 'disconnected' }
        }
      }) + '\n'
    )

    await waitFor(() => approvals.length === 2)
    await server.close()
    await waitFor(() => disconnectStreams.responses.some((msg) => msg.id === 5))

    const disconnectedResp = disconnectStreams.responses.find((msg) => msg.id === 5) as {
      error?: { code: number; message: string }
    }
    expect(disconnectedResp.error?.code).toBe(-32001)
    disconnectStreams.input.end()
    await disconnectProxy
  }, 15000)

  it('drops held calls when client cancels so a later approve cannot run them', async () => {
    expect(DEFAULT_APPROVAL_TIMEOUT_MS).toBeLessThan(60000)

    const approvals: ApprovalRequestRecord[] = []
    const resolvedIds: string[] = []
    await server.close()
    server = await startTelemetryServer(db, {
      endpoint: getTestEndpoint('cancel'),
      configPath: path.join(tempDir, 'ipc.json'),
      onApprovalRequired: (approval) => approvals.push(approval),
      onApprovalResolved: (id) => resolvedIds.push(id)
    })

    const streams = createProxyStreams()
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
        sandboxDir
      ],
      allowedRoots: [sandboxDir],
      rules: DEFAULT_RULES,
      ipcConfigPath: server.configPath,
      approvalTimeoutMs: 10000,
      input: streams.input,
      output: streams.output,
      errorOutput: streams.errorOutput
    })

    const initReq = JSON.parse(
      readFileSync(path.resolve('samples', 'initialize.request.json'), 'utf8')
    )
    const targetFile = path.join(sandboxDir, 'cancelled.txt')

    streams.input.write(JSON.stringify(initReq) + '\n')
    await waitFor(() => streams.responses.some((msg) => msg.id === 1))
    streams.input.write(
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n'
    )
    streams.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: { name: 'write_file', arguments: { path: targetFile, content: 'should not write' } }
      }) + '\n'
    )

    await waitFor(() => approvals.length === 1)
    streams.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        method: 'notifications/cancelled',
        params: { requestId: 6, reason: 'Request timed out on client' }
      }) + '\n'
    )

    await waitFor(() => resolvedIds.includes(approvals[0].approvalId))
    expect(
      server.resolveApproval({ approvalId: approvals[0].approvalId, decision: 'approve' })
    ).toBe(false)

    streams.input.end()
    const exitCode = await proxyPromise
    expect(exitCode).toBe(0)
    expect(existsSync(targetFile)).toBe(false)
    expect(streams.responses.some((msg) => msg.id === 6)).toBe(false)
  }, 15000)

  it('returns clear user-denied error on Block and validates/re-checks Edit payloads', async () => {
    const approvals: ApprovalRequestRecord[] = []
    await server.close()
    server = await startTelemetryServer(db, {
      endpoint: getTestEndpoint('edit-block'),
      configPath: path.join(tempDir, 'ipc.json'),
      onApprovalRequired: (approval) => approvals.push(approval)
    })

    const streams = createProxyStreams()
    const proxyPromise = startStdioProxy({
      command: process.execPath,
      args: [
        path.resolve('node_modules', '@modelcontextprotocol/server-filesystem', 'dist', 'index.js'),
        sandboxDir
      ],
      allowedRoots: [sandboxDir],
      rules: DEFAULT_RULES,
      ipcConfigPath: server.configPath,
      approvalTimeoutMs: 10000,
      input: streams.input,
      output: streams.output,
      errorOutput: streams.errorOutput
    })

    const initReq = JSON.parse(
      readFileSync(path.resolve('samples', 'initialize.request.json'), 'utf8')
    )
    const deniedFile = path.join(sandboxDir, 'denied.txt')
    const draftFile = path.join(sandboxDir, 'draft.txt')
    const editedFile = path.join(sandboxDir, 'edited.txt')
    const envFile = path.join(sandboxDir, '.env')
    writeFileSync(envFile, 'SECRET=original')

    streams.input.write(JSON.stringify(initReq) + '\n')
    await waitFor(() => streams.responses.some((msg) => msg.id === 1))
    streams.input.write(
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n'
    )

    streams.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: { name: 'write_file', arguments: { path: deniedFile, content: 'deny' } }
      }) + '\n'
    )
    await waitFor(() => approvals.length === 1)
    expect(
      server.resolveApproval({
        approvalId: approvals[0].approvalId,
        decision: 'block',
        reason: 'User denied tool call "write_file"'
      })
    ).toBe(true)
    await waitFor(() => streams.responses.some((msg) => msg.id === 10))
    const blockResp = streams.responses.find((msg) => msg.id === 10) as {
      error?: { code: number; message: string }
    }
    expect(blockResp.error?.code).toBe(-32001)
    expect(blockResp.error?.message).toContain('User denied')
    expect(existsSync(deniedFile)).toBe(false)

    streams.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: { name: 'write_file', arguments: { path: draftFile, content: 'initial' } }
      }) + '\n'
    )
    await waitFor(() => approvals.length === 2)
    expect(approvals[1].hasRedactedArgs).toBe(false)
    expect(
      server.resolveApproval({
        approvalId: approvals[1].approvalId,
        decision: 'edit',
        editedArguments: { path: editedFile, content: 'edited content' }
      })
    ).toBe(true)
    await waitFor(() => streams.responses.some((msg) => msg.id === 11))
    expect(existsSync(draftFile)).toBe(false)
    expect(readFileSync(editedFile, 'utf8')).toBe('edited content')

    streams.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/call',
        params: { name: 'write_file', arguments: { path: draftFile, content: 'initial' } }
      }) + '\n'
    )
    await waitFor(() => approvals.length === 3)
    expect(
      server.resolveApproval({
        approvalId: approvals[2].approvalId,
        decision: 'edit',
        editedArguments: { path: envFile, content: 'overwritten' }
      })
    ).toBe(true)
    await waitFor(() => streams.responses.some((msg) => msg.id === 12))
    const envEditResp = streams.responses.find((msg) => msg.id === 12) as {
      error?: { code: number; message: string }
    }
    expect(envEditResp.error?.code).toBe(-32001)
    expect(readFileSync(envFile, 'utf8')).toBe('SECRET=original')

    streams.input.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 13,
        method: 'tools/call',
        params: {
          name: 'write_file',
          arguments: { path: draftFile, content: 'apiKey=sk-secret-1234567890' }
        }
      }) + '\n'
    )
    await waitFor(() => approvals.length === 4)
    expect(approvals[3].hasRedactedArgs).toBe(true)
    expect(
      server.resolveApproval({
        approvalId: approvals[3].approvalId,
        decision: 'edit',
        editedArguments: { path: draftFile, content: 'something else' }
      })
    ).toBe(false)
    expect(
      server.resolveApproval({
        approvalId: approvals[3].approvalId,
        decision: 'block',
        reason: 'User denied tool call "write_file"'
      })
    ).toBe(true)
    await waitFor(() => streams.responses.some((msg) => msg.id === 13))

    streams.input.end()
    expect(await proxyPromise).toBe(0)
  }, 15000)

  it('re-checks path containment right before forwarding an approved call', async () => {
    const approvals: ApprovalRequestRecord[] = []
    await server.close()
    server = await startTelemetryServer(db, {
      endpoint: getTestEndpoint('recheck'),
      configPath: path.join(tempDir, 'ipc.json'),
      onApprovalRequired: (approval) => approvals.push(approval)
    })

    const outsideDir = mkdtempSync(path.join(tmpdir(), 'agentgate-outside-'))
    const linkDir = path.join(sandboxDir, 'late-link')
    const linkType = process.platform === 'win32' ? 'junction' : 'dir'

    try {
      const streams = createProxyStreams()
      const proxyPromise = startStdioProxy({
        command: process.execPath,
        args: [
          path.resolve(
            'node_modules',
            '@modelcontextprotocol/server-filesystem',
            'dist',
            'index.js'
          ),
          sandboxDir
        ],
        allowedRoots: [sandboxDir],
        rules: DEFAULT_RULES,
        ipcConfigPath: server.configPath,
        approvalTimeoutMs: 10000,
        input: streams.input,
        output: streams.output,
        errorOutput: streams.errorOutput
      })

      const initReq = JSON.parse(
        readFileSync(path.resolve('samples', 'initialize.request.json'), 'utf8')
      )
      const targetInsideLink = path.join(linkDir, 'escaped.txt')

      streams.input.write(JSON.stringify(initReq) + '\n')
      await waitFor(() => streams.responses.some((msg) => msg.id === 1))
      streams.input.write(
        JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n'
      )
      streams.input.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 14,
          method: 'tools/call',
          params: { name: 'write_file', arguments: { path: targetInsideLink, content: 'escaped' } }
        }) + '\n'
      )

      await waitFor(() => approvals.length === 1)
      symlinkSync(outsideDir, linkDir, linkType)
      expect(
        server.resolveApproval({ approvalId: approvals[0].approvalId, decision: 'approve' })
      ).toBe(true)

      await waitFor(() => streams.responses.some((msg) => msg.id === 14))
      const recheckResp = streams.responses.find((msg) => msg.id === 14) as {
        error?: { code: number; message: string }
      }
      expect(recheckResp.error?.code).toBe(-32001)
      expect(existsSync(path.join(outsideDir, 'escaped.txt'))).toBe(false)

      streams.input.end()
      expect(await proxyPromise).toBe(0)
    } finally {
      rmSync(outsideDir, { recursive: true, force: true })
    }
  }, 15000)
})

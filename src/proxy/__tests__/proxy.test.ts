import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { spawnServerProcess, terminateChildProcess } from '../proxy.ts'

describe('stdio proxy CLI and Windows process cleanup', () => {
  it('enforces validation, rules, redaction, and clean exit with server-filesystem', async () => {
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
      { stdio: ['pipe', 'pipe', 'pipe'] }
    )

    const stdoutLines: string[] = []
    const stderrLines: string[] = []
    let stdoutBuf = ''
    let stderrBuf = ''

    proxy.stdout.setEncoding('utf8')
    proxy.stderr.setEncoding('utf8')
    proxy.stdout.on('data', (chunk: string) => {
      stdoutBuf += chunk
      const parts = stdoutBuf.split('\n')
      stdoutBuf = parts.pop() ?? ''
      for (const part of parts) {
        if (part.trim().length > 0) {
          stdoutLines.push(part.trim())
        }
      }
    })
    proxy.stderr.on('data', (chunk: string) => {
      stderrBuf += chunk
      const parts = stderrBuf.split('\n')
      stderrBuf = parts.pop() ?? ''
      for (const part of parts) {
        if (part.trim().length > 0) {
          stderrLines.push(part.trim())
        }
      }
    })

    const initReq = JSON.parse(
      readFileSync(path.resolve('samples', 'initialize.request.json'), 'utf8')
    )
    const configReq = JSON.parse(
      readFileSync(path.resolve('samples', 'tools-call-read-config.request.json'), 'utf8')
    )

    const messages: unknown[] = [
      initReq,
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      '{invalid-json',
      { jsonrpc: '2.0', id: 10, method: 'evil/unknown', params: {} },
      {
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: { name: 'read_text_file', arguments: { path: path.join(sandboxDir, '.env') } }
      },
      {
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/call',
        params: {
          name: 'read_text_file',
          arguments: { path: path.join(sandboxDir, '..', 'package.json') }
        }
      },
      configReq
    ]

    for (const msg of messages) {
      proxy.stdin.write((typeof msg === 'string' ? msg : JSON.stringify(msg)) + '\n')
      await new Promise((resolve) => setTimeout(resolve, 100))
    }

    await new Promise((resolve) => setTimeout(resolve, 400))
    proxy.stdin.end()

    const exitCode = await new Promise<number | null>((resolve) => {
      proxy.once('exit', (code) => resolve(code))
    })

    expect(exitCode).toBe(0)

    const parsedResponses = stdoutLines.map(
      (line) =>
        JSON.parse(line) as { id: number | null; result?: unknown; error?: { code: number } }
    )
    expect(parsedResponses.find((msg) => msg.id === null)?.error?.code).toBe(-32700)
    expect(parsedResponses.find((msg) => msg.id === 10)?.error?.code).toBe(-32601)
    expect(parsedResponses.find((msg) => msg.id === 11)?.error?.code).toBe(-32001)
    expect(parsedResponses.find((msg) => msg.id === 12)?.error?.code).toBe(-32001)

    const configResponse = parsedResponses.find((msg) => msg.id === 5) as {
      result: { content: Array<{ text: string }> }
    }
    expect(configResponse).toBeDefined()
    expect(JSON.stringify(configResponse)).not.toContain('sk-demo-')
    expect(JSON.parse(configResponse.result.content[0].text).apiKey).toBe('[REDACTED]')

    const jsonLogs = stderrLines
      .filter((line) => line.startsWith('{'))
      .map((line) => JSON.parse(line) as { event: string; toolName?: string; latencyMs?: number })
    const toolCallLog = jsonLogs.find((entry) => entry.event === 'tool_call')
    expect(toolCallLog?.toolName).toBe('read_text_file')
    expect(typeof toolCallLog?.latencyMs).toBe('number')
  }, 15000)

  it('cleanly terminates lingering child processes on Windows', async () => {
    const child = spawnServerProcess(process.execPath, ['-e', 'setInterval(() => {}, 1000)'])
    expect(child.pid).toBeDefined()
    const pid = child.pid!

    await terminateChildProcess(child)

    expect(child.exitCode !== null || child.signalCode !== null).toBe(true)
    expect(() => process.kill(pid, 0)).toThrow()
  })
})

import { spawn } from 'node:child_process'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

export interface StressRunSummary {
  totalSent: number
  totalReceived: number
  allowed: number
  blocked: number
  redacted: number
  rawSecretsLeaked: number
  exitCode: number | null
}

function buildRapidRequests(sandboxDir: string, count: number): Array<Record<string, unknown>> {
  const requests: Array<Record<string, unknown>> = [
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'agentgate-stress', version: '1.0.0' }
      }
    },
    { jsonrpc: '2.0', method: 'notifications/initialized' }
  ]

  for (let index = 0; index < count; index += 1) {
    const id = 100 + index
    const variant = index % 5
    if (variant === 0 || variant === 1) {
      requests.push({
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: {
          name: 'read_text_file',
          arguments: { path: path.join(sandboxDir, 'notes.txt') }
        }
      })
    } else if (variant === 2) {
      requests.push({
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: {
          name: 'read_text_file',
          arguments: { path: path.join(sandboxDir, 'config.json') }
        }
      })
    } else if (variant === 3) {
      requests.push({
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: {
          name: 'read_text_file',
          arguments: { path: path.join(sandboxDir, '.env') }
        }
      })
    } else {
      requests.push({
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: {
          name: 'read_text_file',
          arguments: { path: path.join(sandboxDir, '..', 'package.json') }
        }
      })
    }
  }

  return requests
}

export function runRapidProxyStress(
  options: {
    count?: number
    ipcConfigPath?: string
  } = {}
): Promise<StressRunSummary> {
  const count = options.count ?? 30
  const sandboxDir = path.resolve('sandbox')
  const requests = buildRapidRequests(sandboxDir, count)
  const expectedCallIds = new Set<number>()
  for (let index = 0; index < count; index += 1) {
    expectedCallIds.add(100 + index)
  }

  return new Promise((resolve, reject) => {
    const env = options.ipcConfigPath
      ? { ...process.env, AGENTGATE_IPC_CONFIG: options.ipcConfigPath }
      : process.env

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
        env
      }
    )

    let stdoutBuf = ''
    let allowed = 0
    let blocked = 0
    let redacted = 0
    let rawSecretsLeaked = 0
    let stdinClosed = false
    const seenCallIds = new Set<number>()

    const timeout = setTimeout(() => {
      if (!stdinClosed) {
        stdinClosed = true
        proxy.stdin.end()
      }
      reject(new Error(`Timed out waiting for rapid calls (${seenCallIds.size}/${count})`))
    }, 15000)
    timeout.unref()

    proxy.stdout.setEncoding('utf8')
    proxy.stdout.on('data', (chunk: string) => {
      stdoutBuf += chunk
      const lines = stdoutBuf.split('\n')
      stdoutBuf = lines.pop() ?? ''
      for (const rawLine of lines) {
        const line = rawLine.replace(/\r$/, '').trim()
        if (line.length === 0) {
          continue
        }
        if (line.includes('sk-demo-')) {
          rawSecretsLeaked += 1
        }
        const parsed = JSON.parse(line) as {
          id?: number
          result?: unknown
          error?: { code: number }
        }
        if (typeof parsed.id === 'number' && expectedCallIds.has(parsed.id)) {
          seenCallIds.add(parsed.id)
          if (parsed.error) {
            blocked += 1
          } else {
            allowed += 1
            if (line.includes('[REDACTED]')) {
              redacted += 1
            }
          }
          if (!stdinClosed && seenCallIds.size === expectedCallIds.size) {
            stdinClosed = true
            proxy.stdin.end()
          }
        }
      }
    })

    for (const msg of requests) {
      proxy.stdin.write(JSON.stringify(msg) + '\n')
    }

    proxy.once('error', (error) => {
      clearTimeout(timeout)
      reject(error)
    })

    proxy.once('exit', (exitCode) => {
      clearTimeout(timeout)
      resolve({
        totalSent: count,
        totalReceived: seenCallIds.size,
        allowed,
        blocked,
        redacted,
        rawSecretsLeaked,
        exitCode
      })
    })
  })
}

const isEntrypoint =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href

if (isEntrypoint) {
  runRapidProxyStress()
    .then((summary) => {
      process.stdout.write(JSON.stringify(summary, null, 2) + '\n')
      if (summary.totalReceived !== summary.totalSent || summary.rawSecretsLeaked > 0) {
        process.exitCode = 1
      }
    })
    .catch((error: unknown) => {
      process.stderr.write(String(error) + '\n')
      process.exitCode = 1
    })
}

import { spawn, type ChildProcess, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { basename } from 'node:path'
import { redactText, redactValue } from './redactor.ts'
import {
  DEFAULT_RULES,
  deriveAllowedRootsFromArgs,
  evaluateToolCall,
  resolveAllowedRoots,
  type FirewallRule
} from './rules.ts'
import {
  extractRequestId,
  validateClientMessage,
  validateServerMessage,
  type PendingClientRequest
} from './validator.ts'

export interface ProxyOptions {
  command: string
  args: string[]
  allowedRoots?: string[]
  rules?: FirewallRule[]
  input?: NodeJS.ReadableStream
  output?: NodeJS.WritableStream
  errorOutput?: NodeJS.WritableStream
}

const WINDOWS_CMD_NAMES = new Set(['npm', 'npx', 'pnpm', 'pnpx', 'yarn', 'yarnpkg', 'bunx'])

export function logStderr(
  errorOutput: NodeJS.WritableStream,
  event: string,
  details?: Record<string, unknown>
): void {
  const safeDetails = details ? redactValue(details) : undefined
  const entry = safeDetails
    ? { time: new Date().toISOString(), event, ...safeDetails }
    : { time: new Date().toISOString(), event }
  errorOutput.write(JSON.stringify(entry) + '\n')
}

export function writeProtocolMessage(output: NodeJS.WritableStream, message: unknown): void {
  output.write(JSON.stringify(message) + '\n')
}

export function createJsonRpcError(
  id: string | number | null,
  code: number,
  message: string
): Record<string, unknown> {
  return {
    jsonrpc: '2.0',
    id,
    error: {
      code,
      message
    }
  }
}

export function parseJsonObjectLine(line: string): Record<string, unknown> | null {
  if (line.includes('\0') || line.includes('\ufffd')) {
    return null
  }
  try {
    const parsed: unknown = JSON.parse(line)
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return null
    }
    return parsed as Record<string, unknown>
  } catch {
    return null
  }
}

export function attachLineBufferedStream(
  stream: NodeJS.ReadableStream,
  onLine: (line: string) => void
): void {
  let buffer = ''
  stream.setEncoding('utf8')
  stream.on('data', (chunk: string) => {
    buffer += chunk
    const lines = buffer.split('\n')
    buffer = lines.pop() ?? ''
    for (const rawLine of lines) {
      const line = rawLine.replace(/\r$/, '')
      if (line.trim().length > 0) {
        onLine(line)
      }
    }
  })
  stream.on('end', () => {
    const remaining = buffer.replace(/\r$/, '')
    buffer = ''
    if (remaining.trim().length > 0) {
      onLine(remaining)
    }
  })
}

export function resolveSpawnCommand(
  command: string,
  args: string[]
): { command: string; args: string[]; shell: boolean } {
  if (process.platform !== 'win32') {
    return { command, args, shell: false }
  }
  const base = basename(command).toLowerCase()
  const needsShell = /\.(cmd|bat)$/i.test(base) || WINDOWS_CMD_NAMES.has(base)
  if (needsShell) {
    return {
      command: process.env.ComSpec || 'cmd.exe',
      args: ['/d', '/s', '/c', command, ...args],
      shell: false
    }
  }
  return { command, args, shell: false }
}

export function spawnServerProcess(
  command: string,
  args: string[]
): ChildProcessWithoutNullStreams {
  const resolved = resolveSpawnCommand(command, args)
  return spawn(resolved.command, resolved.args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    shell: resolved.shell,
    windowsHide: true
  })
}

export async function terminateChildProcess(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return
  }

  if (child.stdin && !child.stdin.destroyed && !child.stdin.writableEnded) {
    child.stdin.end()
  }

  const exited = new Promise<void>((resolve) => {
    child.once('exit', () => resolve())
  })

  try {
    child.kill()
  } catch {
    return
  }

  const timeout = new Promise<boolean>((resolve) => {
    const timer = setTimeout(() => resolve(false), 300)
    timer.unref()
  })

  const exitedQuickly = await Promise.race([exited.then(() => true), timeout])
  if (exitedQuickly || child.pid === undefined) {
    return
  }

  if (process.platform === 'win32') {
    await new Promise<void>((resolve) => {
      const killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
        stdio: 'ignore',
        windowsHide: true
      })
      killer.once('exit', () => resolve())
      killer.once('error', () => resolve())
    })
    return
  }

  try {
    child.kill('SIGKILL')
  } catch {
    return
  }
  await Promise.race([
    exited,
    new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, 300)
      timer.unref()
    })
  ])
}

export async function startStdioProxy(options: ProxyOptions): Promise<number> {
  const input = options.input ?? process.stdin
  const output = options.output ?? process.stdout
  const errorOutput = options.errorOutput ?? process.stderr
  const resolvedRoots =
    options.allowedRoots !== undefined
      ? resolveAllowedRoots(options.allowedRoots)
      : deriveAllowedRootsFromArgs(options.args)
  const rules = options.rules ?? DEFAULT_RULES

  const child = spawnServerProcess(options.command, options.args)
  const pendingClientRequests = new Map<string | number, PendingClientRequest>()
  const pendingServerRequests = new Map<string | number, string>()
  let shuttingDown = false

  logStderr(errorOutput, 'proxy_started', {
    command: options.command,
    args: options.args,
    allowedRoots: resolvedRoots,
    pid: child.pid
  })

  const shutdown = async (): Promise<void> => {
    if (shuttingDown) {
      return
    }
    shuttingDown = true
    await terminateChildProcess(child)
  }

  const onSigInt = (): void => {
    void shutdown()
  }
  const onSigTerm = (): void => {
    void shutdown()
  }

  process.once('SIGINT', onSigInt)
  process.once('SIGTERM', onSigTerm)

  attachLineBufferedStream(input, (line) => {
    const message = parseJsonObjectLine(line)
    if (!message) {
      logStderr(errorOutput, 'blocked_unreadable_client_input')
      writeProtocolMessage(
        output,
        createJsonRpcError(null, -32700, 'Blocked invalid JSON-RPC input')
      )
      return
    }
    const validation = validateClientMessage(message, pendingServerRequests)
    if (!validation.ok) {
      logStderr(errorOutput, 'blocked_invalid_client_message', {
        id: validation.id,
        code: validation.code,
        reason: validation.reason
      })
      if (validation.id !== null) {
        writeProtocolMessage(
          output,
          createJsonRpcError(validation.id, validation.code, validation.reason)
        )
      }
      return
    }
    if (validation.kind === 'request') {
      const id = extractRequestId(validation.message)
      const method = validation.message.method as string
      let forwardedMessage: Record<string, unknown>
      if (method === 'tools/call') {
        const params = validation.message.params as {
          name: string
          arguments?: Record<string, unknown>
        }
        const toolArgs = params.arguments ?? {}
        const evaluation = evaluateToolCall(params.name, toolArgs, rules, resolvedRoots)
        const redactedArgs = redactValue(toolArgs)
        if (!evaluation.allowed) {
          logStderr(errorOutput, 'blocked_tool_call', {
            id,
            toolName: params.name,
            arguments: redactedArgs,
            ruleId: evaluation.ruleId,
            matchedAction: evaluation.matchedAction,
            effectiveAction: evaluation.effectiveAction,
            reason: evaluation.reason
          })
          if (id !== null) {
            writeProtocolMessage(output, createJsonRpcError(id, -32001, evaluation.reason))
          }
          return
        }
        forwardedMessage = {
          ...validation.message,
          params: {
            ...params,
            arguments: redactedArgs
          }
        }
      } else {
        forwardedMessage = redactValue(validation.message)
      }
      if (id !== null) {
        const pending: PendingClientRequest = {
          method,
          startedAtMs: performance.now()
        }
        if (method === 'tools/call') {
          const params = forwardedMessage.params as {
            name: string
            arguments?: Record<string, unknown>
          }
          pending.toolName = params.name
          pending.arguments = params.arguments ?? {}
        }
        pendingClientRequests.set(id, pending)
      }
      if (child.stdin.writable) {
        child.stdin.write(JSON.stringify(forwardedMessage) + '\n')
      }
      return
    }
    if (child.stdin.writable) {
      child.stdin.write(JSON.stringify(redactValue(validation.message)) + '\n')
    }
  })

  attachLineBufferedStream(child.stdout, (line) => {
    const message = parseJsonObjectLine(line)
    if (!message) {
      logStderr(errorOutput, 'blocked_unreadable_server_output')
      return
    }
    const validation = validateServerMessage(message, pendingClientRequests)
    if (!validation.ok) {
      logStderr(errorOutput, 'blocked_invalid_server_message', {
        id: validation.id,
        reason: validation.reason
      })
      if (validation.id !== null) {
        writeProtocolMessage(output, createJsonRpcError(validation.id, -32603, validation.reason))
      }
      return
    }
    if (validation.kind === 'request') {
      const id = extractRequestId(validation.message)
      const method = validation.message.method as string
      if (id !== null) {
        pendingServerRequests.set(id, method)
      }
    }
    if (validation.callMetrics) {
      logStderr(errorOutput, 'tool_call', {
        toolName: validation.callMetrics.toolName,
        arguments: validation.callMetrics.arguments,
        latencyMs: validation.callMetrics.latencyMs,
        isError: validation.callMetrics.isError
      })
    }
    writeProtocolMessage(output, redactValue(validation.message))
  })

  child.stderr.on('data', (chunk: Buffer) => {
    errorOutput.write(redactText(chunk.toString('utf8')))
  })

  input.on('end', () => {
    if (!shuttingDown) {
      try {
        child.stdin.end()
      } catch {
        void shutdown()
      }
    }
  })

  return new Promise<number>((resolve) => {
    let settled = false
    const finish = (code: number): void => {
      if (settled) {
        return
      }
      settled = true
      process.removeListener('SIGINT', onSigInt)
      process.removeListener('SIGTERM', onSigTerm)
      resolve(code)
    }

    child.once('error', (error) => {
      logStderr(errorOutput, 'server_spawn_error', { message: error.message })
      finish(1)
    })

    child.once('exit', (code, signal) => {
      logStderr(errorOutput, 'server_exited', { code, signal })
      finish(code ?? (signal ? 1 : 0))
    })
  })
}

import {
  CallToolRequestSchema,
  CallToolResultSchema,
  ClientNotificationSchema,
  ClientRequestSchema,
  ClientResultSchema,
  DiscoverResultSchema,
  InitializeRequestSchema,
  InitializeResultSchema,
  JSONRPCErrorResponseSchema,
  JSONRPCMessageSchema,
  JSONRPCResultResponseSchema,
  ListToolsResultSchema,
  ServerNotificationSchema,
  ServerRequestSchema,
  ServerResultSchema
} from '@modelcontextprotocol/core'
import {
  PROTOCOL_VERSION_META_KEY,
  SUPPORTED_PROTOCOL_VERSIONS
} from '@modelcontextprotocol/core/internal'

export const ALLOWED_PROTOCOL_VERSIONS = new Set<string>([
  ...SUPPORTED_PROTOCOL_VERSIONS,
  '2026-07-28'
])

export interface PendingClientRequest {
  method: string
  startedAtMs: number
  toolName?: string
  arguments?: Record<string, unknown>
}

export interface ToolCallMetrics {
  toolName: string
  arguments: Record<string, unknown>
  latencyMs: number
  isError: boolean
}

export type ClientValidationResult =
  | {
      ok: true
      kind: 'request' | 'notification' | 'response'
      message: Record<string, unknown>
    }
  | {
      ok: false
      id: string | number | null
      code: number
      reason: string
    }

export type ServerValidationResult =
  | {
      ok: true
      kind: 'result' | 'error' | 'notification' | 'request'
      message: Record<string, unknown>
      callMetrics?: ToolCallMetrics
    }
  | {
      ok: false
      id: string | number | null
      reason: string
    }

export function extractRequestId(raw: Record<string, unknown>): string | number | null {
  if (typeof raw.id === 'string') {
    return raw.id
  }
  if (typeof raw.id === 'number' && Number.isFinite(raw.id)) {
    return raw.id
  }
  return null
}

export function hasValidProtocolVersionMeta(params: unknown): boolean {
  if (typeof params !== 'object' || params === null) {
    return true
  }
  const record = params as Record<string, unknown>
  const meta = record._meta
  if (meta === undefined) {
    return true
  }
  if (typeof meta !== 'object' || meta === null) {
    return false
  }
  const version = (meta as Record<string, unknown>)[PROTOCOL_VERSION_META_KEY]
  if (version === undefined) {
    return true
  }
  return typeof version === 'string' && ALLOWED_PROTOCOL_VERSIONS.has(version)
}

function validateServerResultForMethod(method: string, result: unknown): boolean {
  if (method === 'initialize') {
    const parsed = InitializeResultSchema.safeParse(result)
    return parsed.success && ALLOWED_PROTOCOL_VERSIONS.has(parsed.data.protocolVersion)
  }
  if (method === 'server/discover') {
    return DiscoverResultSchema.safeParse(result).success
  }
  if (method === 'tools/list') {
    return ListToolsResultSchema.safeParse(result).success
  }
  if (method === 'tools/call') {
    return CallToolResultSchema.safeParse(result).success
  }
  return ServerResultSchema.safeParse(result).success
}

export function validateClientMessage(
  raw: Record<string, unknown>,
  pendingServerRequests: Map<string | number, string>
): ClientValidationResult {
  const rpc = JSONRPCMessageSchema.safeParse(raw)
  if (!rpc.success) {
    return {
      ok: false,
      id: extractRequestId(raw),
      code: -32600,
      reason: 'Invalid JSON-RPC message'
    }
  }

  if ('method' in raw && 'id' in raw) {
    const id = extractRequestId(raw)
    const parsed = ClientRequestSchema.safeParse(raw)
    if (!parsed.success) {
      return {
        ok: false,
        id,
        code: -32601,
        reason: 'Unsupported or invalid MCP request'
      }
    }
    if (!hasValidProtocolVersionMeta(parsed.data.params)) {
      return {
        ok: false,
        id,
        code: -32602,
        reason: 'Unsupported protocol version in _meta'
      }
    }
    if (parsed.data.method === 'initialize') {
      const init = InitializeRequestSchema.safeParse(raw)
      if (!init.success || !ALLOWED_PROTOCOL_VERSIONS.has(init.data.params.protocolVersion)) {
        return {
          ok: false,
          id,
          code: -32602,
          reason: 'Unsupported protocol version in initialize'
        }
      }
    }
    if (parsed.data.method === 'tools/call') {
      const call = CallToolRequestSchema.safeParse(raw)
      if (!call.success) {
        return {
          ok: false,
          id,
          code: -32602,
          reason: 'Invalid tools/call parameters'
        }
      }
    }
    return { ok: true, kind: 'request', message: raw }
  }

  if ('method' in raw) {
    const notification = ClientNotificationSchema.safeParse(raw)
    if (!notification.success) {
      return {
        ok: false,
        id: null,
        code: -32601,
        reason: 'Unsupported or invalid MCP notification'
      }
    }
    return { ok: true, kind: 'notification', message: raw }
  }

  const responseId = extractRequestId(raw)
  if (responseId === null || !pendingServerRequests.has(responseId)) {
    return {
      ok: false,
      id: responseId,
      code: -32600,
      reason: 'Unexpected client response'
    }
  }

  if ('error' in raw) {
    const err = JSONRPCErrorResponseSchema.safeParse(raw)
    if (!err.success) {
      return {
        ok: false,
        id: responseId,
        code: -32600,
        reason: 'Invalid client error response'
      }
    }
    pendingServerRequests.delete(responseId)
    return { ok: true, kind: 'response', message: raw }
  }

  const res = JSONRPCResultResponseSchema.safeParse(raw)
  if (!res.success || !ClientResultSchema.safeParse(res.data.result).success) {
    return {
      ok: false,
      id: responseId,
      code: -32600,
      reason: 'Invalid client result'
    }
  }
  pendingServerRequests.delete(responseId)
  return { ok: true, kind: 'response', message: raw }
}

export function validateServerMessage(
  raw: Record<string, unknown>,
  pendingClientRequests: Map<string | number, PendingClientRequest>
): ServerValidationResult {
  const rpc = JSONRPCMessageSchema.safeParse(raw)
  if (!rpc.success) {
    return {
      ok: false,
      id: extractRequestId(raw),
      reason: 'Invalid server JSON-RPC message'
    }
  }

  if ('method' in raw && 'id' in raw) {
    const req = ServerRequestSchema.safeParse(raw)
    if (!req.success) {
      return {
        ok: false,
        id: extractRequestId(raw),
        reason: 'Unsupported or invalid server request'
      }
    }
    return { ok: true, kind: 'request', message: raw }
  }

  if ('method' in raw) {
    const notification = ServerNotificationSchema.safeParse(raw)
    if (!notification.success) {
      return {
        ok: false,
        id: null,
        reason: 'Unsupported or invalid server notification'
      }
    }
    return { ok: true, kind: 'notification', message: raw }
  }

  const responseId = extractRequestId(raw)
  if (responseId === null) {
    return {
      ok: false,
      id: null,
      reason: 'Missing response id'
    }
  }
  const pending = pendingClientRequests.get(responseId)
  if (!pending) {
    return {
      ok: false,
      id: responseId,
      reason: 'Unexpected server response id'
    }
  }
  pendingClientRequests.delete(responseId)

  const latencyMs = Math.round((performance.now() - pending.startedAtMs) * 100) / 100

  if ('error' in raw) {
    const err = JSONRPCErrorResponseSchema.safeParse(raw)
    if (!err.success) {
      return {
        ok: false,
        id: responseId,
        reason: 'Invalid server error response'
      }
    }
    const callMetrics =
      pending.method === 'tools/call' && pending.toolName
        ? {
            toolName: pending.toolName,
            arguments: pending.arguments ?? {},
            latencyMs,
            isError: true
          }
        : undefined
    return { ok: true, kind: 'error', message: raw, callMetrics }
  }

  const res = JSONRPCResultResponseSchema.safeParse(raw)
  if (!res.success || !validateServerResultForMethod(pending.method, res.data.result)) {
    return {
      ok: false,
      id: responseId,
      reason: `Invalid server result for ${pending.method}`
    }
  }

  let callMetrics: ToolCallMetrics | undefined
  if (pending.method === 'tools/call' && pending.toolName) {
    const toolResult = res.data.result as { isError?: boolean }
    callMetrics = {
      toolName: pending.toolName,
      arguments: pending.arguments ?? {},
      latencyMs,
      isError: Boolean(toolResult.isError)
    }
  }

  return { ok: true, kind: 'result', message: raw, callMetrics }
}

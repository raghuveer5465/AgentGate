import { readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { parseJsonObjectLine } from '../proxy.ts'
import {
  validateClientMessage,
  validateServerMessage,
  type PendingClientRequest
} from '../validator.ts'

describe('JSON and MCP message validation', () => {
  it('blocks malformed JSON, non-object JSON, and unreadable control bytes', () => {
    expect(parseJsonObjectLine('{not-json')).toBeNull()
    expect(parseJsonObjectLine('[1, 2, 3]')).toBeNull()
    expect(parseJsonObjectLine('"just a string"')).toBeNull()
    expect(parseJsonObjectLine('null')).toBeNull()
    expect(parseJsonObjectLine('{"jsonrpc":"2.0"}\0')).toBeNull()
    expect(parseJsonObjectLine('{"jsonrpc":"2.0","text":"\ufffd"}')).toBeNull()
  })

  it('accepts captured MCP handshake and stateless sample pairs', () => {
    const sampleDir = path.resolve('samples')
    const requestFiles = readdirSync(sampleDir).filter((file) => file.endsWith('.request.json'))

    for (const reqFile of requestFiles) {
      const resFile = reqFile.replace('.request.json', '.response.json')
      const req = JSON.parse(readFileSync(path.join(sampleDir, reqFile), 'utf8')) as Record<
        string,
        unknown
      >
      const res = JSON.parse(readFileSync(path.join(sampleDir, resFile), 'utf8')) as Record<
        string,
        unknown
      >

      const pendingServer = new Map<string | number, string>()
      const clientCheck = validateClientMessage(req, pendingServer)
      expect(clientCheck.ok).toBe(true)

      const pendingClient = new Map<string | number, PendingClientRequest>()
      pendingClient.set(req.id as string | number, {
        method: req.method as string,
        startedAtMs: performance.now(),
        toolName:
          req.method === 'tools/call'
            ? ((req.params as { name: string }).name ?? undefined)
            : undefined,
        arguments:
          req.method === 'tools/call'
            ? ((req.params as { arguments?: Record<string, unknown> }).arguments ?? {})
            : undefined
      })

      const serverCheck = validateServerMessage(res, pendingClient)
      expect(serverCheck.ok).toBe(true)
    }
  })

  it('blocks unknown MCP methods, unsupported protocol versions, and unexpected responses', () => {
    const pendingServer = new Map<string | number, string>()

    const unknownMethod = validateClientMessage(
      { jsonrpc: '2.0', id: 1, method: 'evil/unknown', params: {} },
      pendingServer
    )
    expect(unknownMethod.ok).toBe(false)
    if (!unknownMethod.ok) {
      expect(unknownMethod.code).toBe(-32601)
    }

    const badProtocol = validateClientMessage(
      {
        jsonrpc: '2.0',
        id: 2,
        method: 'initialize',
        params: {
          protocolVersion: '1999-01-01',
          capabilities: {},
          clientInfo: { name: 'test', version: '1.0.0' }
        }
      },
      pendingServer
    )
    expect(badProtocol.ok).toBe(false)
    if (!badProtocol.ok) {
      expect(badProtocol.code).toBe(-32602)
    }

    const badMetaProtocol = validateClientMessage(
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/list',
        params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '1999-01-01' } }
      },
      pendingServer
    )
    expect(badMetaProtocol.ok).toBe(false)

    const unexpectedResponse = validateServerMessage(
      { jsonrpc: '2.0', id: 999, result: {} },
      new Map()
    )
    expect(unexpectedResponse.ok).toBe(false)
  })
})

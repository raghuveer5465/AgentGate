import { existsSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { buildMcpServerConfigJson } from '../mcpConfig'

describe('MCP config generator', () => {
  it('generates absolute paths for node, cli.ts, server, and sandbox', () => {
    const json = buildMcpServerConfigJson()
    const parsed = JSON.parse(json) as {
      mcpServers: {
        'agentgate-filesystem': {
          command: string
          args: string[]
        }
      }
    }

    const entry = parsed.mcpServers['agentgate-filesystem']
    expect(entry).toBeDefined()
    expect(path.isAbsolute(entry.command)).toBe(true)
    expect(existsSync(entry.command)).toBe(true)

    expect(entry.args).toHaveLength(5)
    const [cliPath, separator, serverNode, serverPath, sandboxPath] = entry.args
    expect(separator).toBe('--')
    expect(path.isAbsolute(cliPath)).toBe(true)
    expect(cliPath.endsWith(path.join('src', 'proxy', 'cli.ts'))).toBe(true)
    expect(existsSync(cliPath)).toBe(true)

    expect(path.isAbsolute(serverNode)).toBe(true)
    expect(existsSync(serverNode)).toBe(true)

    expect(path.isAbsolute(serverPath)).toBe(true)
    expect(
      serverPath.endsWith(
        path.join('@modelcontextprotocol', 'server-filesystem', 'dist', 'index.js')
      )
    ).toBe(true)
    expect(existsSync(serverPath)).toBe(true)

    expect(path.isAbsolute(sandboxPath)).toBe(true)
    expect(sandboxPath.endsWith('sandbox')).toBe(true)
    expect(existsSync(sandboxPath)).toBe(true)
  })
})

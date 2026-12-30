import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { redactText, redactValue } from '../redactor.ts'

describe('secret redactor', () => {
  it('redacts a fake sk- key in a non-.env JSON file while keeping valid JSON', () => {
    const configContent = readFileSync(path.resolve('sandbox', 'config.json'), 'utf8')
    const response = {
      jsonrpc: '2.0',
      id: 5,
      result: {
        content: [{ type: 'text', text: configContent }],
        structuredContent: { content: configContent }
      }
    }

    const redacted = redactValue(response)
    const serialized = JSON.stringify(redacted)
    expect(serialized).not.toContain('sk-demo-')

    const reparsed = JSON.parse(serialized) as typeof response
    const innerParsed = JSON.parse(reparsed.result.content[0].text) as {
      serviceName: string
      environment: string
      apiKey: string
    }
    expect(innerParsed.serviceName).toBe('agentgate-demo')
    expect(innerParsed.environment).toBe('sandbox')
    expect(innerParsed.apiKey).toBe('[REDACTED]')
  })

  it('redacts API keys, tokens, bearer headers, URL passwords, and key-value secrets', () => {
    const payload = {
      arguments: {
        apiKey: 'sk-test-1234567890abcdef',
        token: 'ghp_1234567890abcdef1234567890abcdef',
        password: 'super-secret-password',
        text: 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload123.sig456 https://alice:mypass@example.com/api password=inlinepass1 token: tok_abc123456789'
      }
    }

    const redacted = redactValue(payload)
    const json = JSON.stringify(redacted)
    expect(() => JSON.parse(json)).not.toThrow()
    expect(redacted.arguments.apiKey).toBe('[REDACTED]')
    expect(redacted.arguments.token).toBe('[REDACTED]')
    expect(redacted.arguments.password).toBe('[REDACTED]')
    expect(redacted.arguments.text).not.toContain('eyJhbGciOiJIUzI1NiJ9')
    expect(redacted.arguments.text).not.toContain('mypass')
    expect(redacted.arguments.text).not.toContain('inlinepass1')
    expect(redacted.arguments.text).not.toContain('tok_abc123456789')
    expect(redacted.arguments.text).toContain('https://alice:[REDACTED]@example.com/api')
  })

  it('does not redact normal rule names or file paths', () => {
    expect(redactText('ask-mutating-filesystem-tools')).toBe('ask-mutating-filesystem-tools')
    expect(redactText('C:\\dev\\AgentGate\\sandbox\\notes.txt')).toBe(
      'C:\\dev\\AgentGate\\sandbox\\notes.txt'
    )
  })
})

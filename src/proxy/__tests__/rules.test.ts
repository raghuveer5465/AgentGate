import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import {
  DEFAULT_RULES,
  evaluateToolCall,
  loadSavedRules,
  resolveAllowedRoots,
  resolveContainedPath,
  type FirewallRule
} from '../rules.ts'

describe('rules engine and path containment', () => {
  let tempRoot: string
  let allowedDir: string
  let siblingEvilDir: string
  let outsideDir: string
  let resolvedRoots: string[]

  beforeEach(() => {
    tempRoot = mkdtempSync(path.join(tmpdir(), 'agentgate-rules-'))
    allowedDir = path.join(tempRoot, 'sandbox')
    siblingEvilDir = path.join(tempRoot, 'sandbox-evil')
    outsideDir = path.join(tempRoot, 'outside')
    mkdirSync(path.join(allowedDir, 'nested'), { recursive: true })
    mkdirSync(siblingEvilDir, { recursive: true })
    mkdirSync(outsideDir, { recursive: true })
    writeFileSync(path.join(allowedDir, 'notes.txt'), 'safe content')
    writeFileSync(path.join(allowedDir, '.env'), 'SECRET=123')
    writeFileSync(path.join(siblingEvilDir, 'secret.txt'), 'sibling secret')
    writeFileSync(path.join(outsideDir, 'secret.txt'), 'outside secret')
    resolvedRoots = resolveAllowedRoots([allowedDir])
  })

  afterEach(() => {
    rmSync(tempRoot, { recursive: true, force: true })
  })

  it('allows paths inside the configured root', () => {
    const result = resolveContainedPath(path.join(allowedDir, 'notes.txt'), resolvedRoots)
    expect(result.ok).toBe(true)
  })

  it('blocks ../ path traversal escapes', () => {
    const traversal = evaluateToolCall(
      'read_text_file',
      { path: path.join(allowedDir, '..', 'outside', 'secret.txt') },
      DEFAULT_RULES,
      resolvedRoots
    )
    expect(traversal.allowed).toBe(false)
    expect(traversal.ruleId).toBe('path-containment')

    const relativeTraversal = evaluateToolCall(
      'read_text_file',
      { path: 'nested/../../outside/secret.txt' },
      DEFAULT_RULES,
      resolvedRoots
    )
    expect(relativeTraversal.allowed).toBe(false)
    expect(relativeTraversal.ruleId).toBe('path-containment')
  })

  it('blocks sibling prefix escapes', () => {
    const result = evaluateToolCall(
      'read_text_file',
      { path: path.join(siblingEvilDir, 'secret.txt') },
      DEFAULT_RULES,
      resolvedRoots
    )
    expect(result.allowed).toBe(false)
    expect(result.ruleId).toBe('path-containment')
  })

  it('blocks symlink and junction escapes outside allowed roots', () => {
    const escapeLink = path.join(allowedDir, 'escape-link')
    const linkType = process.platform === 'win32' ? 'junction' : 'dir'
    symlinkSync(outsideDir, escapeLink, linkType)

    const existingTarget = evaluateToolCall(
      'read_text_file',
      { path: path.join(escapeLink, 'secret.txt') },
      DEFAULT_RULES,
      resolvedRoots
    )
    expect(existingTarget.allowed).toBe(false)
    expect(existingTarget.ruleId).toBe('path-containment')

    const newTarget = evaluateToolCall(
      'read_text_file',
      { path: path.join(escapeLink, 'nonexistent.txt') },
      DEFAULT_RULES,
      resolvedRoots
    )
    expect(newTarget.allowed).toBe(false)
    expect(newTarget.ruleId).toBe('path-containment')
  })

  it('blocks NUL bytes and Windows unsafe path forms', () => {
    const nulResult = resolveContainedPath('notes.txt\0.txt', resolvedRoots)
    expect(nulResult.ok).toBe(false)

    if (process.platform === 'win32') {
      expect(resolveContainedPath(path.join(allowedDir, '.env.'), resolvedRoots).ok).toBe(false)
      expect(resolveContainedPath(path.join(allowedDir, 'notes.txt '), resolvedRoots).ok).toBe(
        false
      )
      expect(resolveContainedPath(path.join(allowedDir, 'notes.txt:ads'), resolvedRoots).ok).toBe(
        false
      )
      expect(resolveContainedPath(path.join(allowedDir, 'NUL.txt'), resolvedRoots).ok).toBe(false)
    }
  })

  it('blocks reading .env files and treats ask rules as block', () => {
    const envRead = evaluateToolCall(
      'read_text_file',
      { path: path.join(allowedDir, '.env') },
      DEFAULT_RULES,
      resolvedRoots
    )
    expect(envRead.allowed).toBe(false)
    expect(envRead.matchedAction).toBe('block')
    expect(envRead.ruleId).toBe('block-env-path')

    const envSearch = evaluateToolCall(
      'search_files',
      { path: allowedDir, pattern: '.env' },
      DEFAULT_RULES,
      resolvedRoots
    )
    expect(envSearch.allowed).toBe(false)
    expect(envSearch.ruleId).toBe('block-env-argument')

    const askTool = evaluateToolCall(
      'write_file',
      { path: path.join(allowedDir, 'new.txt'), content: 'hello' },
      DEFAULT_RULES,
      resolvedRoots
    )
    expect(askTool.allowed).toBe(false)
    expect(askTool.effectiveAction).toBe('block')
    expect(askTool.matchedAction).toBe('ask')

    const allowedRead = evaluateToolCall(
      'read_text_file',
      { path: path.join(allowedDir, 'notes.txt') },
      DEFAULT_RULES,
      resolvedRoots
    )
    expect(allowedRead.allowed).toBe(true)
    expect(allowedRead.effectiveAction).toBe('allow')

    const unknownTool = evaluateToolCall(
      'unlisted_tool',
      { path: path.join(allowedDir, 'notes.txt') },
      DEFAULT_RULES,
      resolvedRoots
    )
    expect(unknownTool.allowed).toBe(false)
    expect(unknownTool.matchedAction).toBe('ask')
    expect(unknownTool.ruleId).toBe('default-ask')
  })

  it('enforces block > ask > allow precedence regardless of rule order', () => {
    const allowRule: FirewallRule = {
      id: 'allow-read',
      action: 'allow',
      toolName: 'read_text_file'
    }
    const askRule: FirewallRule = {
      id: 'ask-notes',
      action: 'ask',
      toolName: 'read_text_file',
      pathRegex: /notes\.txt$/i
    }
    const blockRule: FirewallRule = {
      id: 'block-notes',
      action: 'block',
      toolName: 'read_text_file',
      argumentRegex: /notes\.txt/i
    }

    const blockBeatsAllow = evaluateToolCall(
      'read_text_file',
      { path: path.join(allowedDir, 'notes.txt') },
      [allowRule, askRule, blockRule],
      resolvedRoots
    )
    expect(blockBeatsAllow.allowed).toBe(false)
    expect(blockBeatsAllow.matchedAction).toBe('block')
    expect(blockBeatsAllow.ruleId).toBe('block-notes')

    const blockBeatsAllowReversed = evaluateToolCall(
      'read_text_file',
      { path: path.join(allowedDir, 'notes.txt') },
      [blockRule, askRule, allowRule],
      resolvedRoots
    )
    expect(blockBeatsAllowReversed.allowed).toBe(false)
    expect(blockBeatsAllowReversed.ruleId).toBe('block-notes')

    const askBeatsAllow = evaluateToolCall(
      'read_text_file',
      { path: path.join(allowedDir, 'notes.txt') },
      [allowRule, askRule],
      resolvedRoots
    )
    expect(askBeatsAllow.allowed).toBe(false)
    expect(askBeatsAllow.matchedAction).toBe('ask')
    expect(askBeatsAllow.effectiveAction).toBe('block')
    expect(askBeatsAllow.ruleId).toBe('ask-notes')
  })

  it('unconditionally blocks writes or edits containing [REDACTED] across any file-changing tool', () => {
    const allowAll: FirewallRule = {
      id: 'allow-all',
      action: 'allow',
      toolName: '*'
    }

    const writeCheck = evaluateToolCall(
      'write_file',
      { path: path.join(allowedDir, 'config.json'), content: '{"apiKey":"[REDACTED]"}' },
      [allowAll],
      resolvedRoots
    )
    expect(writeCheck.allowed).toBe(false)
    expect(writeCheck.matchedAction).toBe('block')
    expect(writeCheck.ruleId).toBe('block-redacted-write')

    const editCheck = evaluateToolCall(
      'edit_file',
      {
        path: path.join(allowedDir, 'config.json'),
        edits: [{ oldText: 'sk-old', newText: '[REDACTED]' }]
      },
      [allowAll],
      resolvedRoots
    )
    expect(editCheck.allowed).toBe(false)
    expect(editCheck.ruleId).toBe('block-redacted-write')

    const customMutatorCheck = evaluateToolCall(
      'apply_patch',
      { path: path.join(allowedDir, 'config.json'), patch: '+apiKey=[REDACTED]' },
      [allowAll],
      resolvedRoots
    )
    expect(customMutatorCheck.allowed).toBe(false)
    expect(customMutatorCheck.ruleId).toBe('block-redacted-write')

    const readOnlySearch = evaluateToolCall(
      'search_files',
      { path: allowedDir, pattern: '[REDACTED]' },
      [allowAll],
      resolvedRoots
    )
    expect(readOnlySearch.allowed).toBe(true)
  })

  it('uses default rules when rules.json is missing and blocks when corrupt', () => {
    const missingResult = loadSavedRules(path.join(tempRoot, 'missing-rules.json'))
    expect(missingResult.ok).toBe(true)
    if (missingResult.ok) {
      expect(missingResult.rules.length).toBe(DEFAULT_RULES.length)
    }

    const corruptPath = path.join(tempRoot, 'corrupt-rules.json')
    writeFileSync(corruptPath, '{not valid json')
    const corruptResult = loadSavedRules(corruptPath)
    expect(corruptResult.ok).toBe(false)

    const badRegexPath = path.join(tempRoot, 'bad-regex.json')
    writeFileSync(
      badRegexPath,
      JSON.stringify([
        {
          id: 'broken',
          action: 'block',
          toolName: null,
          argumentRegex: '[unclosed',
          pathRegex: null,
          enabled: true
        }
      ])
    )
    expect(loadSavedRules(badRegexPath).ok).toBe(false)
  })
})

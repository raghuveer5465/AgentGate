import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import type { DatabaseSync } from 'node:sqlite'
import {
  deletePolicyRule,
  endSession,
  exportRulesSnapshot,
  insertToolEvent,
  listPolicyRules,
  listSessions,
  listToolEvents,
  openDatabase,
  reorderPolicyRules,
  upsertPolicyRule,
  upsertSession
} from '../db'

describe('sqlite repository', () => {
  let tempDir: string
  let dbPath: string
  let db: DatabaseSync

  beforeEach(() => {
    tempDir = mkdtempSync(path.join(tmpdir(), 'agentgate-db-'))
    dbPath = path.join(tempDir, 'agentgate.db')
    db = openDatabase(dbPath)
  })

  afterEach(() => {
    db.close()
    rmSync(tempDir, { recursive: true, force: true })
  })

  it('creates schema in WAL mode and seeds default policy rules', () => {
    const mode = db.prepare('PRAGMA journal_mode').get() as { journal_mode: string }
    expect(mode.journal_mode.toLowerCase()).toBe('wal')

    const rules = listPolicyRules(db)
    expect(rules.length).toBeGreaterThanOrEqual(4)
    expect(rules.some((rule) => rule.id === 'block-env-path' && rule.action === 'block')).toBe(true)
  })

  it('persists sessions and ends them cleanly across reopen', () => {
    upsertSession(db, {
      id: 'sess-1',
      command: 'node',
      args: ['server.js', 'sandbox'],
      allowedRoots: ['C:\\dev\\AgentGate\\sandbox'],
      startedAt: '2026-12-30T10:00:00.000Z'
    })
    endSession(db, 'sess-1', '2026-12-30T10:05:00.000Z')
    db.close()

    db = openDatabase(dbPath)
    const sessions = listSessions(db)
    expect(sessions).toHaveLength(1)
    expect(sessions[0].id).toBe('sess-1')
    expect(sessions[0].status).toBe('ended')
    expect(sessions[0].endedAt).toBe('2026-12-30T10:05:00.000Z')
  })

  it('redacts secrets before storing tool events and supports filtering', () => {
    upsertSession(db, {
      id: 'sess-2',
      command: 'node',
      args: [],
      allowedRoots: []
    })

    const stored = insertToolEvent(db, {
      sessionId: 'sess-2',
      toolName: 'read_text_file',
      decision: 'allowed',
      ruleId: 'allow-readonly-filesystem-tools',
      matchedAction: 'allow',
      latencyMs: 12.5,
      request: { arguments: { path: 'sandbox/config.json', apiKey: 'sk-secret-12345678' } },
      response: {
        content: [{ type: 'text', text: '{"apiKey":"sk-demo-fake99887766554433221100"}' }]
      }
    })

    insertToolEvent(db, {
      sessionId: 'sess-2',
      toolName: 'read_text_file',
      decision: 'blocked',
      ruleId: 'block-env-path',
      matchedAction: 'block',
      latencyMs: 1.2,
      request: { arguments: { path: 'sandbox/.env' } },
      response: { error: { code: -32001, message: 'Blocked' } },
      errorMessage: 'Blocked by rule "block-env-path"'
    })

    expect(stored.redacted).toBe(true)
    expect(JSON.stringify(stored.request)).not.toContain('sk-secret-')
    expect(JSON.stringify(stored.response)).not.toContain('sk-demo-')

    const blockedOnly = listToolEvents(db, { sessionId: 'sess-2', decision: 'blocked' })
    expect(blockedOnly).toHaveLength(1)
    expect(blockedOnly[0].ruleId).toBe('block-env-path')

    const redactedOnly = listToolEvents(db, { sessionId: 'sess-2', redactedOnly: true })
    expect(redactedOnly).toHaveLength(1)
    expect(redactedOnly[0].id).toBe(stored.id)

    const searched = listToolEvents(db, { search: 'config.json' })
    expect(searched).toHaveLength(1)
  })

  it('upserts and deletes policy rules', () => {
    const created = upsertPolicyRule(db, {
      id: 'custom-block-passwd',
      action: 'block',
      toolName: 'read_text_file',
      pathRegex: 'passwd$'
    })
    expect(created.id).toBe('custom-block-passwd')
    expect(created.enabled).toBe(true)

    const updated = upsertPolicyRule(db, {
      id: 'custom-block-passwd',
      action: 'ask',
      toolName: 'read_text_file',
      pathRegex: 'passwd$',
      enabled: false
    })
    expect(updated.action).toBe('ask')
    expect(updated.enabled).toBe(false)

    expect(deletePolicyRule(db, 'custom-block-passwd')).toBe(true)
    expect(deletePolicyRule(db, 'custom-block-passwd')).toBe(false)
  })

  it('reorders policy rules, rejects invalid regexes, and exports rules.json', () => {
    const initialIds = listPolicyRules(db).map((rule) => rule.id)
    const reversed = [...initialIds].reverse()
    const reordered = reorderPolicyRules(db, reversed)
    expect(reordered.map((rule) => rule.id)).toEqual(reversed)

    expect(() =>
      upsertPolicyRule(db, {
        id: 'bad-regex-rule',
        action: 'block',
        pathRegex: '[unclosed'
      })
    ).toThrow()

    const snapshotPath = path.join(tempDir, 'rules.json')
    exportRulesSnapshot(db, snapshotPath)
    const parsed = JSON.parse(readFileSync(snapshotPath, 'utf8')) as Array<{ id: string }>
    expect(parsed.map((rule) => rule.id)).toEqual(reversed)
  })
})

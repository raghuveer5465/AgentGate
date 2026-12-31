import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { redactText, redactValue } from '../proxy/redactor'
import { compilePolicyRules, getDefaultRulesFilePath } from '../proxy/rules'
import type {
  EventDecision,
  PolicyRuleRecord,
  RuleAction,
  SessionRecord,
  SessionStatus,
  ToolEventFilter,
  ToolEventRecord,
  UpsertPolicyRuleInput
} from '../shared/types'

export type {
  EventDecision,
  PolicyRuleRecord,
  RuleAction,
  SessionRecord,
  SessionStatus,
  ToolEventFilter,
  ToolEventRecord,
  UpsertPolicyRuleInput
}

export interface CreateSessionInput {
  id: string
  command: string
  args: string[]
  allowedRoots: string[]
  startedAt?: string
}

export interface CreateToolEventInput {
  sessionId: string
  createdAt?: string
  toolName: string
  decision: EventDecision
  redacted?: boolean
  ruleId?: string | null
  matchedAction?: RuleAction | null
  latencyMs: number
  request: unknown
  response: unknown
  errorMessage?: string | null
}

interface SessionRow {
  id: string
  command: string
  args_json: string
  allowed_roots_json: string
  status: SessionStatus
  started_at: string
  ended_at: string | null
}

interface ToolEventRow {
  id: number
  session_id: string
  created_at: string
  tool_name: string
  decision: EventDecision
  redacted: number
  rule_id: string | null
  matched_action: RuleAction | null
  latency_ms: number
  request_json: string
  response_json: string
  error_message: string | null
}

interface PolicyRuleRow {
  id: string
  action: RuleAction
  tool_name: string | null
  argument_regex: string | null
  path_regex: string | null
  enabled: number
  sort_order: number
  created_at: string
  updated_at: string
}

const DEFAULT_POLICY_RULES: UpsertPolicyRuleInput[] = [
  {
    id: 'block-env-path',
    action: 'block',
    pathRegex: '(?:^|[\\\\/])\\.env(?:\\.[^\\\\/]*)?$'
  },
  {
    id: 'block-env-argument',
    action: 'block',
    argumentRegex: '(?:^|[\\\\/"\'])\\.env(?:\\.[^\\\\/"\']*)?(?:$|[\\\\/"\'])'
  },
  {
    id: 'ask-mutating-filesystem-tools',
    action: 'ask',
    toolName:
      '^(?:write_file|append_file|edit_file|create_directory|move_file|copy_file|delete_file|delete_directory)$'
  },
  {
    id: 'allow-readonly-filesystem-tools',
    action: 'allow',
    toolName:
      '^(?:read_file|read_text_file|read_media_file|read_multiple_files|list_directory|list_directory_with_sizes|directory_tree|search_files|get_file_info|list_allowed_directories)$'
  }
]

function parseJsonSafely<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T
  } catch {
    return fallback
  }
}

function mapSessionRow(row: SessionRow): SessionRecord {
  return {
    id: row.id,
    command: row.command,
    args: parseJsonSafely<string[]>(row.args_json, []),
    allowedRoots: parseJsonSafely<string[]>(row.allowed_roots_json, []),
    status: row.status,
    startedAt: row.started_at,
    endedAt: row.ended_at
  }
}

function mapToolEventRow(row: ToolEventRow): ToolEventRecord {
  return {
    id: row.id,
    sessionId: row.session_id,
    createdAt: row.created_at,
    toolName: row.tool_name,
    decision: row.decision,
    redacted: row.redacted === 1,
    ruleId: row.rule_id,
    matchedAction: row.matched_action,
    latencyMs: row.latency_ms,
    request: parseJsonSafely<unknown>(row.request_json, null),
    response: parseJsonSafely<unknown>(row.response_json, null),
    errorMessage: row.error_message
  }
}

function mapPolicyRuleRow(row: PolicyRuleRow): PolicyRuleRecord {
  return {
    id: row.id,
    action: row.action,
    toolName: row.tool_name,
    argumentRegex: row.argument_regex,
    pathRegex: row.path_regex,
    enabled: row.enabled === 1,
    sortOrder: row.sort_order ?? 0,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  }
}

function ensurePolicyRulesSortOrderColumn(db: DatabaseSync): void {
  const columns = db.prepare('PRAGMA table_info(policy_rules)').all() as Array<{ name: string }>
  if (columns.some((column) => column.name === 'sort_order')) {
    return
  }
  db.exec('ALTER TABLE policy_rules ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0')
  const rows = db
    .prepare('SELECT id FROM policy_rules ORDER BY created_at ASC, id ASC')
    .all() as Array<{ id: string }>
  const update = db.prepare('UPDATE policy_rules SET sort_order = ? WHERE id = ?')
  rows.forEach((row, index) => {
    update.run(index, row.id)
  })
}

function seedDefaultPolicyRules(db: DatabaseSync): void {
  const countRow = db.prepare('SELECT COUNT(*) AS count FROM policy_rules').get() as {
    count: number
  }
  if (countRow.count > 0) {
    return
  }
  DEFAULT_POLICY_RULES.forEach((rule, index) => {
    upsertPolicyRule(db, { ...rule, sortOrder: index })
  })
}

export function openDatabase(dbPath: string): DatabaseSync {
  if (dbPath !== ':memory:') {
    mkdirSync(dirname(dbPath), { recursive: true })
  }
  const db = new DatabaseSync(dbPath, { timeout: 5000 })
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      command TEXT NOT NULL,
      args_json TEXT NOT NULL,
      allowed_roots_json TEXT NOT NULL,
      status TEXT NOT NULL,
      started_at TEXT NOT NULL,
      ended_at TEXT
    );

    CREATE TABLE IF NOT EXISTS tool_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
      created_at TEXT NOT NULL,
      tool_name TEXT NOT NULL,
      decision TEXT NOT NULL,
      redacted INTEGER NOT NULL DEFAULT 0,
      rule_id TEXT,
      matched_action TEXT,
      latency_ms REAL NOT NULL,
      request_json TEXT NOT NULL,
      response_json TEXT NOT NULL,
      error_message TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_tool_events_session_created
      ON tool_events(session_id, created_at DESC, id DESC);

    CREATE INDEX IF NOT EXISTS idx_tool_events_created
      ON tool_events(created_at DESC, id DESC);

    CREATE TABLE IF NOT EXISTS policy_rules (
      id TEXT PRIMARY KEY,
      action TEXT NOT NULL,
      tool_name TEXT,
      argument_regex TEXT,
      path_regex TEXT,
      enabled INTEGER NOT NULL DEFAULT 1,
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `)
  ensurePolicyRulesSortOrderColumn(db)
  seedDefaultPolicyRules(db)
  return db
}

export function upsertSession(db: DatabaseSync, input: CreateSessionInput): SessionRecord {
  const startedAt = input.startedAt ?? new Date().toISOString()
  const safeCommand = redactText(input.command)
  const safeArgs = redactValue(input.args)
  const safeRoots = redactValue(input.allowedRoots)

  db.prepare(
    `
    INSERT INTO sessions (id, command, args_json, allowed_roots_json, status, started_at, ended_at)
    VALUES (?, ?, ?, ?, 'active', ?, NULL)
    ON CONFLICT(id) DO UPDATE SET
      command = excluded.command,
      args_json = excluded.args_json,
      allowed_roots_json = excluded.allowed_roots_json,
      status = 'active',
      ended_at = NULL
    `
  ).run(input.id, safeCommand, JSON.stringify(safeArgs), JSON.stringify(safeRoots), startedAt)

  const row = db
    .prepare('SELECT * FROM sessions WHERE id = ?')
    .get(input.id) as unknown as SessionRow
  return mapSessionRow(row)
}

export function endSession(
  db: DatabaseSync,
  sessionId: string,
  endedAt: string = new Date().toISOString()
): void {
  db.prepare(
    `
    UPDATE sessions
    SET status = 'ended', ended_at = COALESCE(ended_at, ?)
    WHERE id = ?
    `
  ).run(endedAt, sessionId)
}

export function listSessions(db: DatabaseSync, limit = 100): SessionRecord[] {
  const rows = db
    .prepare('SELECT * FROM sessions ORDER BY started_at DESC LIMIT ?')
    .all(limit) as unknown as SessionRow[]
  return rows.map(mapSessionRow)
}

export function insertToolEvent(db: DatabaseSync, input: CreateToolEventInput): ToolEventRecord {
  const createdAt = input.createdAt ?? new Date().toISOString()
  const rawRequestSerialized = JSON.stringify(input.request ?? null)
  const rawResponseSerialized = JSON.stringify(input.response ?? null)
  const safeRequest = redactValue(input.request ?? null)
  const safeResponse = redactValue(input.response ?? null)
  const safeRequestSerialized = JSON.stringify(safeRequest)
  const safeResponseSerialized = JSON.stringify(safeResponse)
  const safeError = input.errorMessage ? redactText(input.errorMessage) : null
  const wasRedacted =
    Boolean(input.redacted) ||
    safeRequestSerialized !== rawRequestSerialized ||
    safeResponseSerialized !== rawResponseSerialized ||
    (input.errorMessage ? safeError !== input.errorMessage : false)

  db.prepare(
    `
    INSERT OR IGNORE INTO sessions (id, command, args_json, allowed_roots_json, status, started_at, ended_at)
    VALUES (?, 'unknown', '[]', '[]', 'active', ?, NULL)
    `
  ).run(input.sessionId, createdAt)

  const result = db
    .prepare(
      `
      INSERT INTO tool_events (
        session_id,
        created_at,
        tool_name,
        decision,
        redacted,
        rule_id,
        matched_action,
        latency_ms,
        request_json,
        response_json,
        error_message
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `
    )
    .run(
      input.sessionId,
      createdAt,
      input.toolName,
      input.decision,
      wasRedacted ? 1 : 0,
      input.ruleId ?? null,
      input.matchedAction ?? null,
      input.latencyMs,
      safeRequestSerialized,
      safeResponseSerialized,
      safeError
    )

  const row = db
    .prepare('SELECT * FROM tool_events WHERE id = ?')
    .get(Number(result.lastInsertRowid)) as unknown as ToolEventRow
  return mapToolEventRow(row)
}

export function listToolEvents(db: DatabaseSync, filter: ToolEventFilter = {}): ToolEventRecord[] {
  const clauses: string[] = []
  const params: Array<string | number> = []

  if (filter.sessionId) {
    clauses.push('session_id = ?')
    params.push(filter.sessionId)
  }
  if (filter.decision) {
    clauses.push('decision = ?')
    params.push(filter.decision)
  }
  if (filter.redactedOnly) {
    clauses.push('redacted = 1')
  }
  if (filter.search && filter.search.trim().length > 0) {
    const pattern = `%${filter.search.trim()}%`
    clauses.push(
      "(tool_name LIKE ? OR request_json LIKE ? OR response_json LIKE ? OR COALESCE(rule_id, '') LIKE ?)"
    )
    params.push(pattern, pattern, pattern, pattern)
  }

  const whereClause = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : ''
  const limit = filter.limit ?? 500
  params.push(limit)

  const rows = db
    .prepare(`SELECT * FROM tool_events ${whereClause} ORDER BY created_at DESC, id DESC LIMIT ?`)
    .all(...params) as unknown as ToolEventRow[]
  return rows.map(mapToolEventRow)
}

export function listPolicyRules(db: DatabaseSync): PolicyRuleRecord[] {
  const rows = db
    .prepare('SELECT * FROM policy_rules ORDER BY sort_order ASC, created_at ASC, id ASC')
    .all() as unknown as PolicyRuleRow[]
  return rows.map(mapPolicyRuleRow)
}

export function upsertPolicyRule(db: DatabaseSync, input: UpsertPolicyRuleInput): PolicyRuleRecord {
  const candidateCheck = compilePolicyRules([
    {
      id: input.id,
      action: input.action,
      toolName: input.toolName ?? null,
      argumentRegex: input.argumentRegex ?? null,
      pathRegex: input.pathRegex ?? null,
      enabled: input.enabled !== false,
      sortOrder: input.sortOrder ?? 0
    }
  ])
  if (!candidateCheck.ok) {
    throw new Error(candidateCheck.reason)
  }

  const now = new Date().toISOString()
  const existing = db.prepare('SELECT sort_order FROM policy_rules WHERE id = ?').get(input.id) as
    { sort_order: number } | undefined
  let sortOrder = input.sortOrder
  if (sortOrder === undefined) {
    if (existing) {
      sortOrder = existing.sort_order
    } else {
      const maxRow = db
        .prepare('SELECT COALESCE(MAX(sort_order), -1) AS max_order FROM policy_rules')
        .get() as { max_order: number }
      sortOrder = maxRow.max_order + 1
    }
  }

  db.prepare(
    `
    INSERT INTO policy_rules (
      id,
      action,
      tool_name,
      argument_regex,
      path_regex,
      enabled,
      sort_order,
      created_at,
      updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      action = excluded.action,
      tool_name = excluded.tool_name,
      argument_regex = excluded.argument_regex,
      path_regex = excluded.path_regex,
      enabled = excluded.enabled,
      sort_order = excluded.sort_order,
      updated_at = excluded.updated_at
    `
  ).run(
    input.id,
    input.action,
    input.toolName ?? null,
    input.argumentRegex ?? null,
    input.pathRegex ?? null,
    input.enabled === false ? 0 : 1,
    sortOrder,
    now,
    now
  )

  const row = db
    .prepare('SELECT * FROM policy_rules WHERE id = ?')
    .get(input.id) as unknown as PolicyRuleRow
  return mapPolicyRuleRow(row)
}

export function reorderPolicyRules(db: DatabaseSync, orderedIds: string[]): PolicyRuleRecord[] {
  const now = new Date().toISOString()
  const update = db.prepare('UPDATE policy_rules SET sort_order = ?, updated_at = ? WHERE id = ?')
  db.exec('BEGIN')
  try {
    let order = 0
    for (const id of orderedIds) {
      update.run(order, now, id)
      order += 1
    }
    const existingRows = db
      .prepare('SELECT id FROM policy_rules ORDER BY sort_order ASC, created_at ASC, id ASC')
      .all() as Array<{ id: string }>
    const seen = new Set(orderedIds)
    for (const row of existingRows) {
      if (!seen.has(row.id)) {
        update.run(order, now, row.id)
        order += 1
      }
    }
    db.exec('COMMIT')
  } catch (error) {
    db.exec('ROLLBACK')
    throw error
  }
  return listPolicyRules(db)
}

export function deletePolicyRule(db: DatabaseSync, id: string): boolean {
  const result = db.prepare('DELETE FROM policy_rules WHERE id = ?').run(id)
  return result.changes > 0
}

export function exportRulesSnapshot(
  db: DatabaseSync,
  rulesPath: string = getDefaultRulesFilePath()
): PolicyRuleRecord[] {
  const rules = listPolicyRules(db)
  mkdirSync(dirname(rulesPath), { recursive: true })
  writeFileSync(rulesPath, JSON.stringify(rules, null, 2) + '\n', 'utf8')
  return rules
}

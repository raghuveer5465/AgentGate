export type SessionStatus = 'active' | 'ended'
export type EventDecision = 'allowed' | 'blocked'
export type RuleAction = 'allow' | 'ask' | 'block'
export type NavSection = 'live' | 'rules' | 'replay' | 'graph'
export type EventFilterMode = 'all' | 'allowed' | 'blocked' | 'redacted'

export interface SessionRecord {
  id: string
  command: string
  args: string[]
  allowedRoots: string[]
  status: SessionStatus
  startedAt: string
  endedAt: string | null
}

export interface ToolEventRecord {
  id: number
  sessionId: string
  createdAt: string
  toolName: string
  decision: EventDecision
  redacted: boolean
  ruleId: string | null
  matchedAction: RuleAction | null
  latencyMs: number
  request: unknown
  response: unknown
  errorMessage: string | null
}

export interface ToolEventFilter {
  sessionId?: string
  decision?: EventDecision
  redactedOnly?: boolean
  search?: string
  limit?: number
}

export interface PolicyRuleRecord {
  id: string
  action: RuleAction
  toolName: string | null
  argumentRegex: string | null
  pathRegex: string | null
  enabled: boolean
  createdAt: string
  updatedAt: string
}

export interface UpsertPolicyRuleInput {
  id: string
  action: RuleAction
  toolName?: string | null
  argumentRegex?: string | null
  pathRegex?: string | null
  enabled?: boolean
}

export const IPC_CHANNELS = {
  LIST_SESSIONS: 'agentgate:list-sessions',
  LIST_EVENTS: 'agentgate:list-events',
  LIST_RULES: 'agentgate:list-rules',
  UPSERT_RULE: 'agentgate:upsert-rule',
  DELETE_RULE: 'agentgate:delete-rule',
  GET_CONNECTION_COUNT: 'agentgate:get-connection-count',
  ON_TOOL_EVENT: 'agentgate:on-tool-event',
  ON_SESSION_CHANGE: 'agentgate:on-session-change',
  ON_SESSION_ENDED: 'agentgate:on-session-ended',
  ON_CONNECTION_COUNT: 'agentgate:on-connection-count'
} as const

export interface AgentGateBridge {
  listSessions: (limit?: number) => Promise<SessionRecord[]>
  listEvents: (filter?: ToolEventFilter) => Promise<ToolEventRecord[]>
  listRules: () => Promise<PolicyRuleRecord[]>
  upsertRule: (input: UpsertPolicyRuleInput) => Promise<PolicyRuleRecord>
  deleteRule: (id: string) => Promise<boolean>
  getConnectionCount: () => Promise<number>
  onToolEvent: (listener: (event: ToolEventRecord) => void) => () => void
  onSessionChange: (listener: (session: SessionRecord) => void) => () => void
  onSessionEnded: (listener: (sessionId: string) => void) => () => void
  onConnectionCount: (listener: (count: number) => void) => () => void
}

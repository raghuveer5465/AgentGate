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
  sortOrder: number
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
  sortOrder?: number
}

export interface ApprovalRequestRecord {
  approvalId: string
  sessionId: string
  requestId: string | number
  toolName: string
  arguments: Record<string, unknown>
  hasRedactedArgs: boolean
  ruleId: string
  reason: string
  createdAt: string
  expiresAt: string
}

export interface ApprovalDecisionPayload {
  approvalId: string
  decision: 'approve' | 'block' | 'edit'
  editedArguments?: Record<string, unknown>
  scope?: 'once' | 'session'
  reason?: string
}

export const IPC_CHANNELS = {
  LIST_SESSIONS: 'agentgate:list-sessions',
  LIST_EVENTS: 'agentgate:list-events',
  LIST_RULES: 'agentgate:list-rules',
  UPSERT_RULE: 'agentgate:upsert-rule',
  DELETE_RULE: 'agentgate:delete-rule',
  REORDER_RULES: 'agentgate:reorder-rules',
  GET_CONNECTION_COUNT: 'agentgate:get-connection-count',
  COPY_MCP_CONFIG: 'agentgate:copy-mcp-config',
  LIST_PENDING_APPROVALS: 'agentgate:list-pending-approvals',
  SUBMIT_APPROVAL_DECISION: 'agentgate:submit-approval-decision',
  ON_TOOL_EVENT: 'agentgate:on-tool-event',
  ON_SESSION_CHANGE: 'agentgate:on-session-change',
  ON_SESSION_ENDED: 'agentgate:on-session-ended',
  ON_CONNECTION_COUNT: 'agentgate:on-connection-count',
  ON_APPROVAL_REQUIRED: 'agentgate:on-approval-required',
  ON_APPROVAL_RESOLVED: 'agentgate:on-approval-resolved'
} as const

export interface AgentGateBridge {
  listSessions: (limit?: number) => Promise<SessionRecord[]>
  listEvents: (filter?: ToolEventFilter) => Promise<ToolEventRecord[]>
  listRules: () => Promise<PolicyRuleRecord[]>
  upsertRule: (input: UpsertPolicyRuleInput) => Promise<PolicyRuleRecord>
  deleteRule: (id: string) => Promise<boolean>
  reorderRules: (orderedIds: string[]) => Promise<PolicyRuleRecord[]>
  getConnectionCount: () => Promise<number>
  copyMcpConfig: () => Promise<string>
  listPendingApprovals: () => Promise<ApprovalRequestRecord[]>
  submitApprovalDecision: (decision: ApprovalDecisionPayload) => Promise<boolean>
  onToolEvent: (listener: (event: ToolEventRecord) => void) => () => void
  onSessionChange: (listener: (session: SessionRecord) => void) => () => void
  onSessionEnded: (listener: (sessionId: string) => void) => () => void
  onConnectionCount: (listener: (count: number) => void) => () => void
  onApprovalRequired: (listener: (approval: ApprovalRequestRecord) => void) => () => void
  onApprovalResolved: (listener: (approvalId: string) => void) => () => void
}

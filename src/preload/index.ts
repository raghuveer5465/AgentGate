import { contextBridge, ipcRenderer, type IpcRendererEvent } from 'electron'
import { electronAPI } from '@electron-toolkit/preload'
import {
  IPC_CHANNELS,
  type AgentGateBridge,
  type ApprovalDecisionPayload,
  type ApprovalRequestRecord,
  type PolicyRuleRecord,
  type SessionRecord,
  type ToolEventFilter,
  type ToolEventRecord,
  type UpsertPolicyRuleInput
} from '../shared/types'

function subscribe<T>(channel: string, listener: (payload: T) => void): () => void {
  const handler = (_event: IpcRendererEvent, payload: T): void => {
    listener(payload)
  }
  ipcRenderer.on(channel, handler)
  return () => {
    ipcRenderer.removeListener(channel, handler)
  }
}

const agentgateApi: AgentGateBridge = {
  listSessions: (limit?: number): Promise<SessionRecord[]> =>
    ipcRenderer.invoke(IPC_CHANNELS.LIST_SESSIONS, limit),
  listEvents: (filter?: ToolEventFilter): Promise<ToolEventRecord[]> =>
    ipcRenderer.invoke(IPC_CHANNELS.LIST_EVENTS, filter),
  listRules: (): Promise<PolicyRuleRecord[]> => ipcRenderer.invoke(IPC_CHANNELS.LIST_RULES),
  upsertRule: (input: UpsertPolicyRuleInput): Promise<PolicyRuleRecord> =>
    ipcRenderer.invoke(IPC_CHANNELS.UPSERT_RULE, input),
  deleteRule: (id: string): Promise<boolean> => ipcRenderer.invoke(IPC_CHANNELS.DELETE_RULE, id),
  reorderRules: (orderedIds: string[]): Promise<PolicyRuleRecord[]> =>
    ipcRenderer.invoke(IPC_CHANNELS.REORDER_RULES, orderedIds),
  getConnectionCount: (): Promise<number> => ipcRenderer.invoke(IPC_CHANNELS.GET_CONNECTION_COUNT),
  copyMcpConfig: (): Promise<string> => ipcRenderer.invoke(IPC_CHANNELS.COPY_MCP_CONFIG),
  listPendingApprovals: (): Promise<ApprovalRequestRecord[]> =>
    ipcRenderer.invoke(IPC_CHANNELS.LIST_PENDING_APPROVALS),
  submitApprovalDecision: (decision: ApprovalDecisionPayload): Promise<boolean> =>
    ipcRenderer.invoke(IPC_CHANNELS.SUBMIT_APPROVAL_DECISION, decision),
  onToolEvent: (listener) => subscribe<ToolEventRecord>(IPC_CHANNELS.ON_TOOL_EVENT, listener),
  onSessionChange: (listener) => subscribe<SessionRecord>(IPC_CHANNELS.ON_SESSION_CHANGE, listener),
  onSessionEnded: (listener) => subscribe<string>(IPC_CHANNELS.ON_SESSION_ENDED, listener),
  onConnectionCount: (listener) => subscribe<number>(IPC_CHANNELS.ON_CONNECTION_COUNT, listener),
  onApprovalRequired: (listener) =>
    subscribe<ApprovalRequestRecord>(IPC_CHANNELS.ON_APPROVAL_REQUIRED, listener),
  onApprovalResolved: (listener) => subscribe<string>(IPC_CHANNELS.ON_APPROVAL_RESOLVED, listener)
}

if (process.contextIsolated) {
  try {
    contextBridge.exposeInMainWorld('electron', electronAPI)
    contextBridge.exposeInMainWorld('agentgate', agentgateApi)
  } catch (error) {
    console.error(error)
  }
}

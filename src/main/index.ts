import { app, shell, BrowserWindow, ipcMain } from 'electron'
import { join } from 'path'
import type { DatabaseSync } from 'node:sqlite'
import { electronApp, optimizer, is } from '@electron-toolkit/utils'
import icon from '../../resources/icon.png?asset'
import {
  IPC_CHANNELS,
  type ApprovalDecisionPayload,
  type ToolEventFilter,
  type UpsertPolicyRuleInput
} from '../shared/types'
import {
  deletePolicyRule,
  listPolicyRules,
  listSessions,
  listToolEvents,
  openDatabase,
  upsertPolicyRule
} from './db'
import { startTelemetryServer, type TelemetryServerHandle } from './ipcServer'

let database: DatabaseSync | null = null
let telemetryServer: TelemetryServerHandle | null = null

function broadcastToRenderers(channel: string, payload: unknown): void {
  for (const win of BrowserWindow.getAllWindows()) {
    if (!win.isDestroyed()) {
      win.webContents.send(channel, payload)
    }
  }
}

function registerIpcHandlers(): void {
  ipcMain.handle(IPC_CHANNELS.LIST_SESSIONS, (_event, limit?: number) => {
    if (!database) {
      return []
    }
    return listSessions(database, limit)
  })

  ipcMain.handle(IPC_CHANNELS.LIST_EVENTS, (_event, filter?: ToolEventFilter) => {
    if (!database) {
      return []
    }
    return listToolEvents(database, filter)
  })

  ipcMain.handle(IPC_CHANNELS.LIST_RULES, () => {
    if (!database) {
      return []
    }
    return listPolicyRules(database)
  })

  ipcMain.handle(IPC_CHANNELS.UPSERT_RULE, (_event, input: UpsertPolicyRuleInput) => {
    if (!database) {
      throw new Error('Database is not initialized')
    }
    return upsertPolicyRule(database, input)
  })

  ipcMain.handle(IPC_CHANNELS.DELETE_RULE, (_event, id: string) => {
    if (!database) {
      return false
    }
    return deletePolicyRule(database, id)
  })

  ipcMain.handle(IPC_CHANNELS.GET_CONNECTION_COUNT, () => {
    return telemetryServer?.getConnectedCount() ?? 0
  })

  ipcMain.handle(IPC_CHANNELS.LIST_PENDING_APPROVALS, () => {
    return telemetryServer?.listPendingApprovals() ?? []
  })

  ipcMain.handle(
    IPC_CHANNELS.SUBMIT_APPROVAL_DECISION,
    (_event, decision: ApprovalDecisionPayload) => {
      return telemetryServer?.resolveApproval(decision) ?? false
    }
  )
}

function createWindow(): void {
  const mainWindow = new BrowserWindow({
    width: 1180,
    height: 760,
    show: false,
    autoHideMenuBar: true,
    ...(process.platform === 'linux' ? { icon } : {}),
    webPreferences: {
      preload: join(__dirname, '../preload/index.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false
    }
  })

  mainWindow.on('ready-to-show', () => {
    mainWindow.show()
  })

  mainWindow.webContents.setWindowOpenHandler((details) => {
    shell.openExternal(details.url)
    return { action: 'deny' }
  })

  if (is.dev && process.env['ELECTRON_RENDERER_URL']) {
    mainWindow.loadURL(process.env['ELECTRON_RENDERER_URL'])
  } else {
    mainWindow.loadFile(join(__dirname, '../renderer/index.html'))
  }
}

app.whenReady().then(async () => {
  electronApp.setAppUserModelId('com.agentgate.app')
  database = openDatabase(join(app.getPath('userData'), 'agentgate.db'))
  telemetryServer = await startTelemetryServer(database, {
    onToolEvent: (event) => broadcastToRenderers(IPC_CHANNELS.ON_TOOL_EVENT, event),
    onSessionChange: (session) => broadcastToRenderers(IPC_CHANNELS.ON_SESSION_CHANGE, session),
    onSessionEnded: (sessionId) => broadcastToRenderers(IPC_CHANNELS.ON_SESSION_ENDED, sessionId),
    onApprovalRequired: (approval) =>
      broadcastToRenderers(IPC_CHANNELS.ON_APPROVAL_REQUIRED, approval),
    onApprovalResolved: (approvalId) =>
      broadcastToRenderers(IPC_CHANNELS.ON_APPROVAL_RESOLVED, approvalId),
    onConnectionCountChange: (count) =>
      broadcastToRenderers(IPC_CHANNELS.ON_CONNECTION_COUNT, count)
  })

  registerIpcHandlers()

  app.on('browser-window-created', (_, window) => {
    optimizer.watchWindowShortcuts(window)
  })

  createWindow()

  app.on('activate', function () {
    if (BrowserWindow.getAllWindows().length === 0) createWindow()
  })
})

app.on('will-quit', () => {
  void telemetryServer?.close()
  telemetryServer = null
  database?.close()
  database = null
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit()
  }
})

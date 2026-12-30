import type { ElectronAPI } from '@electron-toolkit/preload'
import type { AgentGateBridge } from '../shared/types'

declare global {
  interface Window {
    electron: ElectronAPI
    agentgate: AgentGateBridge
  }
}

import { useEffect, useRef, useState } from 'react'
import type { SessionRecord } from '../../../shared/types'
import { useAgentGateStore } from '../store/useAgentGateStore'

function formatSessionLabel(session: SessionRecord): string {
  const time = new Date(session.startedAt).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  })
  const shortId = session.id.slice(0, 8)
  const statusTag = session.status === 'active' ? 'active' : 'ended'
  return `${shortId} · ${time} (${statusTag})`
}

export function TopBar(): React.JSX.Element {
  const sessions = useAgentGateStore((state) => state.sessions)
  const selectedSessionId = useAgentGateStore((state) => state.selectedSessionId)
  const setSelectedSessionId = useAgentGateStore((state) => state.setSelectedSessionId)
  const connectedProxies = useAgentGateStore((state) => state.connectedProxies)
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'error'>('idle')
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const isConnected = connectedProxies > 0

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current)
      }
    }
  }, [])

  const handleCopyConfig = async (): Promise<void> => {
    if (typeof window === 'undefined' || !window.agentgate) {
      return
    }
    if (copyTimerRef.current) {
      clearTimeout(copyTimerRef.current)
    }
    try {
      await window.agentgate.copyMcpConfig()
      setCopyStatus('copied')
    } catch {
      setCopyStatus('error')
    }
    copyTimerRef.current = setTimeout(() => {
      setCopyStatus('idle')
      copyTimerRef.current = null
    }, 2000)
  }

  return (
    <header className="flex h-14 shrink-0 items-center justify-between border-b border-zinc-800 bg-zinc-900/40 px-5">
      <div className="flex items-center gap-3">
        <label
          htmlFor="session-select"
          className="text-xs font-medium uppercase tracking-wider text-zinc-400"
        >
          Session
        </label>
        <select
          id="session-select"
          value={selectedSessionId ?? ''}
          onChange={(event) => {
            const value = event.target.value
            void setSelectedSessionId(value === '' ? null : value)
          }}
          className="rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-100 focus:border-zinc-500 focus:outline-none"
        >
          <option value="">All sessions ({sessions.length})</option>
          {sessions.map((session) => (
            <option key={session.id} value={session.id}>
              {formatSessionLabel(session)}
            </option>
          ))}
        </select>
      </div>

      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={() => void handleCopyConfig()}
          className="rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-zinc-800"
        >
          {copyStatus === 'copied'
            ? 'Copied MCP Config!'
            : copyStatus === 'error'
              ? 'Copy Failed'
              : 'Copy MCP Config'}
        </button>

        <div className="flex items-center gap-2 rounded-full border border-zinc-800 bg-zinc-900 px-3 py-1 text-xs font-medium">
          <span
            className={`h-2 w-2 rounded-full ${
              isConnected ? 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.7)]' : 'bg-zinc-500'
            }`}
          />
          <span className={isConnected ? 'text-emerald-300' : 'text-zinc-400'}>
            {isConnected ? `Proxy Connected (${connectedProxies})` : 'Proxy Disconnected'}
          </span>
        </div>
      </div>
    </header>
  )
}

import type { EventFilterMode } from '../../../shared/types'
import {
  countEventsByFilter,
  filterEvents,
  formatEventTime,
  formatLatency,
  useAgentGateStore
} from '../store/useAgentGateStore'

const FILTER_OPTIONS: Array<{ id: EventFilterMode; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'allowed', label: 'Allowed' },
  { id: 'blocked', label: 'Blocked' },
  { id: 'redacted', label: 'Redacted' }
]

export function LiveFeed(): React.JSX.Element {
  const events = useAgentGateStore((state) => state.events)
  const selectedSessionId = useAgentGateStore((state) => state.selectedSessionId)
  const selectedEventId = useAgentGateStore((state) => state.selectedEventId)
  const setSelectedEventId = useAgentGateStore((state) => state.setSelectedEventId)
  const filterMode = useAgentGateStore((state) => state.filterMode)
  const setFilterMode = useAgentGateStore((state) => state.setFilterMode)
  const searchQuery = useAgentGateStore((state) => state.searchQuery)
  const setSearchQuery = useAgentGateStore((state) => state.setSearchQuery)

  const counts = countEventsByFilter(events, selectedSessionId)
  const visibleEvents = filterEvents(events, filterMode, searchQuery, selectedSessionId)

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 bg-zinc-900/30 px-4 py-3">
        <input
          type="search"
          value={searchQuery}
          onChange={(event) => setSearchQuery(event.target.value)}
          placeholder="Search tool, rule, or payload..."
          aria-label="Search tool events"
          className="w-64 rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-100 placeholder:text-zinc-500 focus:border-zinc-500 focus:outline-none"
        />

        <div className="flex items-center gap-1.5" role="group" aria-label="Filter events">
          {FILTER_OPTIONS.map((option) => {
            const active = filterMode === option.id
            return (
              <button
                key={option.id}
                type="button"
                onClick={() => setFilterMode(option.id)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  active
                    ? 'bg-zinc-100 text-zinc-900'
                    : 'border border-zinc-800 bg-zinc-900 text-zinc-300 hover:bg-zinc-800'
                }`}
              >
                {option.label} ({counts[option.id]})
              </button>
            )
          })}
        </div>
      </div>

      <div className="flex-1 overflow-auto">
        {visibleEvents.length === 0 ? (
          <div className="flex h-full items-center justify-center p-8 text-sm text-zinc-500">
            {events.length === 0
              ? 'Waiting for MCP tool calls through the proxy...'
              : 'No events match the current filter or search.'}
          </div>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="sticky top-0 border-b border-zinc-800 bg-zinc-900 text-xs uppercase tracking-wider text-zinc-400">
              <tr>
                <th className="px-4 py-2.5">Time</th>
                <th className="px-4 py-2.5">Tool</th>
                <th className="px-4 py-2.5">Latency</th>
                <th className="px-4 py-2.5">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {visibleEvents.map((item) => {
                const isSelected = selectedEventId === item.id
                return (
                  <tr
                    key={item.id}
                    onClick={() => setSelectedEventId(item.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-zinc-800/80' : 'hover:bg-zinc-900/60'
                    }`}
                  >
                    <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs tabular-nums text-zinc-400">
                      {formatEventTime(item.createdAt)}
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="font-mono text-xs font-medium text-zinc-100">
                        {item.toolName}
                      </div>
                      {item.ruleId && (
                        <div className="font-mono text-[11px] text-zinc-500">{item.ruleId}</div>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs tabular-nums text-zinc-300">
                      {formatLatency(item.latencyMs)}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5">
                      <div className="flex items-center gap-1.5">
                        <span
                          className={`inline-flex rounded px-2 py-0.5 text-xs font-medium ${
                            item.decision === 'allowed'
                              ? 'bg-emerald-500/15 text-emerald-300'
                              : 'bg-rose-500/15 text-rose-300'
                          }`}
                        >
                          {item.decision === 'allowed' ? 'Allowed' : 'Blocked'}
                        </span>
                        {item.redacted && (
                          <span className="inline-flex rounded bg-amber-500/15 px-2 py-0.5 text-xs font-medium text-amber-300">
                            Redacted
                          </span>
                        )}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}

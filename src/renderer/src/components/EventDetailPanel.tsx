import {
  buildHighlightedJsonLines,
  formatEventTime,
  formatLatency,
  useAgentGateStore
} from '../store/useAgentGateStore'

function JsonViewer({ title, value }: { title: string; value: unknown }): React.JSX.Element {
  const lines = buildHighlightedJsonLines(value)
  const redactedLineCount = lines.filter((line) => line.hasRedaction).length

  return (
    <div className="flex shrink-0 flex-col overflow-hidden rounded-lg border border-zinc-800 bg-zinc-950">
      <div className="flex items-center justify-between border-b border-zinc-800 bg-zinc-900/70 px-3 py-2">
        <span className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
          {title}
        </span>
        {redactedLineCount > 0 && (
          <span className="rounded bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-300">
            {redactedLineCount} redacted {redactedLineCount === 1 ? 'field' : 'fields'}
          </span>
        )}
      </div>

      <pre className="max-h-72 overflow-auto py-2 font-mono text-xs leading-5 text-zinc-200">
        {lines.map((line) => (
          <div
            key={line.lineNumber}
            className={`px-3 ${
              line.hasRedaction
                ? 'border-l-2 border-amber-400 bg-amber-500/10'
                : 'border-l-2 border-transparent'
            }`}
          >
            {line.segments.map((segment, index) =>
              segment.redacted ? (
                <mark
                  key={index}
                  className="rounded bg-amber-400/25 px-1 font-semibold text-amber-200"
                >
                  {segment.text}
                </mark>
              ) : (
                <span key={index}>{segment.text}</span>
              )
            )}
          </div>
        ))}
      </pre>
    </div>
  )
}

export function EventDetailPanel(): React.JSX.Element {
  const events = useAgentGateStore((state) => state.events)
  const selectedEventId = useAgentGateStore((state) => state.selectedEventId)
  const setSelectedEventId = useAgentGateStore((state) => state.setSelectedEventId)

  const selectedEvent = events.find((event) => event.id === selectedEventId) ?? null

  if (!selectedEvent) {
    return (
      <aside className="flex w-[420px] shrink-0 items-center justify-center border-l border-zinc-800 bg-zinc-900/20 p-6 text-center text-sm text-zinc-500">
        Select an event row to inspect its request and response JSON.
      </aside>
    )
  }

  return (
    <aside className="flex min-h-0 w-[420px] shrink-0 flex-col gap-4 overflow-y-auto border-l border-zinc-800 bg-zinc-900/30 p-4">
      <div className="flex items-start justify-between gap-3 border-b border-zinc-800 pb-3">
        <div className="min-w-0">
          <div className="truncate font-mono text-sm font-semibold text-zinc-100">
            {selectedEvent.toolName}
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-1.5">
            <span
              className={`inline-flex rounded px-2 py-0.5 text-xs font-medium ${
                selectedEvent.decision === 'allowed'
                  ? 'bg-emerald-500/15 text-emerald-300'
                  : 'bg-rose-500/15 text-rose-300'
              }`}
            >
              {selectedEvent.decision === 'allowed' ? 'Allowed' : 'Blocked'}
            </span>
            {selectedEvent.redacted && (
              <span className="inline-flex rounded bg-amber-500/15 px-2 py-0.5 text-xs font-medium text-amber-300">
                Redacted
              </span>
            )}
            <span className="font-mono text-xs text-zinc-400">
              {formatLatency(selectedEvent.latencyMs)}
            </span>
          </div>
        </div>

        <button
          type="button"
          onClick={() => setSelectedEventId(null)}
          className="rounded border border-zinc-700 px-2 py-1 text-xs text-zinc-300 hover:bg-zinc-800"
        >
          Close
        </button>
      </div>

      <dl className="grid grid-cols-2 gap-x-3 gap-y-2 rounded-lg border border-zinc-800 bg-zinc-950/60 p-3 text-xs">
        <div>
          <dt className="text-zinc-500">Time</dt>
          <dd className="font-mono text-zinc-200">{formatEventTime(selectedEvent.createdAt)}</dd>
        </div>
        <div>
          <dt className="text-zinc-500">Rule</dt>
          <dd className="truncate font-mono text-zinc-200">{selectedEvent.ruleId ?? '—'}</dd>
        </div>
        <div>
          <dt className="text-zinc-500">Matched Action</dt>
          <dd className="font-mono text-zinc-200">{selectedEvent.matchedAction ?? '—'}</dd>
        </div>
        <div>
          <dt className="text-zinc-500">Session</dt>
          <dd className="truncate font-mono text-zinc-200">
            {selectedEvent.sessionId.slice(0, 8)}
          </dd>
        </div>
      </dl>

      {selectedEvent.errorMessage && (
        <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {selectedEvent.errorMessage}
        </div>
      )}

      <JsonViewer title="Request JSON" value={selectedEvent.request} />
      <JsonViewer title="Response JSON" value={selectedEvent.response} />
    </aside>
  )
}

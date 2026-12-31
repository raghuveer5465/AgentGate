import { useEffect, useState } from 'react'
import type { ApprovalRequestRecord } from '../../../shared/types'
import {
  buildHighlightedJsonLines,
  getRemainingApprovalSeconds,
  useAgentGateStore
} from '../store/useAgentGateStore'

function ApprovalDialogContent({
  approval,
  queueCount,
  selectedIndex,
  onSelectIndex
}: {
  approval: ApprovalRequestRecord
  queueCount: number
  selectedIndex: number
  onSelectIndex: (index: number) => void
}): React.JSX.Element {
  const submitApprovalDecision = useAgentGateStore((state) => state.submitApprovalDecision)
  const [isEditing, setIsEditing] = useState(false)
  const [draftJson, setDraftJson] = useState(() => JSON.stringify(approval.arguments, null, 2))
  const [editError, setEditError] = useState<string | null>(null)
  const [nowMs, setNowMs] = useState(() => Date.now())

  useEffect(() => {
    const timer = setInterval(() => {
      setNowMs(Date.now())
    }, 250)
    return () => clearInterval(timer)
  }, [])

  const remainingSeconds = getRemainingApprovalSeconds(approval.expiresAt, nowMs)
  const lines = buildHighlightedJsonLines(approval.arguments)

  const handleEditSubmit = (): void => {
    let parsed: unknown
    try {
      parsed = JSON.parse(draftJson)
    } catch {
      setEditError('Edited arguments must be valid JSON.')
      return
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      setEditError('Edited arguments must be a JSON object.')
      return
    }
    if (JSON.stringify(parsed).includes('[REDACTED]')) {
      setEditError('Edited arguments cannot contain [REDACTED] placeholders.')
      return
    }
    setEditError(null)
    void submitApprovalDecision({
      approvalId: approval.approvalId,
      decision: 'edit',
      editedArguments: parsed as Record<string, unknown>,
      scope: 'once'
    })
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Tool Call Approval Required"
      className="flex max-h-[88vh] w-full max-w-2xl flex-col overflow-hidden rounded-xl border border-zinc-700 bg-zinc-900 shadow-2xl"
    >
      <div className="flex items-center justify-between border-b border-zinc-800 bg-zinc-950/70 px-5 py-3.5">
        <div className="flex items-center gap-2.5">
          <span className="h-2.5 w-2.5 rounded-full bg-amber-400" />
          <h2 className="text-sm font-semibold text-zinc-100">Approval Required</h2>
          {queueCount > 1 && (
            <span className="rounded bg-zinc-800 px-2 py-0.5 text-xs font-medium text-zinc-300">
              {selectedIndex + 1} of {queueCount} queued
            </span>
          )}
        </div>

        <span
          className={`rounded px-2 py-0.5 font-mono text-xs font-semibold tabular-nums ${
            remainingSeconds <= 10
              ? 'bg-rose-500/20 text-rose-300'
              : 'bg-amber-500/15 text-amber-300'
          }`}
        >
          {remainingSeconds}s left
        </span>
      </div>

      {queueCount > 1 && (
        <div className="flex items-center gap-1.5 overflow-x-auto border-b border-zinc-800 bg-zinc-900/60 px-5 py-2">
          {Array.from({ length: queueCount }, (_, index) => (
            <button
              key={index}
              type="button"
              onClick={() => onSelectIndex(index)}
              className={`rounded px-2.5 py-1 text-xs font-medium ${
                index === selectedIndex
                  ? 'bg-zinc-100 text-zinc-900'
                  : 'bg-zinc-800 text-zinc-300 hover:bg-zinc-700'
              }`}
            >
              Request #{index + 1}
            </button>
          ))}
        </div>
      )}

      <div className="flex flex-1 flex-col gap-4 overflow-y-auto p-5">
        <div className="grid grid-cols-2 gap-3 rounded-lg border border-zinc-800 bg-zinc-950/60 p-3 text-xs">
          <div>
            <div className="text-zinc-500">Tool</div>
            <div className="mt-0.5 font-mono text-sm font-semibold text-zinc-100">
              {approval.toolName}
            </div>
          </div>
          <div>
            <div className="text-zinc-500">Rule</div>
            <div className="mt-0.5 font-mono text-zinc-200">{approval.ruleId}</div>
          </div>
          <div className="col-span-2">
            <div className="text-zinc-500">Reason</div>
            <div className="mt-0.5 text-zinc-200">{approval.reason}</div>
          </div>
        </div>

        {approval.hasRedactedArgs && (
          <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
            Arguments contain redacted secrets. Edit is disabled so [REDACTED] cannot overwrite real
            secrets.
          </div>
        )}

        <div>
          <div className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-400">
            {isEditing ? 'Edit Arguments (JSON)' : 'Arguments (Secrets Redacted)'}
          </div>

          {isEditing ? (
            <div className="flex flex-col gap-2">
              <textarea
                value={draftJson}
                onChange={(event) => {
                  setDraftJson(event.target.value)
                  setEditError(null)
                }}
                rows={10}
                spellCheck={false}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 focus:border-zinc-500 focus:outline-none"
              />
              {editError && (
                <div className="rounded border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-200">
                  {editError}
                </div>
              )}
            </div>
          ) : (
            <pre className="max-h-64 overflow-auto rounded-lg border border-zinc-800 bg-zinc-950 py-2 font-mono text-xs leading-5 text-zinc-200">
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
          )}
        </div>
      </div>

      <div className="flex items-center justify-between gap-3 border-t border-zinc-800 bg-zinc-950/60 px-5 py-3.5">
        <button
          type="button"
          onClick={() =>
            void submitApprovalDecision({
              approvalId: approval.approvalId,
              decision: 'block',
              reason: `User denied tool call "${approval.toolName}"`
            })
          }
          className="rounded-md border border-rose-500/40 bg-rose-500/15 px-3.5 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/25"
        >
          Block
        </button>

        <div className="flex items-center gap-2">
          {isEditing ? (
            <>
              <button
                type="button"
                onClick={() => {
                  setIsEditing(false)
                  setEditError(null)
                }}
                className="rounded-md border border-zinc-700 px-3 py-1.5 text-xs font-medium text-zinc-300 hover:bg-zinc-800"
              >
                Cancel Edit
              </button>
              <button
                type="button"
                onClick={handleEditSubmit}
                className="rounded-md bg-amber-400 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-amber-300"
              >
                Send Edited
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                disabled={approval.hasRedactedArgs}
                onClick={() => setIsEditing(true)}
                className="rounded-md border border-zinc-700 px-3.5 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Edit
              </button>
              <button
                type="button"
                onClick={() =>
                  void submitApprovalDecision({
                    approvalId: approval.approvalId,
                    decision: 'approve',
                    scope: 'session'
                  })
                }
                className="rounded-md border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25"
              >
                Allow for Session
              </button>
              <button
                type="button"
                onClick={() =>
                  void submitApprovalDecision({
                    approvalId: approval.approvalId,
                    decision: 'approve',
                    scope: 'once'
                  })
                }
                className="rounded-md bg-emerald-400 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-emerald-300"
              >
                Approve
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  )
}

export function ApprovalModal(): React.JSX.Element | null {
  const pendingApprovals = useAgentGateStore((state) => state.pendingApprovals)
  const [selectedIndex, setSelectedIndex] = useState(0)

  if (pendingApprovals.length === 0) {
    return null
  }

  const safeIndex = selectedIndex >= pendingApprovals.length ? 0 : selectedIndex
  const currentApproval = pendingApprovals[safeIndex]

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs">
      <ApprovalDialogContent
        key={currentApproval.approvalId}
        approval={currentApproval}
        queueCount={pendingApprovals.length}
        selectedIndex={safeIndex}
        onSelectIndex={setSelectedIndex}
      />
    </div>
  )
}

import { useState } from 'react'
import type { RuleAction, UpsertPolicyRuleInput } from '../../../shared/types'
import { useAgentGateStore } from '../store/useAgentGateStore'

interface RulePreset {
  label: string
  rule: UpsertPolicyRuleInput
}

const RULE_PRESETS: RulePreset[] = [
  {
    label: 'Block .env files',
    rule: {
      id: 'block-env-path',
      action: 'block',
      pathRegex: '(?:^|[\\\\/])\\.env(?:\\.[^\\\\/]*)?$'
    }
  },
  {
    label: 'Ask before file writes',
    rule: {
      id: 'ask-mutating-filesystem-tools',
      action: 'ask',
      toolName:
        '^(?:write_file|append_file|edit_file|create_directory|move_file|copy_file|delete_file|delete_directory)$'
    }
  },
  {
    label: 'Block delete tools',
    rule: {
      id: 'block-delete-tools',
      action: 'block',
      toolName: '^(?:delete_file|delete_directory)$'
    }
  },
  {
    label: 'Allow read-only tools',
    rule: {
      id: 'allow-readonly-filesystem-tools',
      action: 'allow',
      toolName:
        '^(?:read_file|read_text_file|read_media_file|read_multiple_files|list_directory|list_directory_with_sizes|directory_tree|search_files|get_file_info|list_allowed_directories)$'
    }
  }
]

function validateRegexInput(pattern: string): boolean {
  if (pattern.trim().length === 0) {
    return true
  }
  try {
    new RegExp(pattern)
    return true
  } catch {
    return false
  }
}

export function RulesView(): React.JSX.Element {
  const rules = useAgentGateStore((state) => state.rules)
  const upsertRule = useAgentGateStore((state) => state.upsertRule)
  const deleteRule = useAgentGateStore((state) => state.deleteRule)
  const reorderRules = useAgentGateStore((state) => state.reorderRules)

  const [ruleId, setRuleId] = useState('')
  const [action, setAction] = useState<RuleAction>('block')
  const [toolName, setToolName] = useState('')
  const [argumentRegex, setArgumentRegex] = useState('')
  const [pathRegex, setPathRegex] = useState('')
  const [formError, setFormError] = useState<string | null>(null)

  const handleCreateRule = async (event: React.FormEvent): Promise<void> => {
    event.preventDefault()
    const trimmedId = ruleId.trim()
    if (trimmedId.length === 0) {
      setFormError('Rule ID is required.')
      return
    }
    if (
      !validateRegexInput(toolName) ||
      !validateRegexInput(argumentRegex) ||
      !validateRegexInput(pathRegex)
    ) {
      setFormError('Invalid regular expression in rule matcher.')
      return
    }
    setFormError(null)
    try {
      await upsertRule({
        id: trimmedId,
        action,
        toolName: toolName.trim() || null,
        argumentRegex: argumentRegex.trim() || null,
        pathRegex: pathRegex.trim() || null,
        enabled: true
      })
      setRuleId('')
      setToolName('')
      setArgumentRegex('')
      setPathRegex('')
    } catch (error) {
      setFormError(error instanceof Error ? error.message : 'Failed to save rule.')
    }
  }

  const handleMove = (index: number, direction: -1 | 1): void => {
    const targetIndex = index + direction
    if (targetIndex < 0 || targetIndex >= rules.length) {
      return
    }
    const nextIds = rules.map((rule) => rule.id)
    const [moved] = nextIds.splice(index, 1)
    nextIds.splice(targetIndex, 0, moved)
    void reorderRules(nextIds)
  }

  return (
    <section className="flex min-h-0 flex-1 flex-col gap-5 overflow-hidden p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-base font-semibold text-zinc-100">Policy Rules</h1>
          <p className="text-xs text-zinc-400">
            Changes sync immediately to connected proxies and persist for closed-app enforcement.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-zinc-400">Presets:</span>
          {RULE_PRESETS.map((preset) => (
            <button
              key={preset.rule.id}
              type="button"
              onClick={() => {
                setFormError(null)
                void upsertRule({ ...preset.rule, enabled: true })
              }}
              className="rounded-md border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
            >
              + {preset.label}
            </button>
          ))}
        </div>
      </div>

      <form
        onSubmit={(event) => void handleCreateRule(event)}
        className="grid grid-cols-1 gap-3 rounded-lg border border-zinc-800 bg-zinc-900/50 p-4 md:grid-cols-6"
      >
        <input
          type="text"
          value={ruleId}
          onChange={(event) => setRuleId(event.target.value)}
          placeholder="Rule ID (e.g. block-secrets)"
          aria-label="Rule ID"
          className="rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-zinc-500 focus:outline-none"
        />
        <select
          value={action}
          onChange={(event) => setAction(event.target.value as RuleAction)}
          aria-label="Rule action"
          className="rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-zinc-500 focus:outline-none"
        >
          <option value="allow">allow</option>
          <option value="ask">ask</option>
          <option value="block">block</option>
        </select>
        <input
          type="text"
          value={toolName}
          onChange={(event) => setToolName(event.target.value)}
          placeholder="Tool name / regex"
          aria-label="Tool name or regex"
          className="rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-zinc-500 focus:outline-none"
        />
        <input
          type="text"
          value={argumentRegex}
          onChange={(event) => setArgumentRegex(event.target.value)}
          placeholder="Argument regex"
          aria-label="Argument regex"
          className="rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-zinc-500 focus:outline-none"
        />
        <input
          type="text"
          value={pathRegex}
          onChange={(event) => setPathRegex(event.target.value)}
          placeholder="Path regex"
          aria-label="Path regex"
          className="rounded-md border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-zinc-500 focus:outline-none"
        />
        <button
          type="submit"
          className="rounded-md bg-zinc-100 px-3 py-1.5 text-xs font-semibold text-zinc-900 hover:bg-white"
        >
          Add Rule
        </button>

        {formError && (
          <div className="col-span-full rounded border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-200">
            {formError}
          </div>
        )}
      </form>

      <div className="min-h-0 flex-1 overflow-auto rounded-lg border border-zinc-800 bg-zinc-900/50">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-zinc-800 bg-zinc-900 text-xs uppercase tracking-wider text-zinc-400">
            <tr>
              <th className="px-4 py-2.5">Order</th>
              <th className="px-4 py-2.5">Rule ID</th>
              <th className="px-4 py-2.5">Action</th>
              <th className="px-4 py-2.5">Tool</th>
              <th className="px-4 py-2.5">Arg / Path Matcher</th>
              <th className="px-4 py-2.5">Enabled</th>
              <th className="px-4 py-2.5 text-right">Controls</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/70">
            {rules.map((rule, index) => (
              <tr key={rule.id} className={rule.enabled ? 'text-zinc-200' : 'text-zinc-500'}>
                <td className="whitespace-nowrap px-4 py-2.5">
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      disabled={index === 0}
                      onClick={() => handleMove(index, -1)}
                      aria-label={`Move ${rule.id} up`}
                      className="rounded border border-zinc-700 px-1.5 py-0.5 text-xs hover:bg-zinc-800 disabled:opacity-30"
                    >
                      ↑
                    </button>
                    <button
                      type="button"
                      disabled={index === rules.length - 1}
                      onClick={() => handleMove(index, 1)}
                      aria-label={`Move ${rule.id} down`}
                      className="rounded border border-zinc-700 px-1.5 py-0.5 text-xs hover:bg-zinc-800 disabled:opacity-30"
                    >
                      ↓
                    </button>
                  </div>
                </td>
                <td className="px-4 py-2.5 font-mono text-xs">{rule.id}</td>
                <td className="px-4 py-2.5">
                  <span
                    className={`inline-flex rounded px-2 py-0.5 text-xs font-medium ${
                      rule.action === 'allow'
                        ? 'bg-emerald-500/15 text-emerald-300'
                        : rule.action === 'ask'
                          ? 'bg-amber-500/15 text-amber-300'
                          : 'bg-rose-500/15 text-rose-300'
                    }`}
                  >
                    {rule.action}
                  </span>
                </td>
                <td className="max-w-44 truncate px-4 py-2.5 font-mono text-xs text-zinc-400">
                  {rule.toolName ?? '*'}
                </td>
                <td className="max-w-60 truncate px-4 py-2.5 font-mono text-xs text-zinc-400">
                  {rule.pathRegex ?? rule.argumentRegex ?? '—'}
                </td>
                <td className="px-4 py-2.5">
                  <button
                    type="button"
                    onClick={() =>
                      void upsertRule({
                        id: rule.id,
                        action: rule.action,
                        toolName: rule.toolName,
                        argumentRegex: rule.argumentRegex,
                        pathRegex: rule.pathRegex,
                        enabled: !rule.enabled,
                        sortOrder: rule.sortOrder
                      })
                    }
                    className={`rounded px-2.5 py-1 text-xs font-medium ${
                      rule.enabled
                        ? 'bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25'
                        : 'bg-zinc-800 text-zinc-400 hover:bg-zinc-700'
                    }`}
                  >
                    {rule.enabled ? 'On' : 'Off'}
                  </button>
                </td>
                <td className="px-4 py-2.5 text-right">
                  <button
                    type="button"
                    onClick={() => void deleteRule(rule.id)}
                    className="rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 hover:bg-rose-500/20"
                  >
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

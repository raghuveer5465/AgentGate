import { useEffect } from 'react'
import { ApprovalModal } from './components/ApprovalModal'
import { EventDetailPanel } from './components/EventDetailPanel'
import { LiveFeed } from './components/LiveFeed'
import { Sidebar } from './components/Sidebar'
import { TopBar } from './components/TopBar'
import { useAgentGateStore } from './store/useAgentGateStore'

function RulesSection(): React.JSX.Element {
  const rules = useAgentGateStore((state) => state.rules)

  return (
    <section className="flex flex-1 flex-col gap-4 overflow-auto p-5">
      <div>
        <h1 className="text-base font-semibold text-zinc-100">Policy Rules</h1>
        <p className="text-xs text-zinc-400">Active firewall rules stored in SQLite</p>
      </div>
      <div className="overflow-hidden rounded-lg border border-zinc-800 bg-zinc-900/50">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-zinc-800 bg-zinc-900 text-xs uppercase tracking-wider text-zinc-400">
            <tr>
              <th className="px-4 py-2.5">Rule ID</th>
              <th className="px-4 py-2.5">Action</th>
              <th className="px-4 py-2.5">Matcher</th>
              <th className="px-4 py-2.5">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/70">
            {rules.map((rule) => (
              <tr key={rule.id} className="text-zinc-200">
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
                <td className="px-4 py-2.5 font-mono text-xs text-zinc-400">
                  {rule.pathRegex ?? rule.argumentRegex ?? rule.toolName ?? '*'}
                </td>
                <td className="px-4 py-2.5 text-xs text-zinc-400">
                  {rule.enabled ? 'Enabled' : 'Disabled'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

function PlaceholderSection({
  title,
  description
}: {
  title: string
  description: string
}): React.JSX.Element {
  return (
    <section className="flex flex-1 items-center justify-center p-6">
      <div className="max-w-sm rounded-lg border border-zinc-800 bg-zinc-900/50 p-6 text-center">
        <h1 className="text-base font-semibold text-zinc-100">{title}</h1>
        <p className="mt-1.5 text-sm text-zinc-400">{description}</p>
      </div>
    </section>
  )
}

function App(): React.JSX.Element {
  const activeSection = useAgentGateStore((state) => state.activeSection)
  const loadInitialData = useAgentGateStore((state) => state.loadInitialData)
  const subscribeToUpdates = useAgentGateStore((state) => state.subscribeToUpdates)

  useEffect(() => {
    void loadInitialData()
    return subscribeToUpdates()
  }, [loadInitialData, subscribeToUpdates])

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-zinc-950 text-zinc-100">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar />
        {activeSection === 'live' && (
          <div className="flex min-h-0 flex-1 overflow-hidden">
            <LiveFeed />
            <EventDetailPanel />
          </div>
        )}
        {activeSection === 'rules' && <RulesSection />}
        {activeSection === 'replay' && (
          <PlaceholderSection
            title="Replay"
            description="Request replay workspace will be built in a later phase."
          />
        )}
        {activeSection === 'graph' && (
          <PlaceholderSection
            title="Graph"
            description="Agent tool-call graph will be built in a later phase."
          />
        )}
      </div>
      <ApprovalModal />
    </div>
  )
}

export default App

import { useEffect } from 'react'
import { ApprovalModal } from './components/ApprovalModal'
import { EventDetailPanel } from './components/EventDetailPanel'
import { LiveFeed } from './components/LiveFeed'
import { RulesView } from './components/RulesView'
import { Sidebar } from './components/Sidebar'
import { TopBar } from './components/TopBar'
import { useAgentGateStore } from './store/useAgentGateStore'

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
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        <TopBar />
        {activeSection === 'live' && (
          <div className="flex min-h-0 flex-1 overflow-hidden">
            <LiveFeed />
            <EventDetailPanel />
          </div>
        )}
        {activeSection === 'rules' && <RulesView />}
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

import type { NavSection } from '../../../shared/types'
import { useAgentGateStore } from '../store/useAgentGateStore'

interface NavItem {
  id: NavSection
  label: string
}

const NAV_ITEMS: NavItem[] = [
  { id: 'live', label: 'Live Monitor' },
  { id: 'rules', label: 'Rules' },
  { id: 'replay', label: 'Replay' },
  { id: 'graph', label: 'Graph' }
]

export function Sidebar(): React.JSX.Element {
  const activeSection = useAgentGateStore((state) => state.activeSection)
  const setActiveSection = useAgentGateStore((state) => state.setActiveSection)

  return (
    <aside className="flex w-56 shrink-0 flex-col border-r border-zinc-800 bg-zinc-900/70">
      <div className="flex h-14 items-center gap-2.5 border-b border-zinc-800 px-4">
        <span className="h-2.5 w-2.5 rounded-full bg-emerald-400" />
        <span className="text-sm font-semibold tracking-wide text-zinc-100">AgentGate</span>
      </div>

      <nav className="flex flex-1 flex-col gap-1 p-3" aria-label="Primary navigation">
        {NAV_ITEMS.map((item) => {
          const isActive = activeSection === item.id
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveSection(item.id)}
              className={`flex items-center rounded-md px-3 py-2 text-left text-sm font-medium transition-colors ${
                isActive
                  ? 'bg-zinc-800 text-zinc-50'
                  : 'text-zinc-400 hover:bg-zinc-800/50 hover:text-zinc-200'
              }`}
            >
              {item.label}
            </button>
          )
        })}
      </nav>
    </aside>
  )
}

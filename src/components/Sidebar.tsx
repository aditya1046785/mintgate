import {
  Activity,
  FolderTree,
  History,
  PlugZap,
  Settings,
  ShieldAlert,
  TerminalSquare,
  X,
} from 'lucide-react';
import type { NavSection } from '../types';

interface SidebarProps {
  active: NavSection;
  onSelect: (section: NavSection) => void;
  pendingCount: number;
  changesCount: number;
  writeModeLabel: string;
  serverRunning: boolean;
  sseConnected: boolean;
  projectName: string;
  openMobile: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: { id: NavSection; label: string; icon: typeof Activity }[] = [
  { id: 'stream', label: 'Stream', icon: Activity },
  { id: 'changes', label: 'Changes', icon: History },
  { id: 'permissions', label: 'Permissions', icon: ShieldAlert },
  { id: 'files', label: 'Files', icon: FolderTree },
  { id: 'connect', label: 'Connect', icon: PlugZap },
  { id: 'console', label: 'Console', icon: TerminalSquare },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export function Sidebar({
  active,
  onSelect,
  pendingCount,
  changesCount,
  writeModeLabel,
  serverRunning,
  sseConnected,
  projectName,
  openMobile,
  onCloseMobile,
}: SidebarProps) {
  const navContent = (
    <div className="flex flex-col h-full bg-white dark:bg-[#11161C] border-r border-slate-200 dark:border-[#222B36]">
      <div className="h-14 px-5 flex items-center justify-between border-b border-slate-200 dark:border-[#222B36]">
        <span className="font-display font-bold text-base tracking-tight text-slate-900 dark:text-[#E6EDF3] whitespace-nowrap shrink-0">
          MintGate
        </span>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close menu"
          className="lg:hidden p-1 rounded text-slate-500 hover:bg-slate-100 dark:hover:bg-[#1B222C]"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav className="flex-1 p-3 space-y-1 overflow-y-auto" aria-label="Primary navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = active === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                onSelect(item.id);
                onCloseMobile();
              }}
              aria-current={isActive ? 'page' : undefined}
              className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-[13px] font-medium border transition-colors whitespace-nowrap shrink-0 ${
                isActive
                  ? 'bg-emerald-600/12 border-emerald-600/30 text-emerald-700 dark:text-emerald-400'
                  : 'border-transparent text-slate-600 dark:text-[#98A4B3] hover:bg-slate-100 dark:hover:bg-[#182029] hover:text-slate-900 dark:hover:text-[#E6EDF3]'
              }`}
            >
              <span className="flex items-center gap-2.5 min-w-0">
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </span>
              {item.id === 'permissions' && pendingCount > 0 && (
                <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 font-mono text-[11px] font-semibold tabular-nums text-amber-700 dark:text-amber-400">
                  {pendingCount}
                </span>
              )}
              {item.id === 'changes' && changesCount > 0 && (
                <span className="px-1.5 py-0.5 rounded bg-sky-500/15 border border-sky-500/30 font-mono text-[11px] font-semibold tabular-nums text-sky-700 dark:text-sky-400">
                  {changesCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="p-3 border-t border-slate-200 dark:border-[#222B36]">
        <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#0D1117] border border-slate-200 dark:border-[#222B36] space-y-1 text-xs">
          <div className="flex items-center gap-2 text-slate-800 dark:text-[#DCE3EC] min-w-0">
            <span
              className={`w-2 h-2 rounded-full shrink-0 ${
                !serverRunning
                  ? 'bg-slate-400'
                  : sseConnected
                    ? 'bg-emerald-500'
                    : 'bg-amber-500'
              }`}
              aria-hidden="true"
            />
            <span className="truncate font-semibold">
              {!serverRunning ? 'Paused' : sseConnected ? writeModeLabel : 'Offline'}
            </span>
          </div>
          <div className="text-[11px] text-slate-500 dark:text-[#7D8A99] font-mono truncate" title={projectName}>
            {projectName}
          </div>
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block w-[232px] shrink-0 h-screen sticky top-0">
        {navContent}
      </aside>

      {openMobile && (
        <div className="fixed inset-0 z-50 lg:hidden flex h-screen">
          <div
            className="fixed inset-0 bg-black/55"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative w-[240px] h-screen z-10 shadow-xl">
            {navContent}
          </aside>
        </div>
      )}
    </>
  );
}

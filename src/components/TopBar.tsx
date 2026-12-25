import { Menu, Moon, Pause, Play, ShieldAlert, Sun } from 'lucide-react';
import type { NavSection } from '../types';

interface TopBarProps {
  section: NavSection;
  projectName: string;
  serverRunning: boolean;
  pendingCount: number;
  darkMode: boolean;
  onToggleServer: () => void;
  onOpenPermissions: () => void;
  onToggleTheme: () => void;
  onOpenMobileMenu: () => void;
}

const SECTION_TITLES: Record<NavSection, string> = {
  stream: 'Stream',
  changes: 'Changes',
  permissions: 'Permissions',
  files: 'Files',
  connect: 'Connect',
  console: 'Console',
  settings: 'Settings',
};

export function TopBar({
  section,
  projectName,
  serverRunning,
  pendingCount,
  darkMode,
  onToggleServer,
  onOpenPermissions,
  onToggleTheme,
  onOpenMobileMenu,
}: TopBarProps) {
  return (
    <header className="h-14 sticky top-0 z-30 flex items-center justify-between gap-4 px-6 border-b border-slate-200 dark:border-[#222B36] bg-white/95 dark:bg-[#11161C]/95 backdrop-blur-sm">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open menu"
          className="lg:hidden p-1.5 -ml-1.5 rounded-md text-slate-600 dark:text-[#98A4B3] hover:bg-slate-100 dark:hover:bg-[#182029]"
        >
          <Menu className="w-4 h-4" />
        </button>

        <div className="flex items-center gap-2 text-sm min-w-0 truncate">
          <span className="font-mono text-xs text-slate-500 dark:text-[#7D8A99] truncate">
            {projectName}
          </span>
          <span className="text-slate-400 text-xs" aria-hidden="true">/</span>
          <h1 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3] whitespace-nowrap shrink-0">
            {SECTION_TITLES[section]}
          </h1>
        </div>
      </div>

      <div className="flex items-center gap-2.5 shrink-0">
        {pendingCount > 0 && (
          <button
            type="button"
            onClick={onOpenPermissions}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-semibold bg-amber-500/15 text-amber-800 dark:text-amber-300 border border-amber-500/40 hover:bg-amber-500/25 transition-colors whitespace-nowrap shrink-0 tabular-nums"
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            <span>{pendingCount}</span>
          </button>
        )}

        <button
          type="button"
          onClick={onToggleTheme}
          aria-label={darkMode ? 'Light mode' : 'Dark mode'}
          className="p-2 rounded-md border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#0D1117] text-slate-600 dark:text-[#98A4B3] hover:text-slate-900 dark:hover:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#182029] transition-colors shrink-0"
        >
          {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
        </button>

        <button
          type="button"
          onClick={onToggleServer}
          className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
            serverRunning
              ? 'bg-emerald-600 hover:bg-emerald-700 text-white'
              : 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90'
          }`}
        >
          {serverRunning ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
          <span>{serverRunning ? 'Pause' : 'Resume'}</span>
        </button>
      </div>
    </header>
  );
}

import { Download, RotateCcw, Save } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '../api';
import type {
  CapabilityCategory,
  CapabilityMode,
  PermissionPreset,
  PermissionsMatrix,
  ServerStateSnapshot,
  TokenOptimizerConfig,
} from '../types';

interface SettingsViewProps {
  state: ServerStateSnapshot;
  onRefreshState: () => Promise<void>;
}

const PRESETS: { id: PermissionPreset; label: string }[] = [
  { id: 'plan_only', label: 'Plan Only' },
  { id: 'safe_agent', label: 'Safe Agent' },
  { id: 'fast_edit', label: 'Fast Edit' },
  { id: 'full_power', label: 'Full Power' },
];

const CAPABILITY_ROWS: { key: CapabilityCategory; label: string; tools: string }[] = [
  { key: 'read', label: 'Read', tools: 'read, map, symbol, skeleton' },
  { key: 'write', label: 'Write', tools: 'write, edit, patch, move' },
  { key: 'delete', label: 'Delete', tools: 'delete_file' },
  { key: 'command', label: 'Commands', tools: 'run_command' },
  { key: 'git_read', label: 'Git Read', tools: 'status, log, diff' },
  { key: 'git_write', label: 'Git Write', tools: 'add, commit, stash' },
  { key: 'external', label: 'External', tools: 'outside mounted folder' },
];

const MODES: { id: CapabilityMode; label: string }[] = [
  { id: 'allow', label: 'Allow' },
  { id: 'ask', label: 'Ask' },
  { id: 'deny', label: 'Deny' },
];

export function SettingsView({ state, onRefreshState }: SettingsViewProps) {
  const [permissions, setPermissions] = useState<PermissionsMatrix>(state.policy.permissions);
  const [optimizer, setOptimizer] = useState<TokenOptimizerConfig>(state.policy.tokenOptimizer);
  const [autoInject, setAutoInject] = useState(state.policy.autoInjectAgentMd);
  const [timeoutSec, setTimeoutSec] = useState(String(state.policy.permissionTimeoutSeconds));
  const [maxFileKb, setMaxFileKb] = useState(String(Math.round(state.policy.maxFileBytes / 1024)));
  const [maxSearch, setMaxSearch] = useState(String(state.policy.maxSearchResults));
  const [secretPatterns, setSecretPatterns] = useState(state.policy.customSecretPatterns.join('\n'));
  const [ignoredDirs, setIgnoredDirs] = useState(state.policy.ignoredDirectories.join(', '));
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyPreset, setBusyPreset] = useState<PermissionPreset | null>(null);

  useEffect(() => {
    setPermissions(state.policy.permissions);
    setOptimizer(state.policy.tokenOptimizer);
  }, [state.policy.permissions, state.policy.tokenOptimizer]);

  const handleApplyPreset = async (preset: PermissionPreset) => {
    setBusyPreset(preset);
    setError(null);
    setSavedNotice(null);
    try {
      const res = await api.applyPreset(preset);
      setPermissions(res.policy.permissions);
      await onRefreshState();
      setSavedNotice(PRESETS.find((p) => p.id === preset)?.label ?? 'Applied');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed');
    } finally {
      setBusyPreset(null);
    }
  };

  const handleSetCapability = async (key: CapabilityCategory, mode: CapabilityMode) => {
    const next = { ...permissions, [key]: mode };
    setPermissions(next);
    setError(null);
    try {
      await api.updatePolicy({ permissions: next });
      await onRefreshState();
      setSavedNotice(`${key}: ${mode}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed');
    }
  };

  const handleResetCache = async () => {
    try {
      await api.resetCache();
      setSavedNotice('Cache cleared');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed');
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavedNotice(null);
    setError(null);
    try {
      await api.updatePolicy({
        permissions,
        tokenOptimizer: optimizer,
        autoInjectAgentMd: autoInject,
        permissionTimeoutSeconds: Number(timeoutSec),
        maxFileBytes: Math.max(8, Number(maxFileKb)) * 1024,
        maxSearchResults: Number(maxSearch),
        customSecretPatterns: secretPatterns
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean),
        ignoredDirectories: ignoredDirs
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      });
      await onRefreshState();
      setSavedNotice('Saved');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Save failed');
    }
  };

  const isPresetActive = (id: PermissionPreset) => {
    const p = permissions;
    if (id === 'plan_only') return p.write === 'deny' && p.delete === 'deny' && p.git_write === 'deny' && p.external === 'deny';
    if (id === 'safe_agent') return p.write === 'ask' && p.delete === 'ask' && p.command === 'ask' && p.git_write === 'ask' && p.external === 'ask';
    if (id === 'fast_edit') return p.write === 'allow' && p.delete === 'ask' && p.command === 'ask' && p.git_write === 'ask' && p.external === 'ask';
    if (id === 'full_power') return p.write === 'allow' && p.delete === 'allow' && p.command === 'allow' && p.git_write === 'allow' && p.external === 'ask';
    return false;
  };

  return (
    <form onSubmit={handleSave} className="space-y-5 max-w-4xl">
      {/* Presets & Capability Matrix */}
      <section className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820] flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
            Presets
          </h2>
          <div className="flex flex-wrap gap-1.5">
            {PRESETS.map((preset) => {
              const active = isPresetActive(preset.id);
              return (
                <button
                  key={preset.id}
                  type="button"
                  disabled={busyPreset !== null}
                  onClick={() => handleApplyPreset(preset.id)}
                  className={`px-3 py-1 rounded-md text-xs font-medium border transition-colors whitespace-nowrap ${
                    active
                      ? 'border-emerald-600 bg-emerald-600/15 text-emerald-700 dark:text-emerald-400'
                      : 'border-slate-200 dark:border-[#2A3441] bg-white dark:bg-[#0D1117] text-slate-700 dark:text-[#C9D1D9] hover:border-emerald-600/50'
                  }`}
                >
                  {preset.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="divide-y divide-slate-100 dark:divide-[#1C232D]">
          {CAPABILITY_ROWS.map((row) => (
            <div key={row.key} className="px-4 py-3 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="text-xs font-semibold text-slate-900 dark:text-[#E6EDF3]">{row.label}</div>
                <div className="text-[11px] font-mono text-slate-500 dark:text-[#7D8A99] truncate">{row.tools}</div>
              </div>
              <div className="inline-flex rounded-md border border-slate-200 dark:border-[#2A3441] p-0.5 bg-slate-50 dark:bg-[#0D1117] shrink-0">
                {MODES.map((m) => {
                  const selected = permissions[row.key] === m.id;
                  const activeStyle =
                    m.id === 'allow'
                      ? 'bg-emerald-600 text-white'
                      : m.id === 'ask'
                        ? 'bg-amber-600 text-white'
                        : 'bg-red-600 text-white';
                  return (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() => handleSetCapability(row.key, m.id)}
                      className={`px-3 py-1 text-[11px] font-medium rounded transition-colors ${
                        selected
                          ? activeStyle
                          : 'text-slate-600 dark:text-[#8A96A6] hover:text-slate-900 dark:hover:text-[#E6EDF3]'
                      }`}
                    >
                      {m.label}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Token Saver */}
      <section className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820] flex items-center justify-between gap-2">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
            Token Saver
          </h2>
          <button
            type="button"
            onClick={handleResetCache}
            className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-medium border border-slate-200 dark:border-[#2A3441] bg-white dark:bg-[#0D1117] text-slate-700 dark:text-[#DCE3EC] hover:bg-slate-100 dark:hover:bg-[#1B222C] whitespace-nowrap"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset Cache</span>
          </button>
        </div>

        <div className="p-4 space-y-4">
          <div className="grid grid-cols-3 gap-x-4 gap-y-3">
            {[
              { key: 'enabled', label: 'Enabled' },
              { key: 'deduplicateReads', label: 'Dedup reads' },
              { key: 'stripComments', label: 'Strip comments' },
              { key: 'collapseWhitespace', label: 'Collapse blanks' },
              { key: 'compactJson', label: 'Minify JSON' },
              { key: 'compactCommandOutput', label: 'Compact logs' },
            ].map((item) => {
              const k = item.key as keyof Pick<
                TokenOptimizerConfig,
                'enabled' | 'deduplicateReads' | 'stripComments' | 'collapseWhitespace' | 'compactJson' | 'compactCommandOutput'
              >;
              return (
                <label key={k} className="flex items-center gap-2 cursor-pointer text-xs text-slate-800 dark:text-[#DCE3EC]">
                  <input
                    type="checkbox"
                    checked={optimizer[k]}
                    onChange={(e) => setOptimizer((prev) => ({ ...prev, [k]: e.target.checked }))}
                    className="accent-emerald-600"
                  />
                  <span>{item.label}</span>
                </label>
              );
            })}
          </div>

          <div className="grid grid-cols-2 gap-4 pt-3 border-t border-slate-100 dark:border-[#1C232D]">
            <label className="space-y-1">
              <span className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">Max output tokens</span>
              <input
                type="number"
                min={500}
                max={50000}
                step={500}
                value={optimizer.maxOutputTokens}
                onChange={(e) =>
                  setOptimizer((prev) => ({ ...prev, maxOutputTokens: Math.max(500, Number(e.target.value) || 4000) }))
                }
                className="w-full px-3 py-1.5 text-xs font-mono tabular-nums rounded-md border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-900 dark:text-[#E6EDF3]"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">Session budget (0=∞)</span>
              <input
                type="number"
                min={0}
                max={1000000}
                step={5000}
                value={optimizer.sessionTokenBudget}
                onChange={(e) =>
                  setOptimizer((prev) => ({ ...prev, sessionTokenBudget: Math.max(0, Number(e.target.value) || 0) }))
                }
                className="w-full px-3 py-1.5 text-xs font-mono tabular-nums rounded-md border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-900 dark:text-[#E6EDF3]"
              />
            </label>
          </div>
        </div>
      </section>

      {/* Limits & Patterns */}
      <section className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820]">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
            Limits
          </h2>
        </div>

        <div className="p-4 space-y-4">
          <div className="flex flex-wrap items-center gap-5">
            <label className="flex items-center gap-2 cursor-pointer text-xs text-slate-800 dark:text-[#DCE3EC]">
              <input
                type="checkbox"
                checked={autoInject}
                onChange={(e) => setAutoInject(e.target.checked)}
                className="accent-emerald-600"
              />
              <span>Auto-inject AGENT.md</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer text-xs text-slate-800 dark:text-[#DCE3EC]">
              <input
                type="checkbox"
                checked={ignoredDirs.split(',').map((s) => s.trim()).includes('.*')}
                onChange={(e) => {
                  const items = ignoredDirs.split(',').map((s) => s.trim()).filter(Boolean);
                  const next = e.target.checked
                    ? ['.*', ...items.filter((i) => i !== '.*')]
                    : items.filter((i) => i !== '.*');
                  setIgnoredDirs(next.join(', '));
                }}
                className="accent-emerald-600"
              />
              <span>Ignore .*</span>
            </label>
          </div>

          <div className="grid grid-cols-3 gap-4">
            <label className="space-y-1">
              <span className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">Timeout (s)</span>
              <input
                type="number"
                min={10}
                max={300}
                value={timeoutSec}
                onChange={(e) => setTimeoutSec(e.target.value)}
                className="w-full px-3 py-1.5 text-xs font-mono tabular-nums rounded-md border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-900 dark:text-[#E6EDF3]"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">Max read (KB)</span>
              <input
                type="number"
                min={8}
                max={5120}
                value={maxFileKb}
                onChange={(e) => setMaxFileKb(e.target.value)}
                className="w-full px-3 py-1.5 text-xs font-mono tabular-nums rounded-md border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-900 dark:text-[#E6EDF3]"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">Search cap</span>
              <input
                type="number"
                min={10}
                max={500}
                value={maxSearch}
                onChange={(e) => setMaxSearch(e.target.value)}
                className="w-full px-3 py-1.5 text-xs font-mono tabular-nums rounded-md border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-900 dark:text-[#E6EDF3]"
              />
            </label>
          </div>

          <label className="block space-y-1">
            <span className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">Secret globs</span>
            <textarea
              rows={3}
              value={secretPatterns}
              onChange={(e) => setSecretPatterns(e.target.value)}
              className="w-full p-3 text-xs font-mono rounded-md border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-900 dark:text-[#E6EDF3]"
            />
          </label>

          <label className="block space-y-1">
            <span className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">Ignored patterns</span>
            <input
              type="text"
              value={ignoredDirs}
              onChange={(e) => setIgnoredDirs(e.target.value)}
              placeholder=".*, node_modules, dist, build, *.log"
              className="w-full px-3 py-1.5 text-xs font-mono rounded-md border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-900 dark:text-[#E6EDF3]"
            />
          </label>
        </div>
      </section>

      {/* Audit Export & Save Bar */}
      <section className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] px-4 py-3 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
            Audit Log
          </h2>
          <a
            href="/api/logs/export?format=json"
            download="mintgate-audit-log.json"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-300 dark:border-[#2F3B4A] bg-slate-50 dark:bg-[#0D1117] text-slate-800 dark:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#1B222C]"
          >
            <Download className="w-3.5 h-3.5" />
            <span>JSON</span>
          </a>
          <a
            href="/api/logs/export?format=csv"
            download="mintgate-audit-log.csv"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-300 dark:border-[#2F3B4A] bg-slate-50 dark:bg-[#0D1117] text-slate-800 dark:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#1B222C]"
          >
            <Download className="w-3.5 h-3.5" />
            <span>CSV</span>
          </a>
        </div>

        <div className="flex items-center gap-3">
          <div className="text-xs font-mono">
            {error && <span className="text-red-600 dark:text-red-400">{error}</span>}
            {savedNotice && <span className="text-emerald-700 dark:text-emerald-400">{savedNotice}</span>}
          </div>
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white whitespace-nowrap shrink-0"
          >
            <Save className="w-3.5 h-3.5" />
            <span>Save</span>
          </button>
        </div>
      </section>
    </form>
  );
}

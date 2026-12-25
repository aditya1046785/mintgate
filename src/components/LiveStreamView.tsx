import { Search, Trash2, TerminalSquare, Undo2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { McpLogEntry, ServerStateSnapshot } from '../types';
import { formatBytes, formatCompactNumber, formatTime, getStatusDisplay } from '../utils/format';
import { CodeViewer } from './CodeViewer';
import { DiffViewer } from './DiffViewer';

interface LiveStreamViewProps {
  state: ServerStateSnapshot;
  selectedLogId: string | null;
  onSelectLog: (id: string) => void;
  onClearLogs: () => Promise<void>;
  onOpenConsole: () => void;
  onRevertChange: (changeId: string) => Promise<void>;
  onOpenChanges: () => void;
}

type StreamFilter = 'all' | 'writes' | 'saved' | 'secrets' | 'agent' | 'errors';

export function LiveStreamView({
  state,
  selectedLogId,
  onSelectLog,
  onClearLogs,
  onOpenConsole,
  onRevertChange,
  onOpenChanges,
}: LiveStreamViewProps) {
  const [filter, setFilter] = useState<StreamFilter>('all');
  const [search, setSearch] = useState('');
  const [revertingId, setRevertingId] = useState<string | null>(null);

  const filteredLogs = useMemo(() => {
    const q = search.trim().toLowerCase();
    return state.logs.filter((entry) => {
      if (filter === 'writes' && !['write', 'delete', 'git_write', 'command'].includes(entry.category)) {
        return false;
      }
      if (filter === 'saved' && !entry.cacheHit && !entry.compressed && entry.tokensSaved <= 0) {
        return false;
      }
      if (filter === 'secrets' && !entry.secretDetected && entry.status !== 'awaiting_permission') {
        return false;
      }
      if (filter === 'agent' && !entry.agentMdInjected) {
        return false;
      }
      if (filter === 'errors' && !['denied', 'blocked', 'error'].includes(entry.status)) {
        return false;
      }
      if (!q) return true;
      return (
        entry.toolName.toLowerCase().includes(q) ||
        (entry.targetPath ?? '').toLowerCase().includes(q) ||
        entry.clientLabel.toLowerCase().includes(q) ||
        entry.previewText.toLowerCase().includes(q)
      );
    });
  }, [state.logs, filter, search]);

  const activeLog: McpLogEntry | null = useMemo(() => {
    if (selectedLogId) {
      const exact = filteredLogs.find((l) => l.id === selectedLogId) || state.logs.find((l) => l.id === selectedLogId);
      if (exact) return exact;
    }
    return filteredLogs[0] ?? null;
  }, [selectedLogId, filteredLogs, state.logs]);

  const activeChange = useMemo(() => {
    if (!activeLog?.changeId) return null;
    return state.changes.find((c) => c.id === activeLog.changeId) ?? null;
  }, [activeLog, state.changes]);

  const savingsPct =
    state.metrics.totalRawTokens > 0
      ? Math.round((state.metrics.totalTokensSaved / state.metrics.totalRawTokens) * 100)
      : 0;

  const filters: { id: StreamFilter; label: string }[] = [
    { id: 'all', label: 'All' },
    { id: 'writes', label: 'Writes' },
    { id: 'saved', label: 'Saved' },
    { id: 'secrets', label: 'Secrets' },
    { id: 'agent', label: 'AGENT.md' },
    { id: 'errors', label: 'Blocked' },
  ];

  const handleRevert = async (changeId: string) => {
    setRevertingId(changeId);
    try {
      await onRevertChange(changeId);
    } finally {
      setRevertingId(null);
    }
  };

  return (
    <div className="space-y-5">
      {/* KPI Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-4 rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C]">
          <div className="text-xs font-medium text-slate-500 dark:text-[#7D8A99]">Requests</div>
          <div className="mt-1 font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-[#E6EDF3]">
            {formatCompactNumber(state.metrics.totalRequests)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-[#7D8A99] font-mono tabular-nums">
            {state.sessions.filter((s) => !s.revoked).length} active · {state.metrics.agentMdInjections} agent
          </div>
        </div>

        <div className="p-4 rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C]">
          <div className="text-xs font-medium text-slate-500 dark:text-[#7D8A99]">Tokens Saved</div>
          <div className="mt-1 font-display text-2xl font-bold tabular-nums text-emerald-700 dark:text-emerald-400">
            {formatCompactNumber(state.metrics.totalTokensSaved)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-[#7D8A99] font-mono tabular-nums">
            {savingsPct}% · {state.metrics.cacheHits} hits
          </div>
        </div>

        <div className="p-4 rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C]">
          <div className="text-xs font-medium text-slate-500 dark:text-[#7D8A99]">Tokens Sent</div>
          <div className="mt-1 font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-[#E6EDF3]">
            {formatCompactNumber(state.metrics.totalEstimatedTokens)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-[#7D8A99] font-mono tabular-nums">
            {formatCompactNumber(state.metrics.totalLinesSent)}L · {formatBytes(state.metrics.totalBytesSent)}
          </div>
        </div>

        <div className="p-4 rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C]">
          <div className="text-xs font-medium text-slate-500 dark:text-[#7D8A99]">Edits / Secrets</div>
          <div className="mt-1 font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-[#E6EDF3]">
            {formatCompactNumber(state.metrics.totalEdits)} / {formatCompactNumber(state.metrics.secretsGated)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-[#7D8A99] font-mono tabular-nums">
            {state.metrics.secretsDenied} denied
          </div>
        </div>
      </section>

      {/* Filter & Actions Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C]">
          {filters.map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => setFilter(f.id)}
              className={`px-3 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                filter === f.id
                  ? 'bg-emerald-600 text-white'
                  : 'text-slate-600 dark:text-[#98A4B3] hover:text-slate-900 dark:hover:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#182029]'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter logs"
              aria-label="Filter logs"
              className="pl-8 pr-3 py-1.5 text-xs rounded-md border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] text-slate-900 dark:text-[#E6EDF3] placeholder:text-slate-400 focus:outline-none focus:ring-1 focus:ring-emerald-600 w-56"
            />
          </div>
          <button
            type="button"
            disabled={state.logs.length === 0}
            onClick={onClearLogs}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] text-slate-700 dark:text-[#C9D1D9] hover:text-red-600 dark:hover:text-red-400 disabled:opacity-40 whitespace-nowrap shrink-0"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Clear</span>
          </button>
          <button
            type="button"
            onClick={onOpenConsole}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white whitespace-nowrap shrink-0"
          >
            <TerminalSquare className="w-3.5 h-3.5" />
            <span>Run Call</span>
          </button>
        </div>
      </div>

      {/* Split Log Stream + Inspector */}
      {state.logs.length === 0 ? (
        <div className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] py-16 px-6 text-center space-y-3">
          <div className="font-display text-base font-semibold text-slate-900 dark:text-[#E6EDF3]">
            No Requests
          </div>
          <div className="inline-block px-3 py-1.5 rounded-md bg-slate-50 dark:bg-[#0D1117] border border-slate-200 dark:border-[#222B36] font-mono text-xs text-slate-600 dark:text-[#98A4B3]">
            {state.mcpHttpUrl}
          </div>
          <div>
            <button
              type="button"
              onClick={onOpenConsole}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white"
            >
              <TerminalSquare className="w-3.5 h-3.5" />
              <span>Run Call</span>
            </button>
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
          {/* Request List */}
          <div className="lg:col-span-5 border border-slate-200 dark:border-[#222B36] rounded-lg overflow-hidden bg-white dark:bg-[#11161C]">
            <div className="px-3.5 py-2.5 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820] flex items-center justify-between text-xs text-slate-500 dark:text-[#7D8A99]">
              <span className="font-medium">Log</span>
              <span className="font-mono tabular-nums">{filteredLogs.length}</span>
            </div>

            <div className="max-h-[540px] overflow-y-auto divide-y divide-slate-100 dark:divide-[#1C232D]">
              {filteredLogs.length === 0 ? (
                <div className="p-4 text-center text-xs text-slate-500 dark:text-[#7D8A99]">
                  No matches
                </div>
              ) : (
                filteredLogs.map((entry) => {
                  const status = getStatusDisplay(entry.status);
                  const isSelected = activeLog?.id === entry.id;
                  return (
                    <button
                      key={entry.id}
                      type="button"
                      onClick={() => onSelectLog(entry.id)}
                      className={`w-full text-left px-3 py-2 transition-colors ${
                        isSelected
                          ? 'bg-emerald-600/10 dark:bg-emerald-500/10'
                          : 'hover:bg-slate-50 dark:hover:bg-[#161D26]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-mono font-semibold text-slate-900 dark:text-[#E6EDF3] truncate">
                          {entry.toolName}
                        </span>
                        <span className={`text-[11px] whitespace-nowrap shrink-0 ${status.className}`}>
                          {status.label}
                        </span>
                      </div>

                      {entry.targetPath && (
                        <div className="font-mono text-[11px] text-slate-600 dark:text-[#9AA6B5] truncate">
                          {entry.targetPath}
                        </div>
                      )}

                      <div className="mt-0.5 flex flex-wrap items-center gap-x-1.5 text-[11px] text-slate-500 dark:text-[#7D8A99] font-mono tabular-nums">
                        <span>{formatTime(entry.timestamp)}</span>
                        <span aria-hidden="true">·</span>
                        <span>{entry.linesSent === 1 ? '1 line' : `${entry.linesSent}L`}</span>
                        <span aria-hidden="true">·</span>
                        <span>~{entry.estimatedTokens}t</span>
                        <span aria-hidden="true">·</span>
                        <span>{entry.durationMs}ms</span>
                        {entry.cacheHit && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-emerald-700 dark:text-emerald-400">cache hit</span>
                          </>
                        )}
                        {entry.compressed && !entry.cacheHit && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-sky-700 dark:text-sky-400">compact</span>
                          </>
                        )}
                        {entry.tokensSaved > 0 && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-emerald-700 dark:text-emerald-400">-{entry.tokensSaved}t</span>
                          </>
                        )}
                        {entry.agentMdInjected && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-emerald-700 dark:text-emerald-400">AGENT.md</span>
                          </>
                        )}
                        {entry.secretDetected && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-amber-700 dark:text-amber-400">secret</span>
                          </>
                        )}
                        {entry.changeId && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-sky-700 dark:text-sky-400">diff</span>
                          </>
                        )}
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </div>

          {/* Payload Inspector */}
          <div className="lg:col-span-7 space-y-3">
            {activeLog ? (
              <>
                <div className="p-4 rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <h2 className="font-mono text-sm font-semibold text-slate-900 dark:text-[#E6EDF3] break-all">
                        {activeLog.toolName}
                        {activeLog.targetPath ? ` — ${activeLog.targetPath}` : ''}
                      </h2>
                      <div className="mt-0.5 text-[11px] text-slate-500 dark:text-[#7D8A99] font-mono tabular-nums">
                        {activeLog.clientLabel} · {activeLog.category} · {activeLog.linesSent}L · ~{activeLog.estimatedTokens}t
                        {activeLog.tokensSaved > 0 && (
                          <span className="text-emerald-700 dark:text-emerald-400"> (saved ~{activeLog.tokensSaved}t)</span>
                        )}
                        {' '}· {activeLog.durationMs}ms
                      </div>
                    </div>
                    <span className={`px-2 py-0.5 rounded-md border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-xs font-medium whitespace-nowrap ${getStatusDisplay(activeLog.status).className}`}>
                      {getStatusDisplay(activeLog.status).label}
                    </span>
                  </div>

                  {activeLog.changeId && (
                    <div className="flex items-center justify-between gap-2 text-xs pt-2 border-t border-slate-100 dark:border-[#1E2630]">
                      <span className="font-mono text-[11px] text-slate-500 dark:text-[#7D8A99]">
                        {activeLog.changeId}
                      </span>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={onOpenChanges}
                          className="text-xs text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap"
                        >
                          Changes
                        </button>
                        {activeChange && !activeChange.reverted ? (
                          <button
                            type="button"
                            disabled={revertingId === activeChange.id}
                            onClick={() => handleRevert(activeChange.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-300 dark:border-[#2F3B4A] text-xs font-medium text-slate-800 dark:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#1B222C] disabled:opacity-50 whitespace-nowrap"
                          >
                            <Undo2 className="w-3 h-3" />
                            <span>{revertingId === activeChange.id ? '...' : 'Revert'}</span>
                          </button>
                        ) : activeChange?.reverted ? (
                          <span className="text-[11px] text-slate-500 dark:text-[#7D8A99]">Reverted</span>
                        ) : null}
                      </div>
                    </div>
                  )}

                  <details>
                    <summary className="text-xs text-slate-500 dark:text-[#7D8A99] cursor-pointer hover:text-slate-900 dark:hover:text-[#E6EDF3]">
                      Args
                    </summary>
                    <pre className="mt-2 p-3 rounded-md bg-slate-50 dark:bg-[#0D1117] border border-slate-200 dark:border-[#1F2833] text-xs font-mono text-slate-800 dark:text-[#DCE3EC] overflow-auto">
                      {JSON.stringify(activeLog.args, null, 2)}
                    </pre>
                  </details>
                </div>

                {activeLog.diffPreview && (
                  <DiffViewer diff={activeLog.diffPreview} maxHeightClass="max-h-[260px]" />
                )}

                <CodeViewer
                  content={activeLog.fullContent || activeLog.previewText || '(empty)'}
                  fileName={activeLog.targetPath || activeLog.toolName}
                  maxHeightClass="max-h-[460px]"
                />
              </>
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
}

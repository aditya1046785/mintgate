import { Plus, Trash2, Undo2 } from 'lucide-react';
import { useState } from 'react';
import { api } from '../api';
import type { ServerStateSnapshot } from '../types';
import { formatTime } from '../utils/format';
import { DiffViewer } from './DiffViewer';

interface ChangesViewProps {
  state: ServerStateSnapshot;
  onRefreshState: () => Promise<void>;
}

export function ChangesView({ state, onRefreshState }: ChangesViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [noteKey, setNoteKey] = useState('');
  const [noteContent, setNoteContent] = useState('');

  const handleRevert = async (id: string) => {
    setBusyId(id);
    setError(null);
    try {
      await api.revertChange(id);
      await onRefreshState();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Revert failed.');
    } finally {
      setBusyId(null);
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteKey.trim() || !noteContent.trim()) return;
    setError(null);
    try {
      await api.saveNote(noteKey.trim(), noteContent.trim());
      setNoteKey('');
      setNoteContent('');
      await onRefreshState();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Save failed.');
    }
  };

  const handleDeleteNote = async (id: string) => {
    await api.deleteNote(id);
    await onRefreshState();
  };

  const latestActiveChange = state.changes.find((c) => !c.reverted) ?? null;

  return (
    <div className="space-y-5">
      {/* File Snapshots */}
      <section className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
              Snapshots
            </h2>
            <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-[#7D8A99]">
              {state.changes.length}
            </span>
          </div>
          {latestActiveChange && (
            <button
              type="button"
              disabled={busyId === latestActiveChange.id}
              onClick={() => handleRevert(latestActiveChange.id)}
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-medium border border-slate-300 dark:border-[#2F3B4A] bg-white dark:bg-[#0D1117] text-slate-800 dark:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#1B222C] disabled:opacity-50 whitespace-nowrap"
            >
              <Undo2 className="w-3.5 h-3.5" />
              <span>Undo Last</span>
            </button>
          )}
        </div>

        {error && (
          <div className="px-4 py-2 border-b border-red-500/30 bg-red-500/10 text-xs text-red-700 dark:text-red-400">
            {error}
          </div>
        )}

        {state.changes.length === 0 ? (
          <div className="py-10 text-center text-xs text-slate-500 dark:text-[#7D8A99]">
            No edits
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-[#222B36]">
            {state.changes.map((chg) => (
              <div key={chg.id} className="p-4 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-mono text-xs font-semibold text-slate-900 dark:text-[#E6EDF3] truncate">
                      {chg.relativePath}
                      {chg.targetPath ? ` -> ${chg.targetPath}` : ''}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-[#7D8A99] font-mono tabular-nums">
                      {chg.operation} · +{chg.linesAdded}/-{chg.linesRemoved} · {chg.toolName} · {formatTime(chg.timestamp)}
                    </div>
                  </div>

                  {chg.reverted ? (
                    <span className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">
                      Reverted
                    </span>
                  ) : (
                    <button
                      type="button"
                      disabled={busyId === chg.id}
                      onClick={() => handleRevert(chg.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium border border-slate-300 dark:border-[#2F3B4A] bg-white dark:bg-[#0D1117] text-slate-800 dark:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#1B222C] disabled:opacity-50 whitespace-nowrap"
                    >
                      <Undo2 className="w-3 h-3" />
                      <span>{busyId === chg.id ? '...' : 'Revert'}</span>
                    </button>
                  )}
                </div>

                {chg.diff && <DiffViewer diff={chg.diff} maxHeightClass="max-h-[220px]" />}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Scratchpad Notes */}
      <section className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820] flex items-center justify-between">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
            Scratchpad
          </h2>
          <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-[#7D8A99]">
            {state.notes.length}
          </span>
        </div>

        <form onSubmit={handleAddNote} className="p-4 border-b border-slate-200 dark:border-[#222B36] bg-slate-50/50 dark:bg-[#0D1117]/60 flex items-center gap-2">
          <input
            type="text"
            value={noteKey}
            onChange={(e) => setNoteKey(e.target.value)}
            placeholder="Key"
            aria-label="Note key"
            className="w-44 px-3 py-1.5 text-xs font-mono rounded-md border border-slate-200 dark:border-[#2A3441] bg-white dark:bg-[#11161C] text-slate-900 dark:text-[#E6EDF3]"
          />
          <input
            type="text"
            value={noteContent}
            onChange={(e) => setNoteContent(e.target.value)}
            placeholder="Note"
            aria-label="Note content"
            className="flex-1 px-3 py-1.5 text-xs rounded-md border border-slate-200 dark:border-[#2A3441] bg-white dark:bg-[#11161C] text-slate-900 dark:text-[#E6EDF3]"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add</span>
          </button>
        </form>

        {state.notes.length > 0 ? (
          <div className="divide-y divide-slate-100 dark:divide-[#1C232D]">
            {state.notes.map((n) => (
              <div key={n.id} className="px-4 py-3 flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-xs font-mono font-semibold text-slate-900 dark:text-[#E6EDF3]">
                    {n.key}
                    <span className="ml-2 font-sans font-normal text-[11px] text-slate-500 dark:text-[#7D8A99]">
                      {n.updatedBy} · {formatTime(n.updatedAt)}
                    </span>
                  </div>
                  <p className="mt-0.5 text-xs text-slate-700 dark:text-[#C4CEDB]">
                    {n.content}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => handleDeleteNote(n.id)}
                  aria-label={`Delete ${n.key}`}
                  className="p-1.5 rounded-md text-slate-400 hover:text-red-600 hover:bg-red-500/10 shrink-0"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        ) : (
          <div className="py-8 text-center text-xs text-slate-500 dark:text-[#7D8A99]">
            No notes
          </div>
        )}
      </section>
    </div>
  );
}

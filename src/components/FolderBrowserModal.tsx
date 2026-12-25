import { ArrowUp, Folder, FolderCheck, Home, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api, type BrowseResponse } from '../api';

interface FolderBrowserModalProps {
  open: boolean;
  initialPath: string;
  onClose: () => void;
  onMount: (rootPath: string) => Promise<void>;
}

export function FolderBrowserModal({
  open,
  initialPath,
  onClose,
  onMount,
}: FolderBrowserModalProps) {
  const [data, setData] = useState<BrowseResponse | null>(null);
  const [manualPath, setManualPath] = useState(initialPath);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [mounting, setMounting] = useState(false);

  const loadDir = async (dir?: string) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.browseFs(dir);
      setData(res);
      setManualPath(res.currentPath);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to browse directory.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (open) {
      loadDir(initialPath);
    }
  }, [open, initialPath]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const handleMount = async (targetPath: string) => {
    setMounting(true);
    setError(null);
    try {
      await onMount(targetPath);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to mount folder.');
    } finally {
      setMounting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60"
      role="dialog"
      aria-modal="true"
      aria-labelledby="folder-browser-title"
    >
      <div className="w-full max-w-2xl bg-white dark:bg-[#11161C] border border-slate-200 dark:border-[#222B36] rounded-lg overflow-hidden shadow-2xl flex flex-col max-h-[82vh]">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#222B36] flex items-center justify-between gap-3">
          <h2 id="folder-browser-title" className="font-display font-semibold text-sm text-slate-900 dark:text-[#E6EDF3]">
            Select Folder
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="p-1 rounded text-slate-500 hover:bg-slate-100 dark:hover:bg-[#1C232D]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-3 border-b border-slate-200 dark:border-[#222B36] space-y-2 bg-slate-50 dark:bg-[#0D1117]">
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              loadDir(manualPath);
            }}
          >
            <input
              type="text"
              value={manualPath}
              onChange={(e) => setManualPath(e.target.value)}
              aria-label="Path"
              placeholder="/home/user/projects/app"
              className="flex-1 px-2.5 py-1.5 text-xs font-mono rounded border border-slate-300 dark:border-[#2A3441] bg-white dark:bg-[#11161C] text-slate-900 dark:text-[#E6EDF3] focus:outline-none focus:ring-1 focus:ring-emerald-600"
            />
            <button
              type="submit"
              className="px-3 py-1.5 text-xs font-medium rounded border border-slate-300 dark:border-[#2A3441] text-slate-800 dark:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#1C232D] whitespace-nowrap shrink-0"
            >
              Open
            </button>
          </form>

          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <button
              type="button"
              disabled={!data?.parentPath}
              onClick={() => data?.parentPath && loadDir(data.parentPath)}
              className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 dark:border-[#26303D] text-slate-700 dark:text-[#C9D1D9] hover:bg-slate-100 dark:hover:bg-[#1A222C] disabled:opacity-40 whitespace-nowrap"
            >
              <ArrowUp className="w-3 h-3" />
              <span>Up</span>
            </button>
            <button
              type="button"
              onClick={() => data && loadDir(data.homePath)}
              className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 dark:border-[#26303D] text-slate-700 dark:text-[#C9D1D9] hover:bg-slate-100 dark:hover:bg-[#1A222C] whitespace-nowrap"
            >
              <Home className="w-3 h-3" />
              <span>Home</span>
            </button>
            <button
              type="button"
              onClick={() => data && loadDir(data.demoPath)}
              className="px-2 py-1 rounded border border-slate-200 dark:border-[#26303D] text-slate-700 dark:text-[#C9D1D9] hover:bg-slate-100 dark:hover:bg-[#1A222C] whitespace-nowrap"
            >
              Demo
            </button>
            <button
              type="button"
              onClick={() => data && loadDir(data.workspacePath)}
              className="px-2 py-1 rounded border border-slate-200 dark:border-[#26303D] text-slate-700 dark:text-[#C9D1D9] hover:bg-slate-100 dark:hover:bg-[#1A222C] whitespace-nowrap"
            >
              Root
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto divide-y divide-slate-100 dark:divide-[#1C232D] min-h-[200px]">
          {error && (
            <div className="p-3 text-xs text-red-700 dark:text-red-400 bg-red-500/10">
              {error}
            </div>
          )}
          {loading ? (
            <div className="p-4 text-xs text-slate-500 dark:text-[#8A96A6]">Loading...</div>
          ) : data?.directories.length === 0 ? (
            <div className="p-4 text-xs text-slate-500 dark:text-[#8A96A6]">Empty</div>
          ) : (
            data?.directories.map((dir) => (
              <div
                key={dir.fullPath}
                className="flex items-center justify-between gap-2 px-3 py-2 hover:bg-slate-50 dark:hover:bg-[#161D26]"
              >
                <button
                  type="button"
                  onClick={() => loadDir(dir.fullPath)}
                  className="flex items-center gap-2 min-w-0 flex-1 text-left"
                >
                  <Folder className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  <span className="font-mono text-xs text-slate-900 dark:text-[#E6EDF3] truncate">
                    {dir.name}
                  </span>
                  <span className="text-[11px] text-slate-500 dark:text-[#7D8A99] whitespace-nowrap hidden sm:inline">
                    {[
                      dir.hasAgentMd ? 'AGENT.md' : null,
                      dir.hasPackageJson ? 'pkg' : null,
                      dir.hasGit ? 'git' : null,
                    ]
                      .filter(Boolean)
                      .join(' · ')}
                  </span>
                </button>
                <button
                  type="button"
                  disabled={mounting}
                  onClick={() => handleMount(dir.fullPath)}
                  className="px-2 py-1 rounded text-xs font-medium text-emerald-700 dark:text-emerald-400 hover:bg-emerald-500/10 whitespace-nowrap shrink-0"
                >
                  Mount
                </button>
              </div>
            ))
          )}
        </div>

        <div className="px-4 py-3 border-t border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#0D1117] flex items-center justify-between gap-2">
          <span className="font-mono text-[11px] text-slate-500 dark:text-[#8A96A6] truncate">
            {data?.currentPath}
          </span>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onClose}
              className="px-2.5 py-1.5 rounded text-xs font-medium text-slate-600 dark:text-[#98A4B3] hover:bg-slate-200/70 dark:hover:bg-[#1C232D] whitespace-nowrap"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={!data || mounting}
              onClick={() => data && handleMount(data.currentPath)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white disabled:opacity-50 whitespace-nowrap"
            >
              <FolderCheck className="w-3.5 h-3.5" />
              <span>{mounting ? 'Mounting...' : 'Mount'}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

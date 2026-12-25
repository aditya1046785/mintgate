import { ShieldAlert, ShieldCheck, ShieldOff, EyeOff, FileDiff, Terminal, Trash2, GitCommit, FolderLock } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { PendingPermissionRequest, PermissionDecision } from '../types';
import { DiffViewer } from './DiffViewer';

interface PermissionPromptModalProps {
  request: PendingPermissionRequest | null;
  queueLength: number;
  onResolve: (id: string, decision: PermissionDecision) => Promise<void>;
}

const CATEGORY_META: Record<
  PendingPermissionRequest['category'],
  { title: string; icon: typeof ShieldAlert; tone: string; headerBg: string; border: string }
> = {
  secret: {
    title: 'Secret Access',
    icon: ShieldAlert,
    tone: 'text-amber-800 dark:text-amber-300',
    headerBg: 'bg-amber-500/10',
    border: 'border-amber-500/50',
  },
  write: {
    title: 'Write Approval',
    icon: FileDiff,
    tone: 'text-sky-800 dark:text-sky-300',
    headerBg: 'bg-sky-500/10',
    border: 'border-sky-500/50',
  },
  delete: {
    title: 'Delete Approval',
    icon: Trash2,
    tone: 'text-red-800 dark:text-red-300',
    headerBg: 'bg-red-500/10',
    border: 'border-red-500/50',
  },
  command: {
    title: 'Command Approval',
    icon: Terminal,
    tone: 'text-amber-800 dark:text-amber-300',
    headerBg: 'bg-amber-500/10',
    border: 'border-amber-500/50',
  },
  git_write: {
    title: 'Git Approval',
    icon: GitCommit,
    tone: 'text-emerald-800 dark:text-emerald-300',
    headerBg: 'bg-emerald-500/10',
    border: 'border-emerald-500/50',
  },
  read: {
    title: 'Read Approval',
    icon: ShieldAlert,
    tone: 'text-slate-800 dark:text-slate-200',
    headerBg: 'bg-slate-500/10',
    border: 'border-slate-500/40',
  },
  git_read: {
    title: 'Git Read',
    icon: GitCommit,
    tone: 'text-slate-800 dark:text-slate-200',
    headerBg: 'bg-slate-500/10',
    border: 'border-slate-500/40',
  },
  external: {
    title: 'External File',
    icon: FolderLock,
    tone: 'text-amber-800 dark:text-amber-300',
    headerBg: 'bg-amber-500/10',
    border: 'border-amber-500/50',
  },
};

export function PermissionPromptModal({
  request,
  queueLength,
  onResolve,
}: PermissionPromptModalProps) {
  const [secondsLeft, setSecondsLeft] = useState(0);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!request) return;
    const update = () => {
      const ms = new Date(request.expiresAt).getTime() - Date.now();
      setSecondsLeft(Math.max(0, Math.ceil(ms / 1000)));
    };
    update();
    const id = setInterval(update, 500);
    return () => clearInterval(id);
  }, [request]);

  if (!request) return null;

  const meta = CATEGORY_META[request.category] ?? CATEGORY_META.secret;
  const Icon = meta.icon;
  const showRedact = request.category === 'secret' || request.category === 'external';
  const hasPreview = Boolean(request.diffPreview || request.commandPreview);

  const decide = async (decision: PermissionDecision) => {
    setBusy(true);
    try {
      await onResolve(request.id, decision);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className={`fixed bottom-5 right-5 ${hasPreview ? 'w-[540px]' : 'w-[440px]'} max-w-[calc(100vw-2.5rem)] z-50 border ${meta.border} bg-white dark:bg-[#141920] rounded-lg shadow-2xl overflow-hidden`}
      role="alertdialog"
      aria-labelledby="permission-gate-title"
      aria-describedby="permission-gate-desc"
    >
      <div className={`px-3.5 py-2.5 border-b border-slate-200 dark:border-[#222B36] ${meta.headerBg} flex items-center justify-between gap-2`}>
        <div className={`flex items-center gap-1.5 ${meta.tone} font-display font-semibold text-xs`}>
          <Icon className="w-3.5 h-3.5 shrink-0" />
          <span id="permission-gate-title">{meta.title}</span>
        </div>
        <span className={`font-mono text-[11px] tabular-nums ${meta.tone} whitespace-nowrap shrink-0`}>
          {secondsLeft}s{queueLength > 1 ? ` · +${queueLength - 1}` : ''}
        </span>
      </div>

      <div className="p-3.5 space-y-2.5" id="permission-gate-desc">
        <div className="space-y-0.5">
          <div className="font-mono text-xs font-semibold text-slate-900 dark:text-[#E6EDF3] break-all">
            {request.relativePath}
          </div>
          <div className="text-[11px] text-slate-500 dark:text-[#8A96A6]">
            {request.clientLabel} · {request.toolName} · {request.riskLevel} · {request.reason}
          </div>
        </div>

        {request.commandPreview && (
          <pre className="p-2 rounded bg-slate-50 dark:bg-[#0D1117] border-y border-slate-200 dark:border-[#222B36] text-xs font-mono text-slate-800 dark:text-[#E6EDF3] overflow-x-auto whitespace-pre-wrap break-all">
            {request.commandPreview}
          </pre>
        )}

        {request.diffPreview && (
          <DiffViewer diff={request.diffPreview} maxHeightClass="max-h-[180px]" />
        )}

        {showRedact ? (
          <div className="grid grid-cols-2 gap-1.5">
            <button
              type="button"
              disabled={busy}
              onClick={() => decide('deny')}
              className="inline-flex items-center justify-center gap-1.5 px-2.5 py-2 rounded text-xs font-semibold bg-red-600 hover:bg-red-700 text-white disabled:opacity-50 whitespace-nowrap"
            >
              <ShieldOff className="w-3.5 h-3.5" />
              <span>Deny</span>
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => decide('allow_redacted')}
              className="inline-flex items-center justify-center gap-1.5 px-2.5 py-2 rounded text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white disabled:opacity-50 whitespace-nowrap"
            >
              <EyeOff className="w-3.5 h-3.5" />
              <span>Redacted</span>
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => decide('allow_once')}
              className="inline-flex items-center justify-center gap-1.5 px-2.5 py-2 rounded text-xs font-medium border border-slate-300 dark:border-[#2F3B4A] text-slate-800 dark:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#1D2530] disabled:opacity-50 whitespace-nowrap"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Once</span>
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => decide('allow_session')}
              className="inline-flex items-center justify-center gap-1.5 px-2.5 py-2 rounded text-xs font-medium border border-slate-300 dark:border-[#2F3B4A] text-slate-800 dark:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#1D2530] disabled:opacity-50 whitespace-nowrap"
            >
              <span>Session</span>
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-3 gap-1.5">
            <button
              type="button"
              disabled={busy}
              onClick={() => decide('deny')}
              className="inline-flex items-center justify-center gap-1 px-2.5 py-2 rounded text-xs font-semibold bg-red-600 hover:bg-red-700 text-white disabled:opacity-50 whitespace-nowrap"
            >
              <ShieldOff className="w-3.5 h-3.5" />
              <span>Deny</span>
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => decide('allow_once')}
              className="inline-flex items-center justify-center gap-1 px-2.5 py-2 rounded text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white disabled:opacity-50 whitespace-nowrap"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Once</span>
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => decide('allow_session')}
              className="inline-flex items-center justify-center gap-1 px-2.5 py-2 rounded text-xs font-medium border border-slate-300 dark:border-[#2F3B4A] text-slate-800 dark:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#1D2530] disabled:opacity-50 whitespace-nowrap"
            >
              <span>Session</span>
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

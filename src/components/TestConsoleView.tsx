import { Play, RotateCcw, ShieldAlert } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api, type ToolSchemaInfo } from '../api';
import type { ServerStateSnapshot } from '../types';
import { CodeViewer } from './CodeViewer';

interface TestConsoleViewProps {
  state: ServerStateSnapshot;
  onJumpToStream: () => void;
}

const PRESETS: { label: string; toolName: string; args: Record<string, unknown>; isSecretTest?: boolean }[] = [
  { label: 'Repo Map', toolName: 'get_repo_map', args: {} },
  { label: 'Read Symbol', toolName: 'read_symbol', args: { path: 'src/billing.ts', symbol: 'calculateInvoiceSummary' } },
  { label: 'Skeleton', toolName: 'read_file_skeleton', args: { path: 'src/server.ts' } },
  { label: 'Context Pack', toolName: 'smart_context_pack', args: { query: 'invoice tax', max_tokens: 1200 } },
  { label: 'Dep Graph', toolName: 'get_dependency_graph', args: {} },
  { label: 'Read billing.ts', toolName: 'read_file', args: { path: 'src/billing.ts' } },
  { label: 'Edit README', toolName: 'edit_file', args: { path: 'README.md', old_text: '# Ledger API (Sample Project)', new_text: '# Ledger API (Demo Sandbox)' } },
  { label: 'npm version', toolName: 'run_command', args: { command: 'npm --version' } },
  { label: 'Read .env', toolName: 'read_file', args: { path: '.env' }, isSecretTest: true },
  { label: 'External File', toolName: 'read_file', args: { path: '../package.json' }, isSecretTest: true },
];

const TOOL_DEFAULTS: Record<string, Record<string, unknown>> = {
  get_repo_map: {},
  read_symbol: { path: 'src/billing.ts', symbol: 'calculateInvoiceSummary' },
  read_file_skeleton: { path: 'src/server.ts' },
  smart_context_pack: { query: 'invoice tax', max_tokens: 1200 },
  get_dependency_graph: {},
  find_references: { symbol: 'requireAuth' },
  check_diagnostics: {},
  save_session_note: { key: 'billing-notes', content: 'calculateInvoiceSummary computes subtotal, tax, and total.' },
  get_session_notes: {},
  write_file: { path: 'notes.txt', content: 'Hello from MintGate MCP\n' },
  edit_file: { path: 'README.md', old_text: '# Ledger API (Sample Project)', new_text: '# Ledger API (Demo Sandbox)' },
  patch_file_lines: { path: 'README.md', start_line: 1, end_line: 1, replacement: '# Ledger API (Demo Sandbox)' },
  batch_edit: { edits: [{ path: 'README.md', old_text: '# Ledger API (Sample Project)', new_text: '# Ledger API (Demo Sandbox)' }] },
  create_directory: { path: 'src/utils' },
  move_or_rename: { from: 'notes.txt', to: 'docs/notes.txt' },
  delete_file: { path: 'notes.txt' },
  run_command: { command: 'npm --version' },
  git_write: { subcommand: 'status' },
  read_file: { path: 'src/auth.ts' },
  read_multiple_files: { paths: ['src/auth.ts', 'src/billing.ts'] },
  list_directory: { path: '.', depth: 3 },
  search_code: { query: 'calculateInvoiceSummary' },
  find_files: { pattern: '*.ts' },
  get_file_outline: { path: 'src/server.ts' },
  read_git_info: { subcommand: 'status' },
  run_read_command: { command: 'ls -la src' },
};

interface CallMeta {
  category?: string;
  agentMdInjected?: boolean;
  linesSent?: number;
  estimatedTokens?: number;
  tokensSaved?: number;
  cacheHit?: boolean;
  compressed?: boolean;
  redacted?: boolean;
}

export function TestConsoleView({ state, onJumpToStream }: TestConsoleViewProps) {
  const [tools, setTools] = useState<ToolSchemaInfo[]>([]);
  const [selectedTool, setSelectedTool] = useState('get_repo_map');
  const [argsText, setArgsText] = useState('{}');
  const [sessionId, setSessionId] = useState(() => `sim_${Math.random().toString(36).slice(2, 10)}`);
  const [clientLabel, setClientLabel] = useState('Simulator');
  const [running, setRunning] = useState(false);
  const [responseText, setResponseText] = useState('');
  const [lastToolName, setLastToolName] = useState('get_repo_map');
  const [error, setError] = useState<string | null>(null);
  const [lastMeta, setLastMeta] = useState<CallMeta | null>(null);

  useEffect(() => {
    api.getTools().then((res) => setTools(res.tools)).catch(() => undefined);
  }, []);

  const runCall = async (toolName: string, argsObj: Record<string, unknown>) => {
    setRunning(true);
    setError(null);
    try {
      const res = await api.callMcpSimulator({
        sessionId,
        clientLabel,
        bearerToken: state.policy.requireBearerToken ? state.bearerToken : undefined,
        method: 'tools/call',
        toolName,
        args: argsObj,
      });

      if (res.data?.error) {
        setError(res.data.error.message || 'MCP error');
        setResponseText(JSON.stringify(res.data, null, 2));
        setLastToolName(toolName);
        setLastMeta(null);
        return;
      }

      const blocks = Array.isArray(res.data?.result?.content) ? res.data.result.content : [];
      const joined = blocks.map((b: { text?: string }) => b.text ?? '').join('\n\n');
      setResponseText(joined || JSON.stringify(res.data, null, 2));
      setLastToolName(toolName);
      setLastMeta(res.data?.result?.meta ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Request failed');
    } finally {
      setRunning(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    let parsed: Record<string, unknown> = {};
    try {
      parsed = argsText.trim() ? JSON.parse(argsText) : {};
    } catch {
      setError('Invalid JSON');
      return;
    }
    runCall(selectedTool, parsed);
  };

  const resetSession = () => {
    setSessionId(`sim_${Math.random().toString(36).slice(2, 10)}`);
    setResponseText('');
    setLastMeta(null);
    setError(null);
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      {/* Quick Presets Card */}
      <div className="p-3.5 rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-1.5">
          {PRESETS.map((preset) => (
            <button
              key={preset.label}
              type="button"
              disabled={running}
              onClick={() => {
                setSelectedTool(preset.toolName);
                setArgsText(JSON.stringify(preset.args, null, 2));
                runCall(preset.toolName, preset.args);
              }}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium border transition-colors disabled:opacity-50 whitespace-nowrap ${
                preset.isSecretTest
                  ? 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300 hover:bg-amber-500/20'
                  : 'border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-800 dark:text-[#DCE3EC] hover:border-emerald-600/60'
              }`}
            >
              {preset.isSecretTest && <ShieldAlert className="w-3.5 h-3.5" />}
              <span>{preset.label}</span>
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={resetSession}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-700 dark:text-[#DCE3EC] hover:bg-slate-100 dark:hover:bg-[#1B222C] whitespace-nowrap"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
          <button
            type="button"
            onClick={onJumpToStream}
            className="px-2.5 py-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400 hover:underline whitespace-nowrap"
          >
            Stream
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* Composer Card */}
        <div className="lg:col-span-5 rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] overflow-hidden">
          <div className="px-4 py-2.5 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820] flex items-center justify-between text-xs">
            <span className="font-mono font-medium text-slate-600 dark:text-[#98A4B3]">{sessionId}</span>
          </div>
          <div className="p-4 space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">Client</span>
                <input
                  type="text"
                  value={clientLabel}
                  onChange={(e) => setClientLabel(e.target.value)}
                  className="w-full px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-900 dark:text-[#E6EDF3]"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">Tool ({tools.length})</span>
                <select
                  value={selectedTool}
                  onChange={(e) => {
                    const name = e.target.value;
                    setSelectedTool(name);
                    setArgsText(JSON.stringify(TOOL_DEFAULTS[name] ?? {}, null, 2));
                  }}
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-900 dark:text-[#E6EDF3]"
                >
                  {(tools.length ? tools : [{ name: 'read_file', description: '', inputSchema: {} }]).map((t) => (
                    <option key={t.name} value={t.name}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <label className="block space-y-1">
              <span className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99] font-mono">
                JSON
              </span>
              <textarea
                value={argsText}
                onChange={(e) => setArgsText(e.target.value)}
                rows={8}
                className="w-full p-3 text-xs font-mono rounded-md border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-900 dark:text-[#E6EDF3] focus:outline-none focus:ring-1 focus:ring-emerald-600"
              />
            </label>

            <div className="pt-1 flex justify-end">
              <button
                type="submit"
                disabled={running}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white disabled:opacity-60 whitespace-nowrap"
              >
                <Play className="w-3.5 h-3.5" />
                <span>{running ? 'Waiting...' : 'Send'}</span>
              </button>
            </div>
          </div>
        </div>

        {/* Output */}
        <div className="lg:col-span-7 space-y-3">
          {error && (
            <div className="px-4 py-2.5 rounded-lg border border-red-500/30 bg-red-500/10 text-xs text-red-700 dark:text-red-400">
              {error}
            </div>
          )}

          {lastMeta && (
            <div className="px-3.5 py-2 rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] text-[11px] font-mono tabular-nums text-slate-500 dark:text-[#8A96A6] flex flex-wrap items-center gap-x-2">
              <span>{lastMeta.category ?? 'read'}</span>
              <span>·</span>
              <span>{(lastMeta.linesSent ?? 0) === 1 ? '1 line' : `${lastMeta.linesSent ?? 0}L`}</span>
              <span>·</span>
              <span>~{lastMeta.estimatedTokens ?? 0}t</span>
              {(lastMeta.tokensSaved ?? 0) > 0 && (
                <>
                  <span>·</span>
                  <span className="text-emerald-700 dark:text-emerald-400">-{lastMeta.tokensSaved}t</span>
                </>
              )}
              {lastMeta.cacheHit && (
                <>
                  <span>·</span>
                  <span className="text-emerald-700 dark:text-emerald-400">cache hit</span>
                </>
              )}
              {lastMeta.compressed && !lastMeta.cacheHit && (
                <>
                  <span>·</span>
                  <span className="text-sky-700 dark:text-sky-400">compact</span>
                </>
              )}
              {lastMeta.agentMdInjected && (
                <>
                  <span>·</span>
                  <span className="text-emerald-700 dark:text-emerald-400">AGENT.md</span>
                </>
              )}
              {lastMeta.redacted && (
                <>
                  <span>·</span>
                  <span className="text-sky-700 dark:text-sky-400">redacted</span>
                </>
              )}
            </div>
          )}

          {responseText ? (
            <CodeViewer content={responseText} fileName={lastToolName} maxHeightClass="max-h-[520px]" />
          ) : (
            <div className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] py-16 text-center text-xs text-slate-500 dark:text-[#7D8A99]">
              No output
            </div>
          )}
        </div>
      </div>
    </form>
  );
}

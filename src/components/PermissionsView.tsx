import { EyeOff, ShieldCheck, ShieldOff, UserX } from 'lucide-react';
import type { PermissionDecision, SecretPolicyMode, ServerStateSnapshot } from '../types';
import { formatBytes, formatTime } from '../utils/format';

interface PermissionsViewProps {
  state: ServerStateSnapshot;
  onResolvePermission: (id: string, decision: PermissionDecision) => Promise<void>;
  onRevokeSession: (id: string) => Promise<void>;
  onChangeSecretPolicy: (mode: SecretPolicyMode) => Promise<void>;
}

export function PermissionsView({
  state,
  onResolvePermission,
  onRevokeSession,
  onChangeSecretPolicy,
}: PermissionsViewProps) {
  const policyModes: { id: SecretPolicyMode; label: string }[] = [
    { id: 'ask', label: 'Ask' },
    { id: 'redact', label: 'Redact' },
    { id: 'block', label: 'Block' },
  ];

  const firstPending = state.pendingPermissions[0] ?? null;

  return (
    <div className="space-y-5">
      {/* Secret Policy */}
      <section className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] p-4 flex items-center justify-between gap-4">
        <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
          Secret Firewall
        </h2>
        <div className="inline-flex rounded-md border border-slate-200 dark:border-[#2A3441] p-0.5 bg-slate-50 dark:bg-[#0D1117]">
          {policyModes.map((mode) => {
            const active = state.policy.secretPolicy === mode.id;
            const tone =
              mode.id === 'ask'
                ? 'bg-amber-600 text-white'
                : mode.id === 'redact'
                  ? 'bg-emerald-600 text-white'
                  : 'bg-red-600 text-white';
            return (
              <button
                key={mode.id}
                type="button"
                onClick={() => onChangeSecretPolicy(mode.id)}
                className={`px-3.5 py-1.5 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                  active ? tone : 'text-slate-600 dark:text-[#8A96A6] hover:text-slate-900 dark:hover:text-[#E6EDF3]'
                }`}
              >
                {mode.label}
              </button>
            );
          })}
        </div>
      </section>

      {/* Pending Queue */}
      <section className={`rounded-lg border bg-white dark:bg-[#11161C] overflow-hidden ${firstPending ? 'border-amber-500/45' : 'border-slate-200 dark:border-[#222B36]'}`}>
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820] flex items-center justify-between">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
            Pending
          </h2>
          <span className="font-mono text-xs text-slate-500 dark:text-[#7D8A99] tabular-nums">
            {state.pendingPermissions.length}
          </span>
        </div>

        {state.pendingPermissions.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-500 dark:text-[#7D8A99]">
            None
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-[#222B36]">
            {state.pendingPermissions.map((req) => (
              <div
                key={req.id}
                className="p-4 flex items-center justify-between gap-4"
              >
                <div className="min-w-0">
                  <div className="font-mono text-xs font-semibold text-slate-900 dark:text-[#E6EDF3] break-all">
                    {req.relativePath}
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-500 dark:text-[#7D8A99] font-mono">
                    {req.clientLabel} · {req.toolName} · {req.reason} · {formatTime(req.createdAt)}
                  </div>
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => onResolvePermission(req.id, 'deny')}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-md text-xs font-semibold bg-red-600 hover:bg-red-700 text-white whitespace-nowrap"
                  >
                    <ShieldOff className="w-3.5 h-3.5" />
                    <span>Deny</span>
                  </button>
                  {(req.category === 'secret' || req.category === 'external') && (
                    <button
                      type="button"
                      onClick={() => onResolvePermission(req.id, 'allow_redacted')}
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-md text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white whitespace-nowrap"
                    >
                      <EyeOff className="w-3.5 h-3.5" />
                      <span>Redacted</span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => onResolvePermission(req.id, 'allow_once')}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-300 dark:border-[#2F3B4A] bg-white dark:bg-[#0D1117] text-slate-800 dark:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#1C232D] whitespace-nowrap"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>Once</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onResolvePermission(req.id, 'allow_session')}
                    className="px-3 py-1.5 rounded-md text-xs font-medium border border-slate-300 dark:border-[#2F3B4A] bg-white dark:bg-[#0D1117] text-slate-800 dark:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#1C232D] whitespace-nowrap"
                  >
                    Session
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Sessions */}
      <section className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820] flex items-center justify-between">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
            Sessions
          </h2>
          <span className="font-mono text-xs text-slate-500 dark:text-[#7D8A99] tabular-nums">
            {state.sessions.length}
          </span>
        </div>

        <div className="overflow-x-auto">
          {state.sessions.length === 0 ? (
            <div className="py-8 text-center text-xs text-slate-500 dark:text-[#7D8A99]">
              None
            </div>
          ) : (
            <table className="w-full text-xs">
              <thead className="border-b border-slate-200 dark:border-[#222B36] bg-slate-50/50 dark:bg-[#0D1117]/50 text-[11px] text-slate-500 dark:text-[#7D8A99]">
                <tr>
                  <th className="text-left font-medium py-2.5 pl-4 pr-3">Client</th>
                  <th className="text-left font-medium py-2.5 pr-3">AGENT.md</th>
                  <th className="text-right font-medium py-2.5 pr-3">Calls</th>
                  <th className="text-right font-medium py-2.5 pr-3">Lines</th>
                  <th className="text-right font-medium py-2.5 pr-3">Size</th>
                  <th className="text-left font-medium py-2.5 pr-3">State</th>
                  <th className="text-right font-medium py-2.5 pr-4"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#1C232D] font-mono tabular-nums">
                {state.sessions.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-50 dark:hover:bg-[#161D26]">
                    <td className="py-2.5 pl-4 pr-3 font-sans">
                      <div className="text-slate-900 dark:text-[#E6EDF3] font-medium">{s.clientLabel}</div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-[#7D8A99]">
                        {s.id.slice(0, 12)} · {s.transport}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 font-sans text-slate-600 dark:text-[#98A4B3]">
                      {s.agentMdSent ? 'Sent' : 'Pending'}
                    </td>
                    <td className="py-2.5 pr-3 text-right">{s.requestCount}</td>
                    <td className="py-2.5 pr-3 text-right">{s.linesSent}</td>
                    <td className="py-2.5 pr-3 text-right">{formatBytes(s.bytesSent)}</td>
                    <td className="py-2.5 pr-3 font-sans">
                      {s.revoked ? (
                        <span className="text-red-700 dark:text-red-400">Revoked</span>
                      ) : (
                        <span className="text-emerald-700 dark:text-emerald-400">Active</span>
                      )}
                    </td>
                    <td className="py-2.5 pr-4 text-right font-sans">
                      <button
                        type="button"
                        disabled={s.revoked}
                        onClick={() => onRevokeSession(s.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs text-red-700 dark:text-red-400 hover:bg-red-500/10 disabled:opacity-35"
                      >
                        <UserX className="w-3.5 h-3.5" />
                        <span>Revoke</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {/* History */}
      <section className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820]">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
            History
          </h2>
        </div>
        <div className="overflow-x-auto">
          {state.permissionHistory.length === 0 ? (
            <div className="py-8 text-center text-xs text-slate-500 dark:text-[#7D8A99]">
              None
            </div>
          ) : (
            <table className="w-full text-xs">
              <thead className="border-b border-slate-200 dark:border-[#222B36] bg-slate-50/50 dark:bg-[#0D1117]/50 text-[11px] text-slate-500 dark:text-[#7D8A99]">
                <tr>
                  <th className="text-left font-medium py-2.5 pl-4 pr-3">Time</th>
                  <th className="text-left font-medium py-2.5 pr-3">Target</th>
                  <th className="text-left font-medium py-2.5 pr-3">Client</th>
                  <th className="text-left font-medium py-2.5 pr-4">Result</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#1C232D]">
                {state.permissionHistory.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-50 dark:hover:bg-[#161D26]">
                    <td className="py-2.5 pl-4 pr-3 font-mono tabular-nums text-slate-500 dark:text-[#7D8A99]">
                      {formatTime(item.resolvedAt || item.createdAt)}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-900 dark:text-[#E6EDF3]">
                      {item.relativePath}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-600 dark:text-[#98A4B3]">{item.clientLabel}</td>
                    <td className="py-2.5 pr-4 capitalize text-slate-800 dark:text-[#DCE3EC]">
                      {item.status.replace('_', ' ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </div>
  );
}

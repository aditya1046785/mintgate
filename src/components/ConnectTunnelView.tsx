import { Check, Copy, Download, RefreshCw } from 'lucide-react';
import { useState } from 'react';
import { api } from '../api';
import type { ServerStateSnapshot } from '../types';
import { copyToClipboard } from '../utils/format';

interface ConnectTunnelViewProps {
  state: ServerStateSnapshot;
  onRefreshState: () => Promise<void>;
}

export function ConnectTunnelView({ state, onRefreshState }: ConnectTunnelViewProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [customPort, setCustomPort] = useState(String(state.dedicatedPort || 4100));
  const [portError, setPortError] = useState<string | null>(null);
  const [portBusy, setPortBusy] = useState(false);

  const handleCopy = async (key: string, text: string) => {
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1500);
    }
  };

  const activePort = state.dedicatedPortRunning && state.dedicatedPort ? state.dedicatedPort : state.mainPort;
  const activeHttpUrl = state.dedicatedPortRunning && state.dedicatedPort
    ? `http://127.0.0.1:${state.dedicatedPort}/mcp`
    : state.mcpHttpUrl;

  const authHeaderBlock = state.policy.requireBearerToken
    ? `,\n      "headers": {\n        "Authorization": "Bearer ${state.bearerToken}"\n      }`
    : '';

  const claudeConfig = `{
  "mcpServers": {
    "${state.project.name}": {
      "url": "${activeHttpUrl}"${authHeaderBlock}
    }
  }
}`;

  const cursorConfig = `{
  "mcpServers": {
    "mintgate-${state.project.name}": {
      "type": "http",
      "url": "${activeHttpUrl}"${authHeaderBlock}
    }
  }
}`;

  const curlCmd = `curl -sS -X POST "${activeHttpUrl}" \\
  -H "Content-Type: application/json" \\
  ${state.policy.requireBearerToken ? `-H "Authorization: Bearer ${state.bearerToken}" \\\n  ` : ''}-H "Mcp-Session-Id: cli-1" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_repo_map","arguments":{}}}'`;

  const toggleDedicatedPort = async () => {
    setPortBusy(true);
    setPortError(null);
    try {
      await api.setDedicatedPort(!state.dedicatedPortRunning, Number(customPort));
      await onRefreshState();
    } catch (err) {
      setPortError(err instanceof Error ? err.message : 'Port error');
    } finally {
      setPortBusy(false);
    }
  };

  const toggleBearerAuth = async () => {
    await api.updatePolicy({ requireBearerToken: !state.policy.requireBearerToken });
    await onRefreshState();
  };

  const rotateToken = async () => {
    await api.rotateToken();
    await onRefreshState();
  };

  return (
    <div className="space-y-5 max-w-5xl">
      {/* Endpoints */}
      <section className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820]">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
            Endpoints
          </h2>
        </div>
        <div className="divide-y divide-slate-100 dark:divide-[#1C232D]">
          <div className="px-4 py-3 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">HTTP</div>
              <div className="font-mono text-xs text-slate-900 dark:text-[#E6EDF3] truncate">{state.mcpHttpUrl}</div>
            </div>
            <button
              type="button"
              onClick={() => handleCopy('http', state.mcpHttpUrl)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white shrink-0"
            >
              {copiedKey === 'http' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedKey === 'http' ? 'Copied' : 'Copy URL'}</span>
            </button>
          </div>

          <div className="px-4 py-3 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">SSE</div>
              <div className="font-mono text-xs text-slate-900 dark:text-[#E6EDF3] truncate">{state.mcpSseUrl}</div>
            </div>
            <button
              type="button"
              onClick={() => handleCopy('sse', state.mcpSseUrl)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-700 dark:text-[#DCE3EC] hover:bg-slate-100 dark:hover:bg-[#1B222C] shrink-0"
            >
              {copiedKey === 'sse' ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedKey === 'sse' ? 'Copied' : 'Copy'}</span>
            </button>
          </div>

          <div className="px-4 py-3 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">Dedicated Port</div>
              <div className="font-mono text-xs text-slate-800 dark:text-[#DCE3EC]">
                {state.dedicatedPortRunning ? `127.0.0.1:${state.dedicatedPort}` : 'Off'}
                {portError && <span className="ml-2 text-red-600 dark:text-red-400">{portError}</span>}
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <input
                type="number"
                value={customPort}
                disabled={state.dedicatedPortRunning}
                onChange={(e) => setCustomPort(e.target.value)}
                aria-label="Port"
                className="w-24 px-2.5 py-1.5 text-xs font-mono tabular-nums rounded-md border border-slate-200 dark:border-[#2A3441] bg-slate-50 dark:bg-[#0D1117] text-slate-900 dark:text-[#E6EDF3] disabled:opacity-50"
              />
              <button
                type="button"
                disabled={portBusy}
                onClick={toggleDedicatedPort}
                className={`px-3 py-1.5 rounded-md text-xs font-semibold whitespace-nowrap ${
                  state.dedicatedPortRunning
                    ? 'bg-red-600 hover:bg-red-700 text-white'
                    : 'bg-emerald-600 hover:bg-emerald-700 text-white'
                }`}
              >
                {state.dedicatedPortRunning ? 'Stop' : 'Start'}
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Access Token */}
      <section className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820] flex items-center justify-between gap-2">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
            Access Token
          </h2>
          <button
            type="button"
            onClick={toggleBearerAuth}
            className={`px-3 py-1 rounded-md text-xs font-semibold whitespace-nowrap ${
              state.policy.requireBearerToken
                ? 'bg-emerald-600 text-white'
                : 'border border-slate-300 dark:border-[#2F3B4A] bg-white dark:bg-[#0D1117] text-slate-700 dark:text-[#DCE3EC]'
            }`}
          >
            {state.policy.requireBearerToken ? 'Required' : 'Optional'}
          </button>
        </div>

        <div className="p-4 flex items-center gap-3">
          <code className="flex-1 px-3 py-2 rounded-md border border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#0D1117] font-mono text-xs text-slate-900 dark:text-[#E6EDF3] break-all">
            {state.bearerToken}
          </code>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => handleCopy('token', state.bearerToken)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-[#2A3441] bg-white dark:bg-[#0D1117] text-slate-700 dark:text-[#DCE3EC] hover:bg-slate-100 dark:hover:bg-[#1B222C]"
            >
              {copiedKey === 'token' ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedKey === 'token' ? 'Copied' : 'Copy'}</span>
            </button>
            <button
              type="button"
              onClick={rotateToken}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-[#2A3441] bg-white dark:bg-[#0D1117] text-slate-700 dark:text-[#DCE3EC] hover:bg-slate-100 dark:hover:bg-[#1B222C]"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Rotate</span>
            </button>
          </div>
        </div>
      </section>

      {/* Client Snippets */}
      <section className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820]">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
            Client Configs
          </h2>
        </div>
        <div className="p-4 space-y-4">
          <div className="grid grid-cols-2 gap-4">
            {[
              { key: 'claude', title: 'Claude / Cline', code: claudeConfig },
              { key: 'cursor', title: 'Cursor / VS Code', code: cursorConfig },
            ].map((item) => (
              <div key={item.key} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-700 dark:text-[#C9D1D9]">{item.title}</span>
                  <button
                    type="button"
                    onClick={() => handleCopy(item.key, item.code)}
                    className="text-emerald-700 dark:text-emerald-400 hover:underline"
                  >
                    {copiedKey === item.key ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="p-3 rounded-md border border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#0D1117] text-[11px] font-mono text-slate-800 dark:text-[#DCE3EC] overflow-x-auto">
                  {item.code}
                </pre>
              </div>
            ))}
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-slate-700 dark:text-[#C9D1D9]">curl</span>
              <button
                type="button"
                onClick={() => handleCopy('curl', curlCmd)}
                className="text-emerald-700 dark:text-emerald-400 hover:underline"
              >
                {copiedKey === 'curl' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="p-3 rounded-md border border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#0D1117] text-[11px] font-mono text-slate-800 dark:text-[#DCE3EC] overflow-x-auto">
              {curlCmd}
            </pre>
          </div>
        </div>
      </section>

      {/* Linux Mint & Tunnels */}
      <section className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820] flex items-center justify-between gap-2">
          <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#E6EDF3]">
            Tunnels & Launcher
          </h2>
          <div className="flex items-center gap-2">
            <a
              href="/api/mint/script"
              download="mintgate-start.sh"
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-medium border border-slate-300 dark:border-[#2F3B4A] bg-white dark:bg-[#0D1117] text-slate-800 dark:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#1B222C]"
            >
              <Download className="w-3.5 h-3.5" />
              <span>.sh</span>
            </a>
            <a
              href="/api/mint/desktop-entry"
              download="MintGate.desktop"
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-medium border border-slate-300 dark:border-[#2F3B4A] bg-white dark:bg-[#0D1117] text-slate-800 dark:text-[#E6EDF3] hover:bg-slate-100 dark:hover:bg-[#1B222C]"
            >
              <Download className="w-3.5 h-3.5" />
              <span>.desktop</span>
            </a>
          </div>
        </div>

        <div className="divide-y divide-slate-100 dark:divide-[#1C232D]">
          {[
            { key: 'cf', label: 'Cloudflare', cmd: `cloudflared tunnel --url http://127.0.0.1:${activePort}` },
            { key: 'ts', label: 'Tailscale', cmd: `tailscale serve --bg http://127.0.0.1:${activePort}` },
            { key: 'ng', label: 'ngrok', cmd: `ngrok http ${activePort}` },
          ].map((t) => (
            <div key={t.key} className="px-4 py-3 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="text-[11px] font-medium text-slate-500 dark:text-[#7D8A99]">{t.label}</div>
                <div className="font-mono text-xs text-slate-900 dark:text-[#E6EDF3] truncate">{t.cmd}</div>
              </div>
              <button
                type="button"
                onClick={() => handleCopy(t.key, t.cmd)}
                className="text-xs text-emerald-700 dark:text-emerald-400 hover:underline whitespace-nowrap shrink-0"
              >
                {copiedKey === t.key ? 'Copied' : 'Copy'}
              </button>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}

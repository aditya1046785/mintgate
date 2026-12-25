import type {
  FileChangeSnapshot,
  FileEntryNode,
  MountedProjectInfo,
  PermissionDecision,
  PermissionPreset,
  ServerPolicyConfig,
  ServerStateSnapshot,
  SessionNote,
} from './types';

export interface BrowseResponse {
  currentPath: string;
  parentPath: string | null;
  homePath: string;
  workspacePath: string;
  demoPath: string;
  directories: {
    name: string;
    fullPath: string;
    hasAgentMd: boolean;
    hasPackageJson: boolean;
    hasGit: boolean;
  }[];
}

export interface FilePreviewResponse {
  relativePath: string;
  sizeBytes: number;
  lineCount: number;
  isSecret: boolean;
  secretReason: string | null;
  content: string;
}

export interface AgentMdResponse {
  exists: boolean;
  fileName: string;
  content: string;
}

export interface ToolSchemaInfo {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (errBody?.error) msg = String(errBody.error);
    } catch {
      // Ignore parse error
    }
    throw new Error(msg);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getState: () => fetchJson<ServerStateSnapshot>('/api/state'),
  getTools: () => fetchJson<{ tools: ToolSchemaInfo[] }>('/api/tools'),
  toggleServer: (running: boolean) =>
    fetchJson<{ serverRunning: boolean }>('/api/server/toggle', {
      method: 'POST',
      body: JSON.stringify({ running }),
    }),
  setDedicatedPort: (enabled: boolean, port: number) =>
    fetchJson<{ ok: boolean; dedicatedPortRunning: boolean; dedicatedPort: number | null }>(
      '/api/server/dedicated-port',
      {
        method: 'POST',
        body: JSON.stringify({ enabled, port }),
      }
    ),
  rotateToken: () =>
    fetchJson<{ bearerToken: string }>('/api/server/rotate-token', {
      method: 'POST',
    }),
  updatePolicy: (patch: Partial<ServerPolicyConfig>) =>
    fetchJson<{ policy: ServerPolicyConfig }>('/api/policy', {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),
  applyPreset: (preset: PermissionPreset) =>
    fetchJson<{ policy: ServerPolicyConfig }>('/api/policy/preset', {
      method: 'POST',
      body: JSON.stringify({ preset }),
    }),
  resetCache: () =>
    fetchJson<{ ok: boolean }>('/api/server/reset-cache', {
      method: 'POST',
    }),
  revertChange: (id: string) =>
    fetchJson<{ change: FileChangeSnapshot }>(`/api/changes/${encodeURIComponent(id)}/revert`, {
      method: 'POST',
    }),
  saveNote: (key: string, content: string) =>
    fetchJson<{ note: SessionNote }>('/api/notes', {
      method: 'POST',
      body: JSON.stringify({ key, content }),
    }),
  deleteNote: (id: string) =>
    fetchJson<{ ok: boolean }>(`/api/notes/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  resolvePermission: (id: string, decision: PermissionDecision) =>
    fetchJson<{ ok?: boolean }>(`/api/permissions/${encodeURIComponent(id)}/resolve`, {
      method: 'POST',
      body: JSON.stringify({ decision }),
    }),
  revokeSession: (id: string) =>
    fetchJson<{ ok: boolean }>(`/api/sessions/${encodeURIComponent(id)}/revoke`, {
      method: 'POST',
    }),
  clearLogs: () =>
    fetchJson<{ ok: boolean }>('/api/logs', { method: 'DELETE' }),
  browseFs: (dirPath?: string) =>
    fetchJson<BrowseResponse>(
      `/api/fs/browse${dirPath ? `?path=${encodeURIComponent(dirPath)}` : ''}`
    ),
  mountProject: (rootPath: string) =>
    fetchJson<{ project: MountedProjectInfo }>('/api/project/mount', {
      method: 'POST',
      body: JSON.stringify({ rootPath }),
    }),
  getProjectTree: () =>
    fetchJson<{ tree: FileEntryNode[]; project: MountedProjectInfo }>('/api/project/tree'),
  getFilePreview: (relativePath: string) =>
    fetchJson<FilePreviewResponse>(`/api/project/file?path=${encodeURIComponent(relativePath)}`),
  getAgentMd: () => fetchJson<AgentMdResponse>('/api/project/agent-md'),
  saveAgentMd: (content: string) =>
    fetchJson<{ ok: boolean; fileName: string; savedBytes: number }>('/api/project/agent-md', {
      method: 'POST',
      body: JSON.stringify({ content }),
    }),
  callMcpSimulator: async (params: {
    sessionId: string;
    clientLabel: string;
    bearerToken?: string;
    method: 'initialize' | 'tools/list' | 'tools/call';
    toolName?: string;
    args?: Record<string, unknown>;
  }) => {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'Mcp-Session-Id': params.sessionId,
      'X-Client-Label': params.clientLabel,
      'X-MintGate-Simulator': '1',
    };
    if (params.bearerToken) {
      headers.Authorization = `Bearer ${params.bearerToken}`;
    }
    const payload =
      params.method === 'tools/call'
        ? {
            jsonrpc: '2.0',
            id: Date.now(),
            method: 'tools/call',
            params: { name: params.toolName, arguments: params.args ?? {} },
          }
        : params.method === 'initialize'
          ? {
              jsonrpc: '2.0',
              id: Date.now(),
              method: 'initialize',
              params: {
                protocolVersion: '2025-03-26',
                capabilities: {},
                clientInfo: { name: params.clientLabel, version: '1.0' },
              },
            }
          : {
              jsonrpc: '2.0',
              id: Date.now(),
              method: 'tools/list',
              params: {},
            };

    const res = await fetch('/mcp', {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    return { status: res.status, data };
  },
};

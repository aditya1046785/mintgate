import crypto from 'node:crypto';
import fs from 'node:fs';
import type { Server } from 'node:http';
import path from 'node:path';
import type { Response } from 'express';
import { detectProjectSummary } from './mcpTools';
import { resolveExternalPath, resolveSafePath } from './security';
import type {
  CapabilityCategory,
  FileChangeSnapshot,
  McpLogEntry,
  McpSessionInfo,
  MountedProjectInfo,
  PendingPermissionRequest,
  PermissionDecision,
  PermissionPreset,
  PermissionsMatrix,
  ServerPolicyConfig,
  ServerStateSnapshot,
  SessionNote,
} from './types';

interface PendingWaiter {
  request: PendingPermissionRequest;
  resolve: (decision: PermissionDecision) => void;
  timer: ReturnType<typeof setTimeout>;
}

export const PERMISSION_PRESETS: Record<PermissionPreset, { permissions: PermissionsMatrix; secretPolicy: ServerPolicyConfig['secretPolicy'] }> = {
  plan_only: {
    secretPolicy: 'ask',
    permissions: {
      read: 'allow',
      write: 'deny',
      delete: 'deny',
      command: 'deny',
      git_read: 'allow',
      git_write: 'deny',
      external: 'deny',
    },
  },
  safe_agent: {
    secretPolicy: 'ask',
    permissions: {
      read: 'allow',
      write: 'ask',
      delete: 'ask',
      command: 'ask',
      git_read: 'allow',
      git_write: 'ask',
      external: 'ask',
    },
  },
  fast_edit: {
    secretPolicy: 'redact',
    permissions: {
      read: 'allow',
      write: 'allow',
      delete: 'ask',
      command: 'ask',
      git_read: 'allow',
      git_write: 'ask',
      external: 'ask',
    },
  },
  full_power: {
    secretPolicy: 'ask',
    permissions: {
      read: 'allow',
      write: 'allow',
      delete: 'allow',
      command: 'allow',
      git_read: 'allow',
      git_write: 'allow',
      external: 'ask',
    },
  },
};

const DEFAULT_DEMO_DIR = path.resolve(process.cwd(), 'demo-project');

export class MintGateState {
  public serverRunning = true;
  public listenHost = process.env.HOST || '127.0.0.1';
  public mainPort = Number(process.env.PORT || 3000);
  public dedicatedPort: number | null = null;
  public dedicatedServer: Server | null = null;
  public bearerToken: string = crypto.randomBytes(18).toString('hex');

  public project: MountedProjectInfo;
  public recentProjects: { name: string; rootPath: string }[] = [];

  public policy: ServerPolicyConfig = {
    secretPolicy: 'ask',
    permissions: {
      read: 'allow',
      write: 'ask',
      delete: 'ask',
      command: 'ask',
      git_read: 'allow',
      git_write: 'ask',
      external: 'ask',
    },
    tokenOptimizer: {
      enabled: true,
      deduplicateReads: true,
      stripComments: false,
      collapseWhitespace: false,
      compactJson: true,
      compactCommandOutput: true,
      maxOutputTokens: 6000,
      sessionTokenBudget: 0,
    },
    autoInjectAgentMd: true,
    permissionTimeoutSeconds: 60,
    maxFileBytes: 512 * 1024,
    maxSearchResults: 100,
    requireBearerToken: false,
    customSecretPatterns: ['*.env', '*.secret', 'config/local.json'],
    ignoredDirectories: [
      '.*',
      'node_modules',
      'dist',
      'dist-server',
      'build',
      'out',
      'coverage',
      'vendor',
      'target',
      '__pycache__',
      'venv',
      '*.pyc',
      '*.log',
      '*.map',
      '*.min.js',
      '*.min.css',
      '*.tsbuildinfo',
    ],
    readOnlyCommandsEnabled: true,
    gitReadEnabled: true,
  };

  public sessions = new Map<string, McpSessionInfo>();
  public sessionReadHashes = new Map<string, Map<string, { hash: string; servedAtRequest: number }>>(); // sessionId -> cacheKey -> { hash, servedAtRequest }
  public logs: McpLogEntry[] = [];
  public changes: FileChangeSnapshot[] = [];
  public notes: SessionNote[] = [];
  public pendingWaiters = new Map<string, PendingWaiter>();
  public permissionHistory: PendingPermissionRequest[] = [];
  public sseClients = new Set<Response>();

  public metrics = {
    totalRequests: 0,
    totalLinesSent: 0,
    totalBytesSent: 0,
    totalRawTokens: 0,
    totalEstimatedTokens: 0,
    totalTokensSaved: 0,
    cacheHits: 0,
    totalEdits: 0,
    secretsGated: 0,
    secretsDenied: 0,
    agentMdInjections: 0,
  };

  constructor() {
    this.project = this.computeProjectInfo(DEFAULT_DEMO_DIR);
    this.recentProjects = [
      { name: this.project.name, rootPath: this.project.rootPath },
      { name: path.basename(process.cwd()), rootPath: process.cwd() },
    ];
  }

  public computeProjectInfo(rootPath: string): MountedProjectInfo {
    const resolved = path.resolve(rootPath);
    const summary = detectProjectSummary(
      resolved,
      this.policy.ignoredDirectories,
      this.policy.customSecretPatterns
    );
    return {
      name: summary.name,
      rootPath: resolved,
      hasAgentMd: Boolean(summary.agentFileName),
      agentFileName: summary.agentFileName,
      fileCount: summary.fileCount,
      secretFileCount: summary.secretFileCount,
      totalLines: summary.totalLines,
      mountedAt: new Date().toISOString(),
    };
  }

  public mountProject(rootPath: string): MountedProjectInfo {
    const info = this.computeProjectInfo(rootPath);
    this.project = info;
    for (const s of this.sessions.values()) {
      s.agentMdSent = false;
      s.allowedSecrets = [];
      s.allowedCategories = [];
      s.allowedExternalPaths = [];
    }
    this.sessionReadHashes.clear();
    const existingIdx = this.recentProjects.findIndex((p) => p.rootPath === info.rootPath);
    if (existingIdx >= 0) {
      this.recentProjects.splice(existingIdx, 1);
    }
    this.recentProjects.unshift({ name: info.name, rootPath: info.rootPath });
    this.recentProjects = this.recentProjects.slice(0, 8);
    this.broadcast('state', this.getSnapshot());
    return info;
  }

  public refreshProjectStats(): void {
    this.project = {
      ...this.computeProjectInfo(this.project.rootPath),
      mountedAt: this.project.mountedAt,
    };
    this.broadcast('state', this.getSnapshot());
  }

  public resetDedupCache(): void {
    this.sessionReadHashes.clear();
    this.broadcast('state', this.getSnapshot());
  }

  public applyPreset(preset: PermissionPreset): void {
    const cfg = PERMISSION_PRESETS[preset];
    if (!cfg) return;
    this.policy.permissions = { ...cfg.permissions };
    this.policy.secretPolicy = cfg.secretPolicy;
    this.policy.readOnlyCommandsEnabled = cfg.permissions.read !== 'deny';
    this.policy.gitReadEnabled = cfg.permissions.git_read !== 'deny';
    this.broadcast('state', this.getSnapshot());
  }

  public rotateBearerToken(): string {
    this.bearerToken = crypto.randomBytes(18).toString('hex');
    this.broadcast('state', this.getSnapshot());
    return this.bearerToken;
  }

  public verifyBearerToken(authHeader: string | undefined, queryToken: string | undefined): boolean {
    if (!this.policy.requireBearerToken) return true;
    const provided =
      (authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : '') ||
      (queryToken ? queryToken.trim() : '');
    if (!provided) return false;
    const expectedBuf = Buffer.from(this.bearerToken, 'utf8');
    const providedBuf = Buffer.from(provided, 'utf8');
    if (expectedBuf.length !== providedBuf.length) return false;
    return crypto.timingSafeEqual(expectedBuf, providedBuf);
  }

  public getOrCreateSession(
    sessionId: string,
    clientLabel: string,
    transport: 'http' | 'sse' | 'simulator'
  ): McpSessionInfo {
    const existing = this.sessions.get(sessionId);
    if (existing) {
      existing.lastSeenAt = new Date().toISOString();
      if (clientLabel && existing.clientLabel === 'MCP Client') {
        existing.clientLabel = clientLabel;
      }
      return existing;
    }
    const session: McpSessionInfo = {
      id: sessionId,
      clientLabel: clientLabel || 'MCP Client',
      createdAt: new Date().toISOString(),
      lastSeenAt: new Date().toISOString(),
      transport,
      requestCount: 0,
      linesSent: 0,
      bytesSent: 0,
      rawTokens: 0,
      estimatedTokens: 0,
      tokensSaved: 0,
      cacheHits: 0,
      agentMdSent: false,
      allowedSecrets: [],
      allowedCategories: [],
      allowedExternalPaths: [],
      revoked: false,
    };
    this.sessions.set(sessionId, session);
    return session;
  }

  public getSessionHash(sessionId: string, cacheKey: string, windowSize = 6): string | undefined {
    const entry = this.sessionReadHashes.get(sessionId)?.get(cacheKey);
    if (!entry) return undefined;
    const session = this.sessions.get(sessionId);
    if (!session) return entry.hash;
    if (session.requestCount - entry.servedAtRequest > windowSize) {
      return undefined;
    }
    return entry.hash;
  }

  public setSessionHash(sessionId: string, cacheKey: string, hash: string): void {
    let map = this.sessionReadHashes.get(sessionId);
    if (!map) {
      map = new Map<string, { hash: string; servedAtRequest: number }>();
      this.sessionReadHashes.set(sessionId, map);
    }
    const servedAtRequest = this.sessions.get(sessionId)?.requestCount ?? 0;
    map.set(cacheKey, { hash, servedAtRequest });
  }

  public invalidateFileHash(relativePath: string): void {
    for (const map of this.sessionReadHashes.values()) {
      for (const k of Array.from(map.keys())) {
        if (k.startsWith(`file:${relativePath}|`) || k === `file:${relativePath}`) {
          map.delete(k);
        }
      }
    }
  }

  public recordChange(change: Omit<FileChangeSnapshot, 'id' | 'timestamp' | 'reverted'>): FileChangeSnapshot {
    const snapshot: FileChangeSnapshot = {
      ...change,
      id: `chg_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: new Date().toISOString(),
      reverted: false,
    };
    this.changes.unshift(snapshot);
    if (this.changes.length > 100) {
      this.changes = this.changes.slice(0, 100);
    }
    this.metrics.totalEdits += 1;
    this.invalidateFileHash(change.relativePath);
    if (change.targetPath) this.invalidateFileHash(change.targetPath);
    this.refreshProjectStats();
    return snapshot;
  }

  public revertChange(changeId: string): { ok: true; change: FileChangeSnapshot } | { ok: false; error: string } {
    const change = this.changes.find((c) => c.id === changeId);
    if (!change) return { ok: false, error: 'Change snapshot not found.' };
    if (change.reverted) return { ok: false, error: 'This change has already been reverted.' };

    const root = this.project.rootPath;

    const resolveRevertPath = (targetPath: string) =>
      path.isAbsolute(targetPath)
        ? resolveExternalPath(root, targetPath, { mustExist: false })
        : resolveSafePath(root, targetPath, { mustExist: false });

    try {
      if (change.operation === 'move' && change.targetPath) {
        const destSafe = resolveRevertPath(change.targetPath);
        const srcSafe = resolveRevertPath(change.relativePath);
        if (!destSafe.ok || !srcSafe.ok) return { ok: false, error: 'Invalid path for revert.' };
        fs.mkdirSync(path.dirname(srcSafe.absolutePath), { recursive: true });
        if (fs.existsSync(destSafe.absolutePath)) {
          fs.renameSync(destSafe.absolutePath, srcSafe.absolutePath);
        }
      } else if (change.operation === 'mkdir') {
        const safe = resolveRevertPath(change.relativePath);
        if (!safe.ok) return { ok: false, error: safe.error };
        if (fs.existsSync(safe.absolutePath)) {
          fs.rmdirSync(safe.absolutePath);
        }
      } else if (!change.beforeExists) {
        const safe = resolveRevertPath(change.relativePath);
        if (!safe.ok) return { ok: false, error: safe.error };
        if (fs.existsSync(safe.absolutePath)) {
          fs.unlinkSync(safe.absolutePath);
        }
      } else {
        const safe = resolveRevertPath(change.relativePath);
        if (!safe.ok) return { ok: false, error: safe.error };
        fs.mkdirSync(path.dirname(safe.absolutePath), { recursive: true });
        fs.writeFileSync(safe.absolutePath, change.beforeContent ?? '', 'utf8');
      }

      change.reverted = true;
      change.revertedAt = new Date().toISOString();
      this.invalidateFileHash(change.relativePath);
      if (change.targetPath) this.invalidateFileHash(change.targetPath);
      this.refreshProjectStats();
      return { ok: true, change };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Revert failed.' };
    }
  }

  public upsertNote(key: string, content: string, updatedBy: string): SessionNote {
    const cleanKey = key.trim().slice(0, 80);
    const existing = this.notes.find((n) => n.key === cleanKey);
    if (existing) {
      existing.content = content;
      existing.updatedAt = new Date().toISOString();
      existing.updatedBy = updatedBy;
      this.broadcast('state', this.getSnapshot());
      return existing;
    }
    const note: SessionNote = {
      id: `note_${crypto.randomBytes(5).toString('hex')}`,
      key: cleanKey,
      content,
      updatedAt: new Date().toISOString(),
      updatedBy,
    };
    this.notes.unshift(note);
    this.notes = this.notes.slice(0, 50);
    this.broadcast('state', this.getSnapshot());
    return note;
  }

  public deleteNote(id: string): boolean {
    const idx = this.notes.findIndex((n) => n.id === id);
    if (idx < 0) return false;
    this.notes.splice(idx, 1);
    this.broadcast('state', this.getSnapshot());
    return true;
  }

  public addLog(entry: McpLogEntry): void {
    this.logs.unshift(entry);
    if (this.logs.length > 300) {
      this.logs = this.logs.slice(0, 300);
    }
    this.broadcast('log', entry);
    this.broadcast('metrics', this.metrics);
  }

  public updateLog(id: string, patch: Partial<McpLogEntry>): void {
    const found = this.logs.find((l) => l.id === id);
    if (!found) return;
    Object.assign(found, patch);
    this.broadcast('log_update', found);
    this.broadcast('metrics', this.metrics);
  }

  public requestPermission(params: {
    logId: string;
    sessionId: string;
    clientLabel: string;
    toolName: string;
    category: CapabilityCategory | 'secret';
    relativePath: string;
    reason: string;
    matchedRule: string;
    riskLevel: 'medium' | 'high' | 'critical';
    findingLabels: string[];
    diffPreview?: string;
    commandPreview?: string;
  }): Promise<PermissionDecision> {
    const id = `perm_${crypto.randomBytes(6).toString('hex')}`;
    const timeoutMs = Math.max(10, Math.min(300, this.policy.permissionTimeoutSeconds)) * 1000;
    const now = Date.now();
    const request: PendingPermissionRequest = {
      id,
      logId: params.logId,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + timeoutMs).toISOString(),
      sessionId: params.sessionId,
      clientLabel: params.clientLabel,
      toolName: params.toolName,
      category: params.category,
      relativePath: params.relativePath,
      reason: params.reason,
      matchedRule: params.matchedRule,
      riskLevel: params.riskLevel,
      findingLabels: params.findingLabels,
      diffPreview: params.diffPreview,
      commandPreview: params.commandPreview,
      status: 'pending',
    };

    if (params.category === 'secret') {
      this.metrics.secretsGated += 1;
    }

    return new Promise<PermissionDecision>((resolve) => {
      const timer = setTimeout(() => {
        const waiter = this.pendingWaiters.get(id);
        if (!waiter) return;
        this.pendingWaiters.delete(id);
        waiter.request.status = 'expired';
        waiter.request.resolvedAt = new Date().toISOString();
        this.permissionHistory.unshift(waiter.request);
        this.permissionHistory = this.permissionHistory.slice(0, 120);
        if (params.category === 'secret') this.metrics.secretsDenied += 1;
        this.broadcast('permission_resolved', waiter.request);
        this.broadcast('metrics', this.metrics);
        waiter.resolve('deny');
      }, timeoutMs);

      this.pendingWaiters.set(id, { request, resolve, timer });
      this.broadcast('permission_new', request);
      this.broadcast('metrics', this.metrics);
    });
  }

  public resolvePermission(id: string, decision: PermissionDecision): PendingPermissionRequest | null {
    const waiter = this.pendingWaiters.get(id);
    if (!waiter) return null;
    clearTimeout(waiter.timer);
    this.pendingWaiters.delete(id);

    const statusMap: Record<PermissionDecision, PendingPermissionRequest['status']> = {
      allow_once: 'allowed_once',
      allow_redacted: 'allowed_redacted',
      allow_session: 'allowed_session',
      deny: 'denied',
    };
    waiter.request.status = statusMap[decision];
    waiter.request.resolvedAt = new Date().toISOString();

    if (decision === 'allow_session') {
      const session = this.sessions.get(waiter.request.sessionId);
      if (session) {
        if (waiter.request.category === 'secret') {
          if (!session.allowedSecrets.includes(waiter.request.relativePath)) {
            session.allowedSecrets.push(waiter.request.relativePath);
          }
        } else if (waiter.request.category === 'external') {
          if (!session.allowedExternalPaths.includes(waiter.request.relativePath)) {
            session.allowedExternalPaths.push(waiter.request.relativePath);
          }
        } else if (!session.allowedCategories.includes(waiter.request.category)) {
          session.allowedCategories.push(waiter.request.category);
        }
      }
    }
    if (decision === 'deny' && waiter.request.category === 'secret') {
      this.metrics.secretsDenied += 1;
    }

    this.permissionHistory.unshift(waiter.request);
    this.permissionHistory = this.permissionHistory.slice(0, 120);
    this.broadcast('permission_resolved', waiter.request);
    this.broadcast('state', this.getSnapshot());
    waiter.resolve(decision);
    return waiter.request;
  }

  public revokeSession(sessionId: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    session.revoked = true;
    session.allowedSecrets = [];
    session.allowedCategories = [];
    session.allowedExternalPaths = [];
    for (const [permId, waiter] of this.pendingWaiters.entries()) {
      if (waiter.request.sessionId === sessionId) {
        this.resolvePermission(permId, 'deny');
      }
    }
    this.broadcast('state', this.getSnapshot());
    return true;
  }

  public clearLogs(): void {
    this.logs = [];
    this.broadcast('state', this.getSnapshot());
  }

  public addSseClient(res: Response): void {
    this.sseClients.add(res);
  }

  public removeSseClient(res: Response): void {
    this.sseClients.delete(res);
  }

  public broadcast(event: string, data: unknown): void {
    const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of this.sseClients) {
      try {
        client.write(payload);
      } catch {
        this.sseClients.delete(client);
      }
    }
  }

  public getSnapshot(requestHost?: string): ServerStateSnapshot {
    const displayHost = requestHost || `127.0.0.1:${this.mainPort}`;
    const proto =
      requestHost && !requestHost.startsWith('127.0.0.1') && !requestHost.startsWith('localhost')
        ? 'https'
        : 'http';
    const baseUrl = `${proto}://${displayHost}`;

    return {
      serverRunning: this.serverRunning,
      listenHost: this.listenHost,
      mainPort: this.mainPort,
      dedicatedPort: this.dedicatedPort,
      dedicatedPortRunning: Boolean(this.dedicatedServer),
      mcpHttpUrl: `${baseUrl}/mcp`,
      mcpSseUrl: `${baseUrl}/mcp/sse`,
      bearerToken: this.bearerToken,
      project: this.project,
      recentProjects: this.recentProjects,
      policy: this.policy,
      sessions: Array.from(this.sessions.values()).sort(
        (a, b) => new Date(b.lastSeenAt).getTime() - new Date(a.lastSeenAt).getTime()
      ),
      pendingPermissions: Array.from(this.pendingWaiters.values()).map((w) => w.request),
      permissionHistory: this.permissionHistory,
      changes: this.changes,
      notes: this.notes,
      logs: this.logs,
      metrics: { ...this.metrics },
    };
  }
}

export const gateState = new MintGateState();

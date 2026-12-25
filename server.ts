import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import express, { Request, Response } from 'express';
import { createServer as createViteServer } from 'vite';
import { ALL_MCP_TOOLS, handleMcpJsonRpc } from './server/mcpHandler';
import { buildFileTree, findAgentInstructionFile } from './server/mcpTools';
import { generateLinuxMintDesktopEntry, generateLinuxMintLaunchScript } from './server/mintScript';
import { inspectPathForSecrets, resolveSafePath } from './server/security';
import { gateState } from './server/state';
import type { PermissionDecision, PermissionPreset, ServerPolicyConfig } from './server/types';

function createMcpSubRouter(): express.Router {
  const router = express.Router();
  const sseTransports = new Map<string, { res: Response; sessionId: string }>();

  // Permissive CORS for cross-origin MCP clients connecting through tunnels
  router.use((req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS, DELETE');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, Mcp-Session-Id, X-Client-Label');
    res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  // Streamable HTTP MCP Endpoint (POST /mcp)
  router.post('/', async (req: Request, res: Response) => {
    const queryToken = typeof req.query.token === 'string' ? req.query.token : undefined;
    if (!gateState.verifyBearerToken(req.headers.authorization, queryToken)) {
      res.status(401).json({
        jsonrpc: '2.0',
        id: req.body?.id ?? null,
        error: { code: -32001, message: 'Unauthorized: valid Bearer token required.' },
      });
      return;
    }

    const incomingSession = req.headers['mcp-session-id'];
    const sessionId =
      typeof incomingSession === 'string' && incomingSession.trim()
        ? incomingSession.trim()
        : `sess_${crypto.randomBytes(8).toString('hex')}`;
    const clientLabel =
      typeof req.headers['x-client-label'] === 'string' && req.headers['x-client-label'].trim()
        ? req.headers['x-client-label'].trim()
        : req.headers['user-agent']?.slice(0, 42) || 'MCP HTTP Client';

    res.setHeader('Mcp-Session-Id', sessionId);

    const transport = req.headers['x-mintgate-simulator'] === '1' ? 'simulator' : 'http';

    if (Array.isArray(req.body)) {
      const results = [];
      for (const item of req.body) {
        const out = await handleMcpJsonRpc(item, { sessionId, clientLabel, transport });
        if (out !== null) results.push(out);
      }
      res.json(results);
      return;
    }

    const result = await handleMcpJsonRpc(req.body, { sessionId, clientLabel, transport });
    if (result === null) {
      res.status(202).end();
      return;
    }
    res.json(result);
  });

  // Classic SSE Transport (GET /mcp/sse + POST /mcp/messages)
  router.get('/sse', (req: Request, res: Response) => {
    const queryToken = typeof req.query.token === 'string' ? req.query.token : undefined;
    if (!gateState.verifyBearerToken(req.headers.authorization, queryToken)) {
      res.status(401).send('Unauthorized: valid Bearer token required.');
      return;
    }

    const sessionId = `sse_${crypto.randomBytes(8).toString('hex')}`;
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    sseTransports.set(sessionId, { res, sessionId });
    res.write(`event: endpoint\ndata: /mcp/messages?sessionId=${encodeURIComponent(sessionId)}\n\n`);

    const keepAlive = setInterval(() => {
      res.write(': ping\n\n');
    }, 15000);

    req.on('close', () => {
      clearInterval(keepAlive);
      sseTransports.delete(sessionId);
    });
  });

  router.post('/messages', async (req: Request, res: Response) => {
    const queryToken = typeof req.query.token === 'string' ? req.query.token : undefined;
    if (!gateState.verifyBearerToken(req.headers.authorization, queryToken)) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    const sessionId = typeof req.query.sessionId === 'string' ? req.query.sessionId : '';
    const client = sseTransports.get(sessionId);
    const clientLabel =
      typeof req.headers['x-client-label'] === 'string'
        ? req.headers['x-client-label']
        : 'MCP SSE Client';

    const rpcResponse = await handleMcpJsonRpc(req.body, {
      sessionId: sessionId || `sse_${crypto.randomBytes(6).toString('hex')}`,
      clientLabel,
      transport: 'sse',
    });

    if (client && rpcResponse) {
      client.res.write(`event: message\ndata: ${JSON.stringify(rpcResponse)}\n\n`);
    }
    res.status(202).json(rpcResponse ?? { ok: true });
  });

  router.get('/info', (_req: Request, res: Response) => {
    res.json({
      name: 'mintgate-mcp',
      readOnly: gateState.policy.permissions.write === 'deny' && gateState.policy.permissions.delete === 'deny',
      serverRunning: gateState.serverRunning,
      project: gateState.project.name,
      toolsCount: ALL_MCP_TOOLS.length,
      permissions: gateState.policy.permissions,
      tokenOptimizerEnabled: gateState.policy.tokenOptimizer.enabled,
    });
  });

  return router;
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  const port = Number(process.env.PORT || 3000);
  gateState.mainPort = port;

  // Mount real MCP Protocol endpoints at /mcp
  const mcpRouter = createMcpSubRouter();
  app.use('/mcp', mcpRouter);

  // Management GUI Real-Time SSE stream
  app.get('/api/events', (req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const hostHeader = req.get('x-forwarded-host') || req.get('host');
    res.write(`event: state\ndata: ${JSON.stringify(gateState.getSnapshot(hostHeader))}\n\n`);
    gateState.addSseClient(res);

    const ping = setInterval(() => {
      try {
        res.write(': heartbeat\n\n');
      } catch {
        clearInterval(ping);
      }
    }, 20000);

    req.on('close', () => {
      clearInterval(ping);
      gateState.removeSseClient(res);
    });
  });

  // State Snapshot
  app.get('/api/state', (req: Request, res: Response) => {
    const hostHeader = req.get('x-forwarded-host') || req.get('host');
    res.json(gateState.getSnapshot(hostHeader));
  });

  app.get('/api/tools', (_req: Request, res: Response) => {
    res.json({ tools: ALL_MCP_TOOLS });
  });

  // Toggle server running / paused
  app.post('/api/server/toggle', (req: Request, res: Response) => {
    gateState.serverRunning = typeof req.body?.running === 'boolean' ? req.body.running : !gateState.serverRunning;
    gateState.broadcast('state', gateState.getSnapshot(req.get('x-forwarded-host') || req.get('host')));
    res.json({ serverRunning: gateState.serverRunning });
  });

  // Start / Stop dedicated localhost MCP port (great for Linux Mint!)
  app.post('/api/server/dedicated-port', (req: Request, res: Response) => {
    const enabled = Boolean(req.body?.enabled);
    const requestedPort = Number(req.body?.port || 4100);

    if (!enabled) {
      if (gateState.dedicatedServer) {
        gateState.dedicatedServer.close();
        gateState.dedicatedServer = null;
        gateState.dedicatedPort = null;
      }
      gateState.broadcast('state', gateState.getSnapshot(req.get('x-forwarded-host') || req.get('host')));
      res.json({ ok: true, dedicatedPortRunning: false, dedicatedPort: null });
      return;
    }

    if (!Number.isInteger(requestedPort) || requestedPort < 1024 || requestedPort > 65535 || requestedPort === port) {
      res.status(400).json({ error: `Choose a port between 1024 and 65535 (other than ${port}).` });
      return;
    }

    if (gateState.dedicatedServer) {
      gateState.dedicatedServer.close();
      gateState.dedicatedServer = null;
    }

    const subApp = express();
    subApp.use(express.json({ limit: '2mb' }));
    subApp.use('/mcp', createMcpSubRouter());
    subApp.get('/', (_r, w) => {
      w.json({ service: 'MintGate Read-Only MCP', mcpHttp: `http://127.0.0.1:${requestedPort}/mcp`, project: gateState.project.name });
    });

    const srv = http.createServer(subApp);
    srv.on('error', (err) => {
      gateState.dedicatedServer = null;
      gateState.dedicatedPort = null;
      gateState.broadcast('state', gateState.getSnapshot(req.get('x-forwarded-host') || req.get('host')));
      if (!res.headersSent) {
        res.status(409).json({ error: `Could not bind 127.0.0.1:${requestedPort}: ${err.message}` });
      }
    });

    srv.listen(requestedPort, '127.0.0.1', () => {
      gateState.dedicatedServer = srv;
      gateState.dedicatedPort = requestedPort;
      gateState.broadcast('state', gateState.getSnapshot(req.get('x-forwarded-host') || req.get('host')));
      if (!res.headersSent) {
        res.json({ ok: true, dedicatedPortRunning: true, dedicatedPort: requestedPort });
      }
    });
  });

  // Token rotation
  app.post('/api/server/rotate-token', (_req: Request, res: Response) => {
    const token = gateState.rotateBearerToken();
    res.json({ bearerToken: token });
  });

  // Update policy configuration
  app.patch('/api/policy', (req: Request, res: Response) => {
    const patch = req.body as Partial<ServerPolicyConfig>;
    if (patch.secretPolicy && ['ask', 'redact', 'block'].includes(patch.secretPolicy)) {
      gateState.policy.secretPolicy = patch.secretPolicy;
    }
    if (patch.permissions && typeof patch.permissions === 'object') {
      const cats = ['read', 'write', 'delete', 'command', 'git_read', 'git_write', 'external'] as const;
      for (const c of cats) {
        const val = patch.permissions[c];
        if (val && ['allow', 'ask', 'deny'].includes(val)) {
          gateState.policy.permissions[c] = val;
        }
      }
    }
    if (patch.tokenOptimizer && typeof patch.tokenOptimizer === 'object') {
      const o = patch.tokenOptimizer;
      if (typeof o.enabled === 'boolean') gateState.policy.tokenOptimizer.enabled = o.enabled;
      if (typeof o.deduplicateReads === 'boolean') gateState.policy.tokenOptimizer.deduplicateReads = o.deduplicateReads;
      if (typeof o.stripComments === 'boolean') gateState.policy.tokenOptimizer.stripComments = o.stripComments;
      if (typeof o.collapseWhitespace === 'boolean') gateState.policy.tokenOptimizer.collapseWhitespace = o.collapseWhitespace;
      if (typeof o.compactJson === 'boolean') gateState.policy.tokenOptimizer.compactJson = o.compactJson;
      if (typeof o.compactCommandOutput === 'boolean') gateState.policy.tokenOptimizer.compactCommandOutput = o.compactCommandOutput;
      if (typeof o.maxOutputTokens === 'number') {
        gateState.policy.tokenOptimizer.maxOutputTokens = Math.max(0, Math.min(32000, Math.round(o.maxOutputTokens)));
      }
      if (typeof o.sessionTokenBudget === 'number') {
        gateState.policy.tokenOptimizer.sessionTokenBudget = Math.max(0, Math.min(500000, Math.round(o.sessionTokenBudget)));
      }
    }
    if (typeof patch.autoInjectAgentMd === 'boolean') {
      gateState.policy.autoInjectAgentMd = patch.autoInjectAgentMd;
    }
    if (typeof patch.permissionTimeoutSeconds === 'number') {
      gateState.policy.permissionTimeoutSeconds = Math.max(10, Math.min(300, Math.round(patch.permissionTimeoutSeconds)));
    }
    if (typeof patch.maxFileBytes === 'number') {
      gateState.policy.maxFileBytes = Math.max(8192, Math.min(5 * 1024 * 1024, Math.round(patch.maxFileBytes)));
    }
    if (typeof patch.maxSearchResults === 'number') {
      gateState.policy.maxSearchResults = Math.max(10, Math.min(500, Math.round(patch.maxSearchResults)));
    }
    if (typeof patch.requireBearerToken === 'boolean') {
      gateState.policy.requireBearerToken = patch.requireBearerToken;
    }
    if (typeof patch.readOnlyCommandsEnabled === 'boolean') {
      gateState.policy.readOnlyCommandsEnabled = patch.readOnlyCommandsEnabled;
    }
    if (typeof patch.gitReadEnabled === 'boolean') {
      gateState.policy.gitReadEnabled = patch.gitReadEnabled;
    }
    if (Array.isArray(patch.customSecretPatterns)) {
      gateState.policy.customSecretPatterns = patch.customSecretPatterns.map((p) => String(p).trim()).filter(Boolean);
    }
    if (Array.isArray(patch.ignoredDirectories)) {
      gateState.policy.ignoredDirectories = patch.ignoredDirectories.map((d) => String(d).trim()).filter(Boolean);
    }
    gateState.refreshProjectStats();
    res.json({ policy: gateState.policy });
  });

  // Apply one-click permission preset
  app.post('/api/policy/preset', (req: Request, res: Response) => {
    const preset = String(req.body?.preset ?? '') as PermissionPreset;
    if (!['plan_only', 'safe_agent', 'fast_edit', 'full_power'].includes(preset)) {
      res.status(400).json({ error: 'Invalid preset.' });
      return;
    }
    gateState.applyPreset(preset);
    res.json({ policy: gateState.policy });
  });

  // Reset per-session read deduplication cache
  app.post('/api/server/reset-cache', (_req: Request, res: Response) => {
    gateState.resetDedupCache();
    res.json({ ok: true });
  });

  // Revert / Undo an AI file change snapshot
  app.post('/api/changes/:id/revert', (req: Request, res: Response) => {
    const result = gateState.revertChange(req.params.id);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json({ change: result.change });
  });

  // Session scratchpad notes
  app.post('/api/notes', (req: Request, res: Response) => {
    const key = String(req.body?.key ?? '').trim();
    const content = String(req.body?.content ?? '').trim();
    if (!key || !content) {
      res.status(400).json({ error: 'Both key and content are required.' });
      return;
    }
    const note = gateState.upsertNote(key, content, 'Host UI');
    res.json({ note });
  });

  app.delete('/api/notes/:id', (req: Request, res: Response) => {
    const ok = gateState.deleteNote(req.params.id);
    if (!ok) {
      res.status(404).json({ error: 'Note not found.' });
      return;
    }
    res.json({ ok: true });
  });

  // Permission Resolution
  app.post('/api/permissions/:id/resolve', (req: Request, res: Response) => {
    const decision = req.body?.decision as PermissionDecision;
    if (!['allow_once', 'allow_redacted', 'allow_session', 'deny'].includes(decision)) {
      res.status(400).json({ error: 'Invalid decision.' });
      return;
    }
    const resolved = gateState.resolvePermission(req.params.id, decision);
    if (!resolved) {
      res.status(404).json({ error: 'Permission request not found or already resolved.' });
      return;
    }
    res.json({ permission: resolved });
  });

  // Revoke session
  app.post('/api/sessions/:id/revoke', (req: Request, res: Response) => {
    const ok = gateState.revokeSession(req.params.id);
    if (!ok) {
      res.status(404).json({ error: 'Session not found.' });
      return;
    }
    res.json({ ok: true });
  });

  // Clear logs
  app.delete('/api/logs', (_req: Request, res: Response) => {
    gateState.clearLogs();
    res.json({ ok: true });
  });

  // Local Linux Folder Browser (so user can pick any folder on Linux Mint)
  app.get('/api/fs/browse', (req: Request, res: Response) => {
    const rawTarget = typeof req.query.path === 'string' && req.query.path.trim()
      ? req.query.path.trim()
      : process.cwd();
    const targetDir = path.resolve(rawTarget);
    if (!fs.existsSync(targetDir)) {
      res.status(404).json({ error: `Directory not found: ${targetDir}` });
      return;
    }
    let stat: fs.Stats;
    try {
      stat = fs.statSync(targetDir);
    } catch {
      res.status(403).json({ error: 'Cannot access directory.' });
      return;
    }
    if (!stat.isDirectory()) {
      res.status(400).json({ error: 'Selected path is not a directory.' });
      return;
    }

    try {
      const dirents = fs.readdirSync(targetDir, { withFileTypes: true });
      const directories = dirents
        .filter((d) => d.isDirectory() && !d.name.startsWith('.cache'))
        .sort((a, b) => a.name.localeCompare(b.name))
        .slice(0, 120)
        .map((d) => ({
          name: d.name,
          fullPath: path.join(targetDir, d.name),
          hasAgentMd: fs.existsSync(path.join(targetDir, d.name, 'AGENT.md')) ||
            fs.existsSync(path.join(targetDir, d.name, 'AGENTS.md')),
          hasPackageJson: fs.existsSync(path.join(targetDir, d.name, 'package.json')),
          hasGit: fs.existsSync(path.join(targetDir, d.name, '.git')),
        }));
      const parent = path.dirname(targetDir);
      res.json({
        currentPath: targetDir,
        parentPath: parent !== targetDir ? parent : null,
        homePath: os.homedir(),
        workspacePath: process.cwd(),
        demoPath: path.resolve(process.cwd(), 'demo-project'),
        directories,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to read directory.';
      res.status(403).json({ error: msg });
    }
  });

  // Mount a chosen project folder as read-only MCP root
  app.post('/api/project/mount', (req: Request, res: Response) => {
    const requestedPath = String(req.body?.rootPath ?? '').trim();
    if (!requestedPath) {
      res.status(400).json({ error: 'Provide a project folder path.' });
      return;
    }
    const resolved = path.resolve(requestedPath);
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
      res.status(404).json({ error: `Folder does not exist: ${resolved}` });
      return;
    }
    const info = gateState.mountProject(resolved);
    res.json({ project: info });
  });

  // File tree for mounted project (GUI view)
  app.get('/api/project/tree', (_req: Request, res: Response) => {
    const tree = buildFileTree(gateState.project.rootPath, {
      maxDepth: 5,
      ignoredDirs: gateState.policy.ignoredDirectories,
      customSecretPatterns: gateState.policy.customSecretPatterns,
      includeStats: true,
    });
    res.json({ tree, project: gateState.project });
  });

  // Read file preview for GUI owner (marks secret status)
  app.get('/api/project/file', (req: Request, res: Response) => {
    const rel = String(req.query.path ?? '');
    const safe = resolveSafePath(gateState.project.rootPath, rel, { mustExist: true });
    if (!safe.ok) {
      res.status(403).json({ error: safe.error });
      return;
    }
    const stat = fs.statSync(safe.absolutePath);
    if (stat.isDirectory()) {
      res.status(400).json({ error: 'Path is a directory.' });
      return;
    }
    const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
    if (stat.size > 512_000) {
      res.status(413).json({ error: 'File too large for inline preview (>512KB).' });
      return;
    }
    const content = fs.readFileSync(safe.absolutePath, 'utf8');
    res.json({
      relativePath: safe.relativePath,
      sizeBytes: stat.size,
      lineCount: content ? content.split(/\r?\n/).length : 0,
      isSecret: inspection.isSecret,
      secretReason: inspection.reason,
      content,
    });
  });

  // Read / Save AGENT.md explicitly from GUI owner panel
  app.get('/api/project/agent-md', (_req: Request, res: Response) => {
    const existing = findAgentInstructionFile(gateState.project.rootPath);
    if (!existing) {
      res.json({ exists: false, fileName: 'AGENT.md', content: '' });
      return;
    }
    const content = fs.readFileSync(path.join(gateState.project.rootPath, existing), 'utf8');
    res.json({ exists: true, fileName: existing, content });
  });

  app.post('/api/project/agent-md', (req: Request, res: Response) => {
    const content = String(req.body?.content ?? '');
    const fileName = findAgentInstructionFile(gateState.project.rootPath) || 'AGENT.md';
    // Only allow writing strictly to the project root AGENT.md file from the GUI owner endpoint
    if (path.basename(fileName) !== fileName && fileName !== 'docs/AGENT.md') {
      res.status(400).json({ error: 'Invalid instruction filename.' });
      return;
    }
    const fullPath = path.join(gateState.project.rootPath, fileName);
    const safe = resolveSafePath(gateState.project.rootPath, fileName, { mustExist: false });
    if (!safe.ok) {
      res.status(403).json({ error: safe.error });
      return;
    }
    fs.writeFileSync(fullPath, content, 'utf8');
    gateState.refreshProjectStats();
    res.json({ ok: true, fileName, savedBytes: Buffer.byteLength(content, 'utf8') });
  });

  // Downloadable Linux Mint launcher & desktop entry
  app.get('/api/mint/script', (req: Request, res: Response) => {
    const script = generateLinuxMintLaunchScript(port);
    res.setHeader('Content-Type', 'text/x-shellscript');
    res.setHeader('Content-Disposition', 'attachment; filename="mintgate-start.sh"');
    res.send(script);
  });

  app.get('/api/mint/desktop-entry', (_req: Request, res: Response) => {
    const entry = generateLinuxMintDesktopEntry();
    res.setHeader('Content-Type', 'text/plain');
    res.setHeader('Content-Disposition', 'attachment; filename="MintGate.desktop"');
    res.send(entry);
  });

  // Audit Log export (JSON / CSV)
  app.get('/api/logs/export', (req: Request, res: Response) => {
    const format = req.query.format === 'csv' ? 'csv' : 'json';
    if (format === 'json') {
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', 'attachment; filename="mintgate-audit-log.json"');
      res.send(JSON.stringify(gateState.logs, null, 2));
      return;
    }
    const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const header = ['timestamp', 'sessionId', 'clientLabel', 'transport', 'toolName', 'targetPath', 'status', 'linesSent', 'bytesSent', 'estimatedTokens', 'agentMdInjected', 'secretDetected', 'redacted', 'durationMs'].join(',');
    const rows = gateState.logs.map((l) =>
      [l.timestamp, l.sessionId, l.clientLabel, l.transport, l.toolName, l.targetPath ?? '', l.status, l.linesSent, l.bytesSent, l.estimatedTokens, l.agentMdInjected, l.secretDetected, l.redacted, l.durationMs]
        .map(esc)
        .join(',')
    );
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', 'attachment; filename="mintgate-audit-log.csv"');
    res.send([header, ...rows].join('\n'));
  });

  // Mount Vite middleware in dev, static dist/ in production
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`MintGate running on http://127.0.0.1:${port}`);
    console.log(`MCP HTTP endpoint: http://127.0.0.1:${port}/mcp`);
    console.log(`MCP SSE endpoint:  http://127.0.0.1:${port}/mcp/sse`);
  });
}

startServer();

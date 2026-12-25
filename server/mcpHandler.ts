import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  SUPERPOWER_TOOLS,
  applyLinePatch,
  applySearchReplace,
  buildDependencyGraph,
  buildRepoMap,
  buildSmartContextPack,
  findSymbolReferences,
  prepareBatchFileEdits,
  previewWriteDiff,
  readSingleSymbol,
  runDiagnosticsCompact,
  runGuardedCommand,
  runSafeGitWrite,
} from './mcpSuperTools';
import {
  MCP_TOOLS,
  buildFileTree,
  detectProjectSummary,
  extractOutline,
  findAgentInstructionFile,
  findFilesByGlob,
  formatNumberedLines,
  isBinaryExtension,
  runSafeGitCommand,
  runSafeReadCommand,
  searchInProject,
} from './mcpTools';
import {
  countLines,
  inspectPathForSecrets,
  redactSecretContent,
  resolveExternalPath,
  resolveSafePath,
  scanContentForSecrets,
  validateReadCommand,
  validateWriteCommand,
} from './security';
import { gateState } from './state';
import {
  buildFileSkeleton,
  compactCodeContent,
  compactNumberedSlice,
  estimateTokens,
  sha256Short,
  truncateToTokenBudget,
} from './tokenOptimizer';
import type {
  CapabilityCategory,
  LogStatus,
  McpLogEntry,
  McpSessionInfo,
  SecretInspectionResult,
} from './types';

export const ALL_MCP_TOOLS = [...MCP_TOOLS, ...SUPERPOWER_TOOLS];

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

function makeRpcResult(id: string | number | null, result: unknown): JsonRpcResponse {
  return { jsonrpc: '2.0', id, result };
}

function makeRpcError(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown
): JsonRpcResponse {
  return { jsonrpc: '2.0', id, error: { code, message, data } };
}

function getToolCategory(toolName: string): CapabilityCategory {
  switch (toolName) {
    case 'write_file':
    case 'edit_file':
    case 'patch_file_lines':
    case 'batch_edit':
    case 'create_directory':
    case 'save_session_note':
      return 'write';
    case 'delete_file':
    case 'move_or_rename':
      return 'delete';
    case 'run_command':
    case 'check_diagnostics':
      return 'command';
    case 'read_git_info':
      return 'git_read';
    case 'git_write':
      return 'git_write';
    default:
      return 'read';
  }
}

function readAgentMdIfNeeded(session: McpSessionInfo): {
  text: string;
  fileName: string;
} | null {
  if (!gateState.policy.autoInjectAgentMd || session.agentMdSent) {
    return null;
  }
  const agentFile = findAgentInstructionFile(gateState.project.rootPath);
  if (!agentFile) return null;
  const fullPath = path.join(gateState.project.rootPath, agentFile);
  try {
    let raw = fs.readFileSync(fullPath, 'utf8');
    if (gateState.policy.tokenOptimizer.enabled && gateState.policy.tokenOptimizer.collapseWhitespace) {
      raw = compactCodeContent(raw, { filePath: agentFile, collapseWhitespace: true });
    }
    session.agentMdSent = true;
    gateState.metrics.agentMdInjections += 1;
    return { text: raw, fileName: agentFile };
  } catch {
    return null;
  }
}

async function authorizeCategory(params: {
  logId: string;
  session: McpSessionInfo;
  toolName: string;
  category: CapabilityCategory;
  targetLabel: string;
  reason: string;
  diffPreview?: string;
  commandPreview?: string;
}): Promise<{ allowed: boolean; status: LogStatus; message?: string }> {
  const mode = gateState.policy.permissions[params.category];
  if (mode === 'allow') {
    return { allowed: true, status: 'allowed' };
  }
  if (mode === 'deny') {
    return {
      allowed: false,
      status: 'blocked',
      message: `Permission "${params.category}" is disabled in MintGate Settings.`,
    };
  }
  if (params.session.allowedCategories.includes(params.category)) {
    return { allowed: true, status: 'approved_session' };
  }

  gateState.updateLog(params.logId, {
    status: 'awaiting_permission',
    diffPreview: params.diffPreview,
    previewText: `Awaiting approval for ${params.toolName} on ${params.targetLabel}...`,
  });

  const decision = await gateState.requestPermission({
    logId: params.logId,
    sessionId: params.session.id,
    clientLabel: params.session.clientLabel,
    toolName: params.toolName,
    category: params.category,
    relativePath: params.targetLabel,
    reason: params.reason,
    matchedRule: `perm:${params.category}`,
    riskLevel: params.category === 'delete' || params.category === 'command' ? 'high' : 'medium',
    findingLabels: [params.reason],
    diffPreview: params.diffPreview,
    commandPreview: params.commandPreview,
  });

  if (decision === 'allow_once' || decision === 'allow_redacted') {
    return { allowed: true, status: 'approved_once' };
  }
  if (decision === 'allow_session') {
    return { allowed: true, status: 'approved_session' };
  }
  return {
    allowed: false,
    status: 'denied',
    message: `Host denied ${params.toolName} on "${params.targetLabel}".`,
  };
}

async function authorizeSecretAccess(params: {
  logId: string;
  session: McpSessionInfo;
  toolName: string;
  relativePath: string;
  inspection: SecretInspectionResult;
}): Promise<{ allowed: boolean; redacted: boolean; status: LogStatus; message?: string }> {
  const { secretPolicy } = gateState.policy;

  if (secretPolicy === 'block') {
    gateState.metrics.secretsGated += 1;
    gateState.metrics.secretsDenied += 1;
    return {
      allowed: false,
      redacted: false,
      status: 'blocked',
      message: `Secret file "${params.relativePath}" is blocked by MintGate policy (${params.inspection.reason}).`,
    };
  }

  if (params.session.allowedSecrets.includes(params.relativePath)) {
    return { allowed: true, redacted: false, status: 'approved_session' };
  }

  if (secretPolicy === 'redact') {
    gateState.metrics.secretsGated += 1;
    return { allowed: true, redacted: true, status: 'approved_redacted' };
  }

  gateState.updateLog(params.logId, {
    status: 'awaiting_permission',
    secretDetected: true,
    secretReason: params.inspection.reason,
    previewText: `Awaiting approval to access secret file ${params.relativePath}...`,
  });

  const decision = await gateState.requestPermission({
    logId: params.logId,
    sessionId: params.session.id,
    clientLabel: params.session.clientLabel,
    toolName: params.toolName,
    category: 'secret',
    relativePath: params.relativePath,
    reason: params.inspection.reason || 'Sensitive file matched secret firewall rule',
    matchedRule: params.inspection.matchedRule || 'policy',
    riskLevel: params.inspection.riskLevel === 'none' ? 'high' : params.inspection.riskLevel,
    findingLabels: params.inspection.findingLabels,
  });

  if (decision === 'allow_once') {
    return { allowed: true, redacted: false, status: 'approved_once' };
  }
  if (decision === 'allow_redacted') {
    return { allowed: true, redacted: true, status: 'approved_redacted' };
  }
  if (decision === 'allow_session') {
    return { allowed: true, redacted: false, status: 'approved_session' };
  }
  return {
    allowed: false,
    redacted: false,
    status: 'denied',
    message: `Permission denied by host for secret file "${params.relativePath}".`,
  };
}

async function resolveAuthorizedPath(params: {
  logId: string;
  session: McpSessionInfo;
  toolName: string;
  rootDir: string;
  reqPath: string;
  mustExist?: boolean;
  diffPreview?: string;
}): Promise<
  | {
      ok: true;
      absolutePath: string;
      relativePath: string;
      isExternal: boolean;
      redacted: boolean;
      status: LogStatus;
    }
  | {
      ok: false;
      status: LogStatus;
      error: string;
    }
> {
  const safe = resolveSafePath(params.rootDir, params.reqPath, { mustExist: params.mustExist });
  if (safe.ok) {
    return {
      ok: true,
      absolutePath: safe.absolutePath,
      relativePath: safe.relativePath,
      isExternal: false,
      redacted: false,
      status: 'allowed',
    };
  }

  const isEscape =
    safe.error.includes('escapes the mounted project root') ||
    safe.error.includes('points outside the project root');
  if (!isEscape) {
    return { ok: false, status: 'error', error: safe.error };
  }

  const ext = resolveExternalPath(params.rootDir, params.reqPath, { mustExist: params.mustExist });
  if (!ext.ok) {
    return { ok: false, status: 'error', error: ext.error };
  }

  const mode = gateState.policy.permissions.external;
  if (mode === 'deny') {
    return {
      ok: false,
      status: 'blocked',
      error: `External file access is disabled in MintGate Settings ("${ext.displayPath}").`,
    };
  }

  if (mode === 'allow' || params.session.allowedExternalPaths.includes(ext.absolutePath)) {
    return {
      ok: true,
      absolutePath: ext.absolutePath,
      relativePath: ext.displayPath,
      isExternal: true,
      redacted: false,
      status: mode === 'allow' ? 'allowed' : 'approved_session',
    };
  }

  gateState.updateLog(params.logId, {
    status: 'awaiting_permission',
    targetPath: ext.displayPath,
    diffPreview: params.diffPreview,
    previewText: `Awaiting external access approval for ${ext.displayPath}...`,
  });

  const decision = await gateState.requestPermission({
    logId: params.logId,
    sessionId: params.session.id,
    clientLabel: params.session.clientLabel,
    toolName: params.toolName,
    category: 'external',
    relativePath: ext.displayPath,
    reason: 'Outside mounted folder',
    matchedRule: 'perm:external',
    riskLevel: 'high',
    findingLabels: ['Path outside mounted project folder'],
    diffPreview: params.diffPreview,
  });

  if (decision === 'allow_once') {
    return { ok: true, absolutePath: ext.absolutePath, relativePath: ext.displayPath, isExternal: true, redacted: false, status: 'approved_once' };
  }
  if (decision === 'allow_redacted') {
    return { ok: true, absolutePath: ext.absolutePath, relativePath: ext.displayPath, isExternal: true, redacted: true, status: 'approved_redacted' };
  }
  if (decision === 'allow_session') {
    return { ok: true, absolutePath: ext.absolutePath, relativePath: ext.displayPath, isExternal: true, redacted: false, status: 'approved_session' };
  }
  return {
    ok: false,
    status: 'denied',
    error: `Host denied external access to "${ext.displayPath}".`,
  };
}

function serializeJson(data: unknown): string {
  const compact = gateState.policy.tokenOptimizer.enabled && gateState.policy.tokenOptimizer.compactJson;
  return compact ? JSON.stringify(data) : JSON.stringify(data, null, 2);
}

export async function handleMcpJsonRpc(
  body: JsonRpcRequest,
  context: {
    sessionId: string;
    clientLabel: string;
    transport: 'http' | 'sse' | 'simulator';
  }
): Promise<JsonRpcResponse | null> {
  const id = body.id ?? null;

  if (!gateState.serverRunning) {
    return makeRpcError(id, -32000, 'MintGate MCP server is currently paused by the host.');
  }

  const session = gateState.getOrCreateSession(
    context.sessionId,
    context.clientLabel,
    context.transport
  );

  if (session.revoked) {
    return makeRpcError(id, -32001, 'This MCP client session has been revoked by the host.');
  }

  if (body.method === 'notifications/initialized') {
    return null;
  }

  if (body.method === 'ping') {
    return makeRpcResult(id, {});
  }

  if (body.method === 'initialize') {
    const clientInfo = body.params?.clientInfo as { name?: string; version?: string } | undefined;
    if (clientInfo?.name) {
      session.clientLabel = clientInfo.version
        ? `${clientInfo.name} ${clientInfo.version}`
        : clientInfo.name;
    }
    const agentFile = findAgentInstructionFile(gateState.project.rootPath);
    const p = gateState.policy.permissions;
    let instructions =
      `Connected to project "${gateState.project.name}" via MintGate MCP. ` +
      `Permissions: read=${p.read}, write=${p.write}, delete=${p.delete}, command=${p.command}, git_write=${p.git_write}, external=${p.external}. ` +
      `TOKEN-SAVING TIP: Call get_repo_map or smart_context_pack first, prefer read_symbol/read_file_skeleton over full reads, and prefer edit_file/patch_file_lines over write_file.`;
    if (agentFile && gateState.policy.autoInjectAgentMd) {
      instructions += ` ${agentFile} will auto-inject on your first tool call.`;
    }
    gateState.broadcast('state', gateState.getSnapshot());
    return makeRpcResult(id, {
      protocolVersion: '2025-03-26',
      capabilities: {
        tools: { listChanged: false },
        resources: { listChanged: false },
      },
      serverInfo: {
        name: 'mintgate-mcp',
        version: '2.0.0',
      },
      instructions,
    });
  }

  if (body.method === 'tools/list') {
    return makeRpcResult(id, { tools: ALL_MCP_TOOLS });
  }

  if (body.method === 'resources/list') {
    const rootDir = gateState.project.rootPath;
    const resources: { uri: string; name: string; description: string; mimeType: string }[] = [];
    const agentFile = findAgentInstructionFile(rootDir);
    if (agentFile) {
      resources.push({
        uri: `mintgate://project/${agentFile}`,
        name: agentFile,
        description: 'Project agent instructions (auto-injected on first query)',
        mimeType: 'text/markdown',
      });
    }
    if (fs.existsSync(path.join(rootDir, 'README.md'))) {
      resources.push({
        uri: 'mintgate://project/README.md',
        name: 'README.md',
        description: 'Project overview documentation',
        mimeType: 'text/markdown',
      });
    }
    return makeRpcResult(id, { resources });
  }

  if (body.method === 'resources/read') {
    const uri = String(body.params?.uri ?? '');
    const rel = uri.replace(/^mintgate:\/\/project\//, '');
    return handleMcpJsonRpc(
      {
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: { name: 'read_file', arguments: { path: rel } },
      },
      context
    );
  }

  if (body.method !== 'tools/call') {
    return makeRpcError(id, -32601, `Method not found: ${body.method}`);
  }

  const startTime = Date.now();
  const toolName = String(body.params?.name ?? '');
  const args = (body.params?.arguments as Record<string, unknown> | undefined) ?? {};
  const category = getToolCategory(toolName);
  const rootDir = gateState.project.rootPath;
  const logId = `log_${crypto.randomBytes(6).toString('hex')}`;
  const targetPath =
    typeof args.path === 'string'
      ? args.path
      : typeof args.from === 'string'
        ? `${args.from} -> ${String(args.to ?? '')}`
        : Array.isArray(args.paths)
          ? args.paths
              .map((p) => {
                if (typeof p === 'string') return p;
                if (p && typeof p === 'object' && 'path' in p) {
                  const obj = p as { path?: unknown; start_line?: unknown; end_line?: unknown };
                  const s = typeof obj.start_line === 'number' ? obj.start_line : undefined;
                  const e = typeof obj.end_line === 'number' ? obj.end_line : undefined;
                  const range = s !== undefined || e !== undefined ? `:${s ?? 1}-${e ?? ''}` : '';
                  return `${String(obj.path ?? '')}${range}`;
                }
                return String(p);
              })
              .join(', ')
          : typeof args.command === 'string'
            ? args.command
            : typeof args.query === 'string'
              ? args.query
              : typeof args.symbol === 'string'
                ? args.symbol
                : undefined;

  const initialLog: McpLogEntry = {
    id: logId,
    timestamp: new Date().toISOString(),
    sessionId: session.id,
    clientLabel: session.clientLabel,
    transport: context.transport,
    method: 'tools/call',
    toolName,
    category,
    targetPath,
    args,
    status: 'allowed',
    durationMs: 0,
    linesSent: 0,
    bytesSent: 0,
    rawTokens: 0,
    estimatedTokens: 0,
    tokensSaved: 0,
    cacheHit: false,
    compressed: false,
    agentMdInjected: false,
    secretDetected: false,
    redacted: false,
    previewText: `Running ${toolName}...`,
  };
  gateState.addLog(initialLog);

  const opt = gateState.policy.tokenOptimizer;

  const finalize = (opts: {
    status: LogStatus;
    text: string;
    isError?: boolean;
    secretDetected?: boolean;
    secretReason?: string | null;
    redacted?: boolean;
    errorMessage?: string;
    includeAgentMd?: boolean;
    rawTokensOverride?: number;
    navigationOnly?: boolean;
    repoTotalTokens?: number;
    maxOutputTokensOverride?: number;
    cacheHit?: boolean;
    compressed?: boolean;
    changeId?: string;
    diffPreview?: string;
    skipBudgetCap?: boolean;
  }): JsonRpcResponse => {
    let bodyText = opts.text;
    let compressed = Boolean(opts.compressed);
    const baselineTokens = opts.isError
      ? 0
      : opts.rawTokensOverride !== undefined
        ? opts.rawTokensOverride
        : estimateTokens(bodyText);

    // Apply output token budget truncation on large allowed payloads
    const effectiveMaxTokens =
      opts.maxOutputTokensOverride !== undefined ? opts.maxOutputTokensOverride : opt.maxOutputTokens;
    if (!opts.isError && !opts.skipBudgetCap && opt.enabled && effectiveMaxTokens > 0) {
      const capped = truncateToTokenBudget(bodyText, effectiveMaxTokens);
      if (capped.truncated) {
        bodyText = capped.text;
        compressed = true;
      }
    }

    let finalOutput = bodyText;
    let agentInjected = false;
    const contentBlocks: { type: 'text'; text: string }[] = [];

    if (!opts.isError && opts.includeAgentMd !== false) {
      const agentCtx = readAgentMdIfNeeded(session);
      if (agentCtx) {
        agentInjected = true;
        const header = `[AGENT CONTEXT AUTO-INJECTED: ${agentCtx.fileName} — first query for session ${session.id.slice(0, 10)}]\n\n${agentCtx.text}\n\n---\n`;
        contentBlocks.push({ type: 'text', text: header });
        finalOutput = header + finalOutput;
      }
    }

    contentBlocks.push({ type: 'text', text: bodyText });

    const linesSent = opts.isError ? 0 : countLines(finalOutput);
    const bytesSent = opts.isError ? 0 : Buffer.byteLength(finalOutput, 'utf8');
    const sentBodyTokens = opts.isError ? 0 : estimateTokens(bodyText);
    const sentTokens = opts.isError ? 0 : estimateTokens(finalOutput);
    const tokensSaved =
      opts.isError || opts.navigationOnly ? 0 : Math.max(0, baselineTokens - sentBodyTokens);
    const rawTokens = opts.isError ? 0 : sentTokens + tokensSaved;
    const durationMs = Date.now() - startTime;

    session.requestCount += 1;
    session.linesSent += linesSent;
    session.bytesSent += bytesSent;
    session.rawTokens += rawTokens;
    session.estimatedTokens += sentTokens;
    session.tokensSaved += tokensSaved;
    if (opts.cacheHit) session.cacheHits += 1;
    session.lastSeenAt = new Date().toISOString();

    gateState.metrics.totalRequests += 1;
    gateState.metrics.totalLinesSent += linesSent;
    gateState.metrics.totalBytesSent += bytesSent;
    gateState.metrics.totalRawTokens += rawTokens;
    gateState.metrics.totalEstimatedTokens += sentTokens;
    gateState.metrics.totalTokensSaved += tokensSaved;
    if (opts.cacheHit) gateState.metrics.cacheHits += 1;

    const budgetWarning =
      opt.sessionTokenBudget > 0 && session.estimatedTokens >= opt.sessionTokenBudget
        ? `\n\n[BUDGET NOTICE: Session used ~${session.estimatedTokens} / ${opt.sessionTokenBudget} tokens. Prefer get_repo_map, read_symbol, or edit_file.]`
        : '';
    if (budgetWarning && !opts.isError) {
      contentBlocks.push({ type: 'text', text: budgetWarning });
    }

    gateState.updateLog(logId, {
      status: opts.status,
      durationMs,
      linesSent,
      bytesSent,
      rawTokens,
      estimatedTokens: sentTokens,
      tokensSaved,
      cacheHit: Boolean(opts.cacheHit),
      compressed,
      agentMdInjected: agentInjected,
      secretDetected: Boolean(opts.secretDetected),
      secretReason: opts.secretReason ?? null,
      redacted: Boolean(opts.redacted),
      changeId: opts.changeId,
      diffPreview: opts.diffPreview,
      previewText: opts.errorMessage || bodyText.slice(0, 220),
      fullContent: opts.isError ? opts.errorMessage : finalOutput,
      errorMessage: opts.errorMessage,
    });

    return makeRpcResult(id, {
      content: contentBlocks,
      isError: Boolean(opts.isError),
      meta: {
        agentMdInjected: agentInjected,
        linesSent,
        bytesSent,
        rawTokens,
        estimatedTokens: sentTokens,
        tokensSaved,
        ...(opts.repoTotalTokens !== undefined ? { repoTotalTokens: opts.repoTotalTokens } : {}),
        cacheHit: Boolean(opts.cacheHit),
        compressed,
        redacted: Boolean(opts.redacted),
        changeId: opts.changeId,
        category,
      },
    });
  };

  try {
    // Gate read-category tools globally if user set read = deny/ask
    if (category === 'read' && gateState.policy.permissions.read !== 'allow') {
      const auth = await authorizeCategory({
        logId,
        session,
        toolName,
        category: 'read',
        targetLabel: targetPath || toolName,
        reason: `Read access requested by ${toolName}`,
      });
      if (!auth.allowed) {
        return finalize({ status: auth.status, isError: true, text: auth.message || 'Read denied.', errorMessage: auth.message, includeAgentMd: false });
      }
    }

    switch (toolName) {
      // --- SUPERPOWER TOKEN-SAVING ANALYSIS TOOLS ---
      case 'get_repo_map': {
        const res = buildRepoMap(rootDir, {
          ignoredDirs: gateState.policy.ignoredDirectories,
          customSecretPatterns: gateState.policy.customSecretPatterns,
          maxFiles: typeof args.max_files === 'number' ? args.max_files : 80,
          maxSymbolsPerFile: typeof args.max_symbols === 'number' ? args.max_symbols : 12,
        });
        return finalize({
          status: 'allowed',
          text: res.mapText,
          navigationOnly: true,
          repoTotalTokens: res.rawProjectTokens,
          compressed: true,
        });
      }

      case 'read_symbol': {
        const reqPath = String(args.path ?? '');
        const symbol = String(args.symbol ?? '').trim();
        if (!symbol) {
          return finalize({ status: 'error', isError: true, text: 'Provide "symbol" name.', errorMessage: 'Missing symbol' });
        }
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });

        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const auth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!auth.allowed) {
            return finalize({ status: auth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: auth.message || 'Denied.', errorMessage: auth.message, includeAgentMd: false });
          }
        }

        const symRoot = safe.isExternal ? path.dirname(safe.absolutePath) : rootDir;
        const symRel = safe.isExternal ? path.basename(safe.absolutePath) : safe.relativePath;
        const sym = readSingleSymbol(symRoot, symRel, symbol);
        if (!sym.ok) {
          return finalize({ status: 'error', isError: true, text: sym.error, errorMessage: sym.error });
        }
        return finalize({
          status: safe.status,
          text: sym.text,
          rawTokensOverride: sym.fullTokens,
          compressed: true,
        });
      }

      case 'read_file_skeleton': {
        const reqPath = String(args.path ?? '');
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const auth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!auth.allowed) {
            return finalize({ status: auth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: auth.message || 'Denied.', errorMessage: auth.message, includeAgentMd: false });
          }
        }
        const raw = fs.readFileSync(safe.absolutePath, 'utf8');
        const skeleton = buildFileSkeleton(raw, safe.relativePath);
        return finalize({
          status: safe.status,
          text: `Skeleton: ${safe.relativePath} (bodies stripped)\n\n${skeleton}`,
          rawTokensOverride: estimateTokens(raw),
          compressed: true,
        });
      }

      case 'smart_context_pack': {
        const query = String(args.query ?? '').trim();
        if (!query) return finalize({ status: 'error', isError: true, text: 'Provide a "query" string.', errorMessage: 'Missing query' });
        const maxTokens = typeof args.max_tokens === 'number' ? args.max_tokens : 2200;
        const pack = buildSmartContextPack(rootDir, query, {
          maxTokens,
          ignoredDirs: gateState.policy.ignoredDirectories,
          customSecretPatterns: gateState.policy.customSecretPatterns,
        });
        return finalize({
          status: 'allowed',
          text: pack.packText,
          navigationOnly: true,
          repoTotalTokens: pack.rawTokens,
          compressed: true,
          skipBudgetCap: true,
        });
      }

      case 'get_dependency_graph': {
        const target = typeof args.path === 'string' ? args.path : undefined;
        const graph = buildDependencyGraph(rootDir, {
          targetPath: target,
          ignoredDirs: gateState.policy.ignoredDirectories,
          customSecretPatterns: gateState.policy.customSecretPatterns,
        });
        return finalize({ status: 'allowed', text: graph.summaryText });
      }

      case 'find_references': {
        const symbol = String(args.symbol ?? '').trim();
        if (!symbol) return finalize({ status: 'error', isError: true, text: 'Provide "symbol" name.', errorMessage: 'Missing symbol' });
        const refs = findSymbolReferences(rootDir, symbol, {
          ignoredDirs: gateState.policy.ignoredDirectories,
          customSecretPatterns: gateState.policy.customSecretPatterns,
          maxResults: gateState.policy.maxSearchResults,
        });
        return finalize({ status: 'allowed', text: refs.text });
      }

      case 'check_diagnostics': {
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: 'command',
          targetLabel: 'type-check / lint',
          reason: 'Run project diagnostics (tsc / lint)',
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || 'Denied.', errorMessage: auth.message, includeAgentMd: false });
        }
        const diag = await runDiagnosticsCompact(rootDir);
        return finalize({ status: auth.status, isError: !diag.ok, text: diag.output, compressed: true });
      }

      case 'save_session_note': {
        const key = String(args.key ?? '').trim();
        const content = String(args.content ?? '').trim();
        if (!key || !content) {
          return finalize({ status: 'error', isError: true, text: 'Provide both "key" and "content".', errorMessage: 'Missing key or content' });
        }
        const note = gateState.upsertNote(key, content, session.clientLabel);
        return finalize({ status: 'allowed', text: `Saved note "${note.key}" (${note.content.length} chars).` });
      }

      case 'get_session_notes': {
        if (gateState.notes.length === 0) {
          return finalize({ status: 'allowed', text: '(No saved project notes yet.)' });
        }
        const formatted = gateState.notes.map((n) => `## ${n.key}\n${n.content}`).join('\n\n');
        return finalize({ status: 'allowed', text: formatted });
      }

      // --- WRITE / EDIT / DELETE / COMMAND TOOLS ---
      case 'write_file': {
        const reqPath = String(args.path ?? '');
        const content = String(args.content ?? '');
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: false });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });

        const beforeExists = fs.existsSync(safe.absolutePath);
        const beforeContent = beforeExists ? fs.readFileSync(safe.absolutePath, 'utf8') : null;
        const { diff, linesAdded, linesRemoved } = previewWriteDiff(safe.relativePath, beforeContent, content);

        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const sAuth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!sAuth.allowed) {
            return finalize({ status: sAuth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: sAuth.message || 'Denied.', errorMessage: sAuth.message, includeAgentMd: false });
          }
        }

        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: 'write',
          targetLabel: safe.relativePath,
          reason: beforeExists ? `Overwrite file (+${linesAdded}/-${linesRemoved} lines)` : `Create new file (${linesAdded} lines)`,
          diffPreview: diff,
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || 'Write denied.', errorMessage: auth.message, diffPreview: diff, includeAgentMd: false });
        }

        fs.mkdirSync(path.dirname(safe.absolutePath), { recursive: true });
        fs.writeFileSync(safe.absolutePath, content, 'utf8');
        const change = gateState.recordChange({
          sessionId: session.id,
          clientLabel: session.clientLabel,
          toolName,
          operation: beforeExists ? 'edit' : 'create',
          relativePath: safe.relativePath,
          beforeExists,
          beforeContent,
          afterExists: true,
          afterContent: content,
          diff,
          linesAdded,
          linesRemoved,
        });

        return finalize({
          status: auth.status,
          changeId: change.id,
          diffPreview: diff,
          text: `${beforeExists ? 'Updated' : 'Created'} ${safe.relativePath} (+${linesAdded}/-${linesRemoved} lines). Undo snapshot: ${change.id}\n\n${diff}`,
        });
      }

      case 'edit_file': {
        const reqPath = String(args.path ?? '');
        const oldText = String(args.old_text ?? '');
        const newText = String(args.new_text ?? '');
        const replaceAll = Boolean(args.replace_all);
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });

        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const sAuth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!sAuth.allowed) {
            return finalize({ status: sAuth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: sAuth.message || 'Denied.', errorMessage: sAuth.message, includeAgentMd: false });
          }
        }

        const beforeContent = fs.readFileSync(safe.absolutePath, 'utf8');
        const expectedHash = typeof args.expected_hash === 'string' ? args.expected_hash.trim() : '';
        if (expectedHash) {
          const actualHash = sha256Short(beforeContent);
          if (expectedHash !== actualHash) {
            const msg = `Stale edit rejected for ${safe.relativePath}: expected hash ${expectedHash}, current file hash is ${actualHash}. Re-read the file before editing.`;
            return finalize({ status: 'error', isError: true, text: msg, errorMessage: msg });
          }
        }
        const patched = applySearchReplace(beforeContent, oldText, newText, replaceAll);
        if (!patched.ok) {
          return finalize({ status: 'error', isError: true, text: patched.error, errorMessage: patched.error });
        }
        const { diff, linesAdded, linesRemoved } = previewWriteDiff(safe.relativePath, beforeContent, patched.nextContent);

        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: 'write',
          targetLabel: safe.relativePath,
          reason: `Surgical edit (${patched.count} replacement${patched.count === 1 ? '' : 's'}, +${linesAdded}/-${linesRemoved})`,
          diffPreview: diff,
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || 'Edit denied.', errorMessage: auth.message, diffPreview: diff, includeAgentMd: false });
        }

        fs.writeFileSync(safe.absolutePath, patched.nextContent, 'utf8');
        const change = gateState.recordChange({
          sessionId: session.id,
          clientLabel: session.clientLabel,
          toolName,
          operation: 'edit',
          relativePath: safe.relativePath,
          beforeExists: true,
          beforeContent,
          afterExists: true,
          afterContent: patched.nextContent,
          diff,
          linesAdded,
          linesRemoved,
        });

        return finalize({
          status: auth.status,
          changeId: change.id,
          diffPreview: diff,
          rawTokensOverride: estimateTokens(beforeContent),
          compressed: true,
          text: `Edited ${safe.relativePath} (${patched.count} replacement${patched.count === 1 ? '' : 's'}, +${linesAdded}/-${linesRemoved}). Undo: ${change.id}\n\n${diff}`,
        });
      }

      case 'patch_file_lines': {
        const reqPath = String(args.path ?? '');
        const startLine = Number(args.start_line ?? 1);
        const endLine = Number(args.end_line ?? startLine);
        const replacement = String(args.replacement ?? '');
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });

        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const sAuth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!sAuth.allowed) {
            return finalize({ status: sAuth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: sAuth.message || 'Denied.', errorMessage: sAuth.message, includeAgentMd: false });
          }
        }

        const beforeContent = fs.readFileSync(safe.absolutePath, 'utf8');
        const expectedHash = typeof args.expected_hash === 'string' ? args.expected_hash.trim() : '';
        if (expectedHash) {
          const actualHash = sha256Short(beforeContent);
          if (expectedHash !== actualHash) {
            const msg = `Stale edit rejected for ${safe.relativePath}: expected hash ${expectedHash}, current file hash is ${actualHash}. Re-read the file before patching.`;
            return finalize({ status: 'error', isError: true, text: msg, errorMessage: msg });
          }
        }
        const patched = applyLinePatch(beforeContent, startLine, endLine, replacement);
        if (!patched.ok) {
          return finalize({ status: 'error', isError: true, text: patched.error, errorMessage: patched.error });
        }
        const { diff, linesAdded, linesRemoved } = previewWriteDiff(safe.relativePath, beforeContent, patched.nextContent);

        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: 'write',
          targetLabel: safe.relativePath,
          reason: `Patch lines ${startLine}-${endLine} (+${linesAdded}/-${linesRemoved})`,
          diffPreview: diff,
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || 'Patch denied.', errorMessage: auth.message, diffPreview: diff, includeAgentMd: false });
        }

        fs.writeFileSync(safe.absolutePath, patched.nextContent, 'utf8');
        const change = gateState.recordChange({
          sessionId: session.id,
          clientLabel: session.clientLabel,
          toolName,
          operation: 'edit',
          relativePath: safe.relativePath,
          beforeExists: true,
          beforeContent,
          afterExists: true,
          afterContent: patched.nextContent,
          diff,
          linesAdded,
          linesRemoved,
        });

        return finalize({
          status: auth.status,
          changeId: change.id,
          diffPreview: diff,
          rawTokensOverride: estimateTokens(beforeContent),
          compressed: true,
          text: `Patched ${safe.relativePath} lines ${startLine}-${endLine} (+${linesAdded}/-${linesRemoved}). Undo: ${change.id}\n\n${diff}`,
        });
      }

      case 'batch_edit': {
        const edits = Array.isArray(args.edits) ? (args.edits as { path?: string; old_text?: string; new_text?: string; replace_all?: boolean }[]) : [];
        if (edits.length === 0) {
          return finalize({ status: 'error', isError: true, text: 'Provide a non-empty "edits" array.', errorMessage: 'Missing edits' });
        }
        if (edits.length > 25) {
          return finalize({ status: 'error', isError: true, text: `batch_edit supports up to 25 edits per call (received ${edits.length}). Split into smaller batches.`, errorMessage: 'Too many edits' });
        }

        // Resolve & authorize each unique file once (so multiple edits to the same file never double-prompt).
        const resolvedByPath = new Map<string, { absolutePath: string; relativePath: string }>();
        const normalizedInputs: { absolutePath: string; relativePath: string; oldText: string; newText: string; replaceAll?: boolean }[] = [];

        for (const e of edits) {
          const reqPath = String(e.path ?? '');
          const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
          if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });

          if (!resolvedByPath.has(safe.absolutePath)) {
            const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
            if (inspection.isSecret) {
              const sAuth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
              if (!sAuth.allowed) {
                return finalize({ status: sAuth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: sAuth.message || 'Denied.', errorMessage: sAuth.message, includeAgentMd: false });
              }
            }
            resolvedByPath.set(safe.absolutePath, { absolutePath: safe.absolutePath, relativePath: safe.relativePath });
          }

          normalizedInputs.push({
            absolutePath: safe.absolutePath,
            relativePath: safe.relativePath,
            oldText: String(e.old_text ?? ''),
            newText: String(e.new_text ?? ''),
            replaceAll: Boolean(e.replace_all),
          });
        }

        const batchRes = prepareBatchFileEdits(normalizedInputs, (absPath) => fs.readFileSync(absPath, 'utf8'));
        if (!batchRes.ok) {
          return finalize({ status: 'error', isError: true, text: batchRes.error, errorMessage: batchRes.error });
        }

        const prepared = batchRes.files;
        const fileCount = prepared.length;
        const totalEdits = batchRes.totalEdits;
        const combinedDiff = prepared.map((p) => p.diff).join('\n\n');
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: 'write',
          targetLabel: `${fileCount} file${fileCount === 1 ? '' : 's'}`,
          reason: `Batch edit: ${totalEdits} edit${totalEdits === 1 ? '' : 's'} across ${fileCount} file${fileCount === 1 ? '' : 's'}`,
          diffPreview: combinedDiff,
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || 'Batch edit denied.', errorMessage: auth.message, diffPreview: combinedDiff, includeAgentMd: false });
        }

        const ids: string[] = [];
        for (const p of prepared) {
          fs.writeFileSync(p.absolutePath, p.after, 'utf8');
          const chg = gateState.recordChange({
            sessionId: session.id,
            clientLabel: session.clientLabel,
            toolName,
            operation: 'edit',
            relativePath: p.relativePath,
            beforeExists: true,
            beforeContent: p.before,
            afterExists: true,
            afterContent: p.after,
            diff: p.diff,
            linesAdded: p.added,
            linesRemoved: p.removed,
          });
          ids.push(chg.id);
        }

        return finalize({
          status: auth.status,
          changeId: ids[0],
          diffPreview: combinedDiff,
          text: `Applied ${totalEdits} surgical edit(s) across ${fileCount} file(s). Undo snapshots: ${ids.join(', ')}\n\n${combinedDiff}`,
        });
      }

      case 'create_directory': {
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath: String(args.path ?? ''), mustExist: false });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: 'write',
          targetLabel: safe.relativePath,
          reason: `Create directory "${safe.relativePath}"`,
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || 'Denied.', errorMessage: auth.message, includeAgentMd: false });
        }
        fs.mkdirSync(safe.absolutePath, { recursive: true });
        const chg = gateState.recordChange({
          sessionId: session.id,
          clientLabel: session.clientLabel,
          toolName,
          operation: 'mkdir',
          relativePath: safe.relativePath,
          beforeExists: false,
          beforeContent: null,
          afterExists: true,
          afterContent: null,
          diff: `mkdir ${safe.relativePath}`,
          linesAdded: 0,
          linesRemoved: 0,
        });
        return finalize({ status: auth.status, changeId: chg.id, text: `Created directory: ${safe.relativePath}` });
      }

      case 'move_or_rename': {
        const fromSafe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath: String(args.from ?? ''), mustExist: true });
        if (!fromSafe.ok) return finalize({ status: fromSafe.status, isError: true, text: fromSafe.error, errorMessage: fromSafe.error, includeAgentMd: false });
        const toSafe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath: String(args.to ?? ''), mustExist: false });
        if (!toSafe.ok) return finalize({ status: toSafe.status, isError: true, text: toSafe.error, errorMessage: toSafe.error, includeAgentMd: false });

        for (const checkPath of [fromSafe.relativePath, toSafe.relativePath]) {
          const inspection = inspectPathForSecrets(checkPath, gateState.policy.customSecretPatterns);
          if (inspection.isSecret) {
            const sAuth = await authorizeSecretAccess({ logId, session, toolName, relativePath: checkPath, inspection });
            if (!sAuth.allowed) {
              return finalize({ status: sAuth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: sAuth.message || 'Denied.', errorMessage: sAuth.message, includeAgentMd: false });
            }
          }
        }

        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: 'delete',
          targetLabel: `${fromSafe.relativePath} -> ${toSafe.relativePath}`,
          reason: `Move/rename "${fromSafe.relativePath}" to "${toSafe.relativePath}"`,
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || 'Denied.', errorMessage: auth.message, includeAgentMd: false });
        }
        fs.mkdirSync(path.dirname(toSafe.absolutePath), { recursive: true });
        fs.renameSync(fromSafe.absolutePath, toSafe.absolutePath);
        const chg = gateState.recordChange({
          sessionId: session.id,
          clientLabel: session.clientLabel,
          toolName,
          operation: 'move',
          relativePath: fromSafe.relativePath,
          targetPath: toSafe.relativePath,
          beforeExists: true,
          beforeContent: null,
          afterExists: true,
          afterContent: null,
          diff: `rename ${fromSafe.relativePath} -> ${toSafe.relativePath}`,
          linesAdded: 0,
          linesRemoved: 0,
        });
        return finalize({ status: auth.status, changeId: chg.id, text: `Moved ${fromSafe.relativePath} -> ${toSafe.relativePath}. Undo: ${chg.id}` });
      }

      case 'delete_file': {
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath: String(args.path ?? ''), mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const stat = fs.statSync(safe.absolutePath);
        if (stat.isDirectory()) {
          return finalize({ status: 'error', isError: true, text: 'Refusing to delete a directory recursively.', errorMessage: 'Target is directory' });
        }
        if (isBinaryExtension(safe.relativePath)) {
          return finalize({ status: 'error', isError: true, text: `Refusing to delete binary file "${safe.relativePath}" via text undo snapshot. Use run_command instead.`, errorMessage: 'Binary file' });
        }
        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const sAuth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!sAuth.allowed) {
            return finalize({ status: sAuth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: sAuth.message || 'Denied.', errorMessage: sAuth.message, includeAgentMd: false });
          }
        }
        const beforeContent = fs.readFileSync(safe.absolutePath, 'utf8');
        const { diff, linesRemoved } = previewWriteDiff(safe.relativePath, beforeContent, null);

        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: 'delete',
          targetLabel: safe.relativePath,
          reason: `Delete file (${linesRemoved} lines; undo snapshot saved)`,
          diffPreview: diff,
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || 'Delete denied.', errorMessage: auth.message, includeAgentMd: false });
        }

        fs.unlinkSync(safe.absolutePath);
        const chg = gateState.recordChange({
          sessionId: session.id,
          clientLabel: session.clientLabel,
          toolName,
          operation: 'delete',
          relativePath: safe.relativePath,
          beforeExists: true,
          beforeContent,
          afterExists: false,
          afterContent: null,
          diff,
          linesAdded: 0,
          linesRemoved,
        });
        return finalize({ status: auth.status, changeId: chg.id, diffPreview: diff, text: `Deleted ${safe.relativePath} (${linesRemoved} lines backed up). Undo: ${chg.id}` });
      }

      case 'run_command': {
        const commandLine = String(args.command ?? '').trim();
        const check = validateWriteCommand(commandLine);
        if (!check.ok) {
          return finalize({ status: 'blocked', isError: true, text: check.error, errorMessage: check.error, includeAgentMd: false });
        }
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: 'command',
          targetLabel: check.command,
          reason: 'Execute shell command inside project root',
          commandPreview: check.command,
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || 'Command denied.', errorMessage: auth.message, includeAgentMd: false });
        }
        const res = await runGuardedCommand(rootDir, check.command, {
          compact: opt.enabled && opt.compactCommandOutput,
          timeoutMs: typeof args.timeout_ms === 'number' ? args.timeout_ms : 15000,
        });
        if (!res.ok) {
          return finalize({ status: 'error', isError: true, text: res.error, errorMessage: res.error.slice(0, 220) });
        }
        return finalize({ status: auth.status, compressed: opt.enabled && opt.compactCommandOutput, text: `$ ${res.command}\n\n${res.output}` });
      }

      case 'git_write': {
        const sub = String(args.subcommand ?? '');
        const extra = Array.isArray(args.args) ? args.args.map(String) : [];
        const cmdPreview = `git ${sub} ${extra.join(' ')}`.trim();
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: 'git_write',
          targetLabel: cmdPreview,
          reason: `Execute git write command: ${cmdPreview}`,
          commandPreview: cmdPreview,
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || 'Git write denied.', errorMessage: auth.message, includeAgentMd: false });
        }
        const res = await runSafeGitWrite(rootDir, sub, extra);
        if (!res.ok) {
          return finalize({ status: 'error', isError: true, text: res.error, errorMessage: res.error });
        }
        return finalize({ status: auth.status, text: `$ ${res.command}\n\n${res.output}` });
      }

      // --- CORE READ TOOLS (now with Deduplication Cache & Token Saver!) ---
      case 'get_project_overview': {
        const summary = detectProjectSummary(
          rootDir,
          gateState.policy.ignoredDirectories,
          gateState.policy.customSecretPatterns
        );
        return finalize({ status: 'allowed', text: serializeJson(summary), compressed: opt.enabled && opt.compactJson });
      }

      case 'get_agent_context': {
        const agentFile = findAgentInstructionFile(rootDir);
        const sections: string[] = [];
        if (agentFile) {
          const content = fs.readFileSync(path.join(rootDir, agentFile), 'utf8');
          session.agentMdSent = true;
          sections.push(`# ${agentFile}\n\n${content}`);
        } else {
          sections.push('(No AGENT.md / AGENTS.md / CLAUDE.md found in project root.)');
        }
        const readmePath = path.join(rootDir, 'README.md');
        if (fs.existsSync(readmePath)) {
          sections.push(`# README.md\n\n${fs.readFileSync(readmePath, 'utf8')}`);
        }
        return finalize({ status: 'allowed', text: sections.join('\n\n---\n\n'), includeAgentMd: false });
      }

      case 'list_directory': {
        const relDir = typeof args.path === 'string' ? args.path : '.';
        const depth = Math.max(1, Math.min(6, Number(args.depth ?? 3)));
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath: relDir, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const tree = buildFileTree(safe.isExternal ? safe.absolutePath : rootDir, {
          relativeDir: safe.isExternal ? '.' : (safe.relativePath || '.'),
          maxDepth: depth,
          ignoredDirs: gateState.policy.ignoredDirectories,
          customSecretPatterns: gateState.policy.customSecretPatterns,
          includeStats: true,
        });
        return finalize({ status: safe.status, text: serializeJson(tree), compressed: opt.enabled && opt.compactJson });
      }

      case 'read_file': {
        const reqPath = String(args.path ?? '');
        const force = Boolean(args.force);
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const stat = fs.statSync(safe.absolutePath);
        if (stat.isDirectory()) {
          return finalize({ status: 'error', isError: true, text: `"${safe.relativePath}" is a directory. Use list_directory.`, errorMessage: 'Target is directory' });
        }
        if (isBinaryExtension(safe.relativePath)) {
          return finalize({ status: 'error', isError: true, text: `Binary file "${safe.relativePath}" skipped.`, errorMessage: 'Binary file' });
        }
        if (stat.size > gateState.policy.maxFileBytes) {
          return finalize({ status: 'error', isError: true, text: `File "${safe.relativePath}" exceeds limit. Use read_symbol or start_line/end_line.`, errorMessage: 'Too large' });
        }

        let inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        let rawContent = fs.readFileSync(safe.absolutePath, 'utf8');

        if (!inspection.isSecret) {
          const contentScan = scanContentForSecrets(rawContent);
          if (contentScan.hasSensitiveContent && !/\.example$|\.sample$|\.template$|\.md$/i.test(safe.relativePath)) {
            inspection = {
              isSecret: true,
              reason: `Sensitive content detected (${contentScan.labels.join(', ')})`,
              matchedRule: 'content-scan',
              riskLevel: 'high',
              findingCount: contentScan.labels.length,
              findingLabels: contentScan.labels,
            };
          }
        }

        let status: LogStatus = safe.status;
        let redacted = safe.redacted;
        if (inspection.isSecret) {
          const auth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!auth.allowed) {
            return finalize({ status: auth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: auth.message || 'Denied.', errorMessage: auth.message, includeAgentMd: false });
          }
          status = auth.status;
          redacted = redacted || auth.redacted;
        }
        if (redacted) {
          rawContent = redactSecretContent(rawContent, /(^|\/)\.env/i.test(safe.relativePath));
        }

        const startLine = typeof args.start_line === 'number' ? args.start_line : undefined;
        const endLine = typeof args.end_line === 'number' ? args.end_line : undefined;
        const hasExplicitRange = startLine !== undefined && endLine !== undefined;
        const cacheKey = `file:${safe.relativePath}|${startLine ?? ''}:${endLine ?? ''}|${redacted ? 'r' : 'raw'}`;
        const contentHash = sha256Short(rawContent);

        // Always slice unmodified disk content FIRST so line numbers always match 1:1
        const allLines = rawContent.split(/\r?\n/);
        const totalLines = allLines.length;
        const actualStart = Math.max(1, startLine ?? 1);
        const actualEnd = Math.min(totalLines, endLine ?? totalLines);
        const rawSliceLines = allLines.slice(actualStart - 1, Math.max(actualStart - 1, actualEnd));
        const rawSliceText = rawSliceLines.join('\n');
        const sliceRawTokens = estimateTokens(rawSliceText);

        // Dedup Cache (sliding recency window): avoid re-sending unchanged slices served recently
        if (!force && opt.enabled && opt.deduplicateReads && gateState.getSessionHash(session.id, cacheKey) === contentHash) {
          return finalize({
            status,
            cacheHit: true,
            compressed: true,
            rawTokensOverride: sliceRawTokens,
            secretDetected: inspection.isSecret,
            redacted,
            text: `[UNCHANGED: ${safe.relativePath} (sha ${contentHash}) was sent recently in this session. Pass force=true to resend.]`,
          });
        }
        gateState.setSessionHash(session.id, cacheKey, contentHash);

        const formatted = formatNumberedLines(rawContent, startLine, endLine);
        let bodyText = formatted.text;
        let compressed = false;

        if (!redacted && opt.enabled && (opt.stripComments || opt.collapseWhitespace)) {
          const compacted = compactNumberedSlice(rawSliceText, actualStart, {
            filePath: safe.relativePath,
            stripComments: opt.stripComments,
            collapseWhitespace: opt.collapseWhitespace,
          });
          if (compacted.modified && compacted.text.length < formatted.text.length) {
            bodyText = compacted.text;
            compressed = true;
          }
        }

        const headerNote = compressed
          ? '\nNote: Compacted by policy; lines are NOT renumbered. edit_file/patch_file_lines require verbatim disk text.'
          : '';
        const header = `File: ${safe.relativePath} (lines ${formatted.startLine}-${formatted.endLine} of ${formatted.totalLines}) [sha ${contentHash}]${redacted ? ' [REDACTED]' : ''}${compressed ? ' [COMPACTED]' : ''}${headerNote}\n\n`;

        return finalize({
          status,
          secretDetected: inspection.isSecret,
          secretReason: inspection.reason,
          redacted,
          compressed,
          rawTokensOverride: sliceRawTokens,
          maxOutputTokensOverride:
            hasExplicitRange && opt.maxOutputTokens > 0 ? opt.maxOutputTokens * 2 : undefined,
          text: header + bodyText,
        });
      }

      case 'read_multiple_files': {
        const rawEntries = Array.isArray(args.paths) ? args.paths : [];
        const allEntries = rawEntries
          .map((item) => {
            if (typeof item === 'string') {
              return { path: item, startLine: undefined as number | undefined, endLine: undefined as number | undefined };
            }
            if (item && typeof item === 'object' && 'path' in item) {
              const obj = item as { path?: unknown; start_line?: unknown; end_line?: unknown };
              return {
                path: String(obj.path ?? ''),
                startLine: typeof obj.start_line === 'number' ? obj.start_line : undefined,
                endLine: typeof obj.end_line === 'number' ? obj.end_line : undefined,
              };
            }
            return { path: String(item), startLine: undefined as number | undefined, endLine: undefined as number | undefined };
          })
          .filter((e) => e.path.length > 0);
        if (allEntries.length === 0) return finalize({ status: 'error', isError: true, text: 'Provide non-empty "paths" array.', errorMessage: 'Missing paths' });
        const entries = allEntries.slice(0, 12);
        const chunks: string[] = [];
        let anySecret = false;
        let anyRedacted = false;
        let totalRaw = 0;
        let anyHit = false;
        for (const entry of entries) {
          const p = entry.path;
          const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath: p, mustExist: true });
          if (!safe.ok) {
            chunks.push(`### ${p}\n[ERROR: ${safe.error}]`);
            continue;
          }
          const stat = fs.statSync(safe.absolutePath);
          if (stat.isDirectory()) {
            chunks.push(`### ${safe.relativePath}\n[ERROR: Target is a directory. Use list_directory.]`);
            continue;
          }
          if (isBinaryExtension(safe.relativePath)) {
            chunks.push(`### ${safe.relativePath}\n[SKIPPED: Binary file]`);
            continue;
          }
          if (stat.size > gateState.policy.maxFileBytes) {
            chunks.push(`### ${safe.relativePath}\n[ERROR: Exceeds max file size limit. Use read_symbol or start_line/end_line.]`);
            continue;
          }
          let inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
          let content = fs.readFileSync(safe.absolutePath, 'utf8');

          if (!inspection.isSecret) {
            const contentScan = scanContentForSecrets(content);
            if (contentScan.hasSensitiveContent && !/\.example$|\.sample$|\.template$|\.md$/i.test(safe.relativePath)) {
              inspection = {
                isSecret: true,
                reason: `Sensitive content detected (${contentScan.labels.join(', ')})`,
                matchedRule: 'content-scan',
                riskLevel: 'high',
                findingCount: contentScan.labels.length,
                findingLabels: contentScan.labels,
              };
            }
          }

          let fileRedacted = safe.redacted;
          if (inspection.isSecret) {
            anySecret = true;
            const auth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
            if (!auth.allowed) {
              chunks.push(`### ${safe.relativePath}\n[${auth.message}]`);
              continue;
            }
            if (auth.redacted) {
              fileRedacted = true;
            }
          }
          if (fileRedacted) {
            anyRedacted = true;
            content = redactSecretContent(content, /(^|\/)\.env/i.test(safe.relativePath));
          }

          const allLines = content.split(/\r?\n/);
          const actualStart = Math.max(1, entry.startLine ?? 1);
          const actualEnd = Math.min(allLines.length, entry.endLine ?? allLines.length);
          const rawSliceText = allLines.slice(actualStart - 1, Math.max(actualStart - 1, actualEnd)).join('\n');
          totalRaw += estimateTokens(rawSliceText);

          const cacheKey = `file:${safe.relativePath}|${entry.startLine ?? ''}:${entry.endLine ?? ''}|${fileRedacted ? 'r' : 'raw'}`;
          const hash = sha256Short(content);
          if (opt.enabled && opt.deduplicateReads && gateState.getSessionHash(session.id, cacheKey) === hash) {
            anyHit = true;
            chunks.push(`### ${safe.relativePath}\n[UNCHANGED (sha ${hash}) — sent recently in session]`);
            continue;
          }
          gateState.setSessionHash(session.id, cacheKey, hash);
          const formatted = formatNumberedLines(content, entry.startLine, entry.endLine);
          const rangeLabel =
            entry.startLine !== undefined || entry.endLine !== undefined
              ? `lines ${formatted.startLine}-${formatted.endLine} of ${formatted.totalLines}`
              : `${formatted.totalLines} lines`;
          chunks.push(`### ${safe.relativePath} (${rangeLabel}) [sha ${hash}]${fileRedacted ? ' [REDACTED]' : ''}\n${formatted.text}`);
        }
        if (allEntries.length > entries.length) {
          chunks.push(`[Note: Only first ${entries.length} of ${allEntries.length} paths were read.]`);
        }
        return finalize({
          status: anyRedacted ? 'approved_redacted' : 'allowed',
          secretDetected: anySecret,
          redacted: anyRedacted,
          cacheHit: anyHit,
          rawTokensOverride: totalRaw,
          text: chunks.join('\n\n'),
        });
      }

      case 'search_code': {
        const query = String(args.query ?? '').trim();
        if (!query) return finalize({ status: 'error', isError: true, text: 'Search query cannot be empty.', errorMessage: 'Empty query' });
        const result = searchInProject(rootDir, query, {
          regex: Boolean(args.regex),
          caseSensitive: Boolean(args.case_sensitive),
          filePattern: typeof args.file_pattern === 'string' ? args.file_pattern : undefined,
          maxResults: gateState.policy.maxSearchResults,
          ignoredDirs: gateState.policy.ignoredDirectories,
          customSecretPatterns: gateState.policy.customSecretPatterns,
          includeSecrets: false,
        });
        const lines = result.matches.map((m) => `${m.file}:${m.line}: ${m.text.trim()}`);
        const footer = result.skippedSecretFiles.length > 0
          ? `\n\n[Skipped ${result.skippedSecretFiles.length} protected secret file(s)]`
          : '';
        return finalize({ status: 'allowed', text: (lines.length ? lines.join('\n') : `No matches found for "${query}".`) + footer });
      }

      case 'find_files': {
        const pattern = String(args.pattern ?? '*');
        const matches = findFilesByGlob(
          rootDir,
          pattern,
          gateState.policy.ignoredDirectories,
          gateState.policy.customSecretPatterns
        );
        return finalize({ status: 'allowed', text: serializeJson(matches), compressed: opt.enabled && opt.compactJson });
      }

      case 'get_file_outline': {
        const reqPath = String(args.path ?? '');
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const auth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!auth.allowed) {
            return finalize({ status: auth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: auth.message || 'Denied.', errorMessage: auth.message, includeAgentMd: false });
          }
        }
        const content = fs.readFileSync(safe.absolutePath, 'utf8');
        const symbols = extractOutline(content, safe.relativePath);
        return finalize({
          status: safe.status,
          rawTokensOverride: estimateTokens(content),
          compressed: true,
          text: serializeJson({ file: safe.relativePath, totalLines: countLines(content), symbols }),
        });
      }

      case 'read_dependencies': {
        const manifests = ['package.json', 'pyproject.toml', 'requirements.txt', 'Cargo.toml', 'go.mod'];
        const found: Record<string, string> = {};
        for (const m of manifests) {
          const full = path.join(rootDir, m);
          if (fs.existsSync(full)) found[m] = fs.readFileSync(full, 'utf8');
        }
        const output = Object.keys(found).length > 0
          ? Object.entries(found).map(([name, bodyText]) => `### ${name}\n${bodyText}`).join('\n\n')
          : 'No standard dependency manifest found at project root.';
        return finalize({ status: 'allowed', text: output });
      }

      case 'read_git_info': {
        if (gateState.policy.permissions.git_read === 'deny' || !gateState.policy.gitReadEnabled) {
          return finalize({ status: 'blocked', isError: true, text: 'Read-only git commands are disabled in Settings.', errorMessage: 'Git disabled' });
        }
        const subcommand = String(args.subcommand ?? 'status');
        const extraArgs = Array.isArray(args.args) ? args.args.map(String) : [];
        const gitRes = await runSafeGitCommand(rootDir, subcommand, extraArgs);
        if (!gitRes.ok) return finalize({ status: 'error', isError: true, text: gitRes.error, errorMessage: gitRes.error });
        return finalize({ status: 'allowed', text: `$ ${gitRes.command}\n\n${gitRes.output}` });
      }

      case 'run_read_command': {
        if (!gateState.policy.readOnlyCommandsEnabled) {
          return finalize({ status: 'blocked', isError: true, text: 'Read-only commands are disabled in Settings.', errorMessage: 'Commands disabled' });
        }
        const commandLine = String(args.command ?? '').trim();
        const check = validateReadCommand(commandLine, rootDir, gateState.policy.customSecretPatterns);
        if (!check.ok) {
          return finalize({ status: 'blocked', isError: true, text: check.error, errorMessage: check.error, includeAgentMd: false });
        }
        let redacted = false;
        let finalStatus: LogStatus = 'allowed';
        if (check.secretHits.length > 0) {
          const hit = check.secretHits[0];
          const auth = await authorizeSecretAccess({ logId, session, toolName, relativePath: hit.relativePath, inspection: hit.inspection });
          if (!auth.allowed) {
            return finalize({ status: auth.status, isError: true, secretDetected: true, secretReason: hit.inspection.reason, text: auth.message || 'Denied.', errorMessage: auth.message, includeAgentMd: false });
          }
          finalStatus = auth.status;
          redacted = auth.redacted;
        }
        const cmdRes = await runSafeReadCommand(rootDir, commandLine, gateState.policy.customSecretPatterns);
        if (!cmdRes.ok) return finalize({ status: 'error', isError: true, text: cmdRes.error, errorMessage: cmdRes.error });
        const out = redacted ? redactSecretContent(cmdRes.output, true) : cmdRes.output;
        return finalize({ status: finalStatus, secretDetected: check.secretHits.length > 0, redacted, text: `$ ${cmdRes.command}\n\n${out}` });
      }

      default:
        return finalize({
          status: 'error',
          isError: true,
          text: `Unknown MCP tool: "${toolName}".`,
          errorMessage: `Unknown tool: ${toolName}`,
          includeAgentMd: false,
        });
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unexpected server error';
    return finalize({ status: 'error', isError: true, text: msg, errorMessage: msg });
  }
}

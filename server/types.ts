export type SecretPolicyMode = 'ask' | 'redact' | 'block';

export type CapabilityCategory =
  | 'read'
  | 'write'
  | 'delete'
  | 'command'
  | 'git_read'
  | 'git_write'
  | 'external';

export type CapabilityMode = 'allow' | 'ask' | 'deny';

export type PermissionsMatrix = Record<CapabilityCategory, CapabilityMode>;

export type PermissionPreset = 'plan_only' | 'safe_agent' | 'fast_edit' | 'full_power';

export interface TokenOptimizerConfig {
  enabled: boolean;
  deduplicateReads: boolean;
  stripComments: boolean;
  collapseWhitespace: boolean;
  compactJson: boolean;
  compactCommandOutput: boolean;
  maxOutputTokens: number;
  sessionTokenBudget: number; // 0 = unlimited
}

export type LogStatus =
  | 'allowed'
  | 'awaiting_permission'
  | 'approved_once'
  | 'approved_redacted'
  | 'approved_session'
  | 'denied'
  | 'blocked'
  | 'error';

export type PermissionDecision = 'allow_once' | 'allow_redacted' | 'allow_session' | 'deny';

export interface SecretInspectionResult {
  isSecret: boolean;
  reason: string | null;
  matchedRule: string | null;
  riskLevel: 'none' | 'medium' | 'high' | 'critical';
  findingCount: number;
  findingLabels: string[];
}

export interface FileEntryNode {
  name: string;
  relativePath: string;
  type: 'file' | 'directory';
  sizeBytes: number;
  lineCount?: number;
  isSecret: boolean;
  secretReason?: string | null;
  isAgentFile?: boolean;
  isBinary?: boolean;
  children?: FileEntryNode[];
}

export interface FileChangeSnapshot {
  id: string;
  timestamp: string;
  sessionId: string;
  clientLabel: string;
  toolName: string;
  operation: 'create' | 'edit' | 'delete' | 'move' | 'mkdir';
  relativePath: string;
  targetPath?: string; // destination path for move/rename
  beforeExists: boolean;
  beforeContent: string | null;
  afterExists: boolean;
  afterContent: string | null;
  diff: string;
  linesAdded: number;
  linesRemoved: number;
  reverted: boolean;
  revertedAt?: string;
}

export interface SessionNote {
  id: string;
  key: string;
  content: string;
  updatedAt: string;
  updatedBy: string;
}

export interface McpLogEntry {
  id: string;
  timestamp: string;
  sessionId: string;
  clientLabel: string;
  transport: 'http' | 'sse' | 'simulator';
  method: string;
  toolName: string;
  category: CapabilityCategory | 'secret';
  targetPath?: string;
  args: Record<string, unknown>;
  status: LogStatus;
  durationMs: number;
  linesSent: number;
  bytesSent: number;
  rawTokens: number;
  estimatedTokens: number;
  tokensSaved: number;
  cacheHit: boolean;
  compressed: boolean;
  agentMdInjected: boolean;
  secretDetected: boolean;
  secretReason?: string | null;
  redacted: boolean;
  changeId?: string;
  diffPreview?: string;
  previewText: string;
  fullContent?: string;
  errorMessage?: string;
}

export interface PendingPermissionRequest {
  id: string;
  logId: string;
  createdAt: string;
  expiresAt: string;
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
  status: 'pending' | 'allowed_once' | 'allowed_redacted' | 'allowed_session' | 'denied' | 'expired';
  resolvedAt?: string;
}

export interface McpSessionInfo {
  id: string;
  clientLabel: string;
  createdAt: string;
  lastSeenAt: string;
  transport: 'http' | 'sse' | 'simulator';
  requestCount: number;
  linesSent: number;
  bytesSent: number;
  rawTokens: number;
  estimatedTokens: number;
  tokensSaved: number;
  cacheHits: number;
  agentMdSent: boolean;
  allowedSecrets: string[];
  allowedCategories: string[];
  allowedExternalPaths: string[];
  revoked: boolean;
}

export interface ServerPolicyConfig {
  secretPolicy: SecretPolicyMode;
  permissions: PermissionsMatrix;
  tokenOptimizer: TokenOptimizerConfig;
  autoInjectAgentMd: boolean;
  permissionTimeoutSeconds: number;
  maxFileBytes: number;
  maxSearchResults: number;
  requireBearerToken: boolean;
  customSecretPatterns: string[];
  ignoredDirectories: string[];
  readOnlyCommandsEnabled: boolean;
  gitReadEnabled: boolean;
}

export interface MountedProjectInfo {
  name: string;
  rootPath: string;
  hasAgentMd: boolean;
  agentFileName: string | null;
  fileCount: number;
  secretFileCount: number;
  totalLines: number;
  mountedAt: string;
}

export interface ServerStateSnapshot {
  serverRunning: boolean;
  listenHost: string;
  mainPort: number;
  dedicatedPort: number | null;
  dedicatedPortRunning: boolean;
  mcpHttpUrl: string;
  mcpSseUrl: string;
  bearerToken: string;
  project: MountedProjectInfo;
  recentProjects: { name: string; rootPath: string }[];
  policy: ServerPolicyConfig;
  sessions: McpSessionInfo[];
  pendingPermissions: PendingPermissionRequest[];
  permissionHistory: PendingPermissionRequest[];
  changes: FileChangeSnapshot[];
  notes: SessionNote[];
  logs: McpLogEntry[];
  metrics: {
    totalRequests: number;
    totalLinesSent: number;
    totalBytesSent: number;
    totalRawTokens: number;
    totalEstimatedTokens: number;
    totalTokensSaved: number;
    cacheHits: number;
    totalEdits: number;
    secretsGated: number;
    secretsDenied: number;
    agentMdInjections: number;
  };
}

export interface OutlineSymbol {
  line: number;
  endLine?: number;
  kind: 'function' | 'class' | 'interface' | 'type' | 'export' | 'route' | 'heading' | 'const';
  name: string;
}

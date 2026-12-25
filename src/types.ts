export type {
  CapabilityCategory,
  CapabilityMode,
  FileChangeSnapshot,
  FileEntryNode,
  LogStatus,
  McpLogEntry,
  McpSessionInfo,
  MountedProjectInfo,
  OutlineSymbol,
  PendingPermissionRequest,
  PermissionDecision,
  PermissionPreset,
  PermissionsMatrix,
  SecretInspectionResult,
  SecretPolicyMode,
  ServerPolicyConfig,
  ServerStateSnapshot,
  SessionNote,
  TokenOptimizerConfig,
} from '../server/types';

export type NavSection =
  | 'stream'
  | 'changes'
  | 'permissions'
  | 'files'
  | 'connect'
  | 'console'
  | 'settings';

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { SecretInspectionResult } from './types';

export interface SecretRule {
  id: string;
  label: string;
  risk: 'medium' | 'high' | 'critical';
  matchPath: (baseName: string, normalizedRelPath: string) => boolean;
}

export const BUILTIN_SECRET_RULES: SecretRule[] = [
  {
    id: 'env-file',
    label: 'Environment variable file (.env)',
    risk: 'high',
    matchPath: (base) => {
      const lower = base.toLowerCase();
      if (lower === '.env.example' || lower === '.env.sample' || lower === '.env.template') {
        return false;
      }
      return lower === '.env' || lower.startsWith('.env.');
    },
  },
  {
    id: 'private-key-ext',
    label: 'Private key or certificate bundle',
    risk: 'critical',
    matchPath: (base) => /\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk)$/i.test(base),
  },
  {
    id: 'ssh-key-name',
    label: 'SSH identity key',
    risk: 'critical',
    matchPath: (base, rel) =>
      /(^|\/)\.ssh\//i.test(rel) ||
      /^(id_rsa|id_dsa|id_ecdsa|id_ed25519)(\..+)?$/i.test(base),
  },
  {
    id: 'cloud-credentials',
    label: 'Cloud or registry credentials file',
    risk: 'critical',
    matchPath: (base, rel) => {
      const lower = base.toLowerCase();
      return (
        /(^|\/)\.aws\/(credentials|config)$/i.test(rel) ||
        /(^|\/)\.gnupg\//i.test(rel) ||
        lower === '.npmrc' ||
        lower === '.pypirc' ||
        lower === '.netrc' ||
        lower === '.dockercfg' ||
        lower === 'credentials.json' ||
        lower === 'secrets.json' ||
        lower === 'secrets.yaml' ||
        lower === 'secrets.yml' ||
        lower === 'secrets.toml' ||
        lower.startsWith('service-account') && lower.endsWith('.json') ||
        lower === 'kubeconfig' ||
        lower === 'wallet.dat'
      );
    },
  },
  {
    id: 'secret-keyword-file',
    label: 'Filename indicates secrets or private tokens',
    risk: 'medium',
    matchPath: (base) => {
      const lower = base.toLowerCase();
      if (lower.endsWith('.example') || lower.endsWith('.sample') || lower.endsWith('.md')) {
        return false;
      }
      return /(^|[._-])(secret|secrets|token|tokens|apikey|api_key|private_key|password|passwords|auth_key)([._-]|$)/i.test(lower);
    },
  },
];

const CONTENT_SECRET_PATTERNS: { label: string; regex: RegExp }[] = [
  { label: 'Private key header block', regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { label: 'AWS access key pattern', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'GitHub token pattern', regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/ },
  { label: 'API key prefix pattern', regex: /\bsk-[A-Za-z0-9_-]{20,}\b/ },
  { label: 'Database URI with credentials', regex: /\b(postgres|postgresql|mysql|mongodb(\+srv)?|redis):\/\/[^:\s/]+:[^@\s]+@/i },
  { label: 'Secret/token assignment', regex: /^\s*(?:export\s+)?[A-Z0-9_]*(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*\s*=\s*.+$/im },
];

export function globToRegExp(glob: string): RegExp {
  const escaped = glob
    .trim()
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '::DOUBLE_STAR::')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '.')
    .replace(/::DOUBLE_STAR::/g, '.*');
  return new RegExp(`(^|/)${escaped}$`, 'i');
}

export function normalizeRelativePath(inputPath: string): string {
  const unix = inputPath.replace(/\\/g, '/').trim();
  if (!unix || unix === '.') return '';
  return unix.replace(/^\/+/, '').replace(/\/+$/, '');
}

export function resolveSafePath(
  rootDir: string,
  requestedPath: string | undefined,
  options?: { mustExist?: boolean }
): { ok: true; absolutePath: string; relativePath: string } | { ok: false; error: string } {
  const normalizedRoot = path.resolve(rootDir);
  const raw = (requestedPath ?? '').trim();

  if (raw.includes('\0')) {
    return { ok: false, error: 'Invalid null byte in path.' };
  }

  const candidate = path.isAbsolute(raw)
    ? path.resolve(raw)
    : path.resolve(normalizedRoot, raw || '.');

  if (candidate !== normalizedRoot && !candidate.startsWith(normalizedRoot + path.sep)) {
    return { ok: false, error: `Access denied: path "${raw}" escapes the mounted project root.` };
  }

  if (options?.mustExist || fs.existsSync(candidate)) {
    try {
      const realRoot = fs.realpathSync(normalizedRoot);
      const realCandidate = fs.realpathSync(candidate);
      if (realCandidate !== realRoot && !realCandidate.startsWith(realRoot + path.sep)) {
        return { ok: false, error: `Access denied: symlink "${raw}" points outside the project root.` };
      }
      const rel = path.relative(realRoot, realCandidate).replace(/\\/g, '/');
      return { ok: true, absolutePath: realCandidate, relativePath: rel };
    } catch {
      if (options?.mustExist) {
        return { ok: false, error: `Path not found: "${raw}".` };
      }
    }
  }

  const rel = path.relative(normalizedRoot, candidate).replace(/\\/g, '/');
  return { ok: true, absolutePath: candidate, relativePath: rel };
}

export function resolveExternalPath(
  rootDir: string,
  requestedPath: string | undefined,
  options?: { mustExist?: boolean }
): { ok: true; absolutePath: string; displayPath: string } | { ok: false; error: string } {
  const raw = (requestedPath ?? '').trim();
  if (!raw) {
    return { ok: false, error: 'Path cannot be empty.' };
  }
  if (raw.includes('\0')) {
    return { ok: false, error: 'Invalid null byte in path.' };
  }

  let expanded = raw;
  if (raw === '~') {
    expanded = os.homedir();
  } else if (raw.startsWith('~/') || raw.startsWith('~\\')) {
    expanded = path.join(os.homedir(), raw.slice(2));
  }

  const candidate = path.isAbsolute(expanded)
    ? path.resolve(expanded)
    : path.resolve(path.resolve(rootDir), expanded);

  if (options?.mustExist || fs.existsSync(candidate)) {
    try {
      const realCandidate = fs.realpathSync(candidate);
      return { ok: true, absolutePath: realCandidate, displayPath: realCandidate };
    } catch {
      if (options?.mustExist) {
        return { ok: false, error: `External path not found: "${raw}".` };
      }
    }
  }

  // Canonicalize the nearest existing ancestor directory so symlinked parents resolve cleanly.
  const tailParts: string[] = [];
  let cursor = candidate;
  while (!fs.existsSync(cursor)) {
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    tailParts.unshift(path.basename(cursor));
    cursor = parent;
  }

  try {
    const realAncestor = fs.existsSync(cursor) ? fs.realpathSync(cursor) : cursor;
    const canonical = tailParts.length > 0 ? path.join(realAncestor, ...tailParts) : realAncestor;
    return { ok: true, absolutePath: canonical, displayPath: canonical };
  } catch {
    return { ok: true, absolutePath: candidate, displayPath: candidate };
  }
}

export function inspectPathForSecrets(
  relativePath: string,
  customPatterns: string[] = []
): SecretInspectionResult {
  const normalized = normalizeRelativePath(relativePath);
  if (!normalized) {
    return {
      isSecret: false,
      reason: null,
      matchedRule: null,
      riskLevel: 'none',
      findingCount: 0,
      findingLabels: [],
    };
  }

  const baseName = path.posix.basename(normalized);

  for (const rule of BUILTIN_SECRET_RULES) {
    if (rule.matchPath(baseName, normalized)) {
      return {
        isSecret: true,
        reason: rule.label,
        matchedRule: rule.id,
        riskLevel: rule.risk,
        findingCount: 1,
        findingLabels: [rule.label],
      };
    }
  }

  for (const pattern of customPatterns) {
    const trimmed = pattern.trim();
    if (!trimmed) continue;
    try {
      const regex = globToRegExp(trimmed);
      if (regex.test(normalized) || regex.test(baseName)) {
        return {
          isSecret: true,
          reason: `Matched custom secret rule "${trimmed}"`,
          matchedRule: `custom:${trimmed}`,
          riskLevel: 'high',
          findingCount: 1,
          findingLabels: [`Custom pattern: ${trimmed}`],
        };
      }
    } catch {
      // Ignore invalid custom glob patterns
    }
  }

  return {
    isSecret: false,
    reason: null,
    matchedRule: null,
    riskLevel: 'none',
    findingCount: 0,
    findingLabels: [],
  };
}

export function scanContentForSecrets(content: string): {
  hasSensitiveContent: boolean;
  labels: string[];
} {
  const labels: string[] = [];
  for (const pattern of CONTENT_SECRET_PATTERNS) {
    if (pattern.regex.test(content)) {
      labels.push(pattern.label);
    }
  }
  return {
    hasSensitiveContent: labels.length > 0,
    labels,
  };
}

export function redactSecretContent(content: string, isEnvLike: boolean): string {
  let out = content.replace(
    /-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----[\s\S]*?-----END \1-----/g,
    '-----BEGIN $1-----\n[REDACTED BY MINTGATE]\n-----END $1-----'
  );

  out = out.replace(/\b(AKIA[0-9A-Z]{4})[0-9A-Z]{12}\b/g, '$1••••••••••••');
  out = out.replace(/\b(gh[pousr]_)[A-Za-z0-9_]{16,}\b/g, '$1••••••••••••••••');
  out = out.replace(/\b(sk-[A-Za-z0-9_-]{4})[A-Za-z0-9_-]{12,}\b/g, '$1••••••••••••••••');
  out = out.replace(
    /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:)[^@\s]+(@)/gi,
    '$1••••••••$2'
  );

  if (isEnvLike) {
    out = out
      .split(/\r?\n/)
      .map((line) => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) return line;
        const match = line.match(/^(\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)(.+)$/);
        if (!match) return line;
        const [, prefix, key, rawVal] = match;
        const unquoted = rawVal.trim().replace(/^['"]|['"]$/g, '');
        if (!unquoted) return line;
        // Preserve clearly harmless runtime flags
        if (/^(NODE_ENV|PORT|HOST|LOG_LEVEL|APP_MODE|TZ|DEBUG)$/i.test(key)) {
          return line;
        }
        return `${prefix}••••••••[REDACTED]`;
      })
      .join('\n');
  } else {
    out = out.replace(
      /^(\s*(?:export\s+)?[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*\s*[:=]\s*['"]?)([^'"\s\r\n]+)(['"]?)/gim,
      '$1••••••••[REDACTED]$3'
    );
  }

  return out;
}

export const ALLOWED_READ_COMMANDS = new Set([
  'cat',
  'head',
  'tail',
  'wc',
  'grep',
  'ls',
  'find',
  'stat',
  'file',
  'du',
  'diff',
  'pwd',
  'tree',
]);

const FORBIDDEN_FIND_FLAGS = new Set(['-exec', '-execdir', '-ok', '-okdir', '-delete', '-fprint', '-fprintf', '-fls']);

export function tokenizeCommandArgs(commandLine: string): { ok: true; tokens: string[] } | { ok: false; error: string } {
  const tokens: string[] = [];
  let current = '';
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < commandLine.length; i++) {
    const ch = commandLine[i];
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '"') {
        inDouble = false;
      } else if (ch === '\\' && i + 1 < commandLine.length) {
        current += commandLine[++i];
      } else {
        current += ch;
      }
      continue;
    }

    if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === '\\' && i + 1 < commandLine.length) {
      current += commandLine[++i];
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
    } else if (';|&><`$'.includes(ch)) {
      return {
        ok: false,
        error: `Shell operator "${ch}" is blocked. Only single read-only commands are permitted.`,
      };
    } else {
      current += ch;
    }
  }

  if (inSingle || inDouble) {
    return { ok: false, error: 'Unclosed quote in command.' };
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  if (tokens.length === 0) {
    return { ok: false, error: 'Empty command.' };
  }
  return { ok: true, tokens };
}

export function validateReadCommand(
  commandLine: string,
  rootDir: string,
  customSecretPatterns: string[] = []
):
  | {
      ok: true;
      cmd: string;
      args: string[];
      referencedPaths: string[];
      secretHits: { relativePath: string; inspection: SecretInspectionResult }[];
    }
  | { ok: false; error: string } {
  const tokenized = tokenizeCommandArgs(commandLine);
  if (!tokenized.ok) return tokenized;

  const [rawCmd, ...args] = tokenized.tokens;
  const cmd = path.basename(rawCmd).toLowerCase();

  if (rawCmd.includes('/') || !ALLOWED_READ_COMMANDS.has(cmd)) {
    return {
      ok: false,
      error: `Command "${rawCmd}" is not in the read-only allowlist (${Array.from(ALLOWED_READ_COMMANDS).join(', ')}).`,
    };
  }

  const referencedPaths: string[] = [];
  const secretHits: { relativePath: string; inspection: SecretInspectionResult }[] = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (cmd === 'find' && FORBIDDEN_FIND_FLAGS.has(arg)) {
      return { ok: false, error: `Flag "${arg}" is blocked for read-only safety.` };
    }
    if (arg === '--ext-diff' || arg === '--textconv' || arg === '--filter') {
      return { ok: false, error: `Flag "${arg}" is blocked for read-only safety.` };
    }
    // Skip flags except check blocked flags
    if (arg.startsWith('-')) {
      if (cmd === 'grep' && (arg === '-f' || arg === '--file' || arg.startsWith('--file=') || /^-.*f/.test(arg) && !arg.startsWith('--'))) {
        return { ok: false, error: 'Flag "-f/--file" is blocked on grep for secret-file protection.' };
      }
      if ((cmd === 'head' || cmd === 'tail') && arg === '-f') {
        return { ok: false, error: 'Follow mode (-f) is disabled for bounded read-only execution.' };
      }
      if (arg === '--follow') {
        return { ok: false, error: 'Follow mode (--follow) is disabled.' };
      }
      continue;
    }

    // For grep, skip pattern argument after -e/--regexp, or the first positional pattern
    if (cmd === 'grep') {
      if (i > 0 && (args[i - 1] === '-e' || args[i - 1] === '--regexp')) {
        continue;
      }
      if (referencedPaths.length === 0 && !args.slice(0, i).some((a) => a === '-e' || a === '--regexp')) {
        const hasEarlierNonFlag = args.slice(0, i).some((a) => !a.startsWith('-'));
        if (!hasEarlierNonFlag) {
          continue;
        }
      }
    }

    // For find, skip predicate values after flags like -name, -iname, -type, -maxdepth
    if (cmd === 'find' && i > 0) {
      const prev = args[i - 1];
      if (['-name', '-iname', '-path', '-ipath', '-type', '-maxdepth', '-mindepth', '-size', '-regex'].includes(prev)) {
        continue;
      }
    }

    // Validate path confinement
    const resolved = resolveSafePath(rootDir, arg, { mustExist: false });
    if (!resolved.ok) {
      return { ok: false, error: resolved.error };
    }

    referencedPaths.push(resolved.relativePath);
    const inspection = inspectPathForSecrets(resolved.relativePath, customSecretPatterns);
    if (inspection.isSecret) {
      secretHits.push({ relativePath: resolved.relativePath, inspection });
    }
  }

  return { ok: true, cmd, args, referencedPaths, secretHits };
}

export const ALLOWED_GIT_SUBCOMMANDS = new Set([
  'status',
  'log',
  'diff',
  'branch',
  'show',
  'blame',
  'rev-parse',
  'tag',
]);

export function validateGitArgs(
  subcommand: string,
  extraArgs: string[] = []
): { ok: true; args: string[] } | { ok: false; error: string } {
  const sub = subcommand.trim().toLowerCase();
  if (!ALLOWED_GIT_SUBCOMMANDS.has(sub)) {
    return {
      ok: false,
      error: `Git subcommand "${subcommand}" is not allowed. Permitted: ${Array.from(ALLOWED_GIT_SUBCOMMANDS).join(', ')}.`,
    };
  }

  const safeExtras: string[] = [];
  for (const arg of extraArgs) {
    if (
      arg === '--ext-diff' ||
      arg === '--textconv' ||
      arg === '--exec' ||
      arg.startsWith('--upload-pack') ||
      arg.startsWith('--receive-pack') ||
      arg.startsWith('--output') ||
      arg === '-D' ||
      arg === '-d' ||
      arg === '-m' ||
      arg === '-M' ||
      arg === '-c' ||
      arg === '-C'
    ) {
      return { ok: false, error: `Git flag "${arg}" is blocked in read-only mode.` };
    }
    if (arg.startsWith('..') || arg.includes('/../')) {
      return { ok: false, error: `Unsafe path traversal argument "${arg}".` };
    }
    safeExtras.push(arg);
  }

  const prefix: string[] = [];
  if (sub === 'diff' || sub === 'show') {
    prefix.push('--no-ext-diff', '--no-textconv');
  }
  if (sub === 'log' && !safeExtras.some((a) => a.startsWith('-n') || a === '--max-count')) {
    safeExtras.push('-n', '20');
  }
  if (sub === 'status' && !safeExtras.includes('--porcelain') && !safeExtras.includes('-s')) {
    safeExtras.push('-s');
  }
  if (sub === 'branch' && !safeExtras.includes('--list')) {
    safeExtras.push('--list');
  }

  return { ok: true, args: [sub, ...prefix, ...safeExtras] };
}

export function estimateTokens(text: string): number {
  if (!text) return 0;
  return Math.max(1, Math.ceil(text.length / 4));
}

export function countLines(text: string): number {
  if (!text) return 0;
  return text.split(/\r?\n/).length;
}

const CATASTROPHIC_COMMAND_PATTERNS: { label: string; regex: RegExp }[] = [
  { label: 'Privilege escalation (sudo/su)', regex: /(^|[;&|\s])(sudo|su|doas|pkexec)\b/i },
  { label: 'Destructive filesystem wipe', regex: /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+(\/|~|\$HOME|\*)(\s|$)/i },
  { label: 'Disk format or raw write (mkfs/dd/fdisk)', regex: /\b(mkfs|fdisk|parted|wipefs|shred|dd\s+if=)\b/i },
  { label: 'System power or init control', regex: /\b(shutdown|reboot|poweroff|halt|init\s+[06]|systemctl\s+(poweroff|reboot|halt))\b/i },
  { label: 'Piped remote script execution', regex: /\b(curl|wget)\b.*\|\s*(sh|bash|zsh|python|node)\b/i },
  { label: 'Fork bomb pattern', regex: /:\(\)\s*\{.*:\s*\|\s*:/ },
  { label: 'Global permission wipe', regex: /\bchmod\s+(-R\s+)?777\s+\/(\s|$)/i },
];

export function validateWriteCommand(commandLine: string): { ok: true; command: string } | { ok: false; error: string } {
  const trimmed = commandLine.trim();
  if (!trimmed) {
    return { ok: false, error: 'Command cannot be empty.' };
  }
  if (trimmed.length > 600) {
    return { ok: false, error: 'Command exceeds maximum allowed length (600 chars).' };
  }
  for (const rule of CATASTROPHIC_COMMAND_PATTERNS) {
    if (rule.regex.test(trimmed)) {
      return { ok: false, error: `Command blocked by safety guard: ${rule.label}.` };
    }
  }
  return { ok: true, command: trimmed };
}

export const ALLOWED_GIT_WRITE_SUBCOMMANDS = new Set([
  'add',
  'commit',
  'stash',
  'checkout',
  'switch',
  'restore',
  'reset',
]);

export function validateGitWriteArgs(
  subcommand: string,
  extraArgs: string[] = []
): { ok: true; args: string[] } | { ok: false; error: string } {
  const sub = subcommand.trim().toLowerCase();
  if (!ALLOWED_GIT_WRITE_SUBCOMMANDS.has(sub)) {
    return {
      ok: false,
      error: `Git write subcommand "${subcommand}" is not allowed. Permitted: ${Array.from(ALLOWED_GIT_WRITE_SUBCOMMANDS).join(', ')}.`,
    };
  }
  for (const arg of extraArgs) {
    if (arg === '--hard' || arg === '--force' || arg === '-f' || arg === '--no-verify') {
      return { ok: false, error: `Git flag "${arg}" is blocked by MintGate safety policy.` };
    }
    if (arg.startsWith('..') || arg.includes('/../')) {
      return { ok: false, error: `Unsafe path traversal argument "${arg}".` };
    }
  }
  return { ok: true, args: [sub, ...extraArgs] };
}

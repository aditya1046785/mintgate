import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  globToRegExp,
  inspectPathForSecrets,
  resolveSafePath,
  validateGitArgs,
  validateReadCommand,
} from './security';
import type { FileEntryNode, OutlineSymbol } from './types';

const execFileAsync = promisify(execFile);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff',
  '.pdf', '.zip', '.tar', '.gz', '.bz2', '.7z', '.xz',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.mp3', '.mp4', '.mov', '.avi', '.mkv', '.wav', '.ogg', '.webm',
  '.so', '.dll', '.dylib', '.exe', '.bin', '.o', '.a', '.pyc', '.class', '.wasm',
  '.sqlite', '.db',
]);

export function isBinaryExtension(filePath: string): boolean {
  return BINARY_EXTENSIONS.has(path.extname(filePath).toLowerCase());
}

export function findAgentInstructionFile(rootDir: string): string | null {
  const candidates = ['AGENT.md', 'AGENTS.md', 'CLAUDE.md', '.agent.md', 'docs/AGENT.md'];
  for (const name of candidates) {
    const full = path.join(rootDir, name);
    if (fs.existsSync(full) && fs.statSync(full).isFile()) {
      return name;
    }
  }
  return null;
}

export function compileIgnoreMatchers(ignoredPatterns: string[]): Array<(name: string, relPath: string) => boolean> {
  const matchers: Array<(name: string, relPath: string) => boolean> = [];
  for (const raw of ignoredPatterns) {
    const pattern = raw.trim();
    if (!pattern) continue;
    if (pattern === '.*') {
      matchers.push((name) => name.startsWith('.'));
      continue;
    }
    const hasGlob = /[*?]/.test(pattern);
    if (hasGlob) {
      try {
        const re = globToRegExp(pattern);
        matchers.push((name, relPath) => re.test(name) || re.test(relPath));
      } catch {
        // Ignore invalid glob pattern
      }
      continue;
    }
    matchers.push((name, relPath) => name === pattern || relPath === pattern || relPath.startsWith(`${pattern}/`));
  }
  return matchers;
}

export function isIgnoredEntry(
  name: string,
  relPath: string,
  matchers: Array<(name: string, relPath: string) => boolean>
): boolean {
  return matchers.some((fn) => fn(name, relPath));
}

export function buildFileTree(
  rootDir: string,
  options: {
    relativeDir?: string;
    maxDepth?: number;
    ignoredDirs: string[];
    customSecretPatterns: string[];
    includeStats?: boolean;
  }
): FileEntryNode[] {
  const resolved = resolveSafePath(rootDir, options.relativeDir || '.', { mustExist: true });
  if (!resolved.ok) return [];

  const ignoreMatchers = compileIgnoreMatchers(options.ignoredDirs);
  const maxDepth = options.maxDepth ?? 4;

  // If caller explicitly targets an ignored subdirectory (e.g. ".pgdata/base"), skip it.
  if (resolved.relativePath) {
    const parts = resolved.relativePath.split('/').filter(Boolean);
    let running = '';
    for (const part of parts) {
      running = running ? `${running}/${part}` : part;
      if (isIgnoredEntry(part, running, ignoreMatchers)) {
        return [];
      }
    }
  }

  const walk = (absDir: string, depth: number): FileEntryNode[] => {
    if (depth > maxDepth) return [];
    let dirents: fs.Dirent[];
    try {
      dirents = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return [];
    }

    const sorted = dirents.sort((a, b) => {
      if (a.isDirectory() && !b.isDirectory()) return -1;
      if (!a.isDirectory() && b.isDirectory()) return 1;
      return a.name.localeCompare(b.name);
    });

    const nodes: FileEntryNode[] = [];
    for (const entry of sorted) {
      const absChild = path.join(absDir, entry.name);
      const relChild = path.relative(rootDir, absChild).replace(/\\/g, '/');

      if (isIgnoredEntry(entry.name, relChild, ignoreMatchers)) {
        continue;
      }

      // Prevent following symlinks outside project root
      if (entry.isSymbolicLink()) {
        const safeCheck = resolveSafePath(rootDir, relChild, { mustExist: true });
        if (!safeCheck.ok) continue;
      }

      let stat: fs.Stats;
      try {
        stat = fs.statSync(absChild);
      } catch {
        continue;
      }

      const secret = inspectPathForSecrets(relChild, options.customSecretPatterns);

      if (stat.isDirectory()) {
        nodes.push({
          name: entry.name,
          relativePath: relChild,
          type: 'directory',
          sizeBytes: 0,
          isSecret: secret.isSecret,
          secretReason: secret.reason,
          children: depth < maxDepth ? walk(absChild, depth + 1) : [],
        });
      } else {
        const binary = isBinaryExtension(entry.name);
        let lineCount: number | undefined;
        if (options.includeStats && !binary && !secret.isSecret && stat.size < 256_000) {
          try {
            const raw = fs.readFileSync(absChild, 'utf8');
            lineCount = raw ? raw.split(/\r?\n/).length : 0;
          } catch {
            lineCount = undefined;
          }
        }
        nodes.push({
          name: entry.name,
          relativePath: relChild,
          type: 'file',
          sizeBytes: stat.size,
          lineCount,
          isSecret: secret.isSecret,
          secretReason: secret.reason,
          isAgentFile: /^(AGENT|AGENTS|CLAUDE)\.md$/i.test(entry.name),
          isBinary: binary,
        });
      }
    }
    return nodes;
  };

  return walk(resolved.absolutePath, 1);
}

export function flattenFiles(nodes: FileEntryNode[]): FileEntryNode[] {
  const result: FileEntryNode[] = [];
  const visit = (list: FileEntryNode[]) => {
    for (const node of list) {
      if (node.type === 'file') {
        result.push(node);
      } else if (node.children) {
        visit(node.children);
      }
    }
  };
  visit(nodes);
  return result;
}

export function extractOutline(content: string, filePath: string): OutlineSymbol[] {
  const ext = path.extname(filePath).toLowerCase();
  const lines = content.split(/\r?\n/);
  const symbols: OutlineSymbol[] = [];

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const line = lines[i];

    if (ext === '.md' || ext === '.mdx') {
      const m = line.match(/^(#{1,4})\s+(.+?)\s*$/);
      if (m) {
        symbols.push({ line: lineNum, kind: 'heading', name: `${m[1]} ${m[2]}` });
      }
      continue;
    }

    if (ext === '.py') {
      const cls = line.match(/^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)/);
      if (cls) {
        symbols.push({ line: lineNum, kind: 'class', name: cls[1] });
        continue;
      }
      const fn = line.match(/^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
      if (fn) {
        symbols.push({ line: lineNum, kind: 'function', name: fn[1] });
      }
      continue;
    }

    // TS / JS / TSX / JSX / Go / Rust
    const route = line.match(/\b(?:app|router)\.(get|post|put|patch|delete|use)\s*\(\s*['"`]([^'"`]+)['"`]/i);
    if (route) {
      symbols.push({ line: lineNum, kind: 'route', name: `${route[1].toUpperCase()} ${route[2]}` });
      continue;
    }

    const iface = line.match(/^\s*(?:export\s+)?interface\s+([A-Za-z_][A-Za-z0-9_]*)/);
    if (iface) {
      symbols.push({ line: lineNum, kind: 'interface', name: iface[1] });
      continue;
    }

    const typeDef = line.match(/^\s*(?:export\s+)?type\s+([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    if (typeDef) {
      symbols.push({ line: lineNum, kind: 'type', name: typeDef[1] });
      continue;
    }

    const cls = line.match(/^\s*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_][A-Za-z0-9_]*)/);
    if (cls) {
      symbols.push({ line: lineNum, kind: 'class', name: cls[1] });
      continue;
    }

    const fn = line.match(/^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
    if (fn) {
      symbols.push({ line: lineNum, kind: 'function', name: fn[1] });
      continue;
    }

    const goFn = line.match(/^func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
    if (goFn) {
      symbols.push({ line: lineNum, kind: 'function', name: goFn[1] });
      continue;
    }

    const rustFn = line.match(/^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)/);
    if (rustFn) {
      symbols.push({ line: lineNum, kind: 'function', name: rustFn[1] });
      continue;
    }

    const exportConst = line.match(/^\s*export\s+(?:const|let)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    if (exportConst) {
      symbols.push({ line: lineNum, kind: 'const', name: exportConst[1] });
      continue;
    }
  }

  return symbols;
}

export function formatNumberedLines(
  content: string,
  startLine?: number,
  endLine?: number
): { text: string; lineCount: number; startLine: number; endLine: number; totalLines: number } {
  const allLines = content.split(/\r?\n/);
  const totalLines = allLines.length;
  const start = Math.max(1, startLine ?? 1);
  const end = Math.min(totalLines, endLine ?? totalLines);
  const slice = allLines.slice(start - 1, Math.max(start - 1, end));
  const padWidth = String(end).length;

  const numbered = slice.map((line, idx) => {
    const ln = String(start + idx).padStart(padWidth, ' ');
    return `${ln} | ${line}`;
  });

  return {
    text: numbered.join('\n'),
    lineCount: slice.length,
    startLine: start,
    endLine: Math.max(start, end),
    totalLines,
  };
}

export function searchInProject(
  rootDir: string,
  query: string,
  options: {
    regex?: boolean;
    caseSensitive?: boolean;
    filePattern?: string;
    maxResults: number;
    ignoredDirs: string[];
    customSecretPatterns: string[];
    includeSecrets?: boolean;
  }
): {
  matches: { file: string; line: number; text: string }[];
  skippedSecretFiles: string[];
  truncated: boolean;
} {
  const tree = buildFileTree(rootDir, {
    maxDepth: 8,
    ignoredDirs: options.ignoredDirs,
    customSecretPatterns: options.customSecretPatterns,
    includeStats: false,
  });
  const files = flattenFiles(tree);
  const matches: { file: string; line: number; text: string }[] = [];
  const skippedSecretFiles: string[] = [];

  const fileRegex = options.filePattern ? globToRegExp(options.filePattern) : null;
  let searchRegex: RegExp;
  try {
    const flags = options.caseSensitive ? '' : 'i';
    const source = options.regex ? query : query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    searchRegex = new RegExp(source, flags);
  } catch {
    throw new Error(`Invalid regular expression: "${query}"`);
  }

  let truncated = false;
  for (const file of files) {
    if (file.isBinary || file.sizeBytes > 1_000_000) continue;
    if (fileRegex && !fileRegex.test(file.relativePath) && !fileRegex.test(file.name)) continue;

    if (file.isSecret && !options.includeSecrets) {
      skippedSecretFiles.push(file.relativePath);
      continue;
    }

    const fullPath = path.join(rootDir, file.relativePath);
    let content: string;
    try {
      content = fs.readFileSync(fullPath, 'utf8');
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      if (searchRegex.test(lines[i])) {
        matches.push({
          file: file.relativePath,
          line: i + 1,
          text: lines[i].slice(0, 260),
        });
        if (matches.length >= options.maxResults) {
          truncated = true;
          return { matches, skippedSecretFiles, truncated };
        }
      }
    }
  }

  return { matches, skippedSecretFiles, truncated };
}

export function findFilesByGlob(
  rootDir: string,
  pattern: string,
  ignoredDirs: string[],
  customSecretPatterns: string[]
): { relativePath: string; sizeBytes: number; isSecret: boolean }[] {
  const tree = buildFileTree(rootDir, {
    maxDepth: 10,
    ignoredDirs,
    customSecretPatterns,
    includeStats: false,
  });
  const regex = globToRegExp(pattern || '*');
  return flattenFiles(tree)
    .filter((f) => regex.test(f.relativePath) || regex.test(f.name))
    .slice(0, 200)
    .map((f) => ({
      relativePath: f.relativePath,
      sizeBytes: f.sizeBytes,
      isSecret: f.isSecret,
    }));
}

export function detectProjectSummary(
  rootDir: string,
  ignoredDirs: string[],
  customSecretPatterns: string[]
) {
  const tree = buildFileTree(rootDir, {
    maxDepth: 6,
    ignoredDirs,
    customSecretPatterns,
    includeStats: true,
  });
  const files = flattenFiles(tree);
  const extCounts: Record<string, number> = {};
  let totalLines = 0;
  let secretFileCount = 0;

  for (const f of files) {
    const ext = path.extname(f.name).toLowerCase() || '(no ext)';
    extCounts[ext] = (extCounts[ext] ?? 0) + 1;
    totalLines += f.lineCount ?? 0;
    if (f.isSecret) secretFileCount += 1;
  }

  const stackHints: string[] = [];
  const has = (name: string) => files.some((f) => f.relativePath === name || f.name === name);
  if (has('package.json')) stackHints.push('Node.js / JavaScript');
  if (has('tsconfig.json')) stackHints.push('TypeScript');
  if (has('pyproject.toml') || has('requirements.txt')) stackHints.push('Python');
  if (has('Cargo.toml')) stackHints.push('Rust');
  if (has('go.mod')) stackHints.push('Go');
  if (has('Dockerfile')) stackHints.push('Docker');

  const agentFileName = findAgentInstructionFile(rootDir);
  const topExtensions = Object.entries(extCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([ext, count]) => ({ ext, count }));

  return {
    name: path.basename(rootDir),
    rootPath: rootDir,
    fileCount: files.length,
    secretFileCount,
    totalLines,
    agentFileName,
    stackHints,
    topExtensions,
    topLevelEntries: tree.map((n) => ({
      name: n.name,
      type: n.type,
      isSecret: n.isSecret,
      sizeBytes: n.sizeBytes,
    })),
  };
}

export async function runSafeReadCommand(
  rootDir: string,
  commandLine: string,
  customSecretPatterns: string[]
): Promise<{ ok: true; output: string; command: string } | { ok: false; error: string }> {
  const check = validateReadCommand(commandLine, rootDir, customSecretPatterns);
  if (!check.ok) {
    return { ok: false, error: check.error };
  }

  try {
    const { stdout, stderr } = await execFileAsync(check.cmd, check.args, {
      cwd: rootDir,
      timeout: 8000,
      maxBuffer: 1024 * 1024,
      shell: false,
    });
    const combined = (stdout || '') + (stderr ? `\n[stderr]\n${stderr}` : '');
    return { ok: true, output: combined || '(no output)', command: `${check.cmd} ${check.args.join(' ')}`.trim() };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Command failed';
    return { ok: false, error: message };
  }
}

export async function runSafeGitCommand(
  rootDir: string,
  subcommand: string,
  extraArgs: string[] = []
): Promise<{ ok: true; output: string; command: string } | { ok: false; error: string }> {
  const check = validateGitArgs(subcommand, extraArgs);
  if (!check.ok) {
    return { ok: false, error: check.error };
  }

  try {
    const { stdout, stderr } = await execFileAsync('git', check.args, {
      cwd: rootDir,
      timeout: 8000,
      maxBuffer: 1024 * 1024,
      shell: false,
    });
    const combined = (stdout || '') + (stderr ? `\n${stderr}` : '');
    return { ok: true, output: combined || '(clean / empty output)', command: `git ${check.args.join(' ')}` };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Git command failed';
    if (/not a git repository/i.test(message)) {
      return { ok: false, error: 'The mounted project folder is not a Git repository.' };
    }
    return { ok: false, error: message };
  }
}

export interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export const MCP_TOOLS: ToolDefinition[] = [
  {
    name: 'get_project_overview',
    description: 'Returns project structure summary, detected tech stack, file counts, total line counts, and AGENT.md availability.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'get_agent_context',
    description: 'Reads the project AGENT.md / AGENTS.md instructions and README.md context.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'list_directory',
    description: 'Lists files and subdirectories inside the mounted project (read-only).',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Relative directory path inside project (default: ".").' },
        depth: { type: 'number', description: 'Recursion depth (1-6, default: 3).' },
      },
    },
  },
  {
    name: 'read_file',
    description: 'Reads a file with line numbers and optional line range. Secret files pause for human permission.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Relative path to the file inside the mounted project.' },
        start_line: { type: 'number', description: 'Optional 1-indexed start line.' },
        end_line: { type: 'number', description: 'Optional 1-indexed end line.' },
        force: { type: 'boolean', description: 'Bypass session dedup cache and return full content.' },
      },
      required: ['path'],
    },
  },
  {
    name: 'read_multiple_files',
    description: 'Reads several files (or specific line ranges) in one call for batch plan-mode context gathering.',
    inputSchema: {
      type: 'object',
      properties: {
        paths: {
          type: 'array',
          items: {
            oneOf: [
              { type: 'string', description: 'Relative file path.' },
              {
                type: 'object',
                properties: {
                  path: { type: 'string', description: 'Relative file path.' },
                  start_line: { type: 'number', description: 'Optional 1-indexed start line.' },
                  end_line: { type: 'number', description: 'Optional 1-indexed end line.' },
                },
                required: ['path'],
              },
            ],
          },
          description: 'Array of relative file paths or { path, start_line, end_line } range objects to read.',
        },
      },
      required: ['paths'],
    },
  },
  {
    name: 'search_code',
    description: 'Searches across non-binary project source files using literal text or regex. Skips secret files by default.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Text or regex pattern to search for.' },
        regex: { type: 'boolean', description: 'Interpret query as a regular expression.' },
        case_sensitive: { type: 'boolean', description: 'Match case sensitively.' },
        file_pattern: { type: 'string', description: 'Optional glob filter such as "*.ts" or "src/**".' },
      },
      required: ['query'],
    },
  },
  {
    name: 'find_files',
    description: 'Finds files matching a glob pattern (e.g. "*.ts", "src/**/*.tsx").',
    inputSchema: {
      type: 'object',
      properties: {
        pattern: { type: 'string', description: 'Glob pattern to match file paths.' },
      },
      required: ['pattern'],
    },
  },
  {
    name: 'get_file_outline',
    description: 'Extracts functions, classes, interfaces, types, Express routes, and markdown headings with exact line numbers.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Relative path to the source file.' },
      },
      required: ['path'],
    },
  },
  {
    name: 'read_dependencies',
    description: 'Reads project dependency manifests (package.json, pyproject.toml, requirements.txt, Cargo.toml, go.mod).',
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
  {
    name: 'read_git_info',
    description: 'Runs strictly read-only git inspection commands (status, log, diff, branch, show, blame, tag).',
    inputSchema: {
      type: 'object',
      properties: {
        subcommand: { type: 'string', description: 'Read-only git subcommand: status | log | diff | branch | show | blame | tag.' },
        args: { type: 'array', items: { type: 'string' }, description: 'Optional safe extra arguments.' },
      },
      required: ['subcommand'],
    },
  },
  {
    name: 'run_read_command',
    description: 'Runs a single allowlisted read-only command (cat, head, tail, wc, grep, ls, find, stat, file, du, diff, pwd, tree) inside the project root without shell interpolation.',
    inputSchema: {
      type: 'object',
      properties: {
        command: { type: 'string', description: 'Read-only command line, e.g. "wc -l src/server.ts" or "ls -la src".' },
      },
      required: ['command'],
    },
  },
];

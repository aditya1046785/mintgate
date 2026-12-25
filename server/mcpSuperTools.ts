import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  buildFileTree,
  extractOutline,
  flattenFiles,
  isBinaryExtension,
  searchInProject,
  type ToolDefinition,
} from './mcpTools';
import {
  resolveSafePath,
  validateGitWriteArgs,
  validateWriteCommand,
} from './security';
import {
  buildFileSkeleton,
  compactCommandText,
  computeUnifiedDiff,
  estimateTokens,
  extractSymbolBlock,
} from './tokenOptimizer';

const execFileAsync = promisify(execFile);

/**
 * Generates an ultra-compact Aider-style repository map with exact file paths,
 * line counts, and top symbols (functions, classes, interfaces, routes).
 * Typically 10x-30x smaller than reading source files!
 */
export function buildRepoMap(
  rootDir: string,
  options: {
    ignoredDirs: string[];
    customSecretPatterns: string[];
    maxFiles?: number;
    maxSymbolsPerFile?: number;
  }
): { mapText: string; rawProjectTokens: number; fileCount: number } {
  const tree = buildFileTree(rootDir, {
    maxDepth: 7,
    ignoredDirs: options.ignoredDirs,
    customSecretPatterns: options.customSecretPatterns,
    includeStats: true,
  });
  const files = flattenFiles(tree).filter((f) => !f.isBinary);
  const maxFiles = Math.max(10, Math.min(200, options.maxFiles ?? 80));
  const maxSymbols = Math.max(3, Math.min(30, options.maxSymbolsPerFile ?? 12));

  let rawBytes = 0;
  const lines: string[] = [`# Repo Map: ${path.basename(rootDir)} (${files.length} text files)`];

  for (const file of files.slice(0, maxFiles)) {
    rawBytes += file.sizeBytes;
    if (file.isSecret) {
      lines.push(`${file.relativePath} [GUARDED SECRET]`);
      continue;
    }
    const full = path.join(rootDir, file.relativePath);
    let symbolsSummary = '';
    try {
      if (file.sizeBytes <= 250_000) {
        const content = fs.readFileSync(full, 'utf8');
        const symbols = extractOutline(content, file.relativePath);
        if (symbols.length > 0) {
          const shown = symbols
            .slice(0, maxSymbols)
            .map((s) => `${s.name}:${s.line}`)
            .join(', ');
          const extra = symbols.length > maxSymbols ? ` +${symbols.length - maxSymbols}` : '';
          symbolsSummary = ` — ${shown}${extra}`;
        }
      }
    } catch {
      // Ignore unreadable file
    }
    lines.push(`${file.relativePath} (${file.lineCount ?? '?'}L)${symbolsSummary}`);
  }

  if (files.length > maxFiles) {
    lines.push(`... +${files.length - maxFiles} more files`);
  }

  return {
    mapText: lines.join('\n'),
    rawProjectTokens: Math.max(1, Math.ceil(rawBytes / 4)),
    fileCount: files.length,
  };
}

/**
 * Parses ES imports, CommonJS requires, and Python imports to map file relationships.
 */
export function buildDependencyGraph(
  rootDir: string,
  options: {
    targetPath?: string;
    ignoredDirs: string[];
    customSecretPatterns: string[];
  }
): {
  edges: Record<string, { imports: string[]; importedBy: string[] }>;
  summaryText: string;
} {
  const tree = buildFileTree(rootDir, {
    maxDepth: 7,
    ignoredDirs: options.ignoredDirs,
    customSecretPatterns: options.customSecretPatterns,
    includeStats: false,
  });
  const codeFiles = flattenFiles(tree).filter(
    (f) =>
      !f.isBinary &&
      !f.isSecret &&
      /\.(ts|tsx|js|jsx|mjs|cjs|py|go)$/i.test(f.name) &&
      f.sizeBytes <= 300_000
  );

  const fileSet = new Set(codeFiles.map((f) => f.relativePath));
  const graph: Record<string, { imports: string[]; importedBy: string[] }> = {};
  for (const f of codeFiles) {
    graph[f.relativePath] = { imports: [], importedBy: [] };
  }

  const resolveImport = (fromRel: string, spec: string): string => {
    if (!spec.startsWith('.')) return spec;
    const baseDir = path.posix.dirname(fromRel);
    const joined = path.posix.normalize(path.posix.join(baseDir, spec));
    const candidates = [
      joined,
      `${joined}.ts`,
      `${joined}.tsx`,
      `${joined}.js`,
      `${joined}.jsx`,
      `${joined}/index.ts`,
      `${joined}/index.tsx`,
      `${joined}/index.js`,
    ];
    for (const c of candidates) {
      if (fileSet.has(c)) return c;
    }
    return joined;
  };

  for (const f of codeFiles) {
    let content = '';
    try {
      content = fs.readFileSync(path.join(rootDir, f.relativePath), 'utf8');
    } catch {
      continue;
    }

    const specs = new Set<string>();
    const esImport = /(?:import|export)\s+(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]/g;
    const cjsReq = /require\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
    const pyImport = /^\s*(?:from\s+([.\w]+)\s+import|import\s+([\w.]+))/gm;

    let m: RegExpExecArray | null;
    while ((m = esImport.exec(content)) !== null) specs.add(m[1]);
    while ((m = cjsReq.exec(content)) !== null) specs.add(m[1]);
    while ((m = pyImport.exec(content)) !== null) specs.add(m[1] || m[2]);

    for (const s of specs) {
      const target = resolveImport(f.relativePath, s);
      if (!graph[f.relativePath].imports.includes(target)) {
        graph[f.relativePath].imports.push(target);
      }
      if (graph[target] && !graph[target].importedBy.includes(f.relativePath)) {
        graph[target].importedBy.push(f.relativePath);
      }
    }
  }

  if (options.targetPath) {
    const norm = options.targetPath.replace(/\\/g, '/').replace(/^\.\//, '');
    const entry = graph[norm];
    if (!entry) {
      return {
        edges: {},
        summaryText: `File "${norm}" not found in dependency graph.`,
      };
    }
    const text = [
      `File: ${norm}`,
      `Imports (${entry.imports.length}): ${entry.imports.join(', ') || 'none'}`,
      `Imported by (${entry.importedBy.length}): ${entry.importedBy.join(', ') || 'none'}`,
    ].join('\n');
    return { edges: { [norm]: entry }, summaryText: text };
  }

  const lines: string[] = [`# Dependency Graph (${codeFiles.length} code files)`];
  for (const [file, info] of Object.entries(graph)) {
    const localImports = info.imports.filter((imp) => fileSet.has(imp));
    if (localImports.length > 0 || info.importedBy.length > 0) {
      lines.push(
        `${file} -> [${localImports.join(', ')}]${info.importedBy.length ? `  <= [${info.importedBy.join(', ')}]` : ''}`
      );
    }
  }
  return { edges: graph, summaryText: lines.join('\n') };
}

const CONTEXT_STOPWORDS = new Set([
  'the', 'and', 'for', 'how', 'with', 'this', 'that', 'from', 'are', 'was', 'were',
  'what', 'when', 'where', 'which', 'who', 'why', 'does', 'did', 'can', 'could',
  'should', 'would', 'will', 'into', 'onto', 'about', 'have', 'has', 'had', 'not',
  'but', 'all', 'any', 'our', 'your', 'its', 'use', 'using', 'get', 'set', 'add',
  'fix', 'make', 'file', 'files', 'code', 'need', 'want', 'show', 'find', 'check',
  'like', 'some', 'more', 'only', 'also', 'than', 'then', 'there', 'here', 'just',
  'been', 'being', 'over', 'such', 'after', 'before',
]);

const CONTRACT_FILE_RE = /(types?|schema|models?|interfaces?|contracts?|constants?|config)\b/i;

/**
 * Packs the highest-signal files, skeletons, and matching symbols relevant to a
 * task query inside a strict token budget. Uses stopword filtering, path/symbol
 * weighting, 1-hop dependency boosting for type/contract files, and emits an
 * explicit "Not Included" manifest so the AI never assumes it saw everything.
 */
export function buildSmartContextPack(
  rootDir: string,
  query: string,
  options: {
    maxTokens?: number;
    ignoredDirs: string[];
    customSecretPatterns: string[];
    alreadyReadHashes?: Map<string, string>;
  }
): {
  packText: string;
  rawTokens: number;
  sentTokens: number;
  filesIncluded: string[];
  filesNotIncluded: string[];
} {
  const budget = Math.max(300, Math.min(12000, options.maxTokens ?? 2200));
  const rawTokensList = query
    .toLowerCase()
    .split(/[^a-z0-9_]+/)
    .filter((w) => w.length >= 2);
  const filteredTokens = rawTokensList.filter((w) => !CONTEXT_STOPWORDS.has(w));
  const tokens = Array.from(new Set(filteredTokens.length > 0 ? filteredTokens : rawTokensList));

  const tree = buildFileTree(rootDir, {
    maxDepth: 7,
    ignoredDirs: options.ignoredDirs,
    customSecretPatterns: options.customSecretPatterns,
    includeStats: true,
  });
  const candidates = flattenFiles(tree).filter(
    (f) => !f.isBinary && !f.isSecret && f.sizeBytes <= 200_000
  );

  const scored = candidates
    .map((file) => {
      let content = '';
      try {
        content = fs.readFileSync(path.join(rootDir, file.relativePath), 'utf8');
      } catch {
        return null;
      }
      const lowerPath = file.relativePath.toLowerCase();
      const lowerContent = content.toLowerCase();
      const symbols = extractOutline(content, file.relativePath);
      const isContractFile =
        CONTRACT_FILE_RE.test(lowerPath) || /\bexport\s+(?:interface|type|enum)\s+/.test(content);

      let score = 0;
      const matchedSymbolNames = new Set<string>();
      for (const word of tokens) {
        if (lowerPath.includes(word)) score += 12;

        let symbolBonus = 0;
        for (const sym of symbols) {
          const symLower = sym.name.toLowerCase();
          if (symLower === word) {
            symbolBonus += 15;
            matchedSymbolNames.add(sym.name);
          } else if (symLower.includes(word)) {
            symbolBonus += 10;
            matchedSymbolNames.add(sym.name);
          }
          if (symbolBonus >= 25) break;
        }
        score += Math.min(symbolBonus, 25);

        const hits = lowerContent.split(word).length - 1;
        score += Math.min(hits, 5);
      }
      if (file.isAgentFile) score += 2;
      return {
        file,
        content,
        symbols,
        matchedSymbolNames: Array.from(matchedSymbolNames),
        isContractFile,
        score,
        boostedFrom: null as string | null,
      };
    })
    .filter((x): x is NonNullable<typeof x> => x !== null)
    .sort((a, b) => b.score - a.score);

  // 1-hop dependency boosting for files imported by the top 2-3 matched files
  const byPath = new Map(scored.map((s) => [s.file.relativePath, s]));
  const topSeeds = scored.filter((s) => s.score > 0).slice(0, 3);
  if (topSeeds.length > 0) {
    const graph = buildDependencyGraph(rootDir, {
      ignoredDirs: options.ignoredDirs,
      customSecretPatterns: options.customSecretPatterns,
    });
    const boosted = new Map<string, number>();
    for (const seed of topSeeds) {
      const edge = graph.edges[seed.file.relativePath];
      if (!edge) continue;
      for (const imp of edge.imports) {
        const target = byPath.get(imp);
        if (!target || topSeeds.includes(target)) continue;
        const boost = target.isContractFile
          ? Math.max(8, Math.round(seed.score * 0.4))
          : 3;
        if (boost > (boosted.get(imp) ?? 0)) {
          boosted.set(imp, boost);
          target.boostedFrom = seed.file.relativePath;
        }
      }
    }
    for (const [imp, boost] of boosted.entries()) {
      const target = byPath.get(imp);
      if (target) target.score += boost;
    }
    scored.sort((a, b) => b.score - a.score);
  }

  const rawTokens = candidates.reduce((acc, f) => acc + Math.ceil(f.sizeBytes / 4), 0);
  const parts: string[] = [`# Smart Context Pack ("${query}", budget ~${budget} tokens)`];
  const filesIncluded: string[] = [];
  const includedSet = new Set<string>();
  let usedTokens = estimateTokens(parts[0]);

  for (const item of scored) {
    if (usedTokens >= budget) break;
    if (item.score === 0 && filesIncluded.length >= 3) break;

    const fullTok = estimateTokens(item.content);
    const remaining = budget - usedTokens;
    const boostTag = item.boostedFrom ? `, imported by ${item.boostedFrom}` : '';
    const label = `### ${item.file.relativePath} (score ${item.score}, ${item.file.lineCount ?? '?'}L${boostTag})`;

    if (fullTok <= remaining * 0.7 && remaining > 220) {
      const numbered = item.content
        .split(/\r?\n/)
        .map((l, idx) => `${idx + 1} | ${l}`)
        .join('\n');
      parts.push(`${label}\n${numbered}`);
      usedTokens += estimateTokens(label) + fullTok;
      filesIncluded.push(item.file.relativePath);
      includedSet.add(item.file.relativePath);
    } else if (remaining > 120) {
      const skel = buildFileSkeleton(item.content, item.file.relativePath);
      const symbolBlocks: string[] = [];
      let symbolBlockTokens = 0;

      // Append up to 2-3 matching non-contract symbol blocks for high-scoring large files
      if (item.score > 0 && item.matchedSymbolNames.length > 0) {
        const symCandidates = item.matchedSymbolNames
          .map((name) => item.symbols.find((s) => s.name === name))
          .filter((s): s is NonNullable<typeof s> => Boolean(s) && s!.kind !== 'interface' && s!.kind !== 'type' && s!.kind !== 'heading')
          .slice(0, 3);

        for (const sym of symCandidates) {
          const block = extractSymbolBlock(item.content, sym.name, item.file.relativePath, { maxLines: 80 });
          if (!block.found) continue;
          const blockTok = estimateTokens(block.code);
          if (estimateTokens(skel) + symbolBlockTokens + blockTok + estimateTokens(label) <= remaining) {
            symbolBlocks.push(`#### Symbol: ${sym.name} (L${block.startLine}-L${block.shownEndLine})\n${block.code}`);
            symbolBlockTokens += blockTok + 12;
          }
        }
      }

      const skelTok = estimateTokens(skel);
      if (symbolBlocks.length > 0) {
        const combined = `${label} [skeleton + ${symbolBlocks.length} matched symbol${symbolBlocks.length === 1 ? '' : 's'}]\n${skel}\n\n${symbolBlocks.join('\n\n')}`;
        parts.push(combined);
        usedTokens += estimateTokens(combined);
        filesIncluded.push(`${item.file.relativePath} (skeleton+${symbolBlocks.length})`);
        includedSet.add(item.file.relativePath);
      } else if (skelTok <= remaining) {
        parts.push(`${label} [skeleton]\n${skel}`);
        usedTokens += estimateTokens(label) + skelTok;
        filesIncluded.push(`${item.file.relativePath} (skeleton)`);
        includedSet.add(item.file.relativePath);
      }
    }
  }

  // Explicit "Not Included" manifest of top 3-5 matching files that did not fit
  const omittedMatches = scored
    .filter((item) => item.score > 0 && !includedSet.has(item.file.relativePath))
    .slice(0, 5);
  const filesNotIncluded = omittedMatches.map((m) => m.file.relativePath);

  if (omittedMatches.length > 0) {
    const manifestLines = [
      '### Not Included (top matches outside budget)',
      ...omittedMatches.map(
        (m) => `- ${m.file.relativePath} (${m.file.lineCount ?? '?'}L, score ${m.score}) — call read_file_skeleton or read_file`
      ),
    ];
    parts.push(manifestLines.join('\n'));
  }

  const packText = parts.join('\n\n');
  return {
    packText,
    rawTokens: Math.max(rawTokens, estimateTokens(packText)),
    sentTokens: estimateTokens(packText),
    filesIncluded,
    filesNotIncluded,
  };
}

export function findSymbolReferences(
  rootDir: string,
  symbol: string,
  options: { ignoredDirs: string[]; customSecretPatterns: string[]; maxResults: number }
): { text: string; matchCount: number; skippedSecretFiles: string[] } {
  const res = searchInProject(rootDir, `\\b${symbol.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, {
    regex: true,
    caseSensitive: true,
    maxResults: options.maxResults,
    ignoredDirs: options.ignoredDirs,
    customSecretPatterns: options.customSecretPatterns,
  });
  const lines = res.matches.map((m) => `${m.file}:${m.line}: ${m.text.trim()}`);
  return {
    text:
      lines.length > 0
        ? `# References to "${symbol}" (${lines.length})\n${lines.join('\n')}`
        : `No references found for "${symbol}".`,
    matchCount: res.matches.length,
    skippedSecretFiles: res.skippedSecretFiles,
  };
}

export function readSingleSymbol(
  rootDir: string,
  relPath: string,
  symbolName: string
) {
  const safe = resolveSafePath(rootDir, relPath, { mustExist: true });
  if (!safe.ok) return { ok: false as const, error: safe.error };
  if (isBinaryExtension(safe.relativePath)) {
    return { ok: false as const, error: 'Binary file cannot be parsed.' };
  }
  const content = fs.readFileSync(safe.absolutePath, 'utf8');
  const fullTokens = estimateTokens(content);
  const res = extractSymbolBlock(content, symbolName, safe.relativePath);
  if (!res.found) {
    const outline = extractOutline(content, safe.relativePath);
    const available = outline.map((s) => `${s.name}:${s.line}`).join(', ') || 'none';
    return {
      ok: false as const,
      error: `Symbol "${symbolName}" not found in ${safe.relativePath}. Available symbols: ${available}`,
    };
  }
  const rangeLabel = res.truncated
    ? `lines ${res.startLine}-${res.shownEndLine} of symbol ending at ${res.endLine} (file has ${res.totalLines} lines) [TRUNCATED]`
    : `lines ${res.startLine}-${res.endLine} of ${res.totalLines}`;
  return {
    ok: true as const,
    relativePath: safe.relativePath,
    startLine: res.startLine,
    endLine: res.endLine,
    shownEndLine: res.shownEndLine,
    truncated: res.truncated,
    totalLines: res.totalLines,
    fullTokens,
    text: `Symbol: ${symbolName} in ${safe.relativePath} (${rangeLabel})\n\n${res.code}`,
  };
}

export function applyLinePatch(
  content: string,
  startLine: number,
  endLine: number,
  replacement: string
): { ok: true; nextContent: string } | { ok: false; error: string } {
  const lines = content.split(/\r?\n/);
  const total = lines.length;
  if (startLine < 1 || startLine > total + 1) {
    return { ok: false, error: `start_line (${startLine}) out of bounds (1-${total + 1}).` };
  }
  if (endLine < startLine - 1 || endLine > total) {
    return { ok: false, error: `end_line (${endLine}) out of bounds (${startLine - 1}-${total}).` };
  }
  const replacementLines = replacement === '' ? [] : replacement.split(/\r?\n/);
  const nextLines = [
    ...lines.slice(0, startLine - 1),
    ...replacementLines,
    ...lines.slice(endLine),
  ];
  return { ok: true, nextContent: nextLines.join('\n') };
}

export function applySearchReplace(
  content: string,
  oldText: string,
  newText: string,
  replaceAll = false
): { ok: true; nextContent: string; count: number } | { ok: false; error: string } {
  if (!oldText) {
    return { ok: false, error: '"old_text" cannot be empty.' };
  }
  if (!content.includes(oldText)) {
    const fileLines = content.split(/\r?\n/);
    const oldLines = oldText.split(/\r?\n/);
    const anchor = oldLines.map((l) => l.trim()).find((l) => l.length > 0) ?? '';
    let matchIdx = -1;

    if (anchor) {
      matchIdx = fileLines.findIndex((l) => l.trim() === anchor);
      if (matchIdx < 0) {
        const lowerAnchor = anchor.toLowerCase();
        matchIdx = fileLines.findIndex((l) => {
          const lt = l.trim().toLowerCase();
          return lt.length > 0 && (lt.includes(lowerAnchor) || lowerAnchor.includes(lt));
        });
      }
      if (matchIdx < 0) {
        // Fallback: highest token overlap with first non-empty trimmed line
        const anchorTokens = anchor
          .toLowerCase()
          .split(/[^a-z0-9_]+/)
          .filter((w) => w.length >= 2);
        let bestOverlap = 0;
        for (let i = 0; i < fileLines.length; i++) {
          const lt = fileLines[i].toLowerCase();
          const overlap = anchorTokens.reduce((acc, w) => acc + (lt.includes(w) ? 1 : 0), 0);
          if (overlap > bestOverlap && overlap >= Math.max(1, Math.ceil(anchorTokens.length * 0.5))) {
            bestOverlap = overlap;
            matchIdx = i;
          }
        }
      }
    }

    let hint = '';
    if (matchIdx >= 0) {
      const start = Math.max(0, matchIdx - 2);
      const end = Math.min(fileLines.length, matchIdx + 3);
      const padWidth = String(end).length;
      const snippet = fileLines
        .slice(start, end)
        .map((l, idx) => `${String(start + idx + 1).padStart(padWidth, ' ')} | ${l}`)
        .join('\n');
      hint = `\n\nClosest match near line ${matchIdx + 1}:\n${snippet}`;
    }

    return {
      ok: false,
      error: `Exact "old_text" match not found in file. Verify whitespace and line content.${hint}`,
    };
  }
  const occurrences = content.split(oldText).length - 1;
  if (occurrences > 1 && !replaceAll) {
    return {
      ok: false,
      error: `Found ${occurrences} matches for "old_text". Provide more surrounding context or pass replace_all=true.`,
    };
  }
  const nextContent = replaceAll
    ? content.split(oldText).join(newText)
    : content.replace(oldText, () => newText);
  return { ok: true, nextContent, count: replaceAll ? occurrences : 1 };
}

export interface BatchEditInput {
  absolutePath: string;
  relativePath: string;
  oldText: string;
  newText: string;
  replaceAll?: boolean;
}

export interface PreparedBatchFileEdit {
  absolutePath: string;
  relativePath: string;
  before: string;
  after: string;
  diff: string;
  added: number;
  removed: number;
  editCount: number;
}

/**
 * Groups batch edits by canonical absolutePath and applies each file's edits
 * sequentially against the running in-memory content so multiple edits to the
 * same file all apply and produce one atomic diff / undo snapshot per file.
 */
export function prepareBatchFileEdits(
  edits: BatchEditInput[],
  readFile: (absolutePath: string) => string
): { ok: true; files: PreparedBatchFileEdit[]; totalEdits: number } | { ok: false; error: string } {
  const byFile = new Map<
    string,
    { absolutePath: string; relativePath: string; before: string; current: string; editCount: number }
  >();

  for (let i = 0; i < edits.length; i++) {
    const e = edits[i];
    let entry = byFile.get(e.absolutePath);
    if (!entry) {
      const before = readFile(e.absolutePath);
      entry = {
        absolutePath: e.absolutePath,
        relativePath: e.relativePath,
        before,
        current: before,
        editCount: 0,
      };
      byFile.set(e.absolutePath, entry);
    }

    const res = applySearchReplace(entry.current, e.oldText, e.newText, Boolean(e.replaceAll));
    if (!res.ok) {
      return {
        ok: false,
        error: `${e.relativePath} (edit #${i + 1}): ${res.error}`,
      };
    }
    entry.current = res.nextContent;
    entry.editCount += 1;
  }

  const files: PreparedBatchFileEdit[] = [];
  let totalEdits = 0;
  for (const entry of byFile.values()) {
    const d = computeUnifiedDiff(entry.relativePath, entry.before, entry.current);
    files.push({
      absolutePath: entry.absolutePath,
      relativePath: entry.relativePath,
      before: entry.before,
      after: entry.current,
      diff: d.diff,
      added: d.linesAdded,
      removed: d.linesRemoved,
      editCount: entry.editCount,
    });
    totalEdits += entry.editCount;
  }

  return { ok: true, files, totalEdits };
}

export async function runGuardedCommand(
  rootDir: string,
  commandLine: string,
  options: { compact?: boolean; timeoutMs?: number }
): Promise<{ ok: true; output: string; command: string } | { ok: false; error: string }> {
  const check = validateWriteCommand(commandLine);
  if (!check.ok) return { ok: false, error: check.error };

  const timeout = Math.max(1000, Math.min(45000, options.timeoutMs ?? 15000));
  try {
    // Uses /bin/sh -c ONLY after catastrophic command validation AND explicit user permission gating
    const { stdout, stderr } = await execFileAsync('bash', ['-lc', check.command], {
      cwd: rootDir,
      timeout,
      maxBuffer: 2 * 1024 * 1024,
      shell: false,
    });
    let combined = [stdout, stderr ? `\n[stderr]\n${stderr}` : ''].filter(Boolean).join('');
    if (options.compact) {
      combined = compactCommandText(combined);
    }
    return { ok: true, output: combined || '(completed with no output)', command: check.command };
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string; message?: string };
    const raw = [e.stdout, e.stderr, e.message].filter(Boolean).join('\n');
    return {
      ok: false,
      error: options.compact ? compactCommandText(raw) : raw || 'Command failed',
    };
  }
}

export async function runSafeGitWrite(
  rootDir: string,
  subcommand: string,
  extraArgs: string[] = []
): Promise<{ ok: true; output: string; command: string } | { ok: false; error: string }> {
  const check = validateGitWriteArgs(subcommand, extraArgs);
  if (!check.ok) return { ok: false, error: check.error };

  try {
    const { stdout, stderr } = await execFileAsync('git', check.args, {
      cwd: rootDir,
      timeout: 12000,
      maxBuffer: 1024 * 1024,
      shell: false,
    });
    const combined = [stdout, stderr].filter(Boolean).join('\n');
    return { ok: true, output: combined || '(done)', command: `git ${check.args.join(' ')}` };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Git write failed' };
  }
}

export async function runDiagnosticsCompact(rootDir: string): Promise<{ ok: boolean; output: string }> {
  const hasTsconfig = fs.existsSync(path.join(rootDir, 'tsconfig.json'));
  const hasPkg = fs.existsSync(path.join(rootDir, 'package.json'));
  let cmd = '';

  if (hasTsconfig) {
    cmd = 'npx --no-install tsc --noEmit';
  } else if (hasPkg) {
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
      if (pkg?.scripts?.lint) cmd = 'npm run lint';
      else if (pkg?.scripts?.test) cmd = 'npm test';
    } catch {
      // Ignore parse error
    }
  }

  if (!cmd) {
    return { ok: true, output: 'No TypeScript config or lint script detected for diagnostics.' };
  }

  const res = await runGuardedCommand(rootDir, cmd, { compact: true, timeoutMs: 25000 });
  if (res.ok) {
    return { ok: true, output: `OK ($ ${cmd})\n${res.output}` };
  }
  return { ok: false, output: `ERRORS ($ ${cmd})\n${res.error}` };
}

export function previewWriteDiff(relPath: string, before: string | null, after: string | null) {
  return computeUnifiedDiff(relPath, before, after);
}

export const SUPERPOWER_TOOLS: ToolDefinition[] = [
  // Token-saving superpower analysis tools
  {
    name: 'get_repo_map',
    description: 'TOKEN SAVER: Returns a compressed Aider-style codebase map (files, line counts, exported symbols & routes) in ~300-800 tokens instead of reading every file.',
    inputSchema: {
      type: 'object',
      properties: {
        max_files: { type: 'number', description: 'Maximum files to include (default: 80).' },
        max_symbols: { type: 'number', description: 'Maximum symbols per file (default: 12).' },
      },
    },
  },
  {
    name: 'read_symbol',
    description: 'TOKEN SAVER: Extracts only one named function, class, interface, type, or Express route with exact line numbers instead of reading the whole file.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Relative file path.' },
        symbol: { type: 'string', description: 'Exact function, class, interface, type, or route name (e.g. "calculateInvoiceSummary").' },
      },
      required: ['path', 'symbol'],
    },
  },
  {
    name: 'read_file_skeleton',
    description: 'TOKEN SAVER: Returns imports, exports, signatures, types, and route headers with function bodies stripped (~70% fewer tokens).',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Relative file path.' },
      },
      required: ['path'],
    },
  },
  {
    name: 'smart_context_pack',
    description: 'TOKEN SAVER: Ranks the most relevant files for a task description and packs slices/skeletons strictly within max_tokens.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Task or keywords describing what context you need.' },
        max_tokens: { type: 'number', description: 'Strict token budget (default: 2200).' },
      },
      required: ['query'],
    },
  },
  {
    name: 'get_dependency_graph',
    description: 'Maps imports and importedBy relationships across the project (or for one file) to understand blast radius in minimal tokens.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Optional relative file path to inspect.' },
      },
    },
  },
  {
    name: 'find_references',
    description: 'Finds every exact callsite/reference to a symbol across the project in compact file:line format.',
    inputSchema: {
      type: 'object',
      properties: {
        symbol: { type: 'string', description: 'Identifier/symbol name to search for.' },
      },
      required: ['symbol'],
    },
  },
  {
    name: 'check_diagnostics',
    description: 'Runs type-check/lint and returns only compact error output (strips passing noise and ANSI colors).',
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
  // Session memory notes (avoid re-explaining / re-reading across turns)
  {
    name: 'save_session_note',
    description: 'Saves a concise key/value note to project scratchpad memory so future turns skip re-reading files.',
    inputSchema: {
      type: 'object',
      properties: {
        key: { type: 'string', description: 'Short note key (e.g. "auth-flow").' },
        content: { type: 'string', description: 'Compact summary text to remember.' },
      },
      required: ['key', 'content'],
    },
  },
  {
    name: 'get_session_notes',
    description: 'Reads all saved project scratchpad notes.',
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
  // Full Write / Edit / Refactoring tools (gated by user Permission Matrix + automatic Undo snapshots!)
  {
    name: 'write_file',
    description: 'Creates or overwrites a file inside the project root. Controlled by Write permission setting and creates an automatic 1-click Undo snapshot.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Relative file path to create or overwrite.' },
        content: { type: 'string', description: 'Full file content to write.' },
      },
      required: ['path', 'content'],
    },
  },
  {
    name: 'edit_file',
    description: 'TOKEN SAVER EDIT: Surgical exact search/replace inside a file (~90% fewer tokens than rewriting whole files). Creates an automatic Undo snapshot.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Relative file path.' },
        old_text: { type: 'string', description: 'Exact existing text to replace.' },
        new_text: { type: 'string', description: 'Replacement text.' },
        replace_all: { type: 'boolean', description: 'Replace every occurrence (default: false).' },
        expected_hash: { type: 'string', description: 'Optional sha hash from read_file header to reject stale edits if the file changed.' },
      },
      required: ['path', 'old_text', 'new_text'],
    },
  },
  {
    name: 'patch_file_lines',
    description: 'TOKEN SAVER EDIT: Replaces, inserts, or removes a specific 1-indexed line range with automatic Undo snapshot.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Relative file path.' },
        start_line: { type: 'number', description: '1-indexed starting line.' },
        end_line: { type: 'number', description: '1-indexed ending line (pass start_line - 1 to insert).' },
        replacement: { type: 'string', description: 'New lines text (empty string deletes the range).' },
        expected_hash: { type: 'string', description: 'Optional sha hash from read_file header to reject stale edits if the file changed.' },
      },
      required: ['path', 'start_line', 'end_line', 'replacement'],
    },
  },
  {
    name: 'batch_edit',
    description: 'TOKEN SAVER EDIT: Applies multiple surgical search/replace edits across one or more files in a single round-trip.',
    inputSchema: {
      type: 'object',
      properties: {
        edits: {
          type: 'array',
          description: 'List of { path, old_text, new_text } edits.',
          items: {
            type: 'object',
            properties: {
              path: { type: 'string' },
              old_text: { type: 'string' },
              new_text: { type: 'string' },
              replace_all: { type: 'boolean' },
            },
            required: ['path', 'old_text', 'new_text'],
          },
        },
      },
      required: ['edits'],
    },
  },
  {
    name: 'create_directory',
    description: 'Creates a directory (and missing parent directories) inside the project root.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Relative directory path.' },
      },
      required: ['path'],
    },
  },
  {
    name: 'move_or_rename',
    description: 'Moves or renames a file inside the project root. Controlled by Delete/Rename permission setting.',
    inputSchema: {
      type: 'object',
      properties: {
        from: { type: 'string', description: 'Existing relative path.' },
        to: { type: 'string', description: 'Destination relative path.' },
      },
      required: ['from', 'to'],
    },
  },
  {
    name: 'delete_file',
    description: 'Deletes a file inside the project root and stores a full backup for 1-click Undo recovery.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Relative path to delete.' },
      },
      required: ['path'],
    },
  },
  {
    name: 'run_command',
    description: 'Runs a build, test, lint, or development command inside the project root. Controlled by Shell Commands permission setting with destructive-command blocking and ANSI/whitespace compression.',
    inputSchema: {
      type: 'object',
      properties: {
        command: { type: 'string', description: 'Command to run inside project root (e.g. "npm test" or "npx tsc --noEmit").' },
        timeout_ms: { type: 'number', description: 'Optional timeout (1000-45000ms).' },
      },
      required: ['command'],
    },
  },
  {
    name: 'git_write',
    description: 'Runs guarded git write commands (add, commit, stash, checkout, switch, restore, reset without --hard). Controlled by Git Write permission setting.',
    inputSchema: {
      type: 'object',
      properties: {
        subcommand: { type: 'string', description: 'add | commit | stash | checkout | switch | restore | reset' },
        args: { type: 'array', items: { type: 'string' }, description: 'Arguments (e.g. ["-m", "feat: add auth"]).' },
      },
      required: ['subcommand'],
    },
  },
];

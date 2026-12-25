import crypto from 'node:crypto';
import path from 'node:path';

export function estimateTokens(text: string): number {
  if (!text) return 0;
  return Math.max(1, Math.ceil(text.length / 4));
}

export function sha256Short(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 12);
}

export function stripAnsi(text: string): string {
  return text.replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '');
}

/**
 * Strips standalone single-line comments and full-line block comments while
 * collapsing excessive blank lines. Intentionally conservative so code strings
 * (like URLs "http://...") are never corrupted.
 */
export function compactCodeContent(
  content: string,
  options: {
    filePath?: string;
    stripComments?: boolean;
    collapseWhitespace?: boolean;
  }
): string {
  const ext = path.extname(options.filePath ?? '').toLowerCase();
  const isCodeLike = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.css', '.scss', '.go', '.rs', '.java', '.c', '.cpp', '.h'].includes(ext);
  const isHashComment = ['.py', '.sh', '.bash', '.yaml', '.yml', '.toml', '.rb'].includes(ext);

  let lines = content.split(/\r?\n/);

  if (options.stripComments) {
    const out: string[] = [];
    let inBlockComment = false;
    for (const line of lines) {
      const trimmed = line.trim();
      if (isCodeLike) {
        if (inBlockComment) {
          if (trimmed.includes('*/')) {
            inBlockComment = false;
          }
          continue;
        }
        if (trimmed.startsWith('/*')) {
          if (!trimmed.includes('*/')) {
            inBlockComment = true;
          }
          continue;
        }
        if (trimmed.startsWith('//')) {
          continue;
        }
      } else if (isHashComment) {
        if (trimmed.startsWith('#') && !trimmed.startsWith('#!')) {
          continue;
        }
      }
      out.push(line);
    }
    lines = out;
  }

  if (options.collapseWhitespace) {
    const out: string[] = [];
    let blankRun = 0;
    for (const line of lines) {
      const trimmedRight = line.replace(/[ \t]+$/, '');
      if (trimmedRight.trim() === '') {
        blankRun += 1;
        if (blankRun <= 1) {
          out.push('');
        }
      } else {
        blankRun = 0;
        out.push(trimmedRight);
      }
    }
    lines = out;
  }

  return lines.join('\n').trimEnd();
}

/**
 * Compacts a pre-sliced array of numbered lines WITHOUT renumbering.
 * Inserts explicit `// ... [N lines omitted: Lx-Ly]` stubs wherever lines are skipped.
 */
export function compactNumberedSlice(
  rawSlice: string,
  startLine: number,
  options: {
    filePath?: string;
    stripComments?: boolean;
    collapseWhitespace?: boolean;
  }
): { text: string; omittedCount: number; modified: boolean } {
  const ext = path.extname(options.filePath ?? '').toLowerCase();
  const isCodeLike = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.css', '.scss', '.go', '.rs', '.java', '.c', '.cpp', '.h'].includes(ext);
  const isHashComment = ['.py', '.sh', '.bash', '.yaml', '.yml', '.toml', '.rb'].includes(ext);

  const rawLines = rawSlice.split(/\r?\n/);
  const endLine = startLine + rawLines.length - 1;
  const padWidth = String(Math.max(1, endLine)).length;

  let inBlockComment = false;
  let blankRun = 0;
  let modified = false;

  const kept: { lineNo: number; text: string }[] = [];

  for (let i = 0; i < rawLines.length; i++) {
    const lineNo = startLine + i;
    const line = rawLines[i];
    const trimmed = line.trim();

    let skip = false;
    if (options.stripComments) {
      if (isCodeLike) {
        if (inBlockComment) {
          if (trimmed.includes('*/')) {
            inBlockComment = false;
          }
          skip = true;
        } else if (trimmed.startsWith('/*')) {
          if (!trimmed.includes('*/')) {
            inBlockComment = true;
          }
          skip = true;
        } else if (trimmed.startsWith('//')) {
          skip = true;
        }
      } else if (isHashComment) {
        if (trimmed.startsWith('#') && !trimmed.startsWith('#!')) {
          skip = true;
        }
      }
    }

    if (skip) {
      modified = true;
      continue;
    }

    if (options.collapseWhitespace) {
      const trimmedRight = line.replace(/[ \t]+$/, '');
      if (trimmedRight !== line) {
        modified = true;
      }
      if (trimmedRight.trim() === '') {
        blankRun += 1;
        if (blankRun > 1) {
          modified = true;
          continue;
        }
        kept.push({ lineNo, text: '' });
      } else {
        blankRun = 0;
        kept.push({ lineNo, text: trimmedRight });
      }
    } else {
      kept.push({ lineNo, text: line });
    }
  }

  const out: string[] = [];
  let omittedCount = 0;
  let expectedLine = startLine;

  for (const item of kept) {
    if (item.lineNo > expectedLine) {
      const gapStart = expectedLine;
      const gapEnd = item.lineNo - 1;
      const gapCount = gapEnd - gapStart + 1;
      omittedCount += gapCount;
      const rangeLabel = gapStart === gapEnd ? `L${gapStart}` : `L${gapStart}-L${gapEnd}`;
      out.push(`// ... [${gapCount} ${gapCount === 1 ? 'line' : 'lines'} omitted: ${rangeLabel}]`);
    }
    const ln = String(item.lineNo).padStart(padWidth, ' ');
    out.push(`${ln} | ${item.text}`);
    expectedLine = item.lineNo + 1;
  }

  if (expectedLine <= endLine) {
    const gapStart = expectedLine;
    const gapEnd = endLine;
    const gapCount = gapEnd - gapStart + 1;
    omittedCount += gapCount;
    const rangeLabel = gapStart === gapEnd ? `L${gapStart}` : `L${gapStart}-L${gapEnd}`;
    out.push(`// ... [${gapCount} ${gapCount === 1 ? 'line' : 'lines'} omitted: ${rangeLabel}]`);
  }

  return {
    text: out.join('\n'),
    omittedCount,
    modified,
  };
}

export interface LexerState {
  inBlockComment: boolean;
  inSingleQuote: boolean;
  inDoubleQuote: boolean;
  inTemplate: boolean;
  /** Brace nesting depth inside each active `${...}` template interpolation. */
  templateExprBraces: number[];
}

export function createLexerState(): LexerState {
  return {
    inBlockComment: false,
    inSingleQuote: false,
    inDoubleQuote: false,
    inTemplate: false,
    templateExprBraces: [],
  };
}

export interface BraceScanResult {
  delta: number;
  opens: number;
  closes: number;
  events: ('{' | '}')[];
  structural: ('{' | '}' | '(' | ')')[];
  codeOnly: string;
}

const REGEX_PRECEDING_KEYWORDS = new Set([
  'return', 'case', 'throw', 'typeof', 'void', 'delete',
  'in', 'instanceof', 'new', 'of', 'else', 'do', 'yield', 'await',
]);

/**
 * Lightweight zero-dependency lexical brace scanner for JS/TS/Go/Rust/Java/C.
 * Tracks block comments, line comments, single/double quotes, template literals
 * (including nested `${...}` interpolation), and regex literals across lines.
 */
export function scanBraceDelta(line: string, state: LexerState): BraceScanResult {
  let opens = 0;
  let closes = 0;
  const events: ('{' | '}')[] = [];
  const structural: ('{' | '}' | '(' | ')')[] = [];
  let codeOnly = '';

  let lastSigChar: string | null = null;
  let lastWord = '';
  let i = 0;

  const canStartRegex = (): boolean => {
    if (lastSigChar === null) return true;
    if ('(,=:[!&|?{};+-*%^~<>'.includes(lastSigChar)) return true;
    if (lastWord && REGEX_PRECEDING_KEYWORDS.has(lastWord)) return true;
    return false;
  };

  while (i < line.length) {
    const ch = line[i];
    const next = i + 1 < line.length ? line[i + 1] : '';

    if (state.inBlockComment) {
      if (ch === '*' && next === '/') {
        state.inBlockComment = false;
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }

    if (state.inSingleQuote) {
      if (ch === '\\') {
        i += 2;
      } else {
        if (ch === "'") {
          state.inSingleQuote = false;
          lastSigChar = "'";
          lastWord = '';
        }
        i += 1;
      }
      continue;
    }

    if (state.inDoubleQuote) {
      if (ch === '\\') {
        i += 2;
      } else {
        if (ch === '"') {
          state.inDoubleQuote = false;
          lastSigChar = '"';
          lastWord = '';
        }
        i += 1;
      }
      continue;
    }

    if (state.inTemplate) {
      if (ch === '\\') {
        i += 2;
      } else if (ch === '`') {
        state.inTemplate = false;
        lastSigChar = '`';
        lastWord = '';
        i += 1;
      } else if (ch === '$' && next === '{') {
        state.templateExprBraces.push(0);
        state.inTemplate = false;
        lastSigChar = '{';
        lastWord = '';
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }

    // Normal code mode (or inside a `${...}` template expression)
    if (ch === '/' && next === '/') {
      break; // line comment consumes rest of line
    }
    if (ch === '/' && next === '*') {
      state.inBlockComment = true;
      i += 2;
      continue;
    }
    if (ch === "'") {
      state.inSingleQuote = true;
      i += 1;
      continue;
    }
    if (ch === '"') {
      state.inDoubleQuote = true;
      i += 1;
      continue;
    }
    if (ch === '`') {
      state.inTemplate = true;
      i += 1;
      continue;
    }
    if (ch === '/' && canStartRegex()) {
      // Scan regex literal until unescaped '/' outside character class
      let j = i + 1;
      let inCharClass = false;
      let foundEnd = false;
      while (j < line.length) {
        const rc = line[j];
        if (rc === '\\') {
          j += 2;
          continue;
        }
        if (rc === '[') {
          inCharClass = true;
        } else if (rc === ']' && inCharClass) {
          inCharClass = false;
        } else if (rc === '/' && !inCharClass) {
          foundEnd = true;
          j += 1;
          // Consume trailing regex flags
          while (j < line.length && /[dgimsuvy]/.test(line[j])) {
            j += 1;
          }
          break;
        }
        j += 1;
      }
      if (foundEnd) {
        lastSigChar = '/';
        lastWord = '';
        i = j;
        continue;
      }
    }

    codeOnly += ch;

    if (ch === '{') {
      if (state.templateExprBraces.length > 0) {
        state.templateExprBraces[state.templateExprBraces.length - 1] += 1;
      } else {
        opens += 1;
        events.push('{');
        structural.push('{');
      }
      lastSigChar = '{';
      lastWord = '';
    } else if (ch === '}') {
      if (state.templateExprBraces.length > 0) {
        const top = state.templateExprBraces.length - 1;
        if (state.templateExprBraces[top] === 0) {
          state.templateExprBraces.pop();
          state.inTemplate = true;
        } else {
          state.templateExprBraces[top] -= 1;
        }
      } else {
        closes += 1;
        events.push('}');
        structural.push('}');
      }
      lastSigChar = '}';
      lastWord = '';
    } else if (ch === '(' || ch === ')') {
      if (state.templateExprBraces.length === 0) {
        structural.push(ch);
      }
      lastSigChar = ch;
      lastWord = '';
    } else if (!/\s/.test(ch)) {
      if (/[A-Za-z0-9_$]/.test(ch)) {
        lastWord = lastSigChar !== null && /[A-Za-z0-9_$]/.test(lastSigChar) ? lastWord + ch : ch;
      } else {
        lastWord = '';
      }
      lastSigChar = ch;
    }

    i += 1;
  }

  // Single- and double-quoted strings do not span unescaped newlines in JS/TS/etc.
  if ((state.inSingleQuote || state.inDoubleQuote) && !line.endsWith('\\')) {
    state.inSingleQuote = false;
    state.inDoubleQuote = false;
  }

  return {
    delta: opens - closes,
    opens,
    closes,
    events,
    structural,
    codeOnly,
  };
}

export function compactCommandText(text: string): string {
  const clean = stripAnsi(text).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const lines = clean.split('\n');
  const out: string[] = [];
  let blankRun = 0;
  let lastLine: string | null = null;
  let repeatCount = 1;

  const flushRepeat = () => {
    if (lastLine !== null && repeatCount > 1) {
      out[out.length - 1] = `${lastLine}  [x${repeatCount}]`;
    }
    repeatCount = 1;
  };

  for (const line of lines) {
    const trimmed = line.replace(/[ \t]+$/, '');
    if (trimmed === '') {
      flushRepeat();
      lastLine = null;
      blankRun += 1;
      if (blankRun <= 1) out.push('');
      continue;
    }
    blankRun = 0;
    if (lastLine !== null && trimmed === lastLine) {
      repeatCount += 1;
      continue;
    }
    flushRepeat();
    lastLine = trimmed;
    out.push(trimmed);
  }
  flushRepeat();
  return out.join('\n').trim();
}

export function truncateToTokenBudget(
  text: string,
  maxTokens: number
): { text: string; truncated: boolean; omittedLines: number } {
  if (!maxTokens || maxTokens <= 0) {
    return { text, truncated: false, omittedLines: 0 };
  }
  const maxChars = maxTokens * 4;
  if (text.length <= maxChars) {
    return { text, truncated: false, omittedLines: 0 };
  }

  const lines = text.split('\n');
  const headChars = Math.floor(maxChars * 0.65);
  const tailChars = Math.floor(maxChars * 0.25);

  const head: string[] = [];
  let usedHead = 0;
  let headIdx = 0;
  while (headIdx < lines.length && usedHead + lines[headIdx].length + 1 <= headChars) {
    head.push(lines[headIdx]);
    usedHead += lines[headIdx].length + 1;
    headIdx += 1;
  }

  const tail: string[] = [];
  let usedTail = 0;
  let tailIdx = lines.length - 1;
  while (tailIdx > headIdx && usedTail + lines[tailIdx].length + 1 <= tailChars) {
    tail.unshift(lines[tailIdx]);
    usedTail += lines[tailIdx].length + 1;
    tailIdx -= 1;
  }

  const omitted = Math.max(0, tailIdx - headIdx + 1);
  if (omitted <= 0) {
    return {
      text: text.slice(0, maxChars) + `\n... [truncated to ~${maxTokens} token budget]`,
      truncated: true,
      omittedLines: 0,
    };
  }

  const omittedSlice = lines.slice(headIdx, tailIdx + 1);
  const lineNoRe = /^\s*(\d+)\s*\|/;
  let firstLineNo: number | null = null;
  let lastLineNo: number | null = null;
  for (const l of omittedSlice) {
    const m = lineNoRe.exec(l);
    if (m) {
      firstLineNo = Number(m[1]);
      break;
    }
  }
  for (let i = omittedSlice.length - 1; i >= 0; i--) {
    const m = lineNoRe.exec(omittedSlice[i]);
    if (m) {
      lastLineNo = Number(m[1]);
      break;
    }
  }

  const banner =
    firstLineNo !== null && lastLineNo !== null
      ? `\n... [lines ${firstLineNo}–${lastLineNo} omitted — call read_file with start_line=${firstLineNo}, end_line=${lastLineNo}] ...\n`
      : `\n... [${omitted} lines omitted to fit ~${maxTokens} token budget — narrow your query or use start_line/end_line] ...\n`;

  return {
    text: [
      ...head,
      banner,
      ...tail,
    ].join('\n'),
    truncated: true,
    omittedLines: omitted,
  };
}

/**
 * Extracts a single named function, class, interface, type, Express route,
 * or dotted `ClassName.methodName` block using lexical brace/indentation tracking.
 * Always scans to the true closing line; caps output at `maxLines` (default 250)
 * with an explicit truncation notice when exceeded.
 */
export function extractSymbolBlock(
  content: string,
  symbolName: string,
  filePath: string,
  options?: { maxLines?: number }
):
  | {
      found: true;
      startLine: number;
      endLine: number;
      shownEndLine: number;
      truncated: boolean;
      code: string;
      totalLines: number;
    }
  | { found: false; totalLines: number } {
  const lines = content.split(/\r?\n/);
  const totalLines = lines.length;
  const maxLines = Math.max(10, options?.maxLines ?? 250);
  const ext = path.extname(filePath).toLowerCase();

  let startIdx = -1;
  let searchEndIdx = lines.length;

  const dotIdx = symbolName.indexOf('.');
  if (dotIdx > 0 && dotIdx < symbolName.length - 1) {
    // Dotted lookup: ClassName.methodName
    const className = symbolName.slice(0, dotIdx).trim();
    const memberName = symbolName.slice(dotIdx + 1).trim();
    const escapedClass = className.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const escapedMember = memberName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const classRe = new RegExp(`^\\s*(?:export\\s+(?:default\\s+)?)?(?:abstract\\s+)?class\\s+${escapedClass}\\b`);

    let classStart = -1;
    const classScanState = createLexerState();
    for (let i = 0; i < lines.length; i++) {
      const wasInComment = classScanState.inBlockComment || classScanState.inTemplate;
      const scan = scanBraceDelta(lines[i], classScanState);
      if (!wasInComment && classRe.test(lines[i]) && scan.codeOnly.includes(className)) {
        classStart = i;
        break;
      }
    }
    if (classStart < 0) {
      return { found: false, totalLines };
    }

    // Find true end of class body
    let classDepth = 0;
    let seenClassBrace = false;
    let classEnd = lines.length - 1;
    const bodyScanState = createLexerState();
    let bodyFirstLine = -1;

    for (let i = classStart; i < lines.length; i++) {
      const scan = scanBraceDelta(lines[i], bodyScanState);
      for (const ev of scan.events) {
        if (ev === '{') {
          classDepth += 1;
          if (!seenClassBrace) {
            seenClassBrace = true;
            bodyFirstLine = i + 1;
          }
        } else {
          classDepth -= 1;
        }
      }
      classEnd = i;
      if (seenClassBrace && classDepth <= 0) {
        break;
      }
    }

    if (bodyFirstLine < 0) {
      return { found: false, totalLines };
    }

    // Scan class body at member depth (memberDepth === 0)
    const memberPatterns = [
      memberName === 'constructor'
        ? /^\s*(?:public|private|protected|\s)*constructor\s*\(/
        : new RegExp(
            `^\\s*(?:(?:public|private|protected|static|async|override|abstract|readonly|get|set)\\s+)*${escapedMember}\\s*(?:<[^>]*>)?\\s*\\(`
          ),
      new RegExp(
        `^\\s*(?:(?:public|private|protected|static|readonly|override)\\s+)*${escapedMember}\\s*(?:[?!])?\\s*(?::|=)`
      ),
    ];

    let memberDepth = 0;
    const memberState = createLexerState();
    for (let i = bodyFirstLine; i < classEnd; i++) {
      const wasInText =
        memberState.inBlockComment || memberState.inTemplate || memberState.inSingleQuote || memberState.inDoubleQuote;
      const scan = scanBraceDelta(lines[i], memberState);
      if (memberDepth === 0 && !wasInText && memberPatterns.some((re) => re.test(lines[i]))) {
        startIdx = i;
        searchEndIdx = classEnd;
        break;
      }
      memberDepth = Math.max(0, memberDepth + scan.delta);
    }
    if (startIdx < 0) {
      return { found: false, totalLines };
    }
  } else {
    const escaped = symbolName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const patterns = [
      new RegExp(`^\\s*(?:export\\s+(?:default\\s+)?)?(?:abstract\\s+)?(?:async\\s+)?(?:function|class|interface|type|enum)\\s+${escaped}\\b`),
      new RegExp(`^\\s*(?:export\\s+)?(?:const|let|var)\\s+${escaped}\\b`),
      new RegExp(`^\\s*(?:(?:public|private|protected|static|async|override|readonly|get|set)\\s+)*${escaped}\\s*(?:<[^>]*>)?\\s*\\(`),
      new RegExp(`^func\\s+(?:\\([^)]*\\)\\s*)?${escaped}\\s*\\(`),
      new RegExp(`^\\s*(?:pub\\s+)?(?:async\\s+)?fn\\s+${escaped}\\b`),
      new RegExp(`^\\s*(?:async\\s+)?def\\s+${escaped}\\s*\\(`),
      new RegExp(`\\b(?:app|router)\\.(?:get|post|put|patch|delete|use)\\s*\\(\\s*['"\`]${escaped}['"\`]`, 'i'),
    ];

    const searchState = createLexerState();
    for (let i = 0; i < lines.length; i++) {
      const wasInText =
        searchState.inBlockComment || searchState.inTemplate || searchState.inSingleQuote || searchState.inDoubleQuote;
      const trimmed = lines[i].trim();
      if (!wasInText && !trimmed.startsWith('//') && patterns.some((re) => re.test(lines[i]))) {
        startIdx = i;
        break;
      }
      if (ext !== '.py') {
        scanBraceDelta(lines[i], searchState);
      }
    }
    if (startIdx < 0) {
      return { found: false, totalLines };
    }
  }

  let endIdx = startIdx;

  if (ext === '.py') {
    const baseIndent = (lines[startIdx].match(/^\s*/) ?? [''])[0].length;
    for (let i = startIdx + 1; i < searchEndIdx; i++) {
      const l = lines[i];
      if (l.trim() === '') {
        continue;
      }
      const indent = (l.match(/^\s*/) ?? [''])[0].length;
      if (indent <= baseIndent) {
        break;
      }
      endIdx = i;
    }
  } else {
    // Lexical brace/paren/semicolon-based end scanning to TRUE closing line
    const lexerState = createLexerState();
    let braceDepth = 0;
    let parenDepth = 0;
    let seenBodyBrace = false;
    for (let i = startIdx; i < searchEndIdx; i++) {
      const scan = scanBraceDelta(lines[i], lexerState);
      for (const ch of scan.structural) {
        if (ch === '(') {
          parenDepth += 1;
        } else if (ch === ')') {
          parenDepth = Math.max(0, parenDepth - 1);
        } else if (ch === '{') {
          if (parenDepth === 0) {
            braceDepth += 1;
            seenBodyBrace = true;
          }
        } else if (ch === '}') {
          if (parenDepth === 0 && seenBodyBrace) {
            braceDepth -= 1;
          }
        }
      }
      endIdx = i;
      if (seenBodyBrace && braceDepth <= 0) {
        break;
      }
      if (!seenBodyBrace && parenDepth === 0 && i >= startIdx && /;\s*$/.test(scan.codeOnly.trim())) {
        break;
      }
    }
  }

  const startLine = startIdx + 1;
  const actualEndLine = endIdx + 1;
  const symbolLength = actualEndLine - startLine + 1;
  const truncated = symbolLength > maxLines;
  const shownEndLine = truncated ? startLine + maxLines - 1 : actualEndLine;
  const slice = lines.slice(startIdx, shownEndLine);
  const numbered = slice.map((l, idx) => `${startLine + idx} | ${l}`);

  if (truncated) {
    numbered.push(
      `// [TRUNCATED at line ${shownEndLine}; symbol continues to line ${actualEndLine}. Call read_file(start_line=${shownEndLine + 1}, end_line=${actualEndLine}).]`
    );
  }

  return {
    found: true,
    startLine,
    endLine: actualEndLine,
    shownEndLine,
    truncated,
    code: numbered.join('\n'),
    totalLines,
  };
}

/**
 * Generates a high-signal, class-aware file skeleton (imports, exports,
 * class properties & method signatures, full interface/type/enum contracts,
 * routes) while collapsing bodies with exact `L<start>-L<end>` stubs.
 */
export function buildFileSkeleton(content: string, filePath: string): string {
  const lines = content.split(/\r?\n/);
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.md' || ext === '.mdx') {
    return lines
      .map((l, i) => ({ l, n: i + 1 }))
      .filter(({ l }) => /^#{1,4}\s+/.test(l))
      .map(({ l, n }) => `${n} | ${l}`)
      .join('\n') || '(no headings)';
  }

  type BlockKind = 'contract' | 'class' | 'body';
  const blockStack: BlockKind[] = [];
  const lexerState = createLexerState();

  const kept: string[] = [];
  let inMultilineImport = false;
  let inMultilineType = false;
  let bodyStartLine = 0; // 1-indexed first line INSIDE the outermost collapsed body
  let bodyIndent = '';

  const isInCollapsedBody = () => blockStack.includes('body');
  const isInContract = () => blockStack.length > 0 && blockStack.every((b) => b === 'contract');
  const isAtClassMemberDepth = () => blockStack.length > 0 && blockStack[blockStack.length - 1] === 'class' && !isInCollapsedBody();

  const flushBodyStub = (closingLineIdx: number) => {
    const skipStart = bodyStartLine;
    const skipEnd = closingLineIdx; // 1-indexed line immediately before closingLineIdx+1
    if (skipEnd >= skipStart) {
      const count = skipEnd - skipStart + 1;
      const unit = count === 1 ? '1 line' : `${count} lines`;
      kept.push(`${bodyIndent}// [...${unit}, L${skipStart}-L${skipEnd}]`);
    }
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    const wasInBlockComment = lexerState.inBlockComment;
    const wasInTemplate = lexerState.inTemplate;
    const scan = scanBraceDelta(line, lexerState);

    if (inMultilineImport) {
      kept.push(`${i + 1} | ${line}`);
      if (scan.codeOnly.includes(';') || /\bfrom\s+['"]/.test(scan.codeOnly)) {
        inMultilineImport = false;
      }
      continue;
    }

    if (inMultilineType) {
      kept.push(`${i + 1} | ${line}`);
      for (const ev of scan.events) {
        if (ev === '{') {
          blockStack.push('contract');
        } else if (ev === '}' && blockStack.length > 0) {
          blockStack.pop();
        }
      }
      if (blockStack.length === 0 && scan.codeOnly.includes(';')) {
        inMultilineType = false;
      }
      continue;
    }

    const atTopLevel = blockStack.length === 0;
    const inContract = isInContract();
    const atClassMember = isAtClassMemberDepth();
    const inCollapsedBefore = isInCollapsedBody();

    let emitLine = false;
    let pushKind: BlockKind = 'body';

    if (atTopLevel && !wasInBlockComment && !wasInTemplate) {
      const isImportStart = /^import\s/.test(trimmed);
      const isContractDecl = /^(?:export\s+(?:default\s+)?)?(?:declare\s+(?:global|module|namespace|interface|type|enum)\b|(?:interface|type|enum)\s+)/.test(trimmed);
      const isClassDecl = /^(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+/.test(trimmed);
      const isTopDecl =
        /^(export\s|declare\s|interface\s|type\s|class\s|abstract\s+class\s|function\s|async\s+function\s|const\s|let\s|enum\s|func\s|pub\s+fn\s|fn\s|def\s|async\s+def\s|(?:app|router)\.(?:get|post|put|patch|delete|use)\()/.test(
          trimmed
        );

      if (isImportStart) {
        emitLine = true;
        if (!scan.codeOnly.includes(';') && !/\bfrom\s+['"]/.test(scan.codeOnly) && scan.codeOnly.includes('{')) {
          inMultilineImport = true;
          kept.push(`${i + 1} | ${line}`);
          continue;
        }
      } else if (isContractDecl) {
        emitLine = true;
        pushKind = 'contract';
        if (
          scan.events.length === 0 &&
          /=\s*$/.test(scan.codeOnly.trim()) &&
          !scan.codeOnly.includes(';')
        ) {
          inMultilineType = true;
          kept.push(`${i + 1} | ${line}`);
          continue;
        }
      } else if (isClassDecl) {
        emitLine = true;
        pushKind = 'class';
      } else if (isTopDecl) {
        emitLine = true;
        pushKind = 'body';
      }
    } else if (inContract) {
      emitLine = true;
      pushKind = 'contract';
    } else if (atClassMember && !wasInBlockComment && !wasInTemplate) {
      const isPureComment = trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*');
      if (trimmed !== '' && !isPureComment) {
        emitLine = true;
        pushKind = 'body';
      }
    }

    if (emitLine) {
      kept.push(`${i + 1} | ${line}`);
    }

    // Step through structural braces in exact source order
    let emittedClosingAfterBody = false;
    for (const ev of scan.events) {
      if (ev === '{') {
        const wasCollapsed = isInCollapsedBody();
        blockStack.push(wasCollapsed ? 'body' : pushKind);
        if (!wasCollapsed && pushKind === 'body') {
          bodyStartLine = i + 2; // 1-indexed next line
          const indentMatch = /^(\s*)/.exec(line);
          bodyIndent = `${indentMatch ? indentMatch[1] : ''}  `;
          // If this line wasn't already emitted (unlikely), keep brace nesting consistent
        }
      } else if (ev === '}') {
        if (blockStack.length === 0) continue;
        const popped = blockStack.pop()!;
        const stillCollapsed = isInCollapsedBody();
        if (popped === 'body' && !stillCollapsed) {
          if (inCollapsedBefore && !emitLine && !emittedClosingAfterBody) {
            flushBodyStub(i);
            kept.push(`${i + 1} | ${line}`);
            emittedClosingAfterBody = true;
          }
        } else if (popped === 'class' && !emitLine && !emittedClosingAfterBody) {
          kept.push(`${i + 1} | ${line}`);
          emittedClosingAfterBody = true;
        }
      }
    }
  }

  return kept.length > 0 ? kept.join('\n') : lines.slice(0, 20).map((l, i) => `${i + 1} | ${l}`).join('\n');
}

/**
 * Generates a compact, readable unified diff with 2 lines of context.
 */
export function computeUnifiedDiff(
  filePath: string,
  beforeText: string | null,
  afterText: string | null
): { diff: string; linesAdded: number; linesRemoved: number } {
  if (beforeText === null && afterText === null) {
    return { diff: '', linesAdded: 0, linesRemoved: 0 };
  }
  const a = beforeText === null ? [] : beforeText.split(/\r?\n/);
  const b = afterText === null ? [] : afterText.split(/\r?\n/);

  // Trim common prefix and suffix for compact fast diffs
  let prefix = 0;
  while (prefix < a.length && prefix < b.length && a[prefix] === b[prefix]) {
    prefix += 1;
  }
  let suffix = 0;
  while (
    suffix < a.length - prefix &&
    suffix < b.length - prefix &&
    a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const aMid = a.slice(prefix, a.length - suffix);
  const bMid = b.slice(prefix, b.length - suffix);

  if (aMid.length === 0 && bMid.length === 0 && beforeText === afterText) {
    return { diff: '(no changes)', linesAdded: 0, linesRemoved: 0 };
  }

  const contextLines = 2;
  const ctxStart = Math.max(0, prefix - contextLines);
  const ctxBefore = a.slice(ctxStart, prefix);
  const ctxAfter = a.slice(a.length - suffix, Math.min(a.length, a.length - suffix + contextLines));

  const header = [
    `--- ${beforeText === null ? '/dev/null' : `a/${filePath}`}`,
    `+++ ${afterText === null ? '/dev/null' : `b/${filePath}`}`,
    `@@ -${ctxStart + 1},${ctxBefore.length + aMid.length + ctxAfter.length} +${ctxStart + 1},${ctxBefore.length + bMid.length + ctxAfter.length} @@`,
  ];

  const body: string[] = [];
  for (const l of ctxBefore) body.push(` ${l}`);
  for (const l of aMid) body.push(`-${l}`);
  for (const l of bMid) body.push(`+${l}`);
  for (const l of ctxAfter) body.push(` ${l}`);

  return {
    diff: [...header, ...body].join('\n'),
    linesAdded: bMid.length,
    linesRemoved: aMid.length,
  };
}

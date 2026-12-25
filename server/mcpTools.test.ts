import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  buildFileTree,
  extractOutline,
  findAgentInstructionFile,
  findFilesByGlob,
  formatNumberedLines,
  searchInProject,
} from './mcpTools';

const DEMO_DIR = path.resolve(process.cwd(), 'demo-project');

test('extractOutline finds Express routes, interfaces, types, and functions', () => {
  const serverSrc = fs.readFileSync(path.join(DEMO_DIR, 'src/server.ts'), 'utf8');
  const outline = extractOutline(serverSrc, 'src/server.ts');
  assert.ok(outline.some((s) => s.kind === 'route' && s.name === 'GET /health'));
  assert.ok(outline.some((s) => s.kind === 'route' && s.name === 'GET /api/invoices'));
  assert.ok(outline.some((s) => s.kind === 'route' && s.name === 'POST /api/invoices/preview'));

  const billingSrc = fs.readFileSync(path.join(DEMO_DIR, 'src/billing.ts'), 'utf8');
  const billingOutline = extractOutline(billingSrc, 'src/billing.ts');
  assert.ok(billingOutline.some((s) => s.kind === 'interface' && s.name === 'InvoiceSummary'));
  assert.ok(billingOutline.some((s) => s.kind === 'function' && s.name === 'calculateInvoiceSummary'));
});

test('formatNumberedLines slices line range cleanly with line numbers', () => {
  const res = formatNumberedLines('line1\nline2\nline3\nline4\nline5', 2, 4);
  assert.equal(res.lineCount, 3);
  assert.equal(res.totalLines, 5);
  assert.equal(res.text, '2 | line2\n3 | line3\n4 | line4');
});

test('findAgentInstructionFile locates AGENT.md in demo-project', () => {
  assert.equal(findAgentInstructionFile(DEMO_DIR), 'AGENT.md');
});

test('searchInProject finds code matches and skips protected secret files by default', () => {
  const res = searchInProject(DEMO_DIR, 'calculateInvoiceSummary', {
    maxResults: 50,
    ignoredDirs: ['node_modules', '.git'],
    customSecretPatterns: [],
  });
  assert.ok(res.matches.length >= 2);
  assert.ok(res.skippedSecretFiles.includes('.env'));
});

test('findFilesByGlob matches TypeScript source files', () => {
  const files = findFilesByGlob(DEMO_DIR, '*.ts', ['node_modules', '.git'], []);
  assert.ok(files.some((f) => f.relativePath === 'src/server.ts'));
  assert.ok(files.some((f) => f.relativePath === 'src/auth.ts'));
});

test('buildFileTree ignores .* files/dirs, direct ignored subdirs, and glob patterns', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mintgate-ignore-'));
  try {
    fs.mkdirSync(path.join(tmp, '.pgdata/base/16384'), { recursive: true });
    fs.mkdirSync(path.join(tmp, 'node_modules/pkg'), { recursive: true });
    fs.mkdirSync(path.join(tmp, 'src'), { recursive: true });
    fs.writeFileSync(path.join(tmp, '.env'), 'SECRET=1');
    fs.writeFileSync(path.join(tmp, '.gitignore'), 'node_modules');
    fs.writeFileSync(path.join(tmp, 'debug.log'), 'noisy');
    fs.writeFileSync(path.join(tmp, 'src/index.ts'), 'export const ok = true;');
    fs.writeFileSync(path.join(tmp, 'src/.hidden.ts'), 'secret');

    const ignored = ['.*', 'node_modules', '*.log'];
    const tree = buildFileTree(tmp, { ignoredDirs: ignored, customSecretPatterns: [] });
    const names = tree.map((n) => n.name);
    assert.deepEqual(names, ['src']);
    assert.deepEqual(tree[0].children?.map((c) => c.name), ['index.ts']);

    const directDot = buildFileTree(tmp, { relativeDir: '.pgdata/base', ignoredDirs: ignored, customSecretPatterns: [] });
    assert.deepEqual(directDot, []);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

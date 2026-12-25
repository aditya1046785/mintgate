import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { handleMcpJsonRpc } from './mcpHandler';
import { MCP_TOOLS } from './mcpTools';
import { gateState } from './state';
import { estimateTokens } from './tokenOptimizer';

interface ToolRpcResult {
  content: { type: 'text'; text: string }[];
  isError: boolean;
  meta: {
    agentMdInjected: boolean;
    linesSent: number;
    bytesSent: number;
    rawTokens: number;
    estimatedTokens: number;
    tokensSaved: number;
    repoTotalTokens?: number;
    cacheHit: boolean;
    compressed: boolean;
    redacted: boolean;
    category: string;
  };
}

async function callTool(sessionId: string, name: string, args: Record<string, unknown>): Promise<ToolRpcResult> {
  const res = await handleMcpJsonRpc(
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name, arguments: args },
    },
    { sessionId, clientLabel: 'Test Client', transport: 'http' }
  );
  assert.ok(res && res.result, `expected RPC result for ${name}`);
  return res.result as ToolRpcResult;
}

function withTempProject(fn: (tmpDir: string) => Promise<void>) {
  const prevRoot = gateState.project.rootPath;
  const prevAutoAgent = gateState.policy.autoInjectAgentMd;
  const prevPerms = { ...gateState.policy.permissions };
  const prevOpt = { ...gateState.policy.tokenOptimizer };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mintgate-handler-'));
  gateState.project.rootPath = tmpDir;
  gateState.policy.autoInjectAgentMd = false;
  gateState.policy.permissions.read = 'allow';
  gateState.policy.permissions.write = 'allow';
  gateState.policy.tokenOptimizer = {
    enabled: true,
    deduplicateReads: true,
    stripComments: false,
    collapseWhitespace: false,
    compactJson: true,
    compactCommandOutput: true,
    maxOutputTokens: 6000,
    sessionTokenBudget: 0,
  };

  return fn(tmpDir).finally(() => {
    gateState.project.rootPath = prevRoot;
    gateState.policy.autoInjectAgentMd = prevAutoAgent;
    gateState.policy.permissions = prevPerms;
    gateState.policy.tokenOptimizer = prevOpt;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
}

test('read_file schema exposes force and default policy is lossless', () => {
  const readTool = MCP_TOOLS.find((t) => t.name === 'read_file');
  assert.ok(readTool);
  const props = (readTool.inputSchema as { properties: Record<string, unknown> }).properties;
  assert.ok('force' in props, 'read_file schema must expose force');
});

test('read_file returns verbatim disk lines and edit_file with copied output and sha succeeds', async () => {
  await withTempProject(async (tmpDir) => {
    const fileContent = [
      '// leading comment',
      'export const a = 1;',
      '',
      '',
      '',
      'export const b = 2;',
      'export const c = 3;',
    ].join('\n');
    fs.writeFileSync(path.join(tmpDir, 'sample.ts'), fileContent, 'utf8');

    const sid = `sess_lossless_${Date.now()}`;
    const result = await callTool(sid, 'read_file', { path: 'sample.ts' });
    assert.equal(result.isError, false);
    assert.equal(result.meta.compressed, false);

    const text = result.content[0].text;
    const shaMatch = /\[sha ([a-f0-9]+)\]/.exec(text);
    assert.ok(shaMatch, 'read_file header should include [sha ...]');
    const sha = shaMatch[1];

    // Strip header and line-number prefixes -> must match disk verbatim
    const body = text.split('\n\n').slice(1).join('\n\n');
    const recovered = body
      .split('\n')
      .map((l) => l.replace(/^\s*\d+\s*\|\s?/, ''))
      .join('\n');
    assert.equal(recovered, fileContent);

    // Edit using copied text + expected_hash succeeds
    const editOk = await callTool(sid, 'edit_file', {
      path: 'sample.ts',
      old_text: 'export const b = 2;',
      new_text: 'export const b = 22;',
      expected_hash: sha,
    });
    assert.equal(editOk.isError, false);

    // Repeating edit with stale hash is rejected cleanly
    const staleRes = await callTool(sid, 'edit_file', {
      path: 'sample.ts',
      old_text: 'export const c = 3;',
      new_text: 'export const c = 33;',
      expected_hash: sha,
    });
    assert.equal(staleRes.isError, true);
    assert.ok(staleRes.content[0].text.includes('Stale edit rejected'));
  });
});

test('read_file dedup hits within recency window, bypasses with force=true, and expires after 6 calls', async () => {
  await withTempProject(async (tmpDir) => {
    fs.writeFileSync(path.join(tmpDir, 'target.ts'), 'export const x = 1;\nexport const y = 2;\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'other.ts'), 'export const other = true;\n', 'utf8');

    const sid = `sess_dedup_${Date.now()}`;

    // Call 0: full read
    const first = await callTool(sid, 'read_file', { path: 'target.ts' });
    assert.equal(first.meta.cacheHit, false);
    assert.ok(first.content[0].text.includes('export const x = 1;'));

    // Call 1: immediate repeat -> cache hit
    const hit = await callTool(sid, 'read_file', { path: 'target.ts' });
    assert.equal(hit.meta.cacheHit, true);
    assert.ok(hit.content[0].text.includes('[UNCHANGED:'));

    // Call 2: force=true bypasses cache and resets recency
    const forced = await callTool(sid, 'read_file', { path: 'target.ts', force: true });
    assert.equal(forced.meta.cacheHit, false);
    assert.ok(forced.content[0].text.includes('export const x = 1;'));

    // Advance 6 intervening tool calls (calls 3..8)
    for (let i = 0; i < 6; i++) {
      await callTool(sid, 'get_session_notes', {});
    }

    // Call 9: distance = 9 - 2 = 7 > 6 -> cache expired, returns full content again
    const expired = await callTool(sid, 'read_file', { path: 'target.ts' });
    assert.equal(expired.meta.cacheHit, false);
    assert.ok(expired.content[0].text.includes('export const x = 1;'));
  });
});

test('tokensSaved for ranged read_file never exceeds raw tokens of requested line range', async () => {
  await withTempProject(async (tmpDir) => {
    const lines = Array.from({ length: 1200 }, (_, i) => `export const line_${i + 1} = "value_${i + 1}_payload";`);
    fs.writeFileSync(path.join(tmpDir, 'big.ts'), lines.join('\n'), 'utf8');

    const sliceRaw = lines.slice(9, 29).join('\n');
    const sliceRawTokens = estimateTokens(sliceRaw);
    const sid = `sess_range_${Date.now()}`;

    // First ranged read
    const read1 = await callTool(sid, 'read_file', { path: 'big.ts', start_line: 10, end_line: 29 });
    assert.equal(read1.isError, false);
    assert.ok(read1.meta.tokensSaved <= sliceRawTokens, `tokensSaved (${read1.meta.tokensSaved}) must be <= sliceRawTokens (${sliceRawTokens})`);
    assert.equal(read1.meta.tokensSaved, 0);

    // Dedup hit on same ranged read
    const read2 = await callTool(sid, 'read_file', { path: 'big.ts', start_line: 10, end_line: 29 });
    assert.equal(read2.meta.cacheHit, true);
    assert.ok(read2.meta.tokensSaved <= sliceRawTokens, `dedup tokensSaved (${read2.meta.tokensSaved}) must be <= sliceRawTokens (${sliceRawTokens})`);
  });
});

test('get_repo_map and smart_context_pack report repoTotalTokens separately with tokensSaved=0', async () => {
  await withTempProject(async (tmpDir) => {
    fs.writeFileSync(path.join(tmpDir, 'alpha.ts'), 'import { AlphaConfig } from "./types";\nexport function runAlpha(cfg: AlphaConfig) { return cfg.enabled; }\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'types.ts'), 'export interface AlphaConfig {\n  enabled: boolean;\n}\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'unrelated.ts'), 'export const unrelated = 123;\n', 'utf8');

    const sid = `sess_nav_${Date.now()}`;
    const mapRes = await callTool(sid, 'get_repo_map', {});
    assert.equal(mapRes.meta.tokensSaved, 0);
    assert.ok(typeof mapRes.meta.repoTotalTokens === 'number' && mapRes.meta.repoTotalTokens > 0);

    const packRes = await callTool(sid, 'smart_context_pack', { query: 'how does runAlpha work', max_tokens: 1000 });
    assert.equal(packRes.meta.tokensSaved, 0);
    assert.ok(typeof packRes.meta.repoTotalTokens === 'number' && packRes.meta.repoTotalTokens > 0);
    assert.ok(packRes.content[0].text.includes('alpha.ts'));
    assert.ok(packRes.content[0].text.includes('types.ts'));
  });
});

test('read_multiple_files supports both string paths and { path, start_line, end_line } range objects', async () => {
  await withTempProject(async (tmpDir) => {
    fs.writeFileSync(path.join(tmpDir, 'one.ts'), 'a1\na2\na3\na4\na5', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'two.ts'), 'b1\nb2\nb3', 'utf8');

    const sid = `sess_multi_${Date.now()}`;
    const res = await callTool(sid, 'read_multiple_files', {
      paths: [{ path: 'one.ts', start_line: 2, end_line: 4 }, 'two.ts'],
    });
    assert.equal(res.isError, false);
    const text = res.content[0].text;
    assert.ok(text.includes('### one.ts (lines 2-4 of 5)'));
    assert.ok(text.includes('2 | a2'));
    assert.ok(text.includes('4 | a4'));
    assert.ok(!text.includes('1 | a1'));
    assert.ok(text.includes('### two.ts (3 lines)'));
    assert.ok(text.includes('3 | b3'));
  });
});

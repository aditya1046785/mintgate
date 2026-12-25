import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {
  countLines,
  estimateTokens,
  inspectPathForSecrets,
  redactSecretContent,
  resolveExternalPath,
  resolveSafePath,
  scanContentForSecrets,
  validateGitArgs,
  validateReadCommand,
} from './security';

const ROOT = path.resolve(process.cwd(), 'demo-project');

test('resolveSafePath allows paths inside project root and blocks traversal', () => {
  const ok = resolveSafePath(ROOT, 'src/server.ts', { mustExist: true });
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.relativePath, 'src/server.ts');
  }

  const traversal = resolveSafePath(ROOT, '../package.json');
  assert.equal(traversal.ok, false);

  const absEscape = resolveSafePath(ROOT, '/etc/passwd');
  assert.equal(absEscape.ok, false);

  const nullByte = resolveSafePath(ROOT, 'src/server.ts\0.png');
  assert.equal(nullByte.ok, false);
});

test('inspectPathForSecrets flags secret files and ignores safe example files', () => {
  assert.equal(inspectPathForSecrets('.env').isSecret, true);
  assert.equal(inspectPathForSecrets('config/.env.production').isSecret, true);
  assert.equal(inspectPathForSecrets('.env.example').isSecret, false);
  assert.equal(inspectPathForSecrets('certs/server.pem').isSecret, true);
  assert.equal(inspectPathForSecrets('.ssh/id_ed25519').isSecret, true);
  assert.equal(inspectPathForSecrets('credentials.json').isSecret, true);
  assert.equal(inspectPathForSecrets('src/server.ts').isSecret, false);
  assert.equal(inspectPathForSecrets('custom/my.vault', ['*.vault']).isSecret, true);
});

test('scanContentForSecrets and redactSecretContent protect values while preserving keys', () => {
  const envSample = [
    '# comment',
    'PORT=4040',
    'NODE_ENV=sandbox',
    'DATABASE_URL=postgres://user:pass123@127.0.0.1:5432/db',
    'WEBHOOK_SECRET=demo_placeholder_value_999',
  ].join('\n');

  const scan = scanContentForSecrets(envSample);
  assert.equal(scan.hasSensitiveContent, true);
  assert.ok(scan.labels.length >= 1);

  const redacted = redactSecretContent(envSample, true);
  assert.ok(redacted.includes('PORT=4040'));
  assert.ok(redacted.includes('NODE_ENV=sandbox'));
  assert.ok(!redacted.includes('pass123'));
  assert.ok(!redacted.includes('demo_placeholder_value_999'));
  assert.ok(redacted.includes('[REDACTED]'));
});

test('validateReadCommand allows safe commands, detects secret hits, and blocks dangerous flags or shell ops', () => {
  const safe = validateReadCommand('wc -l src/server.ts', ROOT);
  assert.equal(safe.ok, true);
  if (safe.ok) {
    assert.equal(safe.cmd, 'wc');
    assert.equal(safe.secretHits.length, 0);
  }

  const secretRead = validateReadCommand('cat .env', ROOT);
  assert.equal(secretRead.ok, true);
  if (secretRead.ok) {
    assert.equal(secretRead.secretHits.length, 1);
    assert.equal(secretRead.secretHits[0].relativePath, '.env');
  }

  assert.equal(validateReadCommand('rm -rf src', ROOT).ok, false);
  assert.equal(validateReadCommand('cat src/server.ts | grep foo', ROOT).ok, false);
  assert.equal(validateReadCommand('cat ../package.json', ROOT).ok, false);
  assert.equal(validateReadCommand('find . -name "*.ts" -exec cat {} +', ROOT).ok, false);
  assert.equal(validateReadCommand('tail -f src/server.ts', ROOT).ok, false);
  assert.equal(validateReadCommand('grep -f .env src/server.ts', ROOT).ok, false);
});

test('validateGitArgs permits read-only git subcommands and blocks unsafe flags', () => {
  assert.equal(validateGitArgs('status').ok, true);
  assert.equal(validateGitArgs('log', ['-n', '5']).ok, true);
  assert.equal(validateGitArgs('diff', ['--stat']).ok, true);
  assert.equal(validateGitArgs('commit', ['-m', 'x']).ok, false);
  assert.equal(validateGitArgs('push').ok, false);
  assert.equal(validateGitArgs('diff', ['--ext-diff']).ok, false);
  assert.equal(validateGitArgs('branch', ['-D', 'main']).ok, false);
});

test('line counting and token estimation are deterministic', () => {
  assert.equal(countLines(''), 0);
  assert.equal(countLines('a\nb\nc'), 3);
  assert.equal(estimateTokens(''), 0);
  assert.equal(estimateTokens('12345678'), 2);
});

test('resolveExternalPath resolves valid external paths, rejects null bytes, and keeps secret detection active', () => {
  const pkg = resolveExternalPath(ROOT, '../package.json', { mustExist: true });
  assert.equal(pkg.ok, true);
  if (pkg.ok) {
    assert.ok(path.isAbsolute(pkg.absolutePath));
    assert.ok(pkg.absolutePath.endsWith('package.json'));
  }

  const missing = resolveExternalPath(ROOT, '../definitely-missing-file-xyz.txt', { mustExist: true });
  assert.equal(missing.ok, false);

  const futureWrite = resolveExternalPath(ROOT, '../nested-new-dir/output.txt', { mustExist: false });
  assert.equal(futureWrite.ok, true);
  if (futureWrite.ok) {
    assert.ok(path.isAbsolute(futureWrite.absolutePath));
    assert.ok(futureWrite.absolutePath.endsWith(path.join('nested-new-dir', 'output.txt')));
  }

  assert.equal(resolveExternalPath(ROOT, '../package.json\0.txt').ok, false);
  assert.equal(resolveExternalPath(ROOT, '   ').ok, false);

  assert.equal(inspectPathForSecrets('/home/user/.ssh/id_rsa').isSecret, true);
  assert.equal(inspectPathForSecrets('/etc/app/.env').isSecret, true);
  assert.equal(inspectPathForSecrets('/home/user/.aws/credentials').isSecret, true);
});

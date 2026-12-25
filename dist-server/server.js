// server.ts
import crypto4 from "node:crypto";
import fs6 from "node:fs";
import http from "node:http";
import os2 from "node:os";
import path7 from "node:path";
import express from "express";
import { createServer as createViteServer } from "vite";

// server/mcpHandler.ts
import crypto3 from "node:crypto";
import fs5 from "node:fs";
import path6 from "node:path";

// server/mcpSuperTools.ts
import { execFile as execFile2 } from "node:child_process";
import fs3 from "node:fs";
import path4 from "node:path";
import { promisify as promisify2 } from "node:util";

// server/mcpTools.ts
import { execFile } from "node:child_process";
import fs2 from "node:fs";
import path2 from "node:path";
import { promisify } from "node:util";

// server/security.ts
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
var BUILTIN_SECRET_RULES = [
  {
    id: "env-file",
    label: "Environment variable file (.env)",
    risk: "high",
    matchPath: (base) => {
      const lower = base.toLowerCase();
      if (lower === ".env.example" || lower === ".env.sample" || lower === ".env.template") {
        return false;
      }
      return lower === ".env" || lower.startsWith(".env.");
    }
  },
  {
    id: "private-key-ext",
    label: "Private key or certificate bundle",
    risk: "critical",
    matchPath: (base) => /\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk)$/i.test(base)
  },
  {
    id: "ssh-key-name",
    label: "SSH identity key",
    risk: "critical",
    matchPath: (base, rel) => /(^|\/)\.ssh\//i.test(rel) || /^(id_rsa|id_dsa|id_ecdsa|id_ed25519)(\..+)?$/i.test(base)
  },
  {
    id: "cloud-credentials",
    label: "Cloud or registry credentials file",
    risk: "critical",
    matchPath: (base, rel) => {
      const lower = base.toLowerCase();
      return /(^|\/)\.aws\/(credentials|config)$/i.test(rel) || /(^|\/)\.gnupg\//i.test(rel) || lower === ".npmrc" || lower === ".pypirc" || lower === ".netrc" || lower === ".dockercfg" || lower === "credentials.json" || lower === "secrets.json" || lower === "secrets.yaml" || lower === "secrets.yml" || lower === "secrets.toml" || lower.startsWith("service-account") && lower.endsWith(".json") || lower === "kubeconfig" || lower === "wallet.dat";
    }
  },
  {
    id: "secret-keyword-file",
    label: "Filename indicates secrets or private tokens",
    risk: "medium",
    matchPath: (base) => {
      const lower = base.toLowerCase();
      if (lower.endsWith(".example") || lower.endsWith(".sample") || lower.endsWith(".md")) {
        return false;
      }
      return /(^|[._-])(secret|secrets|token|tokens|apikey|api_key|private_key|password|passwords|auth_key)([._-]|$)/i.test(lower);
    }
  }
];
var CONTENT_SECRET_PATTERNS = [
  { label: "Private key header block", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { label: "AWS access key pattern", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "GitHub token pattern", regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/ },
  { label: "API key prefix pattern", regex: /\bsk-[A-Za-z0-9_-]{20,}\b/ },
  { label: "Database URI with credentials", regex: /\b(postgres|postgresql|mysql|mongodb(\+srv)?|redis):\/\/[^:\s/]+:[^@\s]+@/i },
  { label: "Secret/token assignment", regex: /^\s*(?:export\s+)?[A-Z0-9_]*(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*\s*=\s*.+$/im }
];
function globToRegExp(glob) {
  const escaped = glob.trim().replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*\*/g, "::DOUBLE_STAR::").replace(/\*/g, "[^/]*").replace(/\?/g, ".").replace(/::DOUBLE_STAR::/g, ".*");
  return new RegExp(`(^|/)${escaped}$`, "i");
}
function normalizeRelativePath(inputPath) {
  const unix = inputPath.replace(/\\/g, "/").trim();
  if (!unix || unix === ".") return "";
  return unix.replace(/^\/+/, "").replace(/\/+$/, "");
}
function resolveSafePath(rootDir, requestedPath, options) {
  const normalizedRoot = path.resolve(rootDir);
  const raw = (requestedPath ?? "").trim();
  if (raw.includes("\0")) {
    return { ok: false, error: "Invalid null byte in path." };
  }
  const candidate = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(normalizedRoot, raw || ".");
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
      const rel2 = path.relative(realRoot, realCandidate).replace(/\\/g, "/");
      return { ok: true, absolutePath: realCandidate, relativePath: rel2 };
    } catch {
      if (options?.mustExist) {
        return { ok: false, error: `Path not found: "${raw}".` };
      }
    }
  }
  const rel = path.relative(normalizedRoot, candidate).replace(/\\/g, "/");
  return { ok: true, absolutePath: candidate, relativePath: rel };
}
function resolveExternalPath(rootDir, requestedPath, options) {
  const raw = (requestedPath ?? "").trim();
  if (!raw) {
    return { ok: false, error: "Path cannot be empty." };
  }
  if (raw.includes("\0")) {
    return { ok: false, error: "Invalid null byte in path." };
  }
  let expanded = raw;
  if (raw === "~") {
    expanded = os.homedir();
  } else if (raw.startsWith("~/") || raw.startsWith("~\\")) {
    expanded = path.join(os.homedir(), raw.slice(2));
  }
  const candidate = path.isAbsolute(expanded) ? path.resolve(expanded) : path.resolve(path.resolve(rootDir), expanded);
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
  const tailParts = [];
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
function inspectPathForSecrets(relativePath, customPatterns = []) {
  const normalized = normalizeRelativePath(relativePath);
  if (!normalized) {
    return {
      isSecret: false,
      reason: null,
      matchedRule: null,
      riskLevel: "none",
      findingCount: 0,
      findingLabels: []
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
        findingLabels: [rule.label]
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
          riskLevel: "high",
          findingCount: 1,
          findingLabels: [`Custom pattern: ${trimmed}`]
        };
      }
    } catch {
    }
  }
  return {
    isSecret: false,
    reason: null,
    matchedRule: null,
    riskLevel: "none",
    findingCount: 0,
    findingLabels: []
  };
}
function scanContentForSecrets(content) {
  const labels = [];
  for (const pattern of CONTENT_SECRET_PATTERNS) {
    if (pattern.regex.test(content)) {
      labels.push(pattern.label);
    }
  }
  return {
    hasSensitiveContent: labels.length > 0,
    labels
  };
}
function redactSecretContent(content, isEnvLike) {
  let out = content.replace(
    /-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----[\s\S]*?-----END \1-----/g,
    "-----BEGIN $1-----\n[REDACTED BY MINTGATE]\n-----END $1-----"
  );
  out = out.replace(/\b(AKIA[0-9A-Z]{4})[0-9A-Z]{12}\b/g, "$1\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022");
  out = out.replace(/\b(gh[pousr]_)[A-Za-z0-9_]{16,}\b/g, "$1\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022");
  out = out.replace(/\b(sk-[A-Za-z0-9_-]{4})[A-Za-z0-9_-]{12,}\b/g, "$1\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022");
  out = out.replace(
    /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:)[^@\s]+(@)/gi,
    "$1\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022$2"
  );
  if (isEnvLike) {
    out = out.split(/\r?\n/).map((line) => {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) return line;
      const match = line.match(/^(\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)(.+)$/);
      if (!match) return line;
      const [, prefix, key, rawVal] = match;
      const unquoted = rawVal.trim().replace(/^['"]|['"]$/g, "");
      if (!unquoted) return line;
      if (/^(NODE_ENV|PORT|HOST|LOG_LEVEL|APP_MODE|TZ|DEBUG)$/i.test(key)) {
        return line;
      }
      return `${prefix}\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022[REDACTED]`;
    }).join("\n");
  } else {
    out = out.replace(
      /^(\s*(?:export\s+)?[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*\s*[:=]\s*['"]?)([^'"\s\r\n]+)(['"]?)/gim,
      "$1\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022[REDACTED]$3"
    );
  }
  return out;
}
var ALLOWED_READ_COMMANDS = /* @__PURE__ */ new Set([
  "cat",
  "head",
  "tail",
  "wc",
  "grep",
  "ls",
  "find",
  "stat",
  "file",
  "du",
  "diff",
  "pwd",
  "tree"
]);
var FORBIDDEN_FIND_FLAGS = /* @__PURE__ */ new Set(["-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprintf", "-fls"]);
function tokenizeCommandArgs(commandLine) {
  const tokens = [];
  let current = "";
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
      } else if (ch === "\\" && i + 1 < commandLine.length) {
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
    } else if (ch === "\\" && i + 1 < commandLine.length) {
      current += commandLine[++i];
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
    } else if (";|&><`$".includes(ch)) {
      return {
        ok: false,
        error: `Shell operator "${ch}" is blocked. Only single read-only commands are permitted.`
      };
    } else {
      current += ch;
    }
  }
  if (inSingle || inDouble) {
    return { ok: false, error: "Unclosed quote in command." };
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  if (tokens.length === 0) {
    return { ok: false, error: "Empty command." };
  }
  return { ok: true, tokens };
}
function validateReadCommand(commandLine, rootDir, customSecretPatterns = []) {
  const tokenized = tokenizeCommandArgs(commandLine);
  if (!tokenized.ok) return tokenized;
  const [rawCmd, ...args] = tokenized.tokens;
  const cmd = path.basename(rawCmd).toLowerCase();
  if (rawCmd.includes("/") || !ALLOWED_READ_COMMANDS.has(cmd)) {
    return {
      ok: false,
      error: `Command "${rawCmd}" is not in the read-only allowlist (${Array.from(ALLOWED_READ_COMMANDS).join(", ")}).`
    };
  }
  const referencedPaths = [];
  const secretHits = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (cmd === "find" && FORBIDDEN_FIND_FLAGS.has(arg)) {
      return { ok: false, error: `Flag "${arg}" is blocked for read-only safety.` };
    }
    if (arg === "--ext-diff" || arg === "--textconv" || arg === "--filter") {
      return { ok: false, error: `Flag "${arg}" is blocked for read-only safety.` };
    }
    if (arg.startsWith("-")) {
      if (cmd === "grep" && (arg === "-f" || arg === "--file" || arg.startsWith("--file=") || /^-.*f/.test(arg) && !arg.startsWith("--"))) {
        return { ok: false, error: 'Flag "-f/--file" is blocked on grep for secret-file protection.' };
      }
      if ((cmd === "head" || cmd === "tail") && arg === "-f") {
        return { ok: false, error: "Follow mode (-f) is disabled for bounded read-only execution." };
      }
      if (arg === "--follow") {
        return { ok: false, error: "Follow mode (--follow) is disabled." };
      }
      continue;
    }
    if (cmd === "grep") {
      if (i > 0 && (args[i - 1] === "-e" || args[i - 1] === "--regexp")) {
        continue;
      }
      if (referencedPaths.length === 0 && !args.slice(0, i).some((a) => a === "-e" || a === "--regexp")) {
        const hasEarlierNonFlag = args.slice(0, i).some((a) => !a.startsWith("-"));
        if (!hasEarlierNonFlag) {
          continue;
        }
      }
    }
    if (cmd === "find" && i > 0) {
      const prev = args[i - 1];
      if (["-name", "-iname", "-path", "-ipath", "-type", "-maxdepth", "-mindepth", "-size", "-regex"].includes(prev)) {
        continue;
      }
    }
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
var ALLOWED_GIT_SUBCOMMANDS = /* @__PURE__ */ new Set([
  "status",
  "log",
  "diff",
  "branch",
  "show",
  "blame",
  "rev-parse",
  "tag"
]);
function validateGitArgs(subcommand, extraArgs = []) {
  const sub = subcommand.trim().toLowerCase();
  if (!ALLOWED_GIT_SUBCOMMANDS.has(sub)) {
    return {
      ok: false,
      error: `Git subcommand "${subcommand}" is not allowed. Permitted: ${Array.from(ALLOWED_GIT_SUBCOMMANDS).join(", ")}.`
    };
  }
  const safeExtras = [];
  for (const arg of extraArgs) {
    if (arg === "--ext-diff" || arg === "--textconv" || arg === "--exec" || arg.startsWith("--upload-pack") || arg.startsWith("--receive-pack") || arg.startsWith("--output") || arg === "-D" || arg === "-d" || arg === "-m" || arg === "-M" || arg === "-c" || arg === "-C") {
      return { ok: false, error: `Git flag "${arg}" is blocked in read-only mode.` };
    }
    if (arg.startsWith("..") || arg.includes("/../")) {
      return { ok: false, error: `Unsafe path traversal argument "${arg}".` };
    }
    safeExtras.push(arg);
  }
  const prefix = [];
  if (sub === "diff" || sub === "show") {
    prefix.push("--no-ext-diff", "--no-textconv");
  }
  if (sub === "log" && !safeExtras.some((a) => a.startsWith("-n") || a === "--max-count")) {
    safeExtras.push("-n", "20");
  }
  if (sub === "status" && !safeExtras.includes("--porcelain") && !safeExtras.includes("-s")) {
    safeExtras.push("-s");
  }
  if (sub === "branch" && !safeExtras.includes("--list")) {
    safeExtras.push("--list");
  }
  return { ok: true, args: [sub, ...prefix, ...safeExtras] };
}
function countLines(text) {
  if (!text) return 0;
  return text.split(/\r?\n/).length;
}
var CATASTROPHIC_COMMAND_PATTERNS = [
  { label: "Privilege escalation (sudo/su)", regex: /(^|[;&|\s])(sudo|su|doas|pkexec)\b/i },
  { label: "Destructive filesystem wipe", regex: /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+(\/|~|\$HOME|\*)(\s|$)/i },
  { label: "Disk format or raw write (mkfs/dd/fdisk)", regex: /\b(mkfs|fdisk|parted|wipefs|shred|dd\s+if=)\b/i },
  { label: "System power or init control", regex: /\b(shutdown|reboot|poweroff|halt|init\s+[06]|systemctl\s+(poweroff|reboot|halt))\b/i },
  { label: "Piped remote script execution", regex: /\b(curl|wget)\b.*\|\s*(sh|bash|zsh|python|node)\b/i },
  { label: "Fork bomb pattern", regex: /:\(\)\s*\{.*:\s*\|\s*:/ },
  { label: "Global permission wipe", regex: /\bchmod\s+(-R\s+)?777\s+\/(\s|$)/i }
];
function validateWriteCommand(commandLine) {
  const trimmed = commandLine.trim();
  if (!trimmed) {
    return { ok: false, error: "Command cannot be empty." };
  }
  if (trimmed.length > 600) {
    return { ok: false, error: "Command exceeds maximum allowed length (600 chars)." };
  }
  for (const rule of CATASTROPHIC_COMMAND_PATTERNS) {
    if (rule.regex.test(trimmed)) {
      return { ok: false, error: `Command blocked by safety guard: ${rule.label}.` };
    }
  }
  return { ok: true, command: trimmed };
}
var ALLOWED_GIT_WRITE_SUBCOMMANDS = /* @__PURE__ */ new Set([
  "add",
  "commit",
  "stash",
  "checkout",
  "switch",
  "restore",
  "reset"
]);
function validateGitWriteArgs(subcommand, extraArgs = []) {
  const sub = subcommand.trim().toLowerCase();
  if (!ALLOWED_GIT_WRITE_SUBCOMMANDS.has(sub)) {
    return {
      ok: false,
      error: `Git write subcommand "${subcommand}" is not allowed. Permitted: ${Array.from(ALLOWED_GIT_WRITE_SUBCOMMANDS).join(", ")}.`
    };
  }
  for (const arg of extraArgs) {
    if (arg === "--hard" || arg === "--force" || arg === "-f" || arg === "--no-verify") {
      return { ok: false, error: `Git flag "${arg}" is blocked by MintGate safety policy.` };
    }
    if (arg.startsWith("..") || arg.includes("/../")) {
      return { ok: false, error: `Unsafe path traversal argument "${arg}".` };
    }
  }
  return { ok: true, args: [sub, ...extraArgs] };
}

// server/mcpTools.ts
var execFileAsync = promisify(execFile);
var BINARY_EXTENSIONS = /* @__PURE__ */ new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".bmp",
  ".tiff",
  ".pdf",
  ".zip",
  ".tar",
  ".gz",
  ".bz2",
  ".7z",
  ".xz",
  ".woff",
  ".woff2",
  ".ttf",
  ".eot",
  ".otf",
  ".mp3",
  ".mp4",
  ".mov",
  ".avi",
  ".mkv",
  ".wav",
  ".ogg",
  ".webm",
  ".so",
  ".dll",
  ".dylib",
  ".exe",
  ".bin",
  ".o",
  ".a",
  ".pyc",
  ".class",
  ".wasm",
  ".sqlite",
  ".db"
]);
function isBinaryExtension(filePath) {
  return BINARY_EXTENSIONS.has(path2.extname(filePath).toLowerCase());
}
function findAgentInstructionFile(rootDir) {
  const candidates = ["AGENT.md", "AGENTS.md", "CLAUDE.md", ".agent.md", "docs/AGENT.md"];
  for (const name of candidates) {
    const full = path2.join(rootDir, name);
    if (fs2.existsSync(full) && fs2.statSync(full).isFile()) {
      return name;
    }
  }
  return null;
}
function compileIgnoreMatchers(ignoredPatterns) {
  const matchers = [];
  for (const raw of ignoredPatterns) {
    const pattern = raw.trim();
    if (!pattern) continue;
    if (pattern === ".*") {
      matchers.push((name) => name.startsWith("."));
      continue;
    }
    const hasGlob = /[*?]/.test(pattern);
    if (hasGlob) {
      try {
        const re = globToRegExp(pattern);
        matchers.push((name, relPath) => re.test(name) || re.test(relPath));
      } catch {
      }
      continue;
    }
    matchers.push((name, relPath) => name === pattern || relPath === pattern || relPath.startsWith(`${pattern}/`));
  }
  return matchers;
}
function isIgnoredEntry(name, relPath, matchers) {
  return matchers.some((fn) => fn(name, relPath));
}
function buildFileTree(rootDir, options) {
  const resolved = resolveSafePath(rootDir, options.relativeDir || ".", { mustExist: true });
  if (!resolved.ok) return [];
  const ignoreMatchers = compileIgnoreMatchers(options.ignoredDirs);
  const maxDepth = options.maxDepth ?? 4;
  if (resolved.relativePath) {
    const parts = resolved.relativePath.split("/").filter(Boolean);
    let running = "";
    for (const part of parts) {
      running = running ? `${running}/${part}` : part;
      if (isIgnoredEntry(part, running, ignoreMatchers)) {
        return [];
      }
    }
  }
  const walk = (absDir, depth) => {
    if (depth > maxDepth) return [];
    let dirents;
    try {
      dirents = fs2.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return [];
    }
    const sorted = dirents.sort((a, b) => {
      if (a.isDirectory() && !b.isDirectory()) return -1;
      if (!a.isDirectory() && b.isDirectory()) return 1;
      return a.name.localeCompare(b.name);
    });
    const nodes = [];
    for (const entry of sorted) {
      const absChild = path2.join(absDir, entry.name);
      const relChild = path2.relative(rootDir, absChild).replace(/\\/g, "/");
      if (isIgnoredEntry(entry.name, relChild, ignoreMatchers)) {
        continue;
      }
      if (entry.isSymbolicLink()) {
        const safeCheck = resolveSafePath(rootDir, relChild, { mustExist: true });
        if (!safeCheck.ok) continue;
      }
      let stat;
      try {
        stat = fs2.statSync(absChild);
      } catch {
        continue;
      }
      const secret = inspectPathForSecrets(relChild, options.customSecretPatterns);
      if (stat.isDirectory()) {
        nodes.push({
          name: entry.name,
          relativePath: relChild,
          type: "directory",
          sizeBytes: 0,
          isSecret: secret.isSecret,
          secretReason: secret.reason,
          children: depth < maxDepth ? walk(absChild, depth + 1) : []
        });
      } else {
        const binary = isBinaryExtension(entry.name);
        let lineCount;
        if (options.includeStats && !binary && !secret.isSecret && stat.size < 256e3) {
          try {
            const raw = fs2.readFileSync(absChild, "utf8");
            lineCount = raw ? raw.split(/\r?\n/).length : 0;
          } catch {
            lineCount = void 0;
          }
        }
        nodes.push({
          name: entry.name,
          relativePath: relChild,
          type: "file",
          sizeBytes: stat.size,
          lineCount,
          isSecret: secret.isSecret,
          secretReason: secret.reason,
          isAgentFile: /^(AGENT|AGENTS|CLAUDE)\.md$/i.test(entry.name),
          isBinary: binary
        });
      }
    }
    return nodes;
  };
  return walk(resolved.absolutePath, 1);
}
function flattenFiles(nodes) {
  const result = [];
  const visit = (list) => {
    for (const node of list) {
      if (node.type === "file") {
        result.push(node);
      } else if (node.children) {
        visit(node.children);
      }
    }
  };
  visit(nodes);
  return result;
}
function extractOutline(content, filePath) {
  const ext = path2.extname(filePath).toLowerCase();
  const lines = content.split(/\r?\n/);
  const symbols = [];
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const line = lines[i];
    if (ext === ".md" || ext === ".mdx") {
      const m = line.match(/^(#{1,4})\s+(.+?)\s*$/);
      if (m) {
        symbols.push({ line: lineNum, kind: "heading", name: `${m[1]} ${m[2]}` });
      }
      continue;
    }
    if (ext === ".py") {
      const cls2 = line.match(/^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)/);
      if (cls2) {
        symbols.push({ line: lineNum, kind: "class", name: cls2[1] });
        continue;
      }
      const fn2 = line.match(/^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
      if (fn2) {
        symbols.push({ line: lineNum, kind: "function", name: fn2[1] });
      }
      continue;
    }
    const route = line.match(/\b(?:app|router)\.(get|post|put|patch|delete|use)\s*\(\s*['"`]([^'"`]+)['"`]/i);
    if (route) {
      symbols.push({ line: lineNum, kind: "route", name: `${route[1].toUpperCase()} ${route[2]}` });
      continue;
    }
    const iface = line.match(/^\s*(?:export\s+)?interface\s+([A-Za-z_][A-Za-z0-9_]*)/);
    if (iface) {
      symbols.push({ line: lineNum, kind: "interface", name: iface[1] });
      continue;
    }
    const typeDef = line.match(/^\s*(?:export\s+)?type\s+([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    if (typeDef) {
      symbols.push({ line: lineNum, kind: "type", name: typeDef[1] });
      continue;
    }
    const cls = line.match(/^\s*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_][A-Za-z0-9_]*)/);
    if (cls) {
      symbols.push({ line: lineNum, kind: "class", name: cls[1] });
      continue;
    }
    const fn = line.match(/^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
    if (fn) {
      symbols.push({ line: lineNum, kind: "function", name: fn[1] });
      continue;
    }
    const goFn = line.match(/^func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
    if (goFn) {
      symbols.push({ line: lineNum, kind: "function", name: goFn[1] });
      continue;
    }
    const rustFn = line.match(/^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)/);
    if (rustFn) {
      symbols.push({ line: lineNum, kind: "function", name: rustFn[1] });
      continue;
    }
    const exportConst = line.match(/^\s*export\s+(?:const|let)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    if (exportConst) {
      symbols.push({ line: lineNum, kind: "const", name: exportConst[1] });
      continue;
    }
  }
  return symbols;
}
function formatNumberedLines(content, startLine, endLine) {
  const allLines = content.split(/\r?\n/);
  const totalLines = allLines.length;
  const start = Math.max(1, startLine ?? 1);
  const end = Math.min(totalLines, endLine ?? totalLines);
  const slice = allLines.slice(start - 1, Math.max(start - 1, end));
  const padWidth = String(end).length;
  const numbered = slice.map((line, idx) => {
    const ln = String(start + idx).padStart(padWidth, " ");
    return `${ln} | ${line}`;
  });
  return {
    text: numbered.join("\n"),
    lineCount: slice.length,
    startLine: start,
    endLine: Math.max(start, end),
    totalLines
  };
}
function searchInProject(rootDir, query, options) {
  const tree = buildFileTree(rootDir, {
    maxDepth: 8,
    ignoredDirs: options.ignoredDirs,
    customSecretPatterns: options.customSecretPatterns,
    includeStats: false
  });
  const files = flattenFiles(tree);
  const matches = [];
  const skippedSecretFiles = [];
  const fileRegex = options.filePattern ? globToRegExp(options.filePattern) : null;
  let searchRegex;
  try {
    const flags = options.caseSensitive ? "" : "i";
    const source = options.regex ? query : query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    searchRegex = new RegExp(source, flags);
  } catch {
    throw new Error(`Invalid regular expression: "${query}"`);
  }
  let truncated = false;
  for (const file of files) {
    if (file.isBinary || file.sizeBytes > 1e6) continue;
    if (fileRegex && !fileRegex.test(file.relativePath) && !fileRegex.test(file.name)) continue;
    if (file.isSecret && !options.includeSecrets) {
      skippedSecretFiles.push(file.relativePath);
      continue;
    }
    const fullPath = path2.join(rootDir, file.relativePath);
    let content;
    try {
      content = fs2.readFileSync(fullPath, "utf8");
    } catch {
      continue;
    }
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      if (searchRegex.test(lines[i])) {
        matches.push({
          file: file.relativePath,
          line: i + 1,
          text: lines[i].slice(0, 260)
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
function findFilesByGlob(rootDir, pattern, ignoredDirs, customSecretPatterns) {
  const tree = buildFileTree(rootDir, {
    maxDepth: 10,
    ignoredDirs,
    customSecretPatterns,
    includeStats: false
  });
  const regex = globToRegExp(pattern || "*");
  return flattenFiles(tree).filter((f) => regex.test(f.relativePath) || regex.test(f.name)).slice(0, 200).map((f) => ({
    relativePath: f.relativePath,
    sizeBytes: f.sizeBytes,
    isSecret: f.isSecret
  }));
}
function detectProjectSummary(rootDir, ignoredDirs, customSecretPatterns) {
  const tree = buildFileTree(rootDir, {
    maxDepth: 6,
    ignoredDirs,
    customSecretPatterns,
    includeStats: true
  });
  const files = flattenFiles(tree);
  const extCounts = {};
  let totalLines = 0;
  let secretFileCount = 0;
  for (const f of files) {
    const ext = path2.extname(f.name).toLowerCase() || "(no ext)";
    extCounts[ext] = (extCounts[ext] ?? 0) + 1;
    totalLines += f.lineCount ?? 0;
    if (f.isSecret) secretFileCount += 1;
  }
  const stackHints = [];
  const has = (name) => files.some((f) => f.relativePath === name || f.name === name);
  if (has("package.json")) stackHints.push("Node.js / JavaScript");
  if (has("tsconfig.json")) stackHints.push("TypeScript");
  if (has("pyproject.toml") || has("requirements.txt")) stackHints.push("Python");
  if (has("Cargo.toml")) stackHints.push("Rust");
  if (has("go.mod")) stackHints.push("Go");
  if (has("Dockerfile")) stackHints.push("Docker");
  const agentFileName = findAgentInstructionFile(rootDir);
  const topExtensions = Object.entries(extCounts).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([ext, count]) => ({ ext, count }));
  return {
    name: path2.basename(rootDir),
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
      sizeBytes: n.sizeBytes
    }))
  };
}
async function runSafeReadCommand(rootDir, commandLine, customSecretPatterns) {
  const check = validateReadCommand(commandLine, rootDir, customSecretPatterns);
  if (!check.ok) {
    return { ok: false, error: check.error };
  }
  try {
    const { stdout, stderr } = await execFileAsync(check.cmd, check.args, {
      cwd: rootDir,
      timeout: 8e3,
      maxBuffer: 1024 * 1024,
      shell: false
    });
    const combined = (stdout || "") + (stderr ? `
[stderr]
${stderr}` : "");
    return { ok: true, output: combined || "(no output)", command: `${check.cmd} ${check.args.join(" ")}`.trim() };
  } catch (err) {
    const message = err instanceof Error ? err.message : "Command failed";
    return { ok: false, error: message };
  }
}
async function runSafeGitCommand(rootDir, subcommand, extraArgs = []) {
  const check = validateGitArgs(subcommand, extraArgs);
  if (!check.ok) {
    return { ok: false, error: check.error };
  }
  try {
    const { stdout, stderr } = await execFileAsync("git", check.args, {
      cwd: rootDir,
      timeout: 8e3,
      maxBuffer: 1024 * 1024,
      shell: false
    });
    const combined = (stdout || "") + (stderr ? `
${stderr}` : "");
    return { ok: true, output: combined || "(clean / empty output)", command: `git ${check.args.join(" ")}` };
  } catch (err) {
    const message = err instanceof Error ? err.message : "Git command failed";
    if (/not a git repository/i.test(message)) {
      return { ok: false, error: "The mounted project folder is not a Git repository." };
    }
    return { ok: false, error: message };
  }
}
var MCP_TOOLS = [
  {
    name: "get_project_overview",
    description: "Returns project structure summary, detected tech stack, file counts, total line counts, and AGENT.md availability.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false
    }
  },
  {
    name: "get_agent_context",
    description: "Reads the project AGENT.md / AGENTS.md instructions and README.md context.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false
    }
  },
  {
    name: "list_directory",
    description: "Lists files and subdirectories inside the mounted project (read-only).",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: 'Relative directory path inside project (default: ".").' },
        depth: { type: "number", description: "Recursion depth (1-6, default: 3)." }
      }
    }
  },
  {
    name: "read_file",
    description: "Reads a file with line numbers and optional line range. Secret files pause for human permission.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative path to the file inside the mounted project." },
        start_line: { type: "number", description: "Optional 1-indexed start line." },
        end_line: { type: "number", description: "Optional 1-indexed end line." },
        force: { type: "boolean", description: "Bypass session dedup cache and return full content." }
      },
      required: ["path"]
    }
  },
  {
    name: "read_multiple_files",
    description: "Reads several files (or specific line ranges) in one call for batch plan-mode context gathering.",
    inputSchema: {
      type: "object",
      properties: {
        paths: {
          type: "array",
          items: {
            oneOf: [
              { type: "string", description: "Relative file path." },
              {
                type: "object",
                properties: {
                  path: { type: "string", description: "Relative file path." },
                  start_line: { type: "number", description: "Optional 1-indexed start line." },
                  end_line: { type: "number", description: "Optional 1-indexed end line." }
                },
                required: ["path"]
              }
            ]
          },
          description: "Array of relative file paths or { path, start_line, end_line } range objects to read."
        }
      },
      required: ["paths"]
    }
  },
  {
    name: "search_code",
    description: "Searches across non-binary project source files using literal text or regex. Skips secret files by default.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Text or regex pattern to search for." },
        regex: { type: "boolean", description: "Interpret query as a regular expression." },
        case_sensitive: { type: "boolean", description: "Match case sensitively." },
        file_pattern: { type: "string", description: 'Optional glob filter such as "*.ts" or "src/**".' }
      },
      required: ["query"]
    }
  },
  {
    name: "find_files",
    description: 'Finds files matching a glob pattern (e.g. "*.ts", "src/**/*.tsx").',
    inputSchema: {
      type: "object",
      properties: {
        pattern: { type: "string", description: "Glob pattern to match file paths." }
      },
      required: ["pattern"]
    }
  },
  {
    name: "get_file_outline",
    description: "Extracts functions, classes, interfaces, types, Express routes, and markdown headings with exact line numbers.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative path to the source file." }
      },
      required: ["path"]
    }
  },
  {
    name: "read_dependencies",
    description: "Reads project dependency manifests (package.json, pyproject.toml, requirements.txt, Cargo.toml, go.mod).",
    inputSchema: {
      type: "object",
      properties: {}
    }
  },
  {
    name: "read_git_info",
    description: "Runs strictly read-only git inspection commands (status, log, diff, branch, show, blame, tag).",
    inputSchema: {
      type: "object",
      properties: {
        subcommand: { type: "string", description: "Read-only git subcommand: status | log | diff | branch | show | blame | tag." },
        args: { type: "array", items: { type: "string" }, description: "Optional safe extra arguments." }
      },
      required: ["subcommand"]
    }
  },
  {
    name: "run_read_command",
    description: "Runs a single allowlisted read-only command (cat, head, tail, wc, grep, ls, find, stat, file, du, diff, pwd, tree) inside the project root without shell interpolation.",
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string", description: 'Read-only command line, e.g. "wc -l src/server.ts" or "ls -la src".' }
      },
      required: ["command"]
    }
  }
];

// server/tokenOptimizer.ts
import crypto from "node:crypto";
import path3 from "node:path";
function estimateTokens(text) {
  if (!text) return 0;
  return Math.max(1, Math.ceil(text.length / 4));
}
function sha256Short(text) {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex").slice(0, 12);
}
function stripAnsi(text) {
  return text.replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, "");
}
function compactCodeContent(content, options) {
  const ext = path3.extname(options.filePath ?? "").toLowerCase();
  const isCodeLike = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".css", ".scss", ".go", ".rs", ".java", ".c", ".cpp", ".h"].includes(ext);
  const isHashComment = [".py", ".sh", ".bash", ".yaml", ".yml", ".toml", ".rb"].includes(ext);
  let lines = content.split(/\r?\n/);
  if (options.stripComments) {
    const out = [];
    let inBlockComment = false;
    for (const line of lines) {
      const trimmed = line.trim();
      if (isCodeLike) {
        if (inBlockComment) {
          if (trimmed.includes("*/")) {
            inBlockComment = false;
          }
          continue;
        }
        if (trimmed.startsWith("/*")) {
          if (!trimmed.includes("*/")) {
            inBlockComment = true;
          }
          continue;
        }
        if (trimmed.startsWith("//")) {
          continue;
        }
      } else if (isHashComment) {
        if (trimmed.startsWith("#") && !trimmed.startsWith("#!")) {
          continue;
        }
      }
      out.push(line);
    }
    lines = out;
  }
  if (options.collapseWhitespace) {
    const out = [];
    let blankRun = 0;
    for (const line of lines) {
      const trimmedRight = line.replace(/[ \t]+$/, "");
      if (trimmedRight.trim() === "") {
        blankRun += 1;
        if (blankRun <= 1) {
          out.push("");
        }
      } else {
        blankRun = 0;
        out.push(trimmedRight);
      }
    }
    lines = out;
  }
  return lines.join("\n").trimEnd();
}
function compactNumberedSlice(rawSlice, startLine, options) {
  const ext = path3.extname(options.filePath ?? "").toLowerCase();
  const isCodeLike = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".css", ".scss", ".go", ".rs", ".java", ".c", ".cpp", ".h"].includes(ext);
  const isHashComment = [".py", ".sh", ".bash", ".yaml", ".yml", ".toml", ".rb"].includes(ext);
  const rawLines = rawSlice.split(/\r?\n/);
  const endLine = startLine + rawLines.length - 1;
  const padWidth = String(Math.max(1, endLine)).length;
  let inBlockComment = false;
  let blankRun = 0;
  let modified = false;
  const kept = [];
  for (let i = 0; i < rawLines.length; i++) {
    const lineNo = startLine + i;
    const line = rawLines[i];
    const trimmed = line.trim();
    let skip = false;
    if (options.stripComments) {
      if (isCodeLike) {
        if (inBlockComment) {
          if (trimmed.includes("*/")) {
            inBlockComment = false;
          }
          skip = true;
        } else if (trimmed.startsWith("/*")) {
          if (!trimmed.includes("*/")) {
            inBlockComment = true;
          }
          skip = true;
        } else if (trimmed.startsWith("//")) {
          skip = true;
        }
      } else if (isHashComment) {
        if (trimmed.startsWith("#") && !trimmed.startsWith("#!")) {
          skip = true;
        }
      }
    }
    if (skip) {
      modified = true;
      continue;
    }
    if (options.collapseWhitespace) {
      const trimmedRight = line.replace(/[ \t]+$/, "");
      if (trimmedRight !== line) {
        modified = true;
      }
      if (trimmedRight.trim() === "") {
        blankRun += 1;
        if (blankRun > 1) {
          modified = true;
          continue;
        }
        kept.push({ lineNo, text: "" });
      } else {
        blankRun = 0;
        kept.push({ lineNo, text: trimmedRight });
      }
    } else {
      kept.push({ lineNo, text: line });
    }
  }
  const out = [];
  let omittedCount = 0;
  let expectedLine = startLine;
  for (const item of kept) {
    if (item.lineNo > expectedLine) {
      const gapStart = expectedLine;
      const gapEnd = item.lineNo - 1;
      const gapCount = gapEnd - gapStart + 1;
      omittedCount += gapCount;
      const rangeLabel = gapStart === gapEnd ? `L${gapStart}` : `L${gapStart}-L${gapEnd}`;
      out.push(`// ... [${gapCount} ${gapCount === 1 ? "line" : "lines"} omitted: ${rangeLabel}]`);
    }
    const ln = String(item.lineNo).padStart(padWidth, " ");
    out.push(`${ln} | ${item.text}`);
    expectedLine = item.lineNo + 1;
  }
  if (expectedLine <= endLine) {
    const gapStart = expectedLine;
    const gapEnd = endLine;
    const gapCount = gapEnd - gapStart + 1;
    omittedCount += gapCount;
    const rangeLabel = gapStart === gapEnd ? `L${gapStart}` : `L${gapStart}-L${gapEnd}`;
    out.push(`// ... [${gapCount} ${gapCount === 1 ? "line" : "lines"} omitted: ${rangeLabel}]`);
  }
  return {
    text: out.join("\n"),
    omittedCount,
    modified
  };
}
function createLexerState() {
  return {
    inBlockComment: false,
    inSingleQuote: false,
    inDoubleQuote: false,
    inTemplate: false,
    templateExprBraces: []
  };
}
var REGEX_PRECEDING_KEYWORDS = /* @__PURE__ */ new Set([
  "return",
  "case",
  "throw",
  "typeof",
  "void",
  "delete",
  "in",
  "instanceof",
  "new",
  "of",
  "else",
  "do",
  "yield",
  "await"
]);
function scanBraceDelta(line, state) {
  let opens = 0;
  let closes = 0;
  const events = [];
  const structural = [];
  let codeOnly = "";
  let lastSigChar = null;
  let lastWord = "";
  let i = 0;
  const canStartRegex = () => {
    if (lastSigChar === null) return true;
    if ("(,=:[!&|?{};+-*%^~<>".includes(lastSigChar)) return true;
    if (lastWord && REGEX_PRECEDING_KEYWORDS.has(lastWord)) return true;
    return false;
  };
  while (i < line.length) {
    const ch = line[i];
    const next = i + 1 < line.length ? line[i + 1] : "";
    if (state.inBlockComment) {
      if (ch === "*" && next === "/") {
        state.inBlockComment = false;
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }
    if (state.inSingleQuote) {
      if (ch === "\\") {
        i += 2;
      } else {
        if (ch === "'") {
          state.inSingleQuote = false;
          lastSigChar = "'";
          lastWord = "";
        }
        i += 1;
      }
      continue;
    }
    if (state.inDoubleQuote) {
      if (ch === "\\") {
        i += 2;
      } else {
        if (ch === '"') {
          state.inDoubleQuote = false;
          lastSigChar = '"';
          lastWord = "";
        }
        i += 1;
      }
      continue;
    }
    if (state.inTemplate) {
      if (ch === "\\") {
        i += 2;
      } else if (ch === "`") {
        state.inTemplate = false;
        lastSigChar = "`";
        lastWord = "";
        i += 1;
      } else if (ch === "$" && next === "{") {
        state.templateExprBraces.push(0);
        state.inTemplate = false;
        lastSigChar = "{";
        lastWord = "";
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      break;
    }
    if (ch === "/" && next === "*") {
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
    if (ch === "`") {
      state.inTemplate = true;
      i += 1;
      continue;
    }
    if (ch === "/" && canStartRegex()) {
      let j = i + 1;
      let inCharClass = false;
      let foundEnd = false;
      while (j < line.length) {
        const rc = line[j];
        if (rc === "\\") {
          j += 2;
          continue;
        }
        if (rc === "[") {
          inCharClass = true;
        } else if (rc === "]" && inCharClass) {
          inCharClass = false;
        } else if (rc === "/" && !inCharClass) {
          foundEnd = true;
          j += 1;
          while (j < line.length && /[dgimsuvy]/.test(line[j])) {
            j += 1;
          }
          break;
        }
        j += 1;
      }
      if (foundEnd) {
        lastSigChar = "/";
        lastWord = "";
        i = j;
        continue;
      }
    }
    codeOnly += ch;
    if (ch === "{") {
      if (state.templateExprBraces.length > 0) {
        state.templateExprBraces[state.templateExprBraces.length - 1] += 1;
      } else {
        opens += 1;
        events.push("{");
        structural.push("{");
      }
      lastSigChar = "{";
      lastWord = "";
    } else if (ch === "}") {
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
        events.push("}");
        structural.push("}");
      }
      lastSigChar = "}";
      lastWord = "";
    } else if (ch === "(" || ch === ")") {
      if (state.templateExprBraces.length === 0) {
        structural.push(ch);
      }
      lastSigChar = ch;
      lastWord = "";
    } else if (!/\s/.test(ch)) {
      if (/[A-Za-z0-9_$]/.test(ch)) {
        lastWord = lastSigChar !== null && /[A-Za-z0-9_$]/.test(lastSigChar) ? lastWord + ch : ch;
      } else {
        lastWord = "";
      }
      lastSigChar = ch;
    }
    i += 1;
  }
  if ((state.inSingleQuote || state.inDoubleQuote) && !line.endsWith("\\")) {
    state.inSingleQuote = false;
    state.inDoubleQuote = false;
  }
  return {
    delta: opens - closes,
    opens,
    closes,
    events,
    structural,
    codeOnly
  };
}
function compactCommandText(text) {
  const clean = stripAnsi(text).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = clean.split("\n");
  const out = [];
  let blankRun = 0;
  let lastLine = null;
  let repeatCount = 1;
  const flushRepeat = () => {
    if (lastLine !== null && repeatCount > 1) {
      out[out.length - 1] = `${lastLine}  [x${repeatCount}]`;
    }
    repeatCount = 1;
  };
  for (const line of lines) {
    const trimmed = line.replace(/[ \t]+$/, "");
    if (trimmed === "") {
      flushRepeat();
      lastLine = null;
      blankRun += 1;
      if (blankRun <= 1) out.push("");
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
  return out.join("\n").trim();
}
function truncateToTokenBudget(text, maxTokens) {
  if (!maxTokens || maxTokens <= 0) {
    return { text, truncated: false, omittedLines: 0 };
  }
  const maxChars = maxTokens * 4;
  if (text.length <= maxChars) {
    return { text, truncated: false, omittedLines: 0 };
  }
  const lines = text.split("\n");
  const headChars = Math.floor(maxChars * 0.65);
  const tailChars = Math.floor(maxChars * 0.25);
  const head = [];
  let usedHead = 0;
  let headIdx = 0;
  while (headIdx < lines.length && usedHead + lines[headIdx].length + 1 <= headChars) {
    head.push(lines[headIdx]);
    usedHead += lines[headIdx].length + 1;
    headIdx += 1;
  }
  const tail = [];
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
      text: text.slice(0, maxChars) + `
... [truncated to ~${maxTokens} token budget]`,
      truncated: true,
      omittedLines: 0
    };
  }
  const omittedSlice = lines.slice(headIdx, tailIdx + 1);
  const lineNoRe = /^\s*(\d+)\s*\|/;
  let firstLineNo = null;
  let lastLineNo = null;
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
  const banner = firstLineNo !== null && lastLineNo !== null ? `
... [lines ${firstLineNo}\u2013${lastLineNo} omitted \u2014 call read_file with start_line=${firstLineNo}, end_line=${lastLineNo}] ...
` : `
... [${omitted} lines omitted to fit ~${maxTokens} token budget \u2014 narrow your query or use start_line/end_line] ...
`;
  return {
    text: [
      ...head,
      banner,
      ...tail
    ].join("\n"),
    truncated: true,
    omittedLines: omitted
  };
}
function extractSymbolBlock(content, symbolName, filePath, options) {
  const lines = content.split(/\r?\n/);
  const totalLines = lines.length;
  const maxLines = Math.max(10, options?.maxLines ?? 250);
  const ext = path3.extname(filePath).toLowerCase();
  let startIdx = -1;
  let searchEndIdx = lines.length;
  const dotIdx = symbolName.indexOf(".");
  if (dotIdx > 0 && dotIdx < symbolName.length - 1) {
    const className = symbolName.slice(0, dotIdx).trim();
    const memberName = symbolName.slice(dotIdx + 1).trim();
    const escapedClass = className.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const escapedMember = memberName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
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
    let classDepth = 0;
    let seenClassBrace = false;
    let classEnd = lines.length - 1;
    const bodyScanState = createLexerState();
    let bodyFirstLine = -1;
    for (let i = classStart; i < lines.length; i++) {
      const scan = scanBraceDelta(lines[i], bodyScanState);
      for (const ev of scan.events) {
        if (ev === "{") {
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
    const memberPatterns = [
      memberName === "constructor" ? /^\s*(?:public|private|protected|\s)*constructor\s*\(/ : new RegExp(
        `^\\s*(?:(?:public|private|protected|static|async|override|abstract|readonly|get|set)\\s+)*${escapedMember}\\s*(?:<[^>]*>)?\\s*\\(`
      ),
      new RegExp(
        `^\\s*(?:(?:public|private|protected|static|readonly|override)\\s+)*${escapedMember}\\s*(?:[?!])?\\s*(?::|=)`
      )
    ];
    let memberDepth = 0;
    const memberState = createLexerState();
    for (let i = bodyFirstLine; i < classEnd; i++) {
      const wasInText = memberState.inBlockComment || memberState.inTemplate || memberState.inSingleQuote || memberState.inDoubleQuote;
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
    const escaped = symbolName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const patterns = [
      new RegExp(`^\\s*(?:export\\s+(?:default\\s+)?)?(?:abstract\\s+)?(?:async\\s+)?(?:function|class|interface|type|enum)\\s+${escaped}\\b`),
      new RegExp(`^\\s*(?:export\\s+)?(?:const|let|var)\\s+${escaped}\\b`),
      new RegExp(`^\\s*(?:(?:public|private|protected|static|async|override|readonly|get|set)\\s+)*${escaped}\\s*(?:<[^>]*>)?\\s*\\(`),
      new RegExp(`^func\\s+(?:\\([^)]*\\)\\s*)?${escaped}\\s*\\(`),
      new RegExp(`^\\s*(?:pub\\s+)?(?:async\\s+)?fn\\s+${escaped}\\b`),
      new RegExp(`^\\s*(?:async\\s+)?def\\s+${escaped}\\s*\\(`),
      new RegExp(`\\b(?:app|router)\\.(?:get|post|put|patch|delete|use)\\s*\\(\\s*['"\`]${escaped}['"\`]`, "i")
    ];
    const searchState = createLexerState();
    for (let i = 0; i < lines.length; i++) {
      const wasInText = searchState.inBlockComment || searchState.inTemplate || searchState.inSingleQuote || searchState.inDoubleQuote;
      const trimmed = lines[i].trim();
      if (!wasInText && !trimmed.startsWith("//") && patterns.some((re) => re.test(lines[i]))) {
        startIdx = i;
        break;
      }
      if (ext !== ".py") {
        scanBraceDelta(lines[i], searchState);
      }
    }
    if (startIdx < 0) {
      return { found: false, totalLines };
    }
  }
  let endIdx = startIdx;
  if (ext === ".py") {
    const baseIndent = (lines[startIdx].match(/^\s*/) ?? [""])[0].length;
    for (let i = startIdx + 1; i < searchEndIdx; i++) {
      const l = lines[i];
      if (l.trim() === "") {
        continue;
      }
      const indent = (l.match(/^\s*/) ?? [""])[0].length;
      if (indent <= baseIndent) {
        break;
      }
      endIdx = i;
    }
  } else {
    const lexerState = createLexerState();
    let braceDepth = 0;
    let parenDepth = 0;
    let seenBodyBrace = false;
    for (let i = startIdx; i < searchEndIdx; i++) {
      const scan = scanBraceDelta(lines[i], lexerState);
      for (const ch of scan.structural) {
        if (ch === "(") {
          parenDepth += 1;
        } else if (ch === ")") {
          parenDepth = Math.max(0, parenDepth - 1);
        } else if (ch === "{") {
          if (parenDepth === 0) {
            braceDepth += 1;
            seenBodyBrace = true;
          }
        } else if (ch === "}") {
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
    code: numbered.join("\n"),
    totalLines
  };
}
function buildFileSkeleton(content, filePath) {
  const lines = content.split(/\r?\n/);
  const ext = path3.extname(filePath).toLowerCase();
  if (ext === ".md" || ext === ".mdx") {
    return lines.map((l, i) => ({ l, n: i + 1 })).filter(({ l }) => /^#{1,4}\s+/.test(l)).map(({ l, n }) => `${n} | ${l}`).join("\n") || "(no headings)";
  }
  const blockStack = [];
  const lexerState = createLexerState();
  const kept = [];
  let inMultilineImport = false;
  let inMultilineType = false;
  let bodyStartLine = 0;
  let bodyIndent = "";
  const isInCollapsedBody = () => blockStack.includes("body");
  const isInContract = () => blockStack.length > 0 && blockStack.every((b) => b === "contract");
  const isAtClassMemberDepth = () => blockStack.length > 0 && blockStack[blockStack.length - 1] === "class" && !isInCollapsedBody();
  const flushBodyStub = (closingLineIdx) => {
    const skipStart = bodyStartLine;
    const skipEnd = closingLineIdx;
    if (skipEnd >= skipStart) {
      const count = skipEnd - skipStart + 1;
      const unit = count === 1 ? "1 line" : `${count} lines`;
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
      if (scan.codeOnly.includes(";") || /\bfrom\s+['"]/.test(scan.codeOnly)) {
        inMultilineImport = false;
      }
      continue;
    }
    if (inMultilineType) {
      kept.push(`${i + 1} | ${line}`);
      for (const ev of scan.events) {
        if (ev === "{") {
          blockStack.push("contract");
        } else if (ev === "}" && blockStack.length > 0) {
          blockStack.pop();
        }
      }
      if (blockStack.length === 0 && scan.codeOnly.includes(";")) {
        inMultilineType = false;
      }
      continue;
    }
    const atTopLevel = blockStack.length === 0;
    const inContract = isInContract();
    const atClassMember = isAtClassMemberDepth();
    const inCollapsedBefore = isInCollapsedBody();
    let emitLine = false;
    let pushKind = "body";
    if (atTopLevel && !wasInBlockComment && !wasInTemplate) {
      const isImportStart = /^import\s/.test(trimmed);
      const isContractDecl = /^(?:export\s+(?:default\s+)?)?(?:declare\s+(?:global|module|namespace|interface|type|enum)\b|(?:interface|type|enum)\s+)/.test(trimmed);
      const isClassDecl = /^(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+/.test(trimmed);
      const isTopDecl = /^(export\s|declare\s|interface\s|type\s|class\s|abstract\s+class\s|function\s|async\s+function\s|const\s|let\s|enum\s|func\s|pub\s+fn\s|fn\s|def\s|async\s+def\s|(?:app|router)\.(?:get|post|put|patch|delete|use)\()/.test(
        trimmed
      );
      if (isImportStart) {
        emitLine = true;
        if (!scan.codeOnly.includes(";") && !/\bfrom\s+['"]/.test(scan.codeOnly) && scan.codeOnly.includes("{")) {
          inMultilineImport = true;
          kept.push(`${i + 1} | ${line}`);
          continue;
        }
      } else if (isContractDecl) {
        emitLine = true;
        pushKind = "contract";
        if (scan.events.length === 0 && /=\s*$/.test(scan.codeOnly.trim()) && !scan.codeOnly.includes(";")) {
          inMultilineType = true;
          kept.push(`${i + 1} | ${line}`);
          continue;
        }
      } else if (isClassDecl) {
        emitLine = true;
        pushKind = "class";
      } else if (isTopDecl) {
        emitLine = true;
        pushKind = "body";
      }
    } else if (inContract) {
      emitLine = true;
      pushKind = "contract";
    } else if (atClassMember && !wasInBlockComment && !wasInTemplate) {
      const isPureComment = trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
      if (trimmed !== "" && !isPureComment) {
        emitLine = true;
        pushKind = "body";
      }
    }
    if (emitLine) {
      kept.push(`${i + 1} | ${line}`);
    }
    let emittedClosingAfterBody = false;
    for (const ev of scan.events) {
      if (ev === "{") {
        const wasCollapsed = isInCollapsedBody();
        blockStack.push(wasCollapsed ? "body" : pushKind);
        if (!wasCollapsed && pushKind === "body") {
          bodyStartLine = i + 2;
          const indentMatch = /^(\s*)/.exec(line);
          bodyIndent = `${indentMatch ? indentMatch[1] : ""}  `;
        }
      } else if (ev === "}") {
        if (blockStack.length === 0) continue;
        const popped = blockStack.pop();
        const stillCollapsed = isInCollapsedBody();
        if (popped === "body" && !stillCollapsed) {
          if (inCollapsedBefore && !emitLine && !emittedClosingAfterBody) {
            flushBodyStub(i);
            kept.push(`${i + 1} | ${line}`);
            emittedClosingAfterBody = true;
          }
        } else if (popped === "class" && !emitLine && !emittedClosingAfterBody) {
          kept.push(`${i + 1} | ${line}`);
          emittedClosingAfterBody = true;
        }
      }
    }
  }
  return kept.length > 0 ? kept.join("\n") : lines.slice(0, 20).map((l, i) => `${i + 1} | ${l}`).join("\n");
}
function computeUnifiedDiff(filePath, beforeText, afterText) {
  if (beforeText === null && afterText === null) {
    return { diff: "", linesAdded: 0, linesRemoved: 0 };
  }
  const a = beforeText === null ? [] : beforeText.split(/\r?\n/);
  const b = afterText === null ? [] : afterText.split(/\r?\n/);
  let prefix = 0;
  while (prefix < a.length && prefix < b.length && a[prefix] === b[prefix]) {
    prefix += 1;
  }
  let suffix = 0;
  while (suffix < a.length - prefix && suffix < b.length - prefix && a[a.length - 1 - suffix] === b[b.length - 1 - suffix]) {
    suffix += 1;
  }
  const aMid = a.slice(prefix, a.length - suffix);
  const bMid = b.slice(prefix, b.length - suffix);
  if (aMid.length === 0 && bMid.length === 0 && beforeText === afterText) {
    return { diff: "(no changes)", linesAdded: 0, linesRemoved: 0 };
  }
  const contextLines = 2;
  const ctxStart = Math.max(0, prefix - contextLines);
  const ctxBefore = a.slice(ctxStart, prefix);
  const ctxAfter = a.slice(a.length - suffix, Math.min(a.length, a.length - suffix + contextLines));
  const header = [
    `--- ${beforeText === null ? "/dev/null" : `a/${filePath}`}`,
    `+++ ${afterText === null ? "/dev/null" : `b/${filePath}`}`,
    `@@ -${ctxStart + 1},${ctxBefore.length + aMid.length + ctxAfter.length} +${ctxStart + 1},${ctxBefore.length + bMid.length + ctxAfter.length} @@`
  ];
  const body = [];
  for (const l of ctxBefore) body.push(` ${l}`);
  for (const l of aMid) body.push(`-${l}`);
  for (const l of bMid) body.push(`+${l}`);
  for (const l of ctxAfter) body.push(` ${l}`);
  return {
    diff: [...header, ...body].join("\n"),
    linesAdded: bMid.length,
    linesRemoved: aMid.length
  };
}

// server/mcpSuperTools.ts
var execFileAsync2 = promisify2(execFile2);
function buildRepoMap(rootDir, options) {
  const tree = buildFileTree(rootDir, {
    maxDepth: 7,
    ignoredDirs: options.ignoredDirs,
    customSecretPatterns: options.customSecretPatterns,
    includeStats: true
  });
  const files = flattenFiles(tree).filter((f) => !f.isBinary);
  const maxFiles = Math.max(10, Math.min(200, options.maxFiles ?? 80));
  const maxSymbols = Math.max(3, Math.min(30, options.maxSymbolsPerFile ?? 12));
  let rawBytes = 0;
  const lines = [`# Repo Map: ${path4.basename(rootDir)} (${files.length} text files)`];
  for (const file of files.slice(0, maxFiles)) {
    rawBytes += file.sizeBytes;
    if (file.isSecret) {
      lines.push(`${file.relativePath} [GUARDED SECRET]`);
      continue;
    }
    const full = path4.join(rootDir, file.relativePath);
    let symbolsSummary = "";
    try {
      if (file.sizeBytes <= 25e4) {
        const content = fs3.readFileSync(full, "utf8");
        const symbols = extractOutline(content, file.relativePath);
        if (symbols.length > 0) {
          const shown = symbols.slice(0, maxSymbols).map((s) => `${s.name}:${s.line}`).join(", ");
          const extra = symbols.length > maxSymbols ? ` +${symbols.length - maxSymbols}` : "";
          symbolsSummary = ` \u2014 ${shown}${extra}`;
        }
      }
    } catch {
    }
    lines.push(`${file.relativePath} (${file.lineCount ?? "?"}L)${symbolsSummary}`);
  }
  if (files.length > maxFiles) {
    lines.push(`... +${files.length - maxFiles} more files`);
  }
  return {
    mapText: lines.join("\n"),
    rawProjectTokens: Math.max(1, Math.ceil(rawBytes / 4)),
    fileCount: files.length
  };
}
function buildDependencyGraph(rootDir, options) {
  const tree = buildFileTree(rootDir, {
    maxDepth: 7,
    ignoredDirs: options.ignoredDirs,
    customSecretPatterns: options.customSecretPatterns,
    includeStats: false
  });
  const codeFiles = flattenFiles(tree).filter(
    (f) => !f.isBinary && !f.isSecret && /\.(ts|tsx|js|jsx|mjs|cjs|py|go)$/i.test(f.name) && f.sizeBytes <= 3e5
  );
  const fileSet = new Set(codeFiles.map((f) => f.relativePath));
  const graph = {};
  for (const f of codeFiles) {
    graph[f.relativePath] = { imports: [], importedBy: [] };
  }
  const resolveImport = (fromRel, spec) => {
    if (!spec.startsWith(".")) return spec;
    const baseDir = path4.posix.dirname(fromRel);
    const joined = path4.posix.normalize(path4.posix.join(baseDir, spec));
    const candidates = [
      joined,
      `${joined}.ts`,
      `${joined}.tsx`,
      `${joined}.js`,
      `${joined}.jsx`,
      `${joined}/index.ts`,
      `${joined}/index.tsx`,
      `${joined}/index.js`
    ];
    for (const c of candidates) {
      if (fileSet.has(c)) return c;
    }
    return joined;
  };
  for (const f of codeFiles) {
    let content = "";
    try {
      content = fs3.readFileSync(path4.join(rootDir, f.relativePath), "utf8");
    } catch {
      continue;
    }
    const specs = /* @__PURE__ */ new Set();
    const esImport = /(?:import|export)\s+(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]/g;
    const cjsReq = /require\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
    const pyImport = /^\s*(?:from\s+([.\w]+)\s+import|import\s+([\w.]+))/gm;
    let m;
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
    const norm = options.targetPath.replace(/\\/g, "/").replace(/^\.\//, "");
    const entry = graph[norm];
    if (!entry) {
      return {
        edges: {},
        summaryText: `File "${norm}" not found in dependency graph.`
      };
    }
    const text = [
      `File: ${norm}`,
      `Imports (${entry.imports.length}): ${entry.imports.join(", ") || "none"}`,
      `Imported by (${entry.importedBy.length}): ${entry.importedBy.join(", ") || "none"}`
    ].join("\n");
    return { edges: { [norm]: entry }, summaryText: text };
  }
  const lines = [`# Dependency Graph (${codeFiles.length} code files)`];
  for (const [file, info] of Object.entries(graph)) {
    const localImports = info.imports.filter((imp) => fileSet.has(imp));
    if (localImports.length > 0 || info.importedBy.length > 0) {
      lines.push(
        `${file} -> [${localImports.join(", ")}]${info.importedBy.length ? `  <= [${info.importedBy.join(", ")}]` : ""}`
      );
    }
  }
  return { edges: graph, summaryText: lines.join("\n") };
}
var CONTEXT_STOPWORDS = /* @__PURE__ */ new Set([
  "the",
  "and",
  "for",
  "how",
  "with",
  "this",
  "that",
  "from",
  "are",
  "was",
  "were",
  "what",
  "when",
  "where",
  "which",
  "who",
  "why",
  "does",
  "did",
  "can",
  "could",
  "should",
  "would",
  "will",
  "into",
  "onto",
  "about",
  "have",
  "has",
  "had",
  "not",
  "but",
  "all",
  "any",
  "our",
  "your",
  "its",
  "use",
  "using",
  "get",
  "set",
  "add",
  "fix",
  "make",
  "file",
  "files",
  "code",
  "need",
  "want",
  "show",
  "find",
  "check",
  "like",
  "some",
  "more",
  "only",
  "also",
  "than",
  "then",
  "there",
  "here",
  "just",
  "been",
  "being",
  "over",
  "such",
  "after",
  "before"
]);
var CONTRACT_FILE_RE = /(types?|schema|models?|interfaces?|contracts?|constants?|config)\b/i;
function buildSmartContextPack(rootDir, query, options) {
  const budget = Math.max(300, Math.min(12e3, options.maxTokens ?? 2200));
  const rawTokensList = query.toLowerCase().split(/[^a-z0-9_]+/).filter((w) => w.length >= 2);
  const filteredTokens = rawTokensList.filter((w) => !CONTEXT_STOPWORDS.has(w));
  const tokens = Array.from(new Set(filteredTokens.length > 0 ? filteredTokens : rawTokensList));
  const tree = buildFileTree(rootDir, {
    maxDepth: 7,
    ignoredDirs: options.ignoredDirs,
    customSecretPatterns: options.customSecretPatterns,
    includeStats: true
  });
  const candidates = flattenFiles(tree).filter(
    (f) => !f.isBinary && !f.isSecret && f.sizeBytes <= 2e5
  );
  const scored = candidates.map((file) => {
    let content = "";
    try {
      content = fs3.readFileSync(path4.join(rootDir, file.relativePath), "utf8");
    } catch {
      return null;
    }
    const lowerPath = file.relativePath.toLowerCase();
    const lowerContent = content.toLowerCase();
    const symbols = extractOutline(content, file.relativePath);
    const isContractFile = CONTRACT_FILE_RE.test(lowerPath) || /\bexport\s+(?:interface|type|enum)\s+/.test(content);
    let score = 0;
    const matchedSymbolNames = /* @__PURE__ */ new Set();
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
      boostedFrom: null
    };
  }).filter((x) => x !== null).sort((a, b) => b.score - a.score);
  const byPath = new Map(scored.map((s) => [s.file.relativePath, s]));
  const topSeeds = scored.filter((s) => s.score > 0).slice(0, 3);
  if (topSeeds.length > 0) {
    const graph = buildDependencyGraph(rootDir, {
      ignoredDirs: options.ignoredDirs,
      customSecretPatterns: options.customSecretPatterns
    });
    const boosted = /* @__PURE__ */ new Map();
    for (const seed of topSeeds) {
      const edge = graph.edges[seed.file.relativePath];
      if (!edge) continue;
      for (const imp of edge.imports) {
        const target = byPath.get(imp);
        if (!target || topSeeds.includes(target)) continue;
        const boost = target.isContractFile ? Math.max(8, Math.round(seed.score * 0.4)) : 3;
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
  const parts = [`# Smart Context Pack ("${query}", budget ~${budget} tokens)`];
  const filesIncluded = [];
  const includedSet = /* @__PURE__ */ new Set();
  let usedTokens = estimateTokens(parts[0]);
  for (const item of scored) {
    if (usedTokens >= budget) break;
    if (item.score === 0 && filesIncluded.length >= 3) break;
    const fullTok = estimateTokens(item.content);
    const remaining = budget - usedTokens;
    const boostTag = item.boostedFrom ? `, imported by ${item.boostedFrom}` : "";
    const label = `### ${item.file.relativePath} (score ${item.score}, ${item.file.lineCount ?? "?"}L${boostTag})`;
    if (fullTok <= remaining * 0.7 && remaining > 220) {
      const numbered = item.content.split(/\r?\n/).map((l, idx) => `${idx + 1} | ${l}`).join("\n");
      parts.push(`${label}
${numbered}`);
      usedTokens += estimateTokens(label) + fullTok;
      filesIncluded.push(item.file.relativePath);
      includedSet.add(item.file.relativePath);
    } else if (remaining > 120) {
      const skel = buildFileSkeleton(item.content, item.file.relativePath);
      const symbolBlocks = [];
      let symbolBlockTokens = 0;
      if (item.score > 0 && item.matchedSymbolNames.length > 0) {
        const symCandidates = item.matchedSymbolNames.map((name) => item.symbols.find((s) => s.name === name)).filter((s) => Boolean(s) && s.kind !== "interface" && s.kind !== "type" && s.kind !== "heading").slice(0, 3);
        for (const sym of symCandidates) {
          const block = extractSymbolBlock(item.content, sym.name, item.file.relativePath, { maxLines: 80 });
          if (!block.found) continue;
          const blockTok = estimateTokens(block.code);
          if (estimateTokens(skel) + symbolBlockTokens + blockTok + estimateTokens(label) <= remaining) {
            symbolBlocks.push(`#### Symbol: ${sym.name} (L${block.startLine}-L${block.shownEndLine})
${block.code}`);
            symbolBlockTokens += blockTok + 12;
          }
        }
      }
      const skelTok = estimateTokens(skel);
      if (symbolBlocks.length > 0) {
        const combined = `${label} [skeleton + ${symbolBlocks.length} matched symbol${symbolBlocks.length === 1 ? "" : "s"}]
${skel}

${symbolBlocks.join("\n\n")}`;
        parts.push(combined);
        usedTokens += estimateTokens(combined);
        filesIncluded.push(`${item.file.relativePath} (skeleton+${symbolBlocks.length})`);
        includedSet.add(item.file.relativePath);
      } else if (skelTok <= remaining) {
        parts.push(`${label} [skeleton]
${skel}`);
        usedTokens += estimateTokens(label) + skelTok;
        filesIncluded.push(`${item.file.relativePath} (skeleton)`);
        includedSet.add(item.file.relativePath);
      }
    }
  }
  const omittedMatches = scored.filter((item) => item.score > 0 && !includedSet.has(item.file.relativePath)).slice(0, 5);
  const filesNotIncluded = omittedMatches.map((m) => m.file.relativePath);
  if (omittedMatches.length > 0) {
    const manifestLines = [
      "### Not Included (top matches outside budget)",
      ...omittedMatches.map(
        (m) => `- ${m.file.relativePath} (${m.file.lineCount ?? "?"}L, score ${m.score}) \u2014 call read_file_skeleton or read_file`
      )
    ];
    parts.push(manifestLines.join("\n"));
  }
  const packText = parts.join("\n\n");
  return {
    packText,
    rawTokens: Math.max(rawTokens, estimateTokens(packText)),
    sentTokens: estimateTokens(packText),
    filesIncluded,
    filesNotIncluded
  };
}
function findSymbolReferences(rootDir, symbol, options) {
  const res = searchInProject(rootDir, `\\b${symbol.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, {
    regex: true,
    caseSensitive: true,
    maxResults: options.maxResults,
    ignoredDirs: options.ignoredDirs,
    customSecretPatterns: options.customSecretPatterns
  });
  const lines = res.matches.map((m) => `${m.file}:${m.line}: ${m.text.trim()}`);
  return {
    text: lines.length > 0 ? `# References to "${symbol}" (${lines.length})
${lines.join("\n")}` : `No references found for "${symbol}".`,
    matchCount: res.matches.length,
    skippedSecretFiles: res.skippedSecretFiles
  };
}
function readSingleSymbol(rootDir, relPath, symbolName) {
  const safe = resolveSafePath(rootDir, relPath, { mustExist: true });
  if (!safe.ok) return { ok: false, error: safe.error };
  if (isBinaryExtension(safe.relativePath)) {
    return { ok: false, error: "Binary file cannot be parsed." };
  }
  const content = fs3.readFileSync(safe.absolutePath, "utf8");
  const fullTokens = estimateTokens(content);
  const res = extractSymbolBlock(content, symbolName, safe.relativePath);
  if (!res.found) {
    const outline = extractOutline(content, safe.relativePath);
    const available = outline.map((s) => `${s.name}:${s.line}`).join(", ") || "none";
    return {
      ok: false,
      error: `Symbol "${symbolName}" not found in ${safe.relativePath}. Available symbols: ${available}`
    };
  }
  const rangeLabel = res.truncated ? `lines ${res.startLine}-${res.shownEndLine} of symbol ending at ${res.endLine} (file has ${res.totalLines} lines) [TRUNCATED]` : `lines ${res.startLine}-${res.endLine} of ${res.totalLines}`;
  return {
    ok: true,
    relativePath: safe.relativePath,
    startLine: res.startLine,
    endLine: res.endLine,
    shownEndLine: res.shownEndLine,
    truncated: res.truncated,
    totalLines: res.totalLines,
    fullTokens,
    text: `Symbol: ${symbolName} in ${safe.relativePath} (${rangeLabel})

${res.code}`
  };
}
function applyLinePatch(content, startLine, endLine, replacement) {
  const lines = content.split(/\r?\n/);
  const total = lines.length;
  if (startLine < 1 || startLine > total + 1) {
    return { ok: false, error: `start_line (${startLine}) out of bounds (1-${total + 1}).` };
  }
  if (endLine < startLine - 1 || endLine > total) {
    return { ok: false, error: `end_line (${endLine}) out of bounds (${startLine - 1}-${total}).` };
  }
  const replacementLines = replacement === "" ? [] : replacement.split(/\r?\n/);
  const nextLines = [
    ...lines.slice(0, startLine - 1),
    ...replacementLines,
    ...lines.slice(endLine)
  ];
  return { ok: true, nextContent: nextLines.join("\n") };
}
function applySearchReplace(content, oldText, newText, replaceAll = false) {
  if (!oldText) {
    return { ok: false, error: '"old_text" cannot be empty.' };
  }
  if (!content.includes(oldText)) {
    const fileLines = content.split(/\r?\n/);
    const oldLines = oldText.split(/\r?\n/);
    const anchor = oldLines.map((l) => l.trim()).find((l) => l.length > 0) ?? "";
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
        const anchorTokens = anchor.toLowerCase().split(/[^a-z0-9_]+/).filter((w) => w.length >= 2);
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
    let hint = "";
    if (matchIdx >= 0) {
      const start = Math.max(0, matchIdx - 2);
      const end = Math.min(fileLines.length, matchIdx + 3);
      const padWidth = String(end).length;
      const snippet = fileLines.slice(start, end).map((l, idx) => `${String(start + idx + 1).padStart(padWidth, " ")} | ${l}`).join("\n");
      hint = `

Closest match near line ${matchIdx + 1}:
${snippet}`;
    }
    return {
      ok: false,
      error: `Exact "old_text" match not found in file. Verify whitespace and line content.${hint}`
    };
  }
  const occurrences = content.split(oldText).length - 1;
  if (occurrences > 1 && !replaceAll) {
    return {
      ok: false,
      error: `Found ${occurrences} matches for "old_text". Provide more surrounding context or pass replace_all=true.`
    };
  }
  const nextContent = replaceAll ? content.split(oldText).join(newText) : content.replace(oldText, () => newText);
  return { ok: true, nextContent, count: replaceAll ? occurrences : 1 };
}
function prepareBatchFileEdits(edits, readFile) {
  const byFile = /* @__PURE__ */ new Map();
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
        editCount: 0
      };
      byFile.set(e.absolutePath, entry);
    }
    const res = applySearchReplace(entry.current, e.oldText, e.newText, Boolean(e.replaceAll));
    if (!res.ok) {
      return {
        ok: false,
        error: `${e.relativePath} (edit #${i + 1}): ${res.error}`
      };
    }
    entry.current = res.nextContent;
    entry.editCount += 1;
  }
  const files = [];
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
      editCount: entry.editCount
    });
    totalEdits += entry.editCount;
  }
  return { ok: true, files, totalEdits };
}
async function runGuardedCommand(rootDir, commandLine, options) {
  const check = validateWriteCommand(commandLine);
  if (!check.ok) return { ok: false, error: check.error };
  const timeout = Math.max(1e3, Math.min(45e3, options.timeoutMs ?? 15e3));
  try {
    const { stdout, stderr } = await execFileAsync2("bash", ["-lc", check.command], {
      cwd: rootDir,
      timeout,
      maxBuffer: 2 * 1024 * 1024,
      shell: false
    });
    let combined = [stdout, stderr ? `
[stderr]
${stderr}` : ""].filter(Boolean).join("");
    if (options.compact) {
      combined = compactCommandText(combined);
    }
    return { ok: true, output: combined || "(completed with no output)", command: check.command };
  } catch (err) {
    const e = err;
    const raw = [e.stdout, e.stderr, e.message].filter(Boolean).join("\n");
    return {
      ok: false,
      error: options.compact ? compactCommandText(raw) : raw || "Command failed"
    };
  }
}
async function runSafeGitWrite(rootDir, subcommand, extraArgs = []) {
  const check = validateGitWriteArgs(subcommand, extraArgs);
  if (!check.ok) return { ok: false, error: check.error };
  try {
    const { stdout, stderr } = await execFileAsync2("git", check.args, {
      cwd: rootDir,
      timeout: 12e3,
      maxBuffer: 1024 * 1024,
      shell: false
    });
    const combined = [stdout, stderr].filter(Boolean).join("\n");
    return { ok: true, output: combined || "(done)", command: `git ${check.args.join(" ")}` };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "Git write failed" };
  }
}
async function runDiagnosticsCompact(rootDir) {
  const hasTsconfig = fs3.existsSync(path4.join(rootDir, "tsconfig.json"));
  const hasPkg = fs3.existsSync(path4.join(rootDir, "package.json"));
  let cmd = "";
  if (hasTsconfig) {
    cmd = "npx --no-install tsc --noEmit";
  } else if (hasPkg) {
    try {
      const pkg = JSON.parse(fs3.readFileSync(path4.join(rootDir, "package.json"), "utf8"));
      if (pkg?.scripts?.lint) cmd = "npm run lint";
      else if (pkg?.scripts?.test) cmd = "npm test";
    } catch {
    }
  }
  if (!cmd) {
    return { ok: true, output: "No TypeScript config or lint script detected for diagnostics." };
  }
  const res = await runGuardedCommand(rootDir, cmd, { compact: true, timeoutMs: 25e3 });
  if (res.ok) {
    return { ok: true, output: `OK ($ ${cmd})
${res.output}` };
  }
  return { ok: false, output: `ERRORS ($ ${cmd})
${res.error}` };
}
function previewWriteDiff(relPath, before, after) {
  return computeUnifiedDiff(relPath, before, after);
}
var SUPERPOWER_TOOLS = [
  // Token-saving superpower analysis tools
  {
    name: "get_repo_map",
    description: "TOKEN SAVER: Returns a compressed Aider-style codebase map (files, line counts, exported symbols & routes) in ~300-800 tokens instead of reading every file.",
    inputSchema: {
      type: "object",
      properties: {
        max_files: { type: "number", description: "Maximum files to include (default: 80)." },
        max_symbols: { type: "number", description: "Maximum symbols per file (default: 12)." }
      }
    }
  },
  {
    name: "read_symbol",
    description: "TOKEN SAVER: Extracts only one named function, class, interface, type, or Express route with exact line numbers instead of reading the whole file.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path." },
        symbol: { type: "string", description: 'Exact function, class, interface, type, or route name (e.g. "calculateInvoiceSummary").' }
      },
      required: ["path", "symbol"]
    }
  },
  {
    name: "read_file_skeleton",
    description: "TOKEN SAVER: Returns imports, exports, signatures, types, and route headers with function bodies stripped (~70% fewer tokens).",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path." }
      },
      required: ["path"]
    }
  },
  {
    name: "smart_context_pack",
    description: "TOKEN SAVER: Ranks the most relevant files for a task description and packs slices/skeletons strictly within max_tokens.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Task or keywords describing what context you need." },
        max_tokens: { type: "number", description: "Strict token budget (default: 2200)." }
      },
      required: ["query"]
    }
  },
  {
    name: "get_dependency_graph",
    description: "Maps imports and importedBy relationships across the project (or for one file) to understand blast radius in minimal tokens.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Optional relative file path to inspect." }
      }
    }
  },
  {
    name: "find_references",
    description: "Finds every exact callsite/reference to a symbol across the project in compact file:line format.",
    inputSchema: {
      type: "object",
      properties: {
        symbol: { type: "string", description: "Identifier/symbol name to search for." }
      },
      required: ["symbol"]
    }
  },
  {
    name: "check_diagnostics",
    description: "Runs type-check/lint and returns only compact error output (strips passing noise and ANSI colors).",
    inputSchema: {
      type: "object",
      properties: {}
    }
  },
  // Session memory notes (avoid re-explaining / re-reading across turns)
  {
    name: "save_session_note",
    description: "Saves a concise key/value note to project scratchpad memory so future turns skip re-reading files.",
    inputSchema: {
      type: "object",
      properties: {
        key: { type: "string", description: 'Short note key (e.g. "auth-flow").' },
        content: { type: "string", description: "Compact summary text to remember." }
      },
      required: ["key", "content"]
    }
  },
  {
    name: "get_session_notes",
    description: "Reads all saved project scratchpad notes.",
    inputSchema: {
      type: "object",
      properties: {}
    }
  },
  // Full Write / Edit / Refactoring tools (gated by user Permission Matrix + automatic Undo snapshots!)
  {
    name: "write_file",
    description: "Creates or overwrites a file inside the project root. Controlled by Write permission setting and creates an automatic 1-click Undo snapshot.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path to create or overwrite." },
        content: { type: "string", description: "Full file content to write." }
      },
      required: ["path", "content"]
    }
  },
  {
    name: "edit_file",
    description: "TOKEN SAVER EDIT: Surgical exact search/replace inside a file (~90% fewer tokens than rewriting whole files). Creates an automatic Undo snapshot.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path." },
        old_text: { type: "string", description: "Exact existing text to replace." },
        new_text: { type: "string", description: "Replacement text." },
        replace_all: { type: "boolean", description: "Replace every occurrence (default: false)." },
        expected_hash: { type: "string", description: "Optional sha hash from read_file header to reject stale edits if the file changed." }
      },
      required: ["path", "old_text", "new_text"]
    }
  },
  {
    name: "patch_file_lines",
    description: "TOKEN SAVER EDIT: Replaces, inserts, or removes a specific 1-indexed line range with automatic Undo snapshot.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative file path." },
        start_line: { type: "number", description: "1-indexed starting line." },
        end_line: { type: "number", description: "1-indexed ending line (pass start_line - 1 to insert)." },
        replacement: { type: "string", description: "New lines text (empty string deletes the range)." },
        expected_hash: { type: "string", description: "Optional sha hash from read_file header to reject stale edits if the file changed." }
      },
      required: ["path", "start_line", "end_line", "replacement"]
    }
  },
  {
    name: "batch_edit",
    description: "TOKEN SAVER EDIT: Applies multiple surgical search/replace edits across one or more files in a single round-trip.",
    inputSchema: {
      type: "object",
      properties: {
        edits: {
          type: "array",
          description: "List of { path, old_text, new_text } edits.",
          items: {
            type: "object",
            properties: {
              path: { type: "string" },
              old_text: { type: "string" },
              new_text: { type: "string" },
              replace_all: { type: "boolean" }
            },
            required: ["path", "old_text", "new_text"]
          }
        }
      },
      required: ["edits"]
    }
  },
  {
    name: "create_directory",
    description: "Creates a directory (and missing parent directories) inside the project root.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative directory path." }
      },
      required: ["path"]
    }
  },
  {
    name: "move_or_rename",
    description: "Moves or renames a file inside the project root. Controlled by Delete/Rename permission setting.",
    inputSchema: {
      type: "object",
      properties: {
        from: { type: "string", description: "Existing relative path." },
        to: { type: "string", description: "Destination relative path." }
      },
      required: ["from", "to"]
    }
  },
  {
    name: "delete_file",
    description: "Deletes a file inside the project root and stores a full backup for 1-click Undo recovery.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative path to delete." }
      },
      required: ["path"]
    }
  },
  {
    name: "run_command",
    description: "Runs a build, test, lint, or development command inside the project root. Controlled by Shell Commands permission setting with destructive-command blocking and ANSI/whitespace compression.",
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string", description: 'Command to run inside project root (e.g. "npm test" or "npx tsc --noEmit").' },
        timeout_ms: { type: "number", description: "Optional timeout (1000-45000ms)." }
      },
      required: ["command"]
    }
  },
  {
    name: "git_write",
    description: "Runs guarded git write commands (add, commit, stash, checkout, switch, restore, reset without --hard). Controlled by Git Write permission setting.",
    inputSchema: {
      type: "object",
      properties: {
        subcommand: { type: "string", description: "add | commit | stash | checkout | switch | restore | reset" },
        args: { type: "array", items: { type: "string" }, description: 'Arguments (e.g. ["-m", "feat: add auth"]).' }
      },
      required: ["subcommand"]
    }
  }
];

// server/state.ts
import crypto2 from "node:crypto";
import fs4 from "node:fs";
import path5 from "node:path";
var PERMISSION_PRESETS = {
  plan_only: {
    secretPolicy: "ask",
    permissions: {
      read: "allow",
      write: "deny",
      delete: "deny",
      command: "deny",
      git_read: "allow",
      git_write: "deny",
      external: "deny"
    }
  },
  safe_agent: {
    secretPolicy: "ask",
    permissions: {
      read: "allow",
      write: "ask",
      delete: "ask",
      command: "ask",
      git_read: "allow",
      git_write: "ask",
      external: "ask"
    }
  },
  fast_edit: {
    secretPolicy: "redact",
    permissions: {
      read: "allow",
      write: "allow",
      delete: "ask",
      command: "ask",
      git_read: "allow",
      git_write: "ask",
      external: "ask"
    }
  },
  full_power: {
    secretPolicy: "ask",
    permissions: {
      read: "allow",
      write: "allow",
      delete: "allow",
      command: "allow",
      git_read: "allow",
      git_write: "allow",
      external: "ask"
    }
  }
};
var DEFAULT_DEMO_DIR = path5.resolve(process.cwd(), "demo-project");
var MintGateState = class {
  constructor() {
    this.serverRunning = true;
    this.listenHost = process.env.HOST || "127.0.0.1";
    this.mainPort = Number(process.env.PORT || 3e3);
    this.dedicatedPort = null;
    this.dedicatedServer = null;
    this.bearerToken = crypto2.randomBytes(18).toString("hex");
    this.recentProjects = [];
    this.policy = {
      secretPolicy: "ask",
      permissions: {
        read: "allow",
        write: "ask",
        delete: "ask",
        command: "ask",
        git_read: "allow",
        git_write: "ask",
        external: "ask"
      },
      tokenOptimizer: {
        enabled: true,
        deduplicateReads: true,
        stripComments: false,
        collapseWhitespace: false,
        compactJson: true,
        compactCommandOutput: true,
        maxOutputTokens: 6e3,
        sessionTokenBudget: 0
      },
      autoInjectAgentMd: true,
      permissionTimeoutSeconds: 60,
      maxFileBytes: 512 * 1024,
      maxSearchResults: 100,
      requireBearerToken: false,
      customSecretPatterns: ["*.env", "*.secret", "config/local.json"],
      ignoredDirectories: [
        ".*",
        "node_modules",
        "dist",
        "dist-server",
        "build",
        "out",
        "coverage",
        "vendor",
        "target",
        "__pycache__",
        "venv",
        "*.pyc",
        "*.log",
        "*.map",
        "*.min.js",
        "*.min.css",
        "*.tsbuildinfo"
      ],
      readOnlyCommandsEnabled: true,
      gitReadEnabled: true
    };
    this.sessions = /* @__PURE__ */ new Map();
    this.sessionReadHashes = /* @__PURE__ */ new Map();
    // sessionId -> cacheKey -> { hash, servedAtRequest }
    this.logs = [];
    this.changes = [];
    this.notes = [];
    this.pendingWaiters = /* @__PURE__ */ new Map();
    this.permissionHistory = [];
    this.sseClients = /* @__PURE__ */ new Set();
    this.metrics = {
      totalRequests: 0,
      totalLinesSent: 0,
      totalBytesSent: 0,
      totalRawTokens: 0,
      totalEstimatedTokens: 0,
      totalTokensSaved: 0,
      cacheHits: 0,
      totalEdits: 0,
      secretsGated: 0,
      secretsDenied: 0,
      agentMdInjections: 0
    };
    this.project = this.computeProjectInfo(DEFAULT_DEMO_DIR);
    this.recentProjects = [
      { name: this.project.name, rootPath: this.project.rootPath },
      { name: path5.basename(process.cwd()), rootPath: process.cwd() }
    ];
  }
  computeProjectInfo(rootPath) {
    const resolved = path5.resolve(rootPath);
    const summary = detectProjectSummary(
      resolved,
      this.policy.ignoredDirectories,
      this.policy.customSecretPatterns
    );
    return {
      name: summary.name,
      rootPath: resolved,
      hasAgentMd: Boolean(summary.agentFileName),
      agentFileName: summary.agentFileName,
      fileCount: summary.fileCount,
      secretFileCount: summary.secretFileCount,
      totalLines: summary.totalLines,
      mountedAt: (/* @__PURE__ */ new Date()).toISOString()
    };
  }
  mountProject(rootPath) {
    const info = this.computeProjectInfo(rootPath);
    this.project = info;
    for (const s of this.sessions.values()) {
      s.agentMdSent = false;
      s.allowedSecrets = [];
      s.allowedCategories = [];
      s.allowedExternalPaths = [];
    }
    this.sessionReadHashes.clear();
    const existingIdx = this.recentProjects.findIndex((p) => p.rootPath === info.rootPath);
    if (existingIdx >= 0) {
      this.recentProjects.splice(existingIdx, 1);
    }
    this.recentProjects.unshift({ name: info.name, rootPath: info.rootPath });
    this.recentProjects = this.recentProjects.slice(0, 8);
    this.broadcast("state", this.getSnapshot());
    return info;
  }
  refreshProjectStats() {
    this.project = {
      ...this.computeProjectInfo(this.project.rootPath),
      mountedAt: this.project.mountedAt
    };
    this.broadcast("state", this.getSnapshot());
  }
  resetDedupCache() {
    this.sessionReadHashes.clear();
    this.broadcast("state", this.getSnapshot());
  }
  applyPreset(preset) {
    const cfg = PERMISSION_PRESETS[preset];
    if (!cfg) return;
    this.policy.permissions = { ...cfg.permissions };
    this.policy.secretPolicy = cfg.secretPolicy;
    this.policy.readOnlyCommandsEnabled = cfg.permissions.read !== "deny";
    this.policy.gitReadEnabled = cfg.permissions.git_read !== "deny";
    this.broadcast("state", this.getSnapshot());
  }
  rotateBearerToken() {
    this.bearerToken = crypto2.randomBytes(18).toString("hex");
    this.broadcast("state", this.getSnapshot());
    return this.bearerToken;
  }
  verifyBearerToken(authHeader, queryToken) {
    if (!this.policy.requireBearerToken) return true;
    const provided = (authHeader?.startsWith("Bearer ") ? authHeader.slice(7).trim() : "") || (queryToken ? queryToken.trim() : "");
    if (!provided) return false;
    const expectedBuf = Buffer.from(this.bearerToken, "utf8");
    const providedBuf = Buffer.from(provided, "utf8");
    if (expectedBuf.length !== providedBuf.length) return false;
    return crypto2.timingSafeEqual(expectedBuf, providedBuf);
  }
  getOrCreateSession(sessionId, clientLabel, transport) {
    const existing = this.sessions.get(sessionId);
    if (existing) {
      existing.lastSeenAt = (/* @__PURE__ */ new Date()).toISOString();
      if (clientLabel && existing.clientLabel === "MCP Client") {
        existing.clientLabel = clientLabel;
      }
      return existing;
    }
    const session = {
      id: sessionId,
      clientLabel: clientLabel || "MCP Client",
      createdAt: (/* @__PURE__ */ new Date()).toISOString(),
      lastSeenAt: (/* @__PURE__ */ new Date()).toISOString(),
      transport,
      requestCount: 0,
      linesSent: 0,
      bytesSent: 0,
      rawTokens: 0,
      estimatedTokens: 0,
      tokensSaved: 0,
      cacheHits: 0,
      agentMdSent: false,
      allowedSecrets: [],
      allowedCategories: [],
      allowedExternalPaths: [],
      revoked: false
    };
    this.sessions.set(sessionId, session);
    return session;
  }
  getSessionHash(sessionId, cacheKey, windowSize = 6) {
    const entry = this.sessionReadHashes.get(sessionId)?.get(cacheKey);
    if (!entry) return void 0;
    const session = this.sessions.get(sessionId);
    if (!session) return entry.hash;
    if (session.requestCount - entry.servedAtRequest > windowSize) {
      return void 0;
    }
    return entry.hash;
  }
  setSessionHash(sessionId, cacheKey, hash) {
    let map = this.sessionReadHashes.get(sessionId);
    if (!map) {
      map = /* @__PURE__ */ new Map();
      this.sessionReadHashes.set(sessionId, map);
    }
    const servedAtRequest = this.sessions.get(sessionId)?.requestCount ?? 0;
    map.set(cacheKey, { hash, servedAtRequest });
  }
  invalidateFileHash(relativePath) {
    for (const map of this.sessionReadHashes.values()) {
      for (const k of Array.from(map.keys())) {
        if (k.startsWith(`file:${relativePath}|`) || k === `file:${relativePath}`) {
          map.delete(k);
        }
      }
    }
  }
  recordChange(change) {
    const snapshot = {
      ...change,
      id: `chg_${crypto2.randomBytes(6).toString("hex")}`,
      timestamp: (/* @__PURE__ */ new Date()).toISOString(),
      reverted: false
    };
    this.changes.unshift(snapshot);
    if (this.changes.length > 100) {
      this.changes = this.changes.slice(0, 100);
    }
    this.metrics.totalEdits += 1;
    this.invalidateFileHash(change.relativePath);
    if (change.targetPath) this.invalidateFileHash(change.targetPath);
    this.refreshProjectStats();
    return snapshot;
  }
  revertChange(changeId) {
    const change = this.changes.find((c) => c.id === changeId);
    if (!change) return { ok: false, error: "Change snapshot not found." };
    if (change.reverted) return { ok: false, error: "This change has already been reverted." };
    const root = this.project.rootPath;
    const resolveRevertPath = (targetPath) => path5.isAbsolute(targetPath) ? resolveExternalPath(root, targetPath, { mustExist: false }) : resolveSafePath(root, targetPath, { mustExist: false });
    try {
      if (change.operation === "move" && change.targetPath) {
        const destSafe = resolveRevertPath(change.targetPath);
        const srcSafe = resolveRevertPath(change.relativePath);
        if (!destSafe.ok || !srcSafe.ok) return { ok: false, error: "Invalid path for revert." };
        fs4.mkdirSync(path5.dirname(srcSafe.absolutePath), { recursive: true });
        if (fs4.existsSync(destSafe.absolutePath)) {
          fs4.renameSync(destSafe.absolutePath, srcSafe.absolutePath);
        }
      } else if (change.operation === "mkdir") {
        const safe = resolveRevertPath(change.relativePath);
        if (!safe.ok) return { ok: false, error: safe.error };
        if (fs4.existsSync(safe.absolutePath)) {
          fs4.rmdirSync(safe.absolutePath);
        }
      } else if (!change.beforeExists) {
        const safe = resolveRevertPath(change.relativePath);
        if (!safe.ok) return { ok: false, error: safe.error };
        if (fs4.existsSync(safe.absolutePath)) {
          fs4.unlinkSync(safe.absolutePath);
        }
      } else {
        const safe = resolveRevertPath(change.relativePath);
        if (!safe.ok) return { ok: false, error: safe.error };
        fs4.mkdirSync(path5.dirname(safe.absolutePath), { recursive: true });
        fs4.writeFileSync(safe.absolutePath, change.beforeContent ?? "", "utf8");
      }
      change.reverted = true;
      change.revertedAt = (/* @__PURE__ */ new Date()).toISOString();
      this.invalidateFileHash(change.relativePath);
      if (change.targetPath) this.invalidateFileHash(change.targetPath);
      this.refreshProjectStats();
      return { ok: true, change };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : "Revert failed." };
    }
  }
  upsertNote(key, content, updatedBy) {
    const cleanKey = key.trim().slice(0, 80);
    const existing = this.notes.find((n) => n.key === cleanKey);
    if (existing) {
      existing.content = content;
      existing.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
      existing.updatedBy = updatedBy;
      this.broadcast("state", this.getSnapshot());
      return existing;
    }
    const note = {
      id: `note_${crypto2.randomBytes(5).toString("hex")}`,
      key: cleanKey,
      content,
      updatedAt: (/* @__PURE__ */ new Date()).toISOString(),
      updatedBy
    };
    this.notes.unshift(note);
    this.notes = this.notes.slice(0, 50);
    this.broadcast("state", this.getSnapshot());
    return note;
  }
  deleteNote(id) {
    const idx = this.notes.findIndex((n) => n.id === id);
    if (idx < 0) return false;
    this.notes.splice(idx, 1);
    this.broadcast("state", this.getSnapshot());
    return true;
  }
  addLog(entry) {
    this.logs.unshift(entry);
    if (this.logs.length > 300) {
      this.logs = this.logs.slice(0, 300);
    }
    this.broadcast("log", entry);
    this.broadcast("metrics", this.metrics);
  }
  updateLog(id, patch) {
    const found = this.logs.find((l) => l.id === id);
    if (!found) return;
    Object.assign(found, patch);
    this.broadcast("log_update", found);
    this.broadcast("metrics", this.metrics);
  }
  requestPermission(params) {
    const id = `perm_${crypto2.randomBytes(6).toString("hex")}`;
    const timeoutMs = Math.max(10, Math.min(300, this.policy.permissionTimeoutSeconds)) * 1e3;
    const now = Date.now();
    const request = {
      id,
      logId: params.logId,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + timeoutMs).toISOString(),
      sessionId: params.sessionId,
      clientLabel: params.clientLabel,
      toolName: params.toolName,
      category: params.category,
      relativePath: params.relativePath,
      reason: params.reason,
      matchedRule: params.matchedRule,
      riskLevel: params.riskLevel,
      findingLabels: params.findingLabels,
      diffPreview: params.diffPreview,
      commandPreview: params.commandPreview,
      status: "pending"
    };
    if (params.category === "secret") {
      this.metrics.secretsGated += 1;
    }
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        const waiter = this.pendingWaiters.get(id);
        if (!waiter) return;
        this.pendingWaiters.delete(id);
        waiter.request.status = "expired";
        waiter.request.resolvedAt = (/* @__PURE__ */ new Date()).toISOString();
        this.permissionHistory.unshift(waiter.request);
        this.permissionHistory = this.permissionHistory.slice(0, 120);
        if (params.category === "secret") this.metrics.secretsDenied += 1;
        this.broadcast("permission_resolved", waiter.request);
        this.broadcast("metrics", this.metrics);
        waiter.resolve("deny");
      }, timeoutMs);
      this.pendingWaiters.set(id, { request, resolve, timer });
      this.broadcast("permission_new", request);
      this.broadcast("metrics", this.metrics);
    });
  }
  resolvePermission(id, decision) {
    const waiter = this.pendingWaiters.get(id);
    if (!waiter) return null;
    clearTimeout(waiter.timer);
    this.pendingWaiters.delete(id);
    const statusMap = {
      allow_once: "allowed_once",
      allow_redacted: "allowed_redacted",
      allow_session: "allowed_session",
      deny: "denied"
    };
    waiter.request.status = statusMap[decision];
    waiter.request.resolvedAt = (/* @__PURE__ */ new Date()).toISOString();
    if (decision === "allow_session") {
      const session = this.sessions.get(waiter.request.sessionId);
      if (session) {
        if (waiter.request.category === "secret") {
          if (!session.allowedSecrets.includes(waiter.request.relativePath)) {
            session.allowedSecrets.push(waiter.request.relativePath);
          }
        } else if (waiter.request.category === "external") {
          if (!session.allowedExternalPaths.includes(waiter.request.relativePath)) {
            session.allowedExternalPaths.push(waiter.request.relativePath);
          }
        } else if (!session.allowedCategories.includes(waiter.request.category)) {
          session.allowedCategories.push(waiter.request.category);
        }
      }
    }
    if (decision === "deny" && waiter.request.category === "secret") {
      this.metrics.secretsDenied += 1;
    }
    this.permissionHistory.unshift(waiter.request);
    this.permissionHistory = this.permissionHistory.slice(0, 120);
    this.broadcast("permission_resolved", waiter.request);
    this.broadcast("state", this.getSnapshot());
    waiter.resolve(decision);
    return waiter.request;
  }
  revokeSession(sessionId) {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    session.revoked = true;
    session.allowedSecrets = [];
    session.allowedCategories = [];
    session.allowedExternalPaths = [];
    for (const [permId, waiter] of this.pendingWaiters.entries()) {
      if (waiter.request.sessionId === sessionId) {
        this.resolvePermission(permId, "deny");
      }
    }
    this.broadcast("state", this.getSnapshot());
    return true;
  }
  clearLogs() {
    this.logs = [];
    this.broadcast("state", this.getSnapshot());
  }
  addSseClient(res) {
    this.sseClients.add(res);
  }
  removeSseClient(res) {
    this.sseClients.delete(res);
  }
  broadcast(event, data) {
    const payload = `event: ${event}
data: ${JSON.stringify(data)}

`;
    for (const client of this.sseClients) {
      try {
        client.write(payload);
      } catch {
        this.sseClients.delete(client);
      }
    }
  }
  getSnapshot(requestHost) {
    const displayHost = requestHost || `127.0.0.1:${this.mainPort}`;
    const proto = requestHost && !requestHost.startsWith("127.0.0.1") && !requestHost.startsWith("localhost") ? "https" : "http";
    const baseUrl = `${proto}://${displayHost}`;
    return {
      serverRunning: this.serverRunning,
      listenHost: this.listenHost,
      mainPort: this.mainPort,
      dedicatedPort: this.dedicatedPort,
      dedicatedPortRunning: Boolean(this.dedicatedServer),
      mcpHttpUrl: `${baseUrl}/mcp`,
      mcpSseUrl: `${baseUrl}/mcp/sse`,
      bearerToken: this.bearerToken,
      project: this.project,
      recentProjects: this.recentProjects,
      policy: this.policy,
      sessions: Array.from(this.sessions.values()).sort(
        (a, b) => new Date(b.lastSeenAt).getTime() - new Date(a.lastSeenAt).getTime()
      ),
      pendingPermissions: Array.from(this.pendingWaiters.values()).map((w) => w.request),
      permissionHistory: this.permissionHistory,
      changes: this.changes,
      notes: this.notes,
      logs: this.logs,
      metrics: { ...this.metrics }
    };
  }
};
var gateState = new MintGateState();

// server/mcpHandler.ts
var ALL_MCP_TOOLS = [...MCP_TOOLS, ...SUPERPOWER_TOOLS];
function makeRpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}
function makeRpcError(id, code, message, data) {
  return { jsonrpc: "2.0", id, error: { code, message, data } };
}
function getToolCategory(toolName) {
  switch (toolName) {
    case "write_file":
    case "edit_file":
    case "patch_file_lines":
    case "batch_edit":
    case "create_directory":
    case "save_session_note":
      return "write";
    case "delete_file":
    case "move_or_rename":
      return "delete";
    case "run_command":
    case "check_diagnostics":
      return "command";
    case "read_git_info":
      return "git_read";
    case "git_write":
      return "git_write";
    default:
      return "read";
  }
}
function readAgentMdIfNeeded(session) {
  if (!gateState.policy.autoInjectAgentMd || session.agentMdSent) {
    return null;
  }
  const agentFile = findAgentInstructionFile(gateState.project.rootPath);
  if (!agentFile) return null;
  const fullPath = path6.join(gateState.project.rootPath, agentFile);
  try {
    let raw = fs5.readFileSync(fullPath, "utf8");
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
async function authorizeCategory(params) {
  const mode = gateState.policy.permissions[params.category];
  if (mode === "allow") {
    return { allowed: true, status: "allowed" };
  }
  if (mode === "deny") {
    return {
      allowed: false,
      status: "blocked",
      message: `Permission "${params.category}" is disabled in MintGate Settings.`
    };
  }
  if (params.session.allowedCategories.includes(params.category)) {
    return { allowed: true, status: "approved_session" };
  }
  gateState.updateLog(params.logId, {
    status: "awaiting_permission",
    diffPreview: params.diffPreview,
    previewText: `Awaiting approval for ${params.toolName} on ${params.targetLabel}...`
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
    riskLevel: params.category === "delete" || params.category === "command" ? "high" : "medium",
    findingLabels: [params.reason],
    diffPreview: params.diffPreview,
    commandPreview: params.commandPreview
  });
  if (decision === "allow_once" || decision === "allow_redacted") {
    return { allowed: true, status: "approved_once" };
  }
  if (decision === "allow_session") {
    return { allowed: true, status: "approved_session" };
  }
  return {
    allowed: false,
    status: "denied",
    message: `Host denied ${params.toolName} on "${params.targetLabel}".`
  };
}
async function authorizeSecretAccess(params) {
  const { secretPolicy } = gateState.policy;
  if (secretPolicy === "block") {
    gateState.metrics.secretsGated += 1;
    gateState.metrics.secretsDenied += 1;
    return {
      allowed: false,
      redacted: false,
      status: "blocked",
      message: `Secret file "${params.relativePath}" is blocked by MintGate policy (${params.inspection.reason}).`
    };
  }
  if (params.session.allowedSecrets.includes(params.relativePath)) {
    return { allowed: true, redacted: false, status: "approved_session" };
  }
  if (secretPolicy === "redact") {
    gateState.metrics.secretsGated += 1;
    return { allowed: true, redacted: true, status: "approved_redacted" };
  }
  gateState.updateLog(params.logId, {
    status: "awaiting_permission",
    secretDetected: true,
    secretReason: params.inspection.reason,
    previewText: `Awaiting approval to access secret file ${params.relativePath}...`
  });
  const decision = await gateState.requestPermission({
    logId: params.logId,
    sessionId: params.session.id,
    clientLabel: params.session.clientLabel,
    toolName: params.toolName,
    category: "secret",
    relativePath: params.relativePath,
    reason: params.inspection.reason || "Sensitive file matched secret firewall rule",
    matchedRule: params.inspection.matchedRule || "policy",
    riskLevel: params.inspection.riskLevel === "none" ? "high" : params.inspection.riskLevel,
    findingLabels: params.inspection.findingLabels
  });
  if (decision === "allow_once") {
    return { allowed: true, redacted: false, status: "approved_once" };
  }
  if (decision === "allow_redacted") {
    return { allowed: true, redacted: true, status: "approved_redacted" };
  }
  if (decision === "allow_session") {
    return { allowed: true, redacted: false, status: "approved_session" };
  }
  return {
    allowed: false,
    redacted: false,
    status: "denied",
    message: `Permission denied by host for secret file "${params.relativePath}".`
  };
}
async function resolveAuthorizedPath(params) {
  const safe = resolveSafePath(params.rootDir, params.reqPath, { mustExist: params.mustExist });
  if (safe.ok) {
    return {
      ok: true,
      absolutePath: safe.absolutePath,
      relativePath: safe.relativePath,
      isExternal: false,
      redacted: false,
      status: "allowed"
    };
  }
  const isEscape = safe.error.includes("escapes the mounted project root") || safe.error.includes("points outside the project root");
  if (!isEscape) {
    return { ok: false, status: "error", error: safe.error };
  }
  const ext = resolveExternalPath(params.rootDir, params.reqPath, { mustExist: params.mustExist });
  if (!ext.ok) {
    return { ok: false, status: "error", error: ext.error };
  }
  const mode = gateState.policy.permissions.external;
  if (mode === "deny") {
    return {
      ok: false,
      status: "blocked",
      error: `External file access is disabled in MintGate Settings ("${ext.displayPath}").`
    };
  }
  if (mode === "allow" || params.session.allowedExternalPaths.includes(ext.absolutePath)) {
    return {
      ok: true,
      absolutePath: ext.absolutePath,
      relativePath: ext.displayPath,
      isExternal: true,
      redacted: false,
      status: mode === "allow" ? "allowed" : "approved_session"
    };
  }
  gateState.updateLog(params.logId, {
    status: "awaiting_permission",
    targetPath: ext.displayPath,
    diffPreview: params.diffPreview,
    previewText: `Awaiting external access approval for ${ext.displayPath}...`
  });
  const decision = await gateState.requestPermission({
    logId: params.logId,
    sessionId: params.session.id,
    clientLabel: params.session.clientLabel,
    toolName: params.toolName,
    category: "external",
    relativePath: ext.displayPath,
    reason: "Outside mounted folder",
    matchedRule: "perm:external",
    riskLevel: "high",
    findingLabels: ["Path outside mounted project folder"],
    diffPreview: params.diffPreview
  });
  if (decision === "allow_once") {
    return { ok: true, absolutePath: ext.absolutePath, relativePath: ext.displayPath, isExternal: true, redacted: false, status: "approved_once" };
  }
  if (decision === "allow_redacted") {
    return { ok: true, absolutePath: ext.absolutePath, relativePath: ext.displayPath, isExternal: true, redacted: true, status: "approved_redacted" };
  }
  if (decision === "allow_session") {
    return { ok: true, absolutePath: ext.absolutePath, relativePath: ext.displayPath, isExternal: true, redacted: false, status: "approved_session" };
  }
  return {
    ok: false,
    status: "denied",
    error: `Host denied external access to "${ext.displayPath}".`
  };
}
function serializeJson(data) {
  const compact = gateState.policy.tokenOptimizer.enabled && gateState.policy.tokenOptimizer.compactJson;
  return compact ? JSON.stringify(data) : JSON.stringify(data, null, 2);
}
async function handleMcpJsonRpc(body, context) {
  const id = body.id ?? null;
  if (!gateState.serverRunning) {
    return makeRpcError(id, -32e3, "MintGate MCP server is currently paused by the host.");
  }
  const session = gateState.getOrCreateSession(
    context.sessionId,
    context.clientLabel,
    context.transport
  );
  if (session.revoked) {
    return makeRpcError(id, -32001, "This MCP client session has been revoked by the host.");
  }
  if (body.method === "notifications/initialized") {
    return null;
  }
  if (body.method === "ping") {
    return makeRpcResult(id, {});
  }
  if (body.method === "initialize") {
    const clientInfo = body.params?.clientInfo;
    if (clientInfo?.name) {
      session.clientLabel = clientInfo.version ? `${clientInfo.name} ${clientInfo.version}` : clientInfo.name;
    }
    const agentFile = findAgentInstructionFile(gateState.project.rootPath);
    const p = gateState.policy.permissions;
    let instructions = `Connected to project "${gateState.project.name}" via MintGate MCP. Permissions: read=${p.read}, write=${p.write}, delete=${p.delete}, command=${p.command}, git_write=${p.git_write}, external=${p.external}. TOKEN-SAVING TIP: Call get_repo_map or smart_context_pack first, prefer read_symbol/read_file_skeleton over full reads, and prefer edit_file/patch_file_lines over write_file.`;
    if (agentFile && gateState.policy.autoInjectAgentMd) {
      instructions += ` ${agentFile} will auto-inject on your first tool call.`;
    }
    gateState.broadcast("state", gateState.getSnapshot());
    return makeRpcResult(id, {
      protocolVersion: "2025-03-26",
      capabilities: {
        tools: { listChanged: false },
        resources: { listChanged: false }
      },
      serverInfo: {
        name: "mintgate-mcp",
        version: "2.0.0"
      },
      instructions
    });
  }
  if (body.method === "tools/list") {
    return makeRpcResult(id, { tools: ALL_MCP_TOOLS });
  }
  if (body.method === "resources/list") {
    const rootDir2 = gateState.project.rootPath;
    const resources = [];
    const agentFile = findAgentInstructionFile(rootDir2);
    if (agentFile) {
      resources.push({
        uri: `mintgate://project/${agentFile}`,
        name: agentFile,
        description: "Project agent instructions (auto-injected on first query)",
        mimeType: "text/markdown"
      });
    }
    if (fs5.existsSync(path6.join(rootDir2, "README.md"))) {
      resources.push({
        uri: "mintgate://project/README.md",
        name: "README.md",
        description: "Project overview documentation",
        mimeType: "text/markdown"
      });
    }
    return makeRpcResult(id, { resources });
  }
  if (body.method === "resources/read") {
    const uri = String(body.params?.uri ?? "");
    const rel = uri.replace(/^mintgate:\/\/project\//, "");
    return handleMcpJsonRpc(
      {
        jsonrpc: "2.0",
        id,
        method: "tools/call",
        params: { name: "read_file", arguments: { path: rel } }
      },
      context
    );
  }
  if (body.method !== "tools/call") {
    return makeRpcError(id, -32601, `Method not found: ${body.method}`);
  }
  const startTime = Date.now();
  const toolName = String(body.params?.name ?? "");
  const args = body.params?.arguments ?? {};
  const category = getToolCategory(toolName);
  const rootDir = gateState.project.rootPath;
  const logId = `log_${crypto3.randomBytes(6).toString("hex")}`;
  const targetPath = typeof args.path === "string" ? args.path : typeof args.from === "string" ? `${args.from} -> ${String(args.to ?? "")}` : Array.isArray(args.paths) ? args.paths.map((p) => {
    if (typeof p === "string") return p;
    if (p && typeof p === "object" && "path" in p) {
      const obj = p;
      const s = typeof obj.start_line === "number" ? obj.start_line : void 0;
      const e = typeof obj.end_line === "number" ? obj.end_line : void 0;
      const range = s !== void 0 || e !== void 0 ? `:${s ?? 1}-${e ?? ""}` : "";
      return `${String(obj.path ?? "")}${range}`;
    }
    return String(p);
  }).join(", ") : typeof args.command === "string" ? args.command : typeof args.query === "string" ? args.query : typeof args.symbol === "string" ? args.symbol : void 0;
  const initialLog = {
    id: logId,
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    sessionId: session.id,
    clientLabel: session.clientLabel,
    transport: context.transport,
    method: "tools/call",
    toolName,
    category,
    targetPath,
    args,
    status: "allowed",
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
    previewText: `Running ${toolName}...`
  };
  gateState.addLog(initialLog);
  const opt = gateState.policy.tokenOptimizer;
  const finalize = (opts) => {
    let bodyText = opts.text;
    let compressed = Boolean(opts.compressed);
    const baselineTokens = opts.isError ? 0 : opts.rawTokensOverride !== void 0 ? opts.rawTokensOverride : estimateTokens(bodyText);
    const effectiveMaxTokens = opts.maxOutputTokensOverride !== void 0 ? opts.maxOutputTokensOverride : opt.maxOutputTokens;
    if (!opts.isError && !opts.skipBudgetCap && opt.enabled && effectiveMaxTokens > 0) {
      const capped = truncateToTokenBudget(bodyText, effectiveMaxTokens);
      if (capped.truncated) {
        bodyText = capped.text;
        compressed = true;
      }
    }
    let finalOutput = bodyText;
    let agentInjected = false;
    const contentBlocks = [];
    if (!opts.isError && opts.includeAgentMd !== false) {
      const agentCtx = readAgentMdIfNeeded(session);
      if (agentCtx) {
        agentInjected = true;
        const header = `[AGENT CONTEXT AUTO-INJECTED: ${agentCtx.fileName} \u2014 first query for session ${session.id.slice(0, 10)}]

${agentCtx.text}

---
`;
        contentBlocks.push({ type: "text", text: header });
        finalOutput = header + finalOutput;
      }
    }
    contentBlocks.push({ type: "text", text: bodyText });
    const linesSent = opts.isError ? 0 : countLines(finalOutput);
    const bytesSent = opts.isError ? 0 : Buffer.byteLength(finalOutput, "utf8");
    const sentBodyTokens = opts.isError ? 0 : estimateTokens(bodyText);
    const sentTokens = opts.isError ? 0 : estimateTokens(finalOutput);
    const tokensSaved = opts.isError || opts.navigationOnly ? 0 : Math.max(0, baselineTokens - sentBodyTokens);
    const rawTokens = opts.isError ? 0 : sentTokens + tokensSaved;
    const durationMs = Date.now() - startTime;
    session.requestCount += 1;
    session.linesSent += linesSent;
    session.bytesSent += bytesSent;
    session.rawTokens += rawTokens;
    session.estimatedTokens += sentTokens;
    session.tokensSaved += tokensSaved;
    if (opts.cacheHit) session.cacheHits += 1;
    session.lastSeenAt = (/* @__PURE__ */ new Date()).toISOString();
    gateState.metrics.totalRequests += 1;
    gateState.metrics.totalLinesSent += linesSent;
    gateState.metrics.totalBytesSent += bytesSent;
    gateState.metrics.totalRawTokens += rawTokens;
    gateState.metrics.totalEstimatedTokens += sentTokens;
    gateState.metrics.totalTokensSaved += tokensSaved;
    if (opts.cacheHit) gateState.metrics.cacheHits += 1;
    const budgetWarning = opt.sessionTokenBudget > 0 && session.estimatedTokens >= opt.sessionTokenBudget ? `

[BUDGET NOTICE: Session used ~${session.estimatedTokens} / ${opt.sessionTokenBudget} tokens. Prefer get_repo_map, read_symbol, or edit_file.]` : "";
    if (budgetWarning && !opts.isError) {
      contentBlocks.push({ type: "text", text: budgetWarning });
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
      errorMessage: opts.errorMessage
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
        ...opts.repoTotalTokens !== void 0 ? { repoTotalTokens: opts.repoTotalTokens } : {},
        cacheHit: Boolean(opts.cacheHit),
        compressed,
        redacted: Boolean(opts.redacted),
        changeId: opts.changeId,
        category
      }
    });
  };
  try {
    if (category === "read" && gateState.policy.permissions.read !== "allow") {
      const auth = await authorizeCategory({
        logId,
        session,
        toolName,
        category: "read",
        targetLabel: targetPath || toolName,
        reason: `Read access requested by ${toolName}`
      });
      if (!auth.allowed) {
        return finalize({ status: auth.status, isError: true, text: auth.message || "Read denied.", errorMessage: auth.message, includeAgentMd: false });
      }
    }
    switch (toolName) {
      // --- SUPERPOWER TOKEN-SAVING ANALYSIS TOOLS ---
      case "get_repo_map": {
        const res = buildRepoMap(rootDir, {
          ignoredDirs: gateState.policy.ignoredDirectories,
          customSecretPatterns: gateState.policy.customSecretPatterns,
          maxFiles: typeof args.max_files === "number" ? args.max_files : 80,
          maxSymbolsPerFile: typeof args.max_symbols === "number" ? args.max_symbols : 12
        });
        return finalize({
          status: "allowed",
          text: res.mapText,
          navigationOnly: true,
          repoTotalTokens: res.rawProjectTokens,
          compressed: true
        });
      }
      case "read_symbol": {
        const reqPath = String(args.path ?? "");
        const symbol = String(args.symbol ?? "").trim();
        if (!symbol) {
          return finalize({ status: "error", isError: true, text: 'Provide "symbol" name.', errorMessage: "Missing symbol" });
        }
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const auth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!auth.allowed) {
            return finalize({ status: auth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: auth.message || "Denied.", errorMessage: auth.message, includeAgentMd: false });
          }
        }
        const symRoot = safe.isExternal ? path6.dirname(safe.absolutePath) : rootDir;
        const symRel = safe.isExternal ? path6.basename(safe.absolutePath) : safe.relativePath;
        const sym = readSingleSymbol(symRoot, symRel, symbol);
        if (!sym.ok) {
          return finalize({ status: "error", isError: true, text: sym.error, errorMessage: sym.error });
        }
        return finalize({
          status: safe.status,
          text: sym.text,
          rawTokensOverride: sym.fullTokens,
          compressed: true
        });
      }
      case "read_file_skeleton": {
        const reqPath = String(args.path ?? "");
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const auth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!auth.allowed) {
            return finalize({ status: auth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: auth.message || "Denied.", errorMessage: auth.message, includeAgentMd: false });
          }
        }
        const raw = fs5.readFileSync(safe.absolutePath, "utf8");
        const skeleton = buildFileSkeleton(raw, safe.relativePath);
        return finalize({
          status: safe.status,
          text: `Skeleton: ${safe.relativePath} (bodies stripped)

${skeleton}`,
          rawTokensOverride: estimateTokens(raw),
          compressed: true
        });
      }
      case "smart_context_pack": {
        const query = String(args.query ?? "").trim();
        if (!query) return finalize({ status: "error", isError: true, text: 'Provide a "query" string.', errorMessage: "Missing query" });
        const maxTokens = typeof args.max_tokens === "number" ? args.max_tokens : 2200;
        const pack = buildSmartContextPack(rootDir, query, {
          maxTokens,
          ignoredDirs: gateState.policy.ignoredDirectories,
          customSecretPatterns: gateState.policy.customSecretPatterns
        });
        return finalize({
          status: "allowed",
          text: pack.packText,
          navigationOnly: true,
          repoTotalTokens: pack.rawTokens,
          compressed: true,
          skipBudgetCap: true
        });
      }
      case "get_dependency_graph": {
        const target = typeof args.path === "string" ? args.path : void 0;
        const graph = buildDependencyGraph(rootDir, {
          targetPath: target,
          ignoredDirs: gateState.policy.ignoredDirectories,
          customSecretPatterns: gateState.policy.customSecretPatterns
        });
        return finalize({ status: "allowed", text: graph.summaryText });
      }
      case "find_references": {
        const symbol = String(args.symbol ?? "").trim();
        if (!symbol) return finalize({ status: "error", isError: true, text: 'Provide "symbol" name.', errorMessage: "Missing symbol" });
        const refs = findSymbolReferences(rootDir, symbol, {
          ignoredDirs: gateState.policy.ignoredDirectories,
          customSecretPatterns: gateState.policy.customSecretPatterns,
          maxResults: gateState.policy.maxSearchResults
        });
        return finalize({ status: "allowed", text: refs.text });
      }
      case "check_diagnostics": {
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: "command",
          targetLabel: "type-check / lint",
          reason: "Run project diagnostics (tsc / lint)"
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || "Denied.", errorMessage: auth.message, includeAgentMd: false });
        }
        const diag = await runDiagnosticsCompact(rootDir);
        return finalize({ status: auth.status, isError: !diag.ok, text: diag.output, compressed: true });
      }
      case "save_session_note": {
        const key = String(args.key ?? "").trim();
        const content = String(args.content ?? "").trim();
        if (!key || !content) {
          return finalize({ status: "error", isError: true, text: 'Provide both "key" and "content".', errorMessage: "Missing key or content" });
        }
        const note = gateState.upsertNote(key, content, session.clientLabel);
        return finalize({ status: "allowed", text: `Saved note "${note.key}" (${note.content.length} chars).` });
      }
      case "get_session_notes": {
        if (gateState.notes.length === 0) {
          return finalize({ status: "allowed", text: "(No saved project notes yet.)" });
        }
        const formatted = gateState.notes.map((n) => `## ${n.key}
${n.content}`).join("\n\n");
        return finalize({ status: "allowed", text: formatted });
      }
      // --- WRITE / EDIT / DELETE / COMMAND TOOLS ---
      case "write_file": {
        const reqPath = String(args.path ?? "");
        const content = String(args.content ?? "");
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: false });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const beforeExists = fs5.existsSync(safe.absolutePath);
        const beforeContent = beforeExists ? fs5.readFileSync(safe.absolutePath, "utf8") : null;
        const { diff, linesAdded, linesRemoved } = previewWriteDiff(safe.relativePath, beforeContent, content);
        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const sAuth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!sAuth.allowed) {
            return finalize({ status: sAuth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: sAuth.message || "Denied.", errorMessage: sAuth.message, includeAgentMd: false });
          }
        }
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: "write",
          targetLabel: safe.relativePath,
          reason: beforeExists ? `Overwrite file (+${linesAdded}/-${linesRemoved} lines)` : `Create new file (${linesAdded} lines)`,
          diffPreview: diff
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || "Write denied.", errorMessage: auth.message, diffPreview: diff, includeAgentMd: false });
        }
        fs5.mkdirSync(path6.dirname(safe.absolutePath), { recursive: true });
        fs5.writeFileSync(safe.absolutePath, content, "utf8");
        const change = gateState.recordChange({
          sessionId: session.id,
          clientLabel: session.clientLabel,
          toolName,
          operation: beforeExists ? "edit" : "create",
          relativePath: safe.relativePath,
          beforeExists,
          beforeContent,
          afterExists: true,
          afterContent: content,
          diff,
          linesAdded,
          linesRemoved
        });
        return finalize({
          status: auth.status,
          changeId: change.id,
          diffPreview: diff,
          text: `${beforeExists ? "Updated" : "Created"} ${safe.relativePath} (+${linesAdded}/-${linesRemoved} lines). Undo snapshot: ${change.id}

${diff}`
        });
      }
      case "edit_file": {
        const reqPath = String(args.path ?? "");
        const oldText = String(args.old_text ?? "");
        const newText = String(args.new_text ?? "");
        const replaceAll = Boolean(args.replace_all);
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const sAuth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!sAuth.allowed) {
            return finalize({ status: sAuth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: sAuth.message || "Denied.", errorMessage: sAuth.message, includeAgentMd: false });
          }
        }
        const beforeContent = fs5.readFileSync(safe.absolutePath, "utf8");
        const expectedHash = typeof args.expected_hash === "string" ? args.expected_hash.trim() : "";
        if (expectedHash) {
          const actualHash = sha256Short(beforeContent);
          if (expectedHash !== actualHash) {
            const msg = `Stale edit rejected for ${safe.relativePath}: expected hash ${expectedHash}, current file hash is ${actualHash}. Re-read the file before editing.`;
            return finalize({ status: "error", isError: true, text: msg, errorMessage: msg });
          }
        }
        const patched = applySearchReplace(beforeContent, oldText, newText, replaceAll);
        if (!patched.ok) {
          return finalize({ status: "error", isError: true, text: patched.error, errorMessage: patched.error });
        }
        const { diff, linesAdded, linesRemoved } = previewWriteDiff(safe.relativePath, beforeContent, patched.nextContent);
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: "write",
          targetLabel: safe.relativePath,
          reason: `Surgical edit (${patched.count} replacement${patched.count === 1 ? "" : "s"}, +${linesAdded}/-${linesRemoved})`,
          diffPreview: diff
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || "Edit denied.", errorMessage: auth.message, diffPreview: diff, includeAgentMd: false });
        }
        fs5.writeFileSync(safe.absolutePath, patched.nextContent, "utf8");
        const change = gateState.recordChange({
          sessionId: session.id,
          clientLabel: session.clientLabel,
          toolName,
          operation: "edit",
          relativePath: safe.relativePath,
          beforeExists: true,
          beforeContent,
          afterExists: true,
          afterContent: patched.nextContent,
          diff,
          linesAdded,
          linesRemoved
        });
        return finalize({
          status: auth.status,
          changeId: change.id,
          diffPreview: diff,
          rawTokensOverride: estimateTokens(beforeContent),
          compressed: true,
          text: `Edited ${safe.relativePath} (${patched.count} replacement${patched.count === 1 ? "" : "s"}, +${linesAdded}/-${linesRemoved}). Undo: ${change.id}

${diff}`
        });
      }
      case "patch_file_lines": {
        const reqPath = String(args.path ?? "");
        const startLine = Number(args.start_line ?? 1);
        const endLine = Number(args.end_line ?? startLine);
        const replacement = String(args.replacement ?? "");
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const sAuth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!sAuth.allowed) {
            return finalize({ status: sAuth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: sAuth.message || "Denied.", errorMessage: sAuth.message, includeAgentMd: false });
          }
        }
        const beforeContent = fs5.readFileSync(safe.absolutePath, "utf8");
        const expectedHash = typeof args.expected_hash === "string" ? args.expected_hash.trim() : "";
        if (expectedHash) {
          const actualHash = sha256Short(beforeContent);
          if (expectedHash !== actualHash) {
            const msg = `Stale edit rejected for ${safe.relativePath}: expected hash ${expectedHash}, current file hash is ${actualHash}. Re-read the file before patching.`;
            return finalize({ status: "error", isError: true, text: msg, errorMessage: msg });
          }
        }
        const patched = applyLinePatch(beforeContent, startLine, endLine, replacement);
        if (!patched.ok) {
          return finalize({ status: "error", isError: true, text: patched.error, errorMessage: patched.error });
        }
        const { diff, linesAdded, linesRemoved } = previewWriteDiff(safe.relativePath, beforeContent, patched.nextContent);
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: "write",
          targetLabel: safe.relativePath,
          reason: `Patch lines ${startLine}-${endLine} (+${linesAdded}/-${linesRemoved})`,
          diffPreview: diff
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || "Patch denied.", errorMessage: auth.message, diffPreview: diff, includeAgentMd: false });
        }
        fs5.writeFileSync(safe.absolutePath, patched.nextContent, "utf8");
        const change = gateState.recordChange({
          sessionId: session.id,
          clientLabel: session.clientLabel,
          toolName,
          operation: "edit",
          relativePath: safe.relativePath,
          beforeExists: true,
          beforeContent,
          afterExists: true,
          afterContent: patched.nextContent,
          diff,
          linesAdded,
          linesRemoved
        });
        return finalize({
          status: auth.status,
          changeId: change.id,
          diffPreview: diff,
          rawTokensOverride: estimateTokens(beforeContent),
          compressed: true,
          text: `Patched ${safe.relativePath} lines ${startLine}-${endLine} (+${linesAdded}/-${linesRemoved}). Undo: ${change.id}

${diff}`
        });
      }
      case "batch_edit": {
        const edits = Array.isArray(args.edits) ? args.edits : [];
        if (edits.length === 0) {
          return finalize({ status: "error", isError: true, text: 'Provide a non-empty "edits" array.', errorMessage: "Missing edits" });
        }
        if (edits.length > 25) {
          return finalize({ status: "error", isError: true, text: `batch_edit supports up to 25 edits per call (received ${edits.length}). Split into smaller batches.`, errorMessage: "Too many edits" });
        }
        const resolvedByPath = /* @__PURE__ */ new Map();
        const normalizedInputs = [];
        for (const e of edits) {
          const reqPath = String(e.path ?? "");
          const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
          if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
          if (!resolvedByPath.has(safe.absolutePath)) {
            const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
            if (inspection.isSecret) {
              const sAuth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
              if (!sAuth.allowed) {
                return finalize({ status: sAuth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: sAuth.message || "Denied.", errorMessage: sAuth.message, includeAgentMd: false });
              }
            }
            resolvedByPath.set(safe.absolutePath, { absolutePath: safe.absolutePath, relativePath: safe.relativePath });
          }
          normalizedInputs.push({
            absolutePath: safe.absolutePath,
            relativePath: safe.relativePath,
            oldText: String(e.old_text ?? ""),
            newText: String(e.new_text ?? ""),
            replaceAll: Boolean(e.replace_all)
          });
        }
        const batchRes = prepareBatchFileEdits(normalizedInputs, (absPath) => fs5.readFileSync(absPath, "utf8"));
        if (!batchRes.ok) {
          return finalize({ status: "error", isError: true, text: batchRes.error, errorMessage: batchRes.error });
        }
        const prepared = batchRes.files;
        const fileCount = prepared.length;
        const totalEdits = batchRes.totalEdits;
        const combinedDiff = prepared.map((p) => p.diff).join("\n\n");
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: "write",
          targetLabel: `${fileCount} file${fileCount === 1 ? "" : "s"}`,
          reason: `Batch edit: ${totalEdits} edit${totalEdits === 1 ? "" : "s"} across ${fileCount} file${fileCount === 1 ? "" : "s"}`,
          diffPreview: combinedDiff
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || "Batch edit denied.", errorMessage: auth.message, diffPreview: combinedDiff, includeAgentMd: false });
        }
        const ids = [];
        for (const p of prepared) {
          fs5.writeFileSync(p.absolutePath, p.after, "utf8");
          const chg = gateState.recordChange({
            sessionId: session.id,
            clientLabel: session.clientLabel,
            toolName,
            operation: "edit",
            relativePath: p.relativePath,
            beforeExists: true,
            beforeContent: p.before,
            afterExists: true,
            afterContent: p.after,
            diff: p.diff,
            linesAdded: p.added,
            linesRemoved: p.removed
          });
          ids.push(chg.id);
        }
        return finalize({
          status: auth.status,
          changeId: ids[0],
          diffPreview: combinedDiff,
          text: `Applied ${totalEdits} surgical edit(s) across ${fileCount} file(s). Undo snapshots: ${ids.join(", ")}

${combinedDiff}`
        });
      }
      case "create_directory": {
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath: String(args.path ?? ""), mustExist: false });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: "write",
          targetLabel: safe.relativePath,
          reason: `Create directory "${safe.relativePath}"`
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || "Denied.", errorMessage: auth.message, includeAgentMd: false });
        }
        fs5.mkdirSync(safe.absolutePath, { recursive: true });
        const chg = gateState.recordChange({
          sessionId: session.id,
          clientLabel: session.clientLabel,
          toolName,
          operation: "mkdir",
          relativePath: safe.relativePath,
          beforeExists: false,
          beforeContent: null,
          afterExists: true,
          afterContent: null,
          diff: `mkdir ${safe.relativePath}`,
          linesAdded: 0,
          linesRemoved: 0
        });
        return finalize({ status: auth.status, changeId: chg.id, text: `Created directory: ${safe.relativePath}` });
      }
      case "move_or_rename": {
        const fromSafe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath: String(args.from ?? ""), mustExist: true });
        if (!fromSafe.ok) return finalize({ status: fromSafe.status, isError: true, text: fromSafe.error, errorMessage: fromSafe.error, includeAgentMd: false });
        const toSafe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath: String(args.to ?? ""), mustExist: false });
        if (!toSafe.ok) return finalize({ status: toSafe.status, isError: true, text: toSafe.error, errorMessage: toSafe.error, includeAgentMd: false });
        for (const checkPath of [fromSafe.relativePath, toSafe.relativePath]) {
          const inspection = inspectPathForSecrets(checkPath, gateState.policy.customSecretPatterns);
          if (inspection.isSecret) {
            const sAuth = await authorizeSecretAccess({ logId, session, toolName, relativePath: checkPath, inspection });
            if (!sAuth.allowed) {
              return finalize({ status: sAuth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: sAuth.message || "Denied.", errorMessage: sAuth.message, includeAgentMd: false });
            }
          }
        }
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: "delete",
          targetLabel: `${fromSafe.relativePath} -> ${toSafe.relativePath}`,
          reason: `Move/rename "${fromSafe.relativePath}" to "${toSafe.relativePath}"`
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || "Denied.", errorMessage: auth.message, includeAgentMd: false });
        }
        fs5.mkdirSync(path6.dirname(toSafe.absolutePath), { recursive: true });
        fs5.renameSync(fromSafe.absolutePath, toSafe.absolutePath);
        const chg = gateState.recordChange({
          sessionId: session.id,
          clientLabel: session.clientLabel,
          toolName,
          operation: "move",
          relativePath: fromSafe.relativePath,
          targetPath: toSafe.relativePath,
          beforeExists: true,
          beforeContent: null,
          afterExists: true,
          afterContent: null,
          diff: `rename ${fromSafe.relativePath} -> ${toSafe.relativePath}`,
          linesAdded: 0,
          linesRemoved: 0
        });
        return finalize({ status: auth.status, changeId: chg.id, text: `Moved ${fromSafe.relativePath} -> ${toSafe.relativePath}. Undo: ${chg.id}` });
      }
      case "delete_file": {
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath: String(args.path ?? ""), mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const stat = fs5.statSync(safe.absolutePath);
        if (stat.isDirectory()) {
          return finalize({ status: "error", isError: true, text: "Refusing to delete a directory recursively.", errorMessage: "Target is directory" });
        }
        if (isBinaryExtension(safe.relativePath)) {
          return finalize({ status: "error", isError: true, text: `Refusing to delete binary file "${safe.relativePath}" via text undo snapshot. Use run_command instead.`, errorMessage: "Binary file" });
        }
        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const sAuth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!sAuth.allowed) {
            return finalize({ status: sAuth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: sAuth.message || "Denied.", errorMessage: sAuth.message, includeAgentMd: false });
          }
        }
        const beforeContent = fs5.readFileSync(safe.absolutePath, "utf8");
        const { diff, linesRemoved } = previewWriteDiff(safe.relativePath, beforeContent, null);
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: "delete",
          targetLabel: safe.relativePath,
          reason: `Delete file (${linesRemoved} lines; undo snapshot saved)`,
          diffPreview: diff
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || "Delete denied.", errorMessage: auth.message, includeAgentMd: false });
        }
        fs5.unlinkSync(safe.absolutePath);
        const chg = gateState.recordChange({
          sessionId: session.id,
          clientLabel: session.clientLabel,
          toolName,
          operation: "delete",
          relativePath: safe.relativePath,
          beforeExists: true,
          beforeContent,
          afterExists: false,
          afterContent: null,
          diff,
          linesAdded: 0,
          linesRemoved
        });
        return finalize({ status: auth.status, changeId: chg.id, diffPreview: diff, text: `Deleted ${safe.relativePath} (${linesRemoved} lines backed up). Undo: ${chg.id}` });
      }
      case "run_command": {
        const commandLine = String(args.command ?? "").trim();
        const check = validateWriteCommand(commandLine);
        if (!check.ok) {
          return finalize({ status: "blocked", isError: true, text: check.error, errorMessage: check.error, includeAgentMd: false });
        }
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: "command",
          targetLabel: check.command,
          reason: "Execute shell command inside project root",
          commandPreview: check.command
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || "Command denied.", errorMessage: auth.message, includeAgentMd: false });
        }
        const res = await runGuardedCommand(rootDir, check.command, {
          compact: opt.enabled && opt.compactCommandOutput,
          timeoutMs: typeof args.timeout_ms === "number" ? args.timeout_ms : 15e3
        });
        if (!res.ok) {
          return finalize({ status: "error", isError: true, text: res.error, errorMessage: res.error.slice(0, 220) });
        }
        return finalize({ status: auth.status, compressed: opt.enabled && opt.compactCommandOutput, text: `$ ${res.command}

${res.output}` });
      }
      case "git_write": {
        const sub = String(args.subcommand ?? "");
        const extra = Array.isArray(args.args) ? args.args.map(String) : [];
        const cmdPreview = `git ${sub} ${extra.join(" ")}`.trim();
        const auth = await authorizeCategory({
          logId,
          session,
          toolName,
          category: "git_write",
          targetLabel: cmdPreview,
          reason: `Execute git write command: ${cmdPreview}`,
          commandPreview: cmdPreview
        });
        if (!auth.allowed) {
          return finalize({ status: auth.status, isError: true, text: auth.message || "Git write denied.", errorMessage: auth.message, includeAgentMd: false });
        }
        const res = await runSafeGitWrite(rootDir, sub, extra);
        if (!res.ok) {
          return finalize({ status: "error", isError: true, text: res.error, errorMessage: res.error });
        }
        return finalize({ status: auth.status, text: `$ ${res.command}

${res.output}` });
      }
      // --- CORE READ TOOLS (now with Deduplication Cache & Token Saver!) ---
      case "get_project_overview": {
        const summary = detectProjectSummary(
          rootDir,
          gateState.policy.ignoredDirectories,
          gateState.policy.customSecretPatterns
        );
        return finalize({ status: "allowed", text: serializeJson(summary), compressed: opt.enabled && opt.compactJson });
      }
      case "get_agent_context": {
        const agentFile = findAgentInstructionFile(rootDir);
        const sections = [];
        if (agentFile) {
          const content = fs5.readFileSync(path6.join(rootDir, agentFile), "utf8");
          session.agentMdSent = true;
          sections.push(`# ${agentFile}

${content}`);
        } else {
          sections.push("(No AGENT.md / AGENTS.md / CLAUDE.md found in project root.)");
        }
        const readmePath = path6.join(rootDir, "README.md");
        if (fs5.existsSync(readmePath)) {
          sections.push(`# README.md

${fs5.readFileSync(readmePath, "utf8")}`);
        }
        return finalize({ status: "allowed", text: sections.join("\n\n---\n\n"), includeAgentMd: false });
      }
      case "list_directory": {
        const relDir = typeof args.path === "string" ? args.path : ".";
        const depth = Math.max(1, Math.min(6, Number(args.depth ?? 3)));
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath: relDir, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const tree = buildFileTree(safe.isExternal ? safe.absolutePath : rootDir, {
          relativeDir: safe.isExternal ? "." : safe.relativePath || ".",
          maxDepth: depth,
          ignoredDirs: gateState.policy.ignoredDirectories,
          customSecretPatterns: gateState.policy.customSecretPatterns,
          includeStats: true
        });
        return finalize({ status: safe.status, text: serializeJson(tree), compressed: opt.enabled && opt.compactJson });
      }
      case "read_file": {
        const reqPath = String(args.path ?? "");
        const force = Boolean(args.force);
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const stat = fs5.statSync(safe.absolutePath);
        if (stat.isDirectory()) {
          return finalize({ status: "error", isError: true, text: `"${safe.relativePath}" is a directory. Use list_directory.`, errorMessage: "Target is directory" });
        }
        if (isBinaryExtension(safe.relativePath)) {
          return finalize({ status: "error", isError: true, text: `Binary file "${safe.relativePath}" skipped.`, errorMessage: "Binary file" });
        }
        if (stat.size > gateState.policy.maxFileBytes) {
          return finalize({ status: "error", isError: true, text: `File "${safe.relativePath}" exceeds limit. Use read_symbol or start_line/end_line.`, errorMessage: "Too large" });
        }
        let inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        let rawContent = fs5.readFileSync(safe.absolutePath, "utf8");
        if (!inspection.isSecret) {
          const contentScan = scanContentForSecrets(rawContent);
          if (contentScan.hasSensitiveContent && !/\.example$|\.sample$|\.template$|\.md$/i.test(safe.relativePath)) {
            inspection = {
              isSecret: true,
              reason: `Sensitive content detected (${contentScan.labels.join(", ")})`,
              matchedRule: "content-scan",
              riskLevel: "high",
              findingCount: contentScan.labels.length,
              findingLabels: contentScan.labels
            };
          }
        }
        let status = safe.status;
        let redacted = safe.redacted;
        if (inspection.isSecret) {
          const auth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!auth.allowed) {
            return finalize({ status: auth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: auth.message || "Denied.", errorMessage: auth.message, includeAgentMd: false });
          }
          status = auth.status;
          redacted = redacted || auth.redacted;
        }
        if (redacted) {
          rawContent = redactSecretContent(rawContent, /(^|\/)\.env/i.test(safe.relativePath));
        }
        const startLine = typeof args.start_line === "number" ? args.start_line : void 0;
        const endLine = typeof args.end_line === "number" ? args.end_line : void 0;
        const hasExplicitRange = startLine !== void 0 && endLine !== void 0;
        const cacheKey = `file:${safe.relativePath}|${startLine ?? ""}:${endLine ?? ""}|${redacted ? "r" : "raw"}`;
        const contentHash = sha256Short(rawContent);
        const allLines = rawContent.split(/\r?\n/);
        const totalLines = allLines.length;
        const actualStart = Math.max(1, startLine ?? 1);
        const actualEnd = Math.min(totalLines, endLine ?? totalLines);
        const rawSliceLines = allLines.slice(actualStart - 1, Math.max(actualStart - 1, actualEnd));
        const rawSliceText = rawSliceLines.join("\n");
        const sliceRawTokens = estimateTokens(rawSliceText);
        if (!force && opt.enabled && opt.deduplicateReads && gateState.getSessionHash(session.id, cacheKey) === contentHash) {
          return finalize({
            status,
            cacheHit: true,
            compressed: true,
            rawTokensOverride: sliceRawTokens,
            secretDetected: inspection.isSecret,
            redacted,
            text: `[UNCHANGED: ${safe.relativePath} (sha ${contentHash}) was sent recently in this session. Pass force=true to resend.]`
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
            collapseWhitespace: opt.collapseWhitespace
          });
          if (compacted.modified && compacted.text.length < formatted.text.length) {
            bodyText = compacted.text;
            compressed = true;
          }
        }
        const headerNote = compressed ? "\nNote: Compacted by policy; lines are NOT renumbered. edit_file/patch_file_lines require verbatim disk text." : "";
        const header = `File: ${safe.relativePath} (lines ${formatted.startLine}-${formatted.endLine} of ${formatted.totalLines}) [sha ${contentHash}]${redacted ? " [REDACTED]" : ""}${compressed ? " [COMPACTED]" : ""}${headerNote}

`;
        return finalize({
          status,
          secretDetected: inspection.isSecret,
          secretReason: inspection.reason,
          redacted,
          compressed,
          rawTokensOverride: sliceRawTokens,
          maxOutputTokensOverride: hasExplicitRange && opt.maxOutputTokens > 0 ? opt.maxOutputTokens * 2 : void 0,
          text: header + bodyText
        });
      }
      case "read_multiple_files": {
        const rawEntries = Array.isArray(args.paths) ? args.paths : [];
        const allEntries = rawEntries.map((item) => {
          if (typeof item === "string") {
            return { path: item, startLine: void 0, endLine: void 0 };
          }
          if (item && typeof item === "object" && "path" in item) {
            const obj = item;
            return {
              path: String(obj.path ?? ""),
              startLine: typeof obj.start_line === "number" ? obj.start_line : void 0,
              endLine: typeof obj.end_line === "number" ? obj.end_line : void 0
            };
          }
          return { path: String(item), startLine: void 0, endLine: void 0 };
        }).filter((e) => e.path.length > 0);
        if (allEntries.length === 0) return finalize({ status: "error", isError: true, text: 'Provide non-empty "paths" array.', errorMessage: "Missing paths" });
        const entries = allEntries.slice(0, 12);
        const chunks = [];
        let anySecret = false;
        let anyRedacted = false;
        let totalRaw = 0;
        let anyHit = false;
        for (const entry of entries) {
          const p = entry.path;
          const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath: p, mustExist: true });
          if (!safe.ok) {
            chunks.push(`### ${p}
[ERROR: ${safe.error}]`);
            continue;
          }
          const stat = fs5.statSync(safe.absolutePath);
          if (stat.isDirectory()) {
            chunks.push(`### ${safe.relativePath}
[ERROR: Target is a directory. Use list_directory.]`);
            continue;
          }
          if (isBinaryExtension(safe.relativePath)) {
            chunks.push(`### ${safe.relativePath}
[SKIPPED: Binary file]`);
            continue;
          }
          if (stat.size > gateState.policy.maxFileBytes) {
            chunks.push(`### ${safe.relativePath}
[ERROR: Exceeds max file size limit. Use read_symbol or start_line/end_line.]`);
            continue;
          }
          let inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
          let content = fs5.readFileSync(safe.absolutePath, "utf8");
          if (!inspection.isSecret) {
            const contentScan = scanContentForSecrets(content);
            if (contentScan.hasSensitiveContent && !/\.example$|\.sample$|\.template$|\.md$/i.test(safe.relativePath)) {
              inspection = {
                isSecret: true,
                reason: `Sensitive content detected (${contentScan.labels.join(", ")})`,
                matchedRule: "content-scan",
                riskLevel: "high",
                findingCount: contentScan.labels.length,
                findingLabels: contentScan.labels
              };
            }
          }
          let fileRedacted = safe.redacted;
          if (inspection.isSecret) {
            anySecret = true;
            const auth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
            if (!auth.allowed) {
              chunks.push(`### ${safe.relativePath}
[${auth.message}]`);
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
          const rawSliceText = allLines.slice(actualStart - 1, Math.max(actualStart - 1, actualEnd)).join("\n");
          totalRaw += estimateTokens(rawSliceText);
          const cacheKey = `file:${safe.relativePath}|${entry.startLine ?? ""}:${entry.endLine ?? ""}|${fileRedacted ? "r" : "raw"}`;
          const hash = sha256Short(content);
          if (opt.enabled && opt.deduplicateReads && gateState.getSessionHash(session.id, cacheKey) === hash) {
            anyHit = true;
            chunks.push(`### ${safe.relativePath}
[UNCHANGED (sha ${hash}) \u2014 sent recently in session]`);
            continue;
          }
          gateState.setSessionHash(session.id, cacheKey, hash);
          const formatted = formatNumberedLines(content, entry.startLine, entry.endLine);
          const rangeLabel = entry.startLine !== void 0 || entry.endLine !== void 0 ? `lines ${formatted.startLine}-${formatted.endLine} of ${formatted.totalLines}` : `${formatted.totalLines} lines`;
          chunks.push(`### ${safe.relativePath} (${rangeLabel}) [sha ${hash}]${fileRedacted ? " [REDACTED]" : ""}
${formatted.text}`);
        }
        if (allEntries.length > entries.length) {
          chunks.push(`[Note: Only first ${entries.length} of ${allEntries.length} paths were read.]`);
        }
        return finalize({
          status: anyRedacted ? "approved_redacted" : "allowed",
          secretDetected: anySecret,
          redacted: anyRedacted,
          cacheHit: anyHit,
          rawTokensOverride: totalRaw,
          text: chunks.join("\n\n")
        });
      }
      case "search_code": {
        const query = String(args.query ?? "").trim();
        if (!query) return finalize({ status: "error", isError: true, text: "Search query cannot be empty.", errorMessage: "Empty query" });
        const result = searchInProject(rootDir, query, {
          regex: Boolean(args.regex),
          caseSensitive: Boolean(args.case_sensitive),
          filePattern: typeof args.file_pattern === "string" ? args.file_pattern : void 0,
          maxResults: gateState.policy.maxSearchResults,
          ignoredDirs: gateState.policy.ignoredDirectories,
          customSecretPatterns: gateState.policy.customSecretPatterns,
          includeSecrets: false
        });
        const lines = result.matches.map((m) => `${m.file}:${m.line}: ${m.text.trim()}`);
        const footer = result.skippedSecretFiles.length > 0 ? `

[Skipped ${result.skippedSecretFiles.length} protected secret file(s)]` : "";
        return finalize({ status: "allowed", text: (lines.length ? lines.join("\n") : `No matches found for "${query}".`) + footer });
      }
      case "find_files": {
        const pattern = String(args.pattern ?? "*");
        const matches = findFilesByGlob(
          rootDir,
          pattern,
          gateState.policy.ignoredDirectories,
          gateState.policy.customSecretPatterns
        );
        return finalize({ status: "allowed", text: serializeJson(matches), compressed: opt.enabled && opt.compactJson });
      }
      case "get_file_outline": {
        const reqPath = String(args.path ?? "");
        const safe = await resolveAuthorizedPath({ logId, session, toolName, rootDir, reqPath, mustExist: true });
        if (!safe.ok) return finalize({ status: safe.status, isError: true, text: safe.error, errorMessage: safe.error, includeAgentMd: false });
        const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
        if (inspection.isSecret) {
          const auth = await authorizeSecretAccess({ logId, session, toolName, relativePath: safe.relativePath, inspection });
          if (!auth.allowed) {
            return finalize({ status: auth.status, isError: true, secretDetected: true, secretReason: inspection.reason, text: auth.message || "Denied.", errorMessage: auth.message, includeAgentMd: false });
          }
        }
        const content = fs5.readFileSync(safe.absolutePath, "utf8");
        const symbols = extractOutline(content, safe.relativePath);
        return finalize({
          status: safe.status,
          rawTokensOverride: estimateTokens(content),
          compressed: true,
          text: serializeJson({ file: safe.relativePath, totalLines: countLines(content), symbols })
        });
      }
      case "read_dependencies": {
        const manifests = ["package.json", "pyproject.toml", "requirements.txt", "Cargo.toml", "go.mod"];
        const found = {};
        for (const m of manifests) {
          const full = path6.join(rootDir, m);
          if (fs5.existsSync(full)) found[m] = fs5.readFileSync(full, "utf8");
        }
        const output = Object.keys(found).length > 0 ? Object.entries(found).map(([name, bodyText]) => `### ${name}
${bodyText}`).join("\n\n") : "No standard dependency manifest found at project root.";
        return finalize({ status: "allowed", text: output });
      }
      case "read_git_info": {
        if (gateState.policy.permissions.git_read === "deny" || !gateState.policy.gitReadEnabled) {
          return finalize({ status: "blocked", isError: true, text: "Read-only git commands are disabled in Settings.", errorMessage: "Git disabled" });
        }
        const subcommand = String(args.subcommand ?? "status");
        const extraArgs = Array.isArray(args.args) ? args.args.map(String) : [];
        const gitRes = await runSafeGitCommand(rootDir, subcommand, extraArgs);
        if (!gitRes.ok) return finalize({ status: "error", isError: true, text: gitRes.error, errorMessage: gitRes.error });
        return finalize({ status: "allowed", text: `$ ${gitRes.command}

${gitRes.output}` });
      }
      case "run_read_command": {
        if (!gateState.policy.readOnlyCommandsEnabled) {
          return finalize({ status: "blocked", isError: true, text: "Read-only commands are disabled in Settings.", errorMessage: "Commands disabled" });
        }
        const commandLine = String(args.command ?? "").trim();
        const check = validateReadCommand(commandLine, rootDir, gateState.policy.customSecretPatterns);
        if (!check.ok) {
          return finalize({ status: "blocked", isError: true, text: check.error, errorMessage: check.error, includeAgentMd: false });
        }
        let redacted = false;
        let finalStatus = "allowed";
        if (check.secretHits.length > 0) {
          const hit = check.secretHits[0];
          const auth = await authorizeSecretAccess({ logId, session, toolName, relativePath: hit.relativePath, inspection: hit.inspection });
          if (!auth.allowed) {
            return finalize({ status: auth.status, isError: true, secretDetected: true, secretReason: hit.inspection.reason, text: auth.message || "Denied.", errorMessage: auth.message, includeAgentMd: false });
          }
          finalStatus = auth.status;
          redacted = auth.redacted;
        }
        const cmdRes = await runSafeReadCommand(rootDir, commandLine, gateState.policy.customSecretPatterns);
        if (!cmdRes.ok) return finalize({ status: "error", isError: true, text: cmdRes.error, errorMessage: cmdRes.error });
        const out = redacted ? redactSecretContent(cmdRes.output, true) : cmdRes.output;
        return finalize({ status: finalStatus, secretDetected: check.secretHits.length > 0, redacted, text: `$ ${cmdRes.command}

${out}` });
      }
      default:
        return finalize({
          status: "error",
          isError: true,
          text: `Unknown MCP tool: "${toolName}".`,
          errorMessage: `Unknown tool: ${toolName}`,
          includeAgentMd: false
        });
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Unexpected server error";
    return finalize({ status: "error", isError: true, text: msg, errorMessage: msg });
  }
}

// server/mintScript.ts
function generateLinuxMintLaunchScript(port = 3e3) {
  return `#!/usr/bin/env bash
# MintGate Read-Only MCP Server Launcher for Linux Mint
set -euo pipefail

APP_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
PORT="\${PORT:-${port}}"

echo "Starting MintGate Read-Only MCP Server on Linux Mint..."

if ! command -v node >/dev/null 2>&1; then
  echo "Error: Node.js 20+ is required. Install it via nvm or NodeSource:"
  echo "  curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -"
  echo "  sudo apt-get install -y nodejs"
  exit 1
fi

cd "$APP_DIR"

if [ ! -d "node_modules" ]; then
  echo "Installing dependencies..."
  npm install
fi

if [ ! -f "dist-server/server.js" ]; then
  echo "Building MintGate GUI and MCP server..."
  npm run build
fi

echo "Dashboard GUI:  http://127.0.0.1:\${PORT}"
echo "MCP HTTP URL:   http://127.0.0.1:\${PORT}/mcp"
echo "MCP SSE URL:    http://127.0.0.1:\${PORT}/mcp/sse"
echo ""
echo "Tip: To share securely with another laptop, run in a second terminal:"
echo "  cloudflared tunnel --url http://127.0.0.1:\${PORT}"
echo ""

# Open the MintGate GUI automatically on Linux Mint desktop
(sleep 1.2 && command -v xdg-open >/dev/null 2>&1 && xdg-open "http://127.0.0.1:\${PORT}" >/dev/null 2>&1) &

PORT="$PORT" HOST="127.0.0.1" npm start
`;
}
function generateLinuxMintDesktopEntry(installDir = "$HOME/mintgate") {
  return `[Desktop Entry]
Version=1.0
Type=Application
Name=MintGate MCP Server
Comment=Read-only MCP server and real-time code inspector with secret permission gating
Exec=bash -lc "cd ${installDir} && ./mintgate-start.sh"
Terminal=true
Categories=Development;Utility;
StartupNotify=true
`;
}

// server.ts
function createMcpSubRouter() {
  const router = express.Router();
  const sseTransports = /* @__PURE__ */ new Map();
  router.use((req, res, next) => {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS, DELETE");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, Mcp-Session-Id, X-Client-Label");
    res.setHeader("Access-Control-Expose-Headers", "Mcp-Session-Id");
    if (req.method === "OPTIONS") {
      res.status(204).end();
      return;
    }
    next();
  });
  router.post("/", async (req, res) => {
    const queryToken = typeof req.query.token === "string" ? req.query.token : void 0;
    if (!gateState.verifyBearerToken(req.headers.authorization, queryToken)) {
      res.status(401).json({
        jsonrpc: "2.0",
        id: req.body?.id ?? null,
        error: { code: -32001, message: "Unauthorized: valid Bearer token required." }
      });
      return;
    }
    const incomingSession = req.headers["mcp-session-id"];
    const sessionId = typeof incomingSession === "string" && incomingSession.trim() ? incomingSession.trim() : `sess_${crypto4.randomBytes(8).toString("hex")}`;
    const clientLabel = typeof req.headers["x-client-label"] === "string" && req.headers["x-client-label"].trim() ? req.headers["x-client-label"].trim() : req.headers["user-agent"]?.slice(0, 42) || "MCP HTTP Client";
    res.setHeader("Mcp-Session-Id", sessionId);
    const transport = req.headers["x-mintgate-simulator"] === "1" ? "simulator" : "http";
    if (Array.isArray(req.body)) {
      const results = [];
      for (const item of req.body) {
        const out = await handleMcpJsonRpc(item, { sessionId, clientLabel, transport });
        if (out !== null) results.push(out);
      }
      res.json(results);
      return;
    }
    const result = await handleMcpJsonRpc(req.body, { sessionId, clientLabel, transport });
    if (result === null) {
      res.status(202).end();
      return;
    }
    res.json(result);
  });
  router.get("/sse", (req, res) => {
    const queryToken = typeof req.query.token === "string" ? req.query.token : void 0;
    if (!gateState.verifyBearerToken(req.headers.authorization, queryToken)) {
      res.status(401).send("Unauthorized: valid Bearer token required.");
      return;
    }
    const sessionId = `sse_${crypto4.randomBytes(8).toString("hex")}`;
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();
    sseTransports.set(sessionId, { res, sessionId });
    res.write(`event: endpoint
data: /mcp/messages?sessionId=${encodeURIComponent(sessionId)}

`);
    const keepAlive = setInterval(() => {
      res.write(": ping\n\n");
    }, 15e3);
    req.on("close", () => {
      clearInterval(keepAlive);
      sseTransports.delete(sessionId);
    });
  });
  router.post("/messages", async (req, res) => {
    const queryToken = typeof req.query.token === "string" ? req.query.token : void 0;
    if (!gateState.verifyBearerToken(req.headers.authorization, queryToken)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    const sessionId = typeof req.query.sessionId === "string" ? req.query.sessionId : "";
    const client = sseTransports.get(sessionId);
    const clientLabel = typeof req.headers["x-client-label"] === "string" ? req.headers["x-client-label"] : "MCP SSE Client";
    const rpcResponse = await handleMcpJsonRpc(req.body, {
      sessionId: sessionId || `sse_${crypto4.randomBytes(6).toString("hex")}`,
      clientLabel,
      transport: "sse"
    });
    if (client && rpcResponse) {
      client.res.write(`event: message
data: ${JSON.stringify(rpcResponse)}

`);
    }
    res.status(202).json(rpcResponse ?? { ok: true });
  });
  router.get("/info", (_req, res) => {
    res.json({
      name: "mintgate-mcp",
      readOnly: gateState.policy.permissions.write === "deny" && gateState.policy.permissions.delete === "deny",
      serverRunning: gateState.serverRunning,
      project: gateState.project.name,
      toolsCount: ALL_MCP_TOOLS.length,
      permissions: gateState.policy.permissions,
      tokenOptimizerEnabled: gateState.policy.tokenOptimizer.enabled
    });
  });
  return router;
}
async function startServer() {
  const app = express();
  app.use(express.json({ limit: "2mb" }));
  const port = Number(process.env.PORT || 3e3);
  gateState.mainPort = port;
  const mcpRouter = createMcpSubRouter();
  app.use("/mcp", mcpRouter);
  app.get("/api/events", (req, res) => {
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();
    const hostHeader = req.get("x-forwarded-host") || req.get("host");
    res.write(`event: state
data: ${JSON.stringify(gateState.getSnapshot(hostHeader))}

`);
    gateState.addSseClient(res);
    const ping = setInterval(() => {
      try {
        res.write(": heartbeat\n\n");
      } catch {
        clearInterval(ping);
      }
    }, 2e4);
    req.on("close", () => {
      clearInterval(ping);
      gateState.removeSseClient(res);
    });
  });
  app.get("/api/state", (req, res) => {
    const hostHeader = req.get("x-forwarded-host") || req.get("host");
    res.json(gateState.getSnapshot(hostHeader));
  });
  app.get("/api/tools", (_req, res) => {
    res.json({ tools: ALL_MCP_TOOLS });
  });
  app.post("/api/server/toggle", (req, res) => {
    gateState.serverRunning = typeof req.body?.running === "boolean" ? req.body.running : !gateState.serverRunning;
    gateState.broadcast("state", gateState.getSnapshot(req.get("x-forwarded-host") || req.get("host")));
    res.json({ serverRunning: gateState.serverRunning });
  });
  app.post("/api/server/dedicated-port", (req, res) => {
    const enabled = Boolean(req.body?.enabled);
    const requestedPort = Number(req.body?.port || 4100);
    if (!enabled) {
      if (gateState.dedicatedServer) {
        gateState.dedicatedServer.close();
        gateState.dedicatedServer = null;
        gateState.dedicatedPort = null;
      }
      gateState.broadcast("state", gateState.getSnapshot(req.get("x-forwarded-host") || req.get("host")));
      res.json({ ok: true, dedicatedPortRunning: false, dedicatedPort: null });
      return;
    }
    if (!Number.isInteger(requestedPort) || requestedPort < 1024 || requestedPort > 65535 || requestedPort === port) {
      res.status(400).json({ error: `Choose a port between 1024 and 65535 (other than ${port}).` });
      return;
    }
    if (gateState.dedicatedServer) {
      gateState.dedicatedServer.close();
      gateState.dedicatedServer = null;
    }
    const subApp = express();
    subApp.use(express.json({ limit: "2mb" }));
    subApp.use("/mcp", createMcpSubRouter());
    subApp.get("/", (_r, w) => {
      w.json({ service: "MintGate Read-Only MCP", mcpHttp: `http://127.0.0.1:${requestedPort}/mcp`, project: gateState.project.name });
    });
    const srv = http.createServer(subApp);
    srv.on("error", (err) => {
      gateState.dedicatedServer = null;
      gateState.dedicatedPort = null;
      gateState.broadcast("state", gateState.getSnapshot(req.get("x-forwarded-host") || req.get("host")));
      if (!res.headersSent) {
        res.status(409).json({ error: `Could not bind 127.0.0.1:${requestedPort}: ${err.message}` });
      }
    });
    srv.listen(requestedPort, "127.0.0.1", () => {
      gateState.dedicatedServer = srv;
      gateState.dedicatedPort = requestedPort;
      gateState.broadcast("state", gateState.getSnapshot(req.get("x-forwarded-host") || req.get("host")));
      if (!res.headersSent) {
        res.json({ ok: true, dedicatedPortRunning: true, dedicatedPort: requestedPort });
      }
    });
  });
  app.post("/api/server/rotate-token", (_req, res) => {
    const token = gateState.rotateBearerToken();
    res.json({ bearerToken: token });
  });
  app.patch("/api/policy", (req, res) => {
    const patch = req.body;
    if (patch.secretPolicy && ["ask", "redact", "block"].includes(patch.secretPolicy)) {
      gateState.policy.secretPolicy = patch.secretPolicy;
    }
    if (patch.permissions && typeof patch.permissions === "object") {
      const cats = ["read", "write", "delete", "command", "git_read", "git_write", "external"];
      for (const c of cats) {
        const val = patch.permissions[c];
        if (val && ["allow", "ask", "deny"].includes(val)) {
          gateState.policy.permissions[c] = val;
        }
      }
    }
    if (patch.tokenOptimizer && typeof patch.tokenOptimizer === "object") {
      const o = patch.tokenOptimizer;
      if (typeof o.enabled === "boolean") gateState.policy.tokenOptimizer.enabled = o.enabled;
      if (typeof o.deduplicateReads === "boolean") gateState.policy.tokenOptimizer.deduplicateReads = o.deduplicateReads;
      if (typeof o.stripComments === "boolean") gateState.policy.tokenOptimizer.stripComments = o.stripComments;
      if (typeof o.collapseWhitespace === "boolean") gateState.policy.tokenOptimizer.collapseWhitespace = o.collapseWhitespace;
      if (typeof o.compactJson === "boolean") gateState.policy.tokenOptimizer.compactJson = o.compactJson;
      if (typeof o.compactCommandOutput === "boolean") gateState.policy.tokenOptimizer.compactCommandOutput = o.compactCommandOutput;
      if (typeof o.maxOutputTokens === "number") {
        gateState.policy.tokenOptimizer.maxOutputTokens = Math.max(0, Math.min(32e3, Math.round(o.maxOutputTokens)));
      }
      if (typeof o.sessionTokenBudget === "number") {
        gateState.policy.tokenOptimizer.sessionTokenBudget = Math.max(0, Math.min(5e5, Math.round(o.sessionTokenBudget)));
      }
    }
    if (typeof patch.autoInjectAgentMd === "boolean") {
      gateState.policy.autoInjectAgentMd = patch.autoInjectAgentMd;
    }
    if (typeof patch.permissionTimeoutSeconds === "number") {
      gateState.policy.permissionTimeoutSeconds = Math.max(10, Math.min(300, Math.round(patch.permissionTimeoutSeconds)));
    }
    if (typeof patch.maxFileBytes === "number") {
      gateState.policy.maxFileBytes = Math.max(8192, Math.min(5 * 1024 * 1024, Math.round(patch.maxFileBytes)));
    }
    if (typeof patch.maxSearchResults === "number") {
      gateState.policy.maxSearchResults = Math.max(10, Math.min(500, Math.round(patch.maxSearchResults)));
    }
    if (typeof patch.requireBearerToken === "boolean") {
      gateState.policy.requireBearerToken = patch.requireBearerToken;
    }
    if (typeof patch.readOnlyCommandsEnabled === "boolean") {
      gateState.policy.readOnlyCommandsEnabled = patch.readOnlyCommandsEnabled;
    }
    if (typeof patch.gitReadEnabled === "boolean") {
      gateState.policy.gitReadEnabled = patch.gitReadEnabled;
    }
    if (Array.isArray(patch.customSecretPatterns)) {
      gateState.policy.customSecretPatterns = patch.customSecretPatterns.map((p) => String(p).trim()).filter(Boolean);
    }
    if (Array.isArray(patch.ignoredDirectories)) {
      gateState.policy.ignoredDirectories = patch.ignoredDirectories.map((d) => String(d).trim()).filter(Boolean);
    }
    gateState.refreshProjectStats();
    res.json({ policy: gateState.policy });
  });
  app.post("/api/policy/preset", (req, res) => {
    const preset = String(req.body?.preset ?? "");
    if (!["plan_only", "safe_agent", "fast_edit", "full_power"].includes(preset)) {
      res.status(400).json({ error: "Invalid preset." });
      return;
    }
    gateState.applyPreset(preset);
    res.json({ policy: gateState.policy });
  });
  app.post("/api/server/reset-cache", (_req, res) => {
    gateState.resetDedupCache();
    res.json({ ok: true });
  });
  app.post("/api/changes/:id/revert", (req, res) => {
    const result = gateState.revertChange(req.params.id);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json({ change: result.change });
  });
  app.post("/api/notes", (req, res) => {
    const key = String(req.body?.key ?? "").trim();
    const content = String(req.body?.content ?? "").trim();
    if (!key || !content) {
      res.status(400).json({ error: "Both key and content are required." });
      return;
    }
    const note = gateState.upsertNote(key, content, "Host UI");
    res.json({ note });
  });
  app.delete("/api/notes/:id", (req, res) => {
    const ok = gateState.deleteNote(req.params.id);
    if (!ok) {
      res.status(404).json({ error: "Note not found." });
      return;
    }
    res.json({ ok: true });
  });
  app.post("/api/permissions/:id/resolve", (req, res) => {
    const decision = req.body?.decision;
    if (!["allow_once", "allow_redacted", "allow_session", "deny"].includes(decision)) {
      res.status(400).json({ error: "Invalid decision." });
      return;
    }
    const resolved = gateState.resolvePermission(req.params.id, decision);
    if (!resolved) {
      res.status(404).json({ error: "Permission request not found or already resolved." });
      return;
    }
    res.json({ permission: resolved });
  });
  app.post("/api/sessions/:id/revoke", (req, res) => {
    const ok = gateState.revokeSession(req.params.id);
    if (!ok) {
      res.status(404).json({ error: "Session not found." });
      return;
    }
    res.json({ ok: true });
  });
  app.delete("/api/logs", (_req, res) => {
    gateState.clearLogs();
    res.json({ ok: true });
  });
  app.get("/api/fs/browse", (req, res) => {
    const rawTarget = typeof req.query.path === "string" && req.query.path.trim() ? req.query.path.trim() : process.cwd();
    const targetDir = path7.resolve(rawTarget);
    if (!fs6.existsSync(targetDir)) {
      res.status(404).json({ error: `Directory not found: ${targetDir}` });
      return;
    }
    let stat;
    try {
      stat = fs6.statSync(targetDir);
    } catch {
      res.status(403).json({ error: "Cannot access directory." });
      return;
    }
    if (!stat.isDirectory()) {
      res.status(400).json({ error: "Selected path is not a directory." });
      return;
    }
    try {
      const dirents = fs6.readdirSync(targetDir, { withFileTypes: true });
      const directories = dirents.filter((d) => d.isDirectory() && !d.name.startsWith(".cache")).sort((a, b) => a.name.localeCompare(b.name)).slice(0, 120).map((d) => ({
        name: d.name,
        fullPath: path7.join(targetDir, d.name),
        hasAgentMd: fs6.existsSync(path7.join(targetDir, d.name, "AGENT.md")) || fs6.existsSync(path7.join(targetDir, d.name, "AGENTS.md")),
        hasPackageJson: fs6.existsSync(path7.join(targetDir, d.name, "package.json")),
        hasGit: fs6.existsSync(path7.join(targetDir, d.name, ".git"))
      }));
      const parent = path7.dirname(targetDir);
      res.json({
        currentPath: targetDir,
        parentPath: parent !== targetDir ? parent : null,
        homePath: os2.homedir(),
        workspacePath: process.cwd(),
        demoPath: path7.resolve(process.cwd(), "demo-project"),
        directories
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Unable to read directory.";
      res.status(403).json({ error: msg });
    }
  });
  app.post("/api/project/mount", (req, res) => {
    const requestedPath = String(req.body?.rootPath ?? "").trim();
    if (!requestedPath) {
      res.status(400).json({ error: "Provide a project folder path." });
      return;
    }
    const resolved = path7.resolve(requestedPath);
    if (!fs6.existsSync(resolved) || !fs6.statSync(resolved).isDirectory()) {
      res.status(404).json({ error: `Folder does not exist: ${resolved}` });
      return;
    }
    const info = gateState.mountProject(resolved);
    res.json({ project: info });
  });
  app.get("/api/project/tree", (_req, res) => {
    const tree = buildFileTree(gateState.project.rootPath, {
      maxDepth: 5,
      ignoredDirs: gateState.policy.ignoredDirectories,
      customSecretPatterns: gateState.policy.customSecretPatterns,
      includeStats: true
    });
    res.json({ tree, project: gateState.project });
  });
  app.get("/api/project/file", (req, res) => {
    const rel = String(req.query.path ?? "");
    const safe = resolveSafePath(gateState.project.rootPath, rel, { mustExist: true });
    if (!safe.ok) {
      res.status(403).json({ error: safe.error });
      return;
    }
    const stat = fs6.statSync(safe.absolutePath);
    if (stat.isDirectory()) {
      res.status(400).json({ error: "Path is a directory." });
      return;
    }
    const inspection = inspectPathForSecrets(safe.relativePath, gateState.policy.customSecretPatterns);
    if (stat.size > 512e3) {
      res.status(413).json({ error: "File too large for inline preview (>512KB)." });
      return;
    }
    const content = fs6.readFileSync(safe.absolutePath, "utf8");
    res.json({
      relativePath: safe.relativePath,
      sizeBytes: stat.size,
      lineCount: content ? content.split(/\r?\n/).length : 0,
      isSecret: inspection.isSecret,
      secretReason: inspection.reason,
      content
    });
  });
  app.get("/api/project/agent-md", (_req, res) => {
    const existing = findAgentInstructionFile(gateState.project.rootPath);
    if (!existing) {
      res.json({ exists: false, fileName: "AGENT.md", content: "" });
      return;
    }
    const content = fs6.readFileSync(path7.join(gateState.project.rootPath, existing), "utf8");
    res.json({ exists: true, fileName: existing, content });
  });
  app.post("/api/project/agent-md", (req, res) => {
    const content = String(req.body?.content ?? "");
    const fileName = findAgentInstructionFile(gateState.project.rootPath) || "AGENT.md";
    if (path7.basename(fileName) !== fileName && fileName !== "docs/AGENT.md") {
      res.status(400).json({ error: "Invalid instruction filename." });
      return;
    }
    const fullPath = path7.join(gateState.project.rootPath, fileName);
    const safe = resolveSafePath(gateState.project.rootPath, fileName, { mustExist: false });
    if (!safe.ok) {
      res.status(403).json({ error: safe.error });
      return;
    }
    fs6.writeFileSync(fullPath, content, "utf8");
    gateState.refreshProjectStats();
    res.json({ ok: true, fileName, savedBytes: Buffer.byteLength(content, "utf8") });
  });
  app.get("/api/mint/script", (req, res) => {
    const script = generateLinuxMintLaunchScript(port);
    res.setHeader("Content-Type", "text/x-shellscript");
    res.setHeader("Content-Disposition", 'attachment; filename="mintgate-start.sh"');
    res.send(script);
  });
  app.get("/api/mint/desktop-entry", (_req, res) => {
    const entry = generateLinuxMintDesktopEntry();
    res.setHeader("Content-Type", "text/plain");
    res.setHeader("Content-Disposition", 'attachment; filename="MintGate.desktop"');
    res.send(entry);
  });
  app.get("/api/logs/export", (req, res) => {
    const format = req.query.format === "csv" ? "csv" : "json";
    if (format === "json") {
      res.setHeader("Content-Type", "application/json");
      res.setHeader("Content-Disposition", 'attachment; filename="mintgate-audit-log.json"');
      res.send(JSON.stringify(gateState.logs, null, 2));
      return;
    }
    const esc = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const header = ["timestamp", "sessionId", "clientLabel", "transport", "toolName", "targetPath", "status", "linesSent", "bytesSent", "estimatedTokens", "agentMdInjected", "secretDetected", "redacted", "durationMs"].join(",");
    const rows = gateState.logs.map(
      (l) => [l.timestamp, l.sessionId, l.clientLabel, l.transport, l.toolName, l.targetPath ?? "", l.status, l.linesSent, l.bytesSent, l.estimatedTokens, l.agentMdInjected, l.secretDetected, l.redacted, l.durationMs].map(esc).join(",")
    );
    res.setHeader("Content-Type", "text/csv");
    res.setHeader("Content-Disposition", 'attachment; filename="mintgate-audit-log.csv"');
    res.send([header, ...rows].join("\n"));
  });
  const isProd = process.env.NODE_ENV === "production";
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa"
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path7.resolve(process.cwd(), "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path7.join(distDir, "index.html"));
    });
  }
  app.listen(port, "0.0.0.0", () => {
    console.log(`MintGate running on http://127.0.0.1:${port}`);
    console.log(`MCP HTTP endpoint: http://127.0.0.1:${port}/mcp`);
    console.log(`MCP SSE endpoint:  http://127.0.0.1:${port}/mcp/sse`);
  });
}
startServer();

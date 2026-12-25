# MintGate

A local-first **MCP (Model Context Protocol) gateway and control plane** that gives AI coding agents safe, token-efficient, and auditable access to your project—with human-in-the-loop permissions, secret guarding, automatic undo snapshots, and a live web dashboard.

## Key Features

- **Zero-Hallucination Token Efficiency**
  - **Lossless reads by default:** `read_file` returns 100% verbatim disk lines and 1:1 line numbers (`stripComments: false`, `collapseWhitespace: false`). Every read includes a short content hash (`[sha <hash>]`).
  - **Safe optional compaction:** When `stripComments` or `collapseWhitespace` is explicitly enabled, lines are never renumbered—omitted spans emit explicit stubs (`// ... [N lines omitted: L12-L15]`) and a header warning.
  - **Recency-window deduplication:** Unchanged slices served within the last 6 tool calls in a session return `[UNCHANGED]` instead of resending bytes. Pass `force: true` on `read_file` to bypass the cache.
  - **Lexical brace scanner & class-aware skeletons:** A zero-dependency scanner ignores braces inside `//` and `/* ... */` comments, `'...'` / `"..."` strings, template literals (including nested `${...}`), and regex literals. `read_file_skeleton` preserves imports, full `interface`/`type`/`enum`/`declare global` contracts, multi-line union types, class fields, and method signatures while collapsing bodies with exact `L<start>-L<end>` stubs.
  - **Accurate symbol extraction:** `read_symbol` supports dotted `ClassName.methodName` lookups, tracks parameter parentheses so inline object parameter types never truncate signatures early, scans to the true closing line, and caps output at 250 lines with an explicit continuation footer.
  - **Dependency-aware context packing:** `smart_context_pack` filters stopwords, weights file path and symbol matches above body substrings, performs 1-hop boosting for imported type/contract files, packs skeletons plus matched symbols for large files, and appends a `### Not Included` manifest listing top omitted matches.
  - **Multi-range batch reads & exact truncation banners:** `read_multiple_files` accepts both path strings and `{ path, start_line?, end_line? }` objects. `truncateToTokenBudget` (default `maxOutputTokens: 6000`, `2x` for explicit ranged `read_file`) prints exact omitted line ranges for numbered output.
  - **Honest token telemetry:** `tokensSaved` tracks only real compression, deduplication, and symbol/skeleton savings. Ranged reads compute baselines from the requested slice rather than the whole file. Navigation tools (`get_repo_map`, `smart_context_pack`) report `repoTotalTokens` separately with `tokensSaved: 0`.
- **Human-in-the-Loop Permissions & Secret Guarding**
  - Granular permission modes (`allow` / `ask` / `deny`) across 7 capability categories: `read`, `write`, `delete`, `command`, `git_read`, `git_write`, and `external`.
  - Built-in presets: `plan_only`, `safe_agent`, `fast_edit`, and `full_power`.
  - Automatic secret path and content detection with `ask`, `redact`, or `block` policies (`.env` files, custom patterns, and sensitive tokens).
  - Read-only and write command validation plus safe git argument checks to block destructive operations.
- **Edit Safety & Automatic Undo**
  - Optional `expected_hash` on `edit_file` and `patch_file_lines` rejects stale edits if a file changed after reading.
  - Failed `edit_file` / `batch_edit` matches return a 5-line numbered closest-match snippet for fast correction.
  - Every write, edit, patch, move, mkdir, or delete creates a revertible snapshot in the Changes view (`POST /api/changes/:id/revert`).
- **Live Control Dashboard**
  - Real-time request stream, permission prompt modal, project file browser, diff viewer, interactive test console, tunnel/connection guide, and JSON/CSV audit log export.
  - Optional Linux Mint desktop launcher and launch script downloads (`/api/mint/desktop-entry`, `/api/mint/script`).

---

## Quick Start

**Prerequisites:** Node.js (v20+ recommended; uses `node --test` and `tsx`).

1. **Install dependencies:**
   ```bash
   npm install
   ```
2. **Start the development server** (mounts `./demo-project` by default):
   ```bash
   npm run dev
   ```
3. **Open the dashboard:**
   Visit `http://127.0.0.1:3000` (or your configured `PORT`).

### Production Build & Run

```bash
npm run build
NODE_ENV=production npm start
```

`npm run build` builds the frontend to `dist/` and bundles the server to `dist-server/server.js`.

---

## Connecting MCP Clients

MintGate exposes two MCP transports on the main server (and optionally on a dedicated localhost-only port configurable in the UI or via `POST /api/server/dedicated-port`):

| Transport | Endpoint |
| --- | --- |
| Streamable HTTP | `POST http://127.0.0.1:3000/mcp` |
| Classic SSE | `GET http://127.0.0.1:3000/mcp/sse` + `POST /mcp/messages?sessionId=...` |

Optional headers:
- `Mcp-Session-Id`: Reuse a session ID to preserve dedup state, `AGENT.md` auto-injection status, and session-scoped approvals.
- `X-Client-Label`: Friendly client name shown in the live stream.
- `Authorization: Bearer <token>` (or `?token=<token>`): Required when **Require Bearer Token** is enabled in Settings. Tokens can be rotated in the UI or via `POST /api/server/rotate-token`.

---

## Available MCP Tools (29)

### Core Read & Inspection Tools (11)
| Tool | Purpose |
| --- | --- |
| `get_project_overview` | Project structure summary, tech stack, counts, and `AGENT.md` status |
| `get_agent_context` | Reads `AGENT.md` / `AGENTS.md` / `CLAUDE.md` and `README.md` |
| `list_directory` | Recursive directory listing respecting ignored dirs and secret flags |
| `read_file` | Lossless line-numbered file read with optional `start_line`, `end_line`, and `force` |
| `read_multiple_files` | Batch read accepting path strings or `{ path, start_line?, end_line? }` objects |
| `search_code` | Literal or regex search across source files (skips secret files by default) |
| `find_files` | Glob file finder |
| `get_file_outline` | Symbols, classes, interfaces, types, Express routes, and headings with line numbers |
| `read_dependencies` | Reads root dependency manifests (`package.json`, `pyproject.toml`, `go.mod`, etc.) |
| `read_git_info` | Read-only git commands (`status`, `log`, `diff`, `branch`, `show`, `blame`, `tag`) |
| `run_read_command` | Allowlisted read-only shell commands without shell interpolation |

### Navigation, Notes, Edit & Command Tools (18)
| Tool | Purpose |
| --- | --- |
| `get_repo_map` | Compact repository map with line counts and top symbols (`repoTotalTokens` metadata) |
| `read_symbol` | Extracts a single symbol or `ClassName.methodName` with explicit truncation footer |
| `read_file_skeleton` | Class- and contract-aware skeleton with exact `L<start>-L<end>` collapsed body stubs |
| `smart_context_pack` | Token-budgeted, dependency-boosted context pack with a `Not Included` manifest |
| `get_dependency_graph` | Import / `importedBy` graph across the project or for a single file |
| `find_references` | Exact identifier references in compact `file:line` format |
| `check_diagnostics` | Runs type-check/lint and returns compact, ANSI-stripped error output |
| `save_session_note` | Saves a key/value scratchpad note across turns |
| `get_session_notes` | Lists saved scratchpad notes |
| `write_file` | Creates or overwrites a file (gated by `write` permission + undo snapshot) |
| `edit_file` | Exact search/replace with optional `expected_hash` and closest-match failure hints |
| `patch_file_lines` | Replaces, inserts, or deletes a 1-indexed line range with optional `expected_hash` |
| `batch_edit` | Atomic multi-edit across one or more files in a single round-trip |
| `create_directory` | Creates a directory and missing parents |
| `move_or_rename` | Moves or renames a file (gated by `delete` permission + undo snapshot) |
| `delete_file` | Deletes a text file with a full backup undo snapshot |
| `run_command` | Guarded command runner with destructive-command blocking and output compaction |
| `git_write` | Guarded git write commands (`add`, `commit`, `stash`, `checkout`, `switch`, `restore`, `reset` without `--hard`) |

---

## Configuration & Environment

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | Main HTTP server port (dashboard + `/mcp`) |
| `HOST` | `127.0.0.1` | Advertised listen host in state snapshots |
| `NODE_ENV` | *(dev)* | Set to `production` to serve static `dist/` instead of Vite middleware |

Policy settings (adjustable live in the **Settings** and **Permissions** views or via `PATCH /api/policy`):
- **Token Optimizer defaults:** `enabled: true`, `deduplicateReads: true`, `stripComments: false`, `collapseWhitespace: false`, `compactJson: true`, `compactCommandOutput: true`, `maxOutputTokens: 6000`, `sessionTokenBudget: 0` (unlimited).
- **Secrets & Safety:** `secretPolicy` (`ask` | `redact` | `block`), `customSecretPatterns`, `ignoredDirectories`, `maxFileBytes` (512 KB), `maxSearchResults` (100), `permissionTimeoutSeconds` (60), `autoInjectAgentMd` (`true`).

---

## Scripts & Verification

```bash
npm run dev                                  # Start dev server (tsx server.ts)
npm run lint                                 # Type-check with tsc --noEmit
npm run build                                # Build dist/ and dist-server/server.js
npm start                                    # Run bundled production server
node --test --import tsx server/*.test.ts    # Run server unit & handler tests
npm run clean                                # Remove dist/, dist-server/, server.js
```

> **Note:** Two existing tests in `server/mcpTools.test.ts` and `server/tokenOptimizer.test.ts` expect a `demo-project/.env` file to exist to verify secret skipping/guarding. This repository ships only `demo-project/.env.example`.

---

## Project Structure

```text
mintgate/
├── server.ts                  # Express server, MCP HTTP/SSE routers, REST API, Vite/static host
├── server/
│   ├── mcpHandler.ts          # JSON-RPC dispatcher, tool handlers, dedup, accounting, edit guards
│   ├── mcpTools.ts            # 11 core read tools, file tree, outline, line formatting, search
│   ├── mcpSuperTools.ts       # 18 superpower tools, repo map, dep graph, context pack, edit helpers
│   ├── tokenOptimizer.ts      # Lexical brace scanner, skeletons, symbol extractor, truncation, diffs
│   ├── security.ts            # Safe path resolution, secret scanning/redaction, command/git guards
│   ├── state.ts               # In-memory state, policy defaults, presets, dedup window, undo history
│   ├── mintScript.ts          # Linux Mint launcher and .desktop entry generator
│   ├── types.ts               # Shared server types
│   └── *.test.ts              # Unit and handler test suites
├── src/
│   ├── App.tsx                # Dashboard shell
│   ├── api.ts                 # Control API client
│   └── components/            # Live stream, permissions, files, changes, diff, settings, console
├── demo-project/              # Default mounted sample project
└── package.json
```

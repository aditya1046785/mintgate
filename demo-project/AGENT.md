# Agent Instructions (AGENT.md)

You are connected to **ledger-api** through a read-only MintGate MCP server.

## Architecture Overview
- Runtime: Node.js + TypeScript + Express
- Entry point: `src/server.ts`
- Auth & session verification: `src/auth.ts`
- Invoice & subscription logic: `src/billing.ts`
- Database schema definitions: `src/db/schema.ts`

## Rules for Code Analysis
1. This connection is strictly **read-only**. Do not propose direct writes to disk via tools.
2. When summarizing routes, always cite the exact file path and line numbers.
3. Sensitive environment files (`.env`, keys, certificates) are guarded by the host's permission gate. Never instruct the user to bypass secret protection.
4. Prefer `get_file_outline` before reading large files, and `search_code` to trace callers across modules.

## Key Conventions
- All monetary values are stored in integer minor units (cents).
- Error responses use `{ error: string, code: string }` with appropriate HTTP status codes.
- All authenticated routes verify Bearer tokens before executing business logic.

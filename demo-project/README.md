# Ledger API (Sample Project)

A lightweight Express + TypeScript billing and invoicing service used as the default sandbox project mounted in MintGate.

## Quick Layout
- `src/server.ts` — Express application and REST API routes
- `src/auth.ts` — Token verification and role guard helpers
- `src/billing.ts` — Invoice calculation, tax rounding, and proration logic
- `src/db/schema.ts` — Relational schema reference types
- `AGENT.md` — Instructions automatically attached to the first query from each MCP client
- `.env` — Placeholder environment file protected by the MintGate secret firewall
